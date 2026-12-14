#[cfg(not(target_os = "macos"))]
use crate::navigation;
use crate::{
    agent::{self, AgentState},
    secrets,
    settings::AgentSettings,
    tools, tray,
};
use std::sync::Arc;
use tauri::{Emitter, Manager, WindowEvent};

// Hiding the trusted window in the tray is not destruction. A genuinely
// destroyed main WebView cannot display future Ask prompts, even while the
// backend's broadcast forwarding task still owns an event subscription.
fn is_trusted_main_destroyed(label: &str, event: &WindowEvent) -> bool {
    label == "main" && matches!(event, WindowEvent::Destroyed)
}

#[cfg(target_os = "macos")]
fn stop_workspace(app: &tauri::AppHandle) {
    use crate::settings::workspace_worker::WorkspaceHost;
    if let Some(host) = app.try_state::<WorkspaceHost>() {
        if let Some(mut worker) = host.take_for_shutdown() {
            // Exit may terminate before this acknowledgement; never block
            // the native lifecycle callback on storage or child reaping.
            tauri::async_runtime::spawn(async move {
                if worker.stop().await.is_err() {
                    eprintln!("Workspace worker shutdown unconfirmed");
                }
            });
        }
    }
}

// One process-owned producer. Hints do not carry approval authority; the
// original verified document and session must still admit each emission.
#[cfg(target_os = "macos")]
async fn forward_workspace_approval_wakeups(
    app: tauri::AppHandle,
    document: Arc<tools::native_host::NativeFileHost>,
    client: crate::settings::workspace_worker::WorkspaceClient,
) {
    use std::time::Duration;

    let emit = || {
        let _ = app.emit_to("main", "security-agent://workspace-approval", ());
    };
    while !document.workspace_document_closed() {
        let signal = match client.current_signal() {
            Ok(Some(signal)) => signal,
            Ok(None) => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            Err(_) => break,
        };
        if let Ok(mut subscription) = client
            .approval_lease(&signal)
            .and_then(|lease| lease.subscribe())
        {
            // Cover an Ask that arrived before subscription. Idle timeout
            // afterwards is only a retirement check, not a UI wakeup.
            if subscription.publish_native_wakeup(&document, emit).is_ok() {
                while !document.workspace_document_closed() {
                    match subscription.wait_hint().await {
                        Ok(false) => continue,
                        Ok(true) => {
                            if subscription.publish_native_wakeup(&document, emit).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        // Avoid a busy loop when selection is changing or unavailable.
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

pub fn run() {
    let builder = tauri::Builder::default();
    #[cfg(target_os = "macos")]
    let builder = builder.register_asynchronous_uri_scheme_protocol(
        "security-agent-file",
        |ctx, request, responder| {
            if request.uri().path() == "/approval" {
                tools::native_approval::redeem(ctx, request, |response| {
                    responder.respond(response)
                });
            } else if request.uri().path() == "/catalog" {
                tools::native_catalog::redeem(ctx, request, |response| responder.respond(response));
            } else {
                tools::native_transport::redeem(ctx, request, |response| {
                    responder.respond(response)
                });
            }
        },
    );
    builder
        .invoke_handler(tauri::generate_handler![
            tools::commands::list_tools,
            tools::commands::get_agent_settings,
            tools::commands::invoke_tool,
            tools::commands::prepare_native_file,
            tools::commands::prepare_workspace_approvals,
            tools::commands::prepare_workspace_catalog,
            tools::commands::respond_workspace_approval,
            tools::commands::get_agent_status,
            agent::local_model::chat_text,
            tools::commands::respond_approval,
            tools::commands::list_pending_approvals,
            tools::commands::set_tool_policy,
            tools::commands::set_allowed_roots,
            tools::commands::clear_allowed_roots,
            crate::vpn::commands::preview_wireguard_peer,
        ])
        .on_window_event(|window, event| {
            // Closing the UI must not silently destroy the approval inbox or
            // local agent. The explicit tray Quit action terminates the app.
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
            // Only actual trusted main WebView destruction is terminal:
            // neither CloseRequested-to-tray nor another window's lifecycle
            // may revoke the inbox. No public command or HTTP route exists.
            if is_trusted_main_destroyed(window.label(), event) {
                #[cfg(target_os = "macos")]
                if let Some(host) = window
                    .app_handle()
                    .try_state::<Arc<tools::native_host::NativeFileHost>>()
                {
                    host.close();
                }
                if let Some(state) = window.app_handle().try_state::<Arc<AgentState>>() {
                    state.begin_shutdown();
                }
                #[cfg(target_os = "macos")]
                stop_workspace(window.app_handle());
            }
        })
        .setup(|app| {
            // A second launch must not create duplicate privileges, windows or
            // a competing local HTTP listener. Hold this lock until Tauri exits.
            let instance = match crate::single_instance::InstanceGuard::acquire() {
                Ok(instance) => instance,
                Err(error) => {
                    // A rejected second process may request focus, but it
                    // must NEVER initialize Keychain, AgentState or another
                    // WebView/listener. Other lock errors never send IPC.
                    #[cfg(target_os = "macos")]
                    if error == crate::single_instance::ALREADY_RUNNING {
                        let _ = crate::activation::request_focus_existing();
                    }
                    return Err(std::io::Error::other(error).into());
                }
            };
            app.manage(instance);

            // Refuse to start with a missing/invalid Keychain or settings state.
            let token = secrets::get_or_create_api_token().map_err(std::io::Error::other)?;
            let bind = agent::bind_address().map_err(std::io::Error::other)?;
            let settings = AgentSettings::load().map_err(std::io::Error::other)?;
            let local_model = agent::local_model::LocalModelProvider::from_env()
                .map_err(std::io::Error::other)?;
            let state = AgentState::new_with_local_model(token, bind, settings, local_model)
                .map_err(std::io::Error::other)?;

            #[cfg(target_os = "macos")]
            let native_host = tauri::async_runtime::block_on(async {
                Arc::new(tools::native_host::NativeFileHost::new(Arc::clone(
                    &state.registry,
                )))
            });

            #[cfg(target_os = "macos")]
            {
                use crate::{
                    account_credentials::MacKeychain,
                    settings::workspace_worker::{WorkspaceHost, WorkspaceWorker},
                };
                let support = dirs::home_dir()
                    .ok_or_else(|| std::io::Error::other("Home directory unavailable"))?
                    .join(crate::single_instance::DESKTOP_PRIVATE_DIRECTORY);
                let worker = tauri::async_runtime::block_on(WorkspaceWorker::start_legacy_bound(
                    support,
                    MacKeychain,
                    &native_host,
                    &state,
                ))
                .map_err(std::io::Error::other)?;
                // Inject only the worker's bounded request capability. The worker
                // remains dormant until a trusted account-selection flow consumes
                // an activation offer; no identity is inferred here.
                app.manage(WorkspaceHost::new(worker));
                let client = app
                    .state::<WorkspaceHost>()
                    .client()
                    .map_err(std::io::Error::other)?;
                state
                    .install_workspace_client(client)
                    .map_err(std::io::Error::other)?;
                app.manage(tools::native_approval::ApprovalTickets::default());
                app.manage(tools::native_catalog::CatalogTickets::new(&native_host));
            }

            // Tauri's default auto-created window lacks a navigation hook.
            // Create exactly one trusted bundled UI; never create a remote
            // WebView that can call custom invoke_handler commands.
            let window_config = app
                .config()
                .app
                .windows
                .iter()
                .find(|window| window.label == "main")
                .ok_or_else(|| std::io::Error::other("Missing main window config"))?
                .clone();
            app.manage(state.clone());
            let builder = tauri::WebviewWindowBuilder::from_config(app, &window_config)?;
            #[cfg(target_os = "macos")]
            let builder = {
                // Bind native file capability to the first trusted document.
                let host = native_host;
                app.manage(Arc::clone(&host));
                let navigation_host = Arc::clone(&host);
                builder
                    .on_navigation(move |url| navigation_host.on_navigation(url))
                    .on_page_load(move |window, payload| {
                        host.on_page_load(window.label(), payload.url(), payload.event());
                    })
            };
            #[cfg(not(target_os = "macos"))]
            let builder = builder.on_navigation(navigation::trusted_main_document);
            let window = builder
                .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny)
                .build()?;
            window.set_title("Security Agent")?;
            tray::install(app)?;
            #[cfg(target_os = "macos")]
            crate::activation::install(app.handle()).map_err(std::io::Error::other)?;

            #[cfg(target_os = "macos")]
            {
                use crate::settings::workspace_worker::WorkspaceHost;
                let client = app
                    .state::<WorkspaceHost>()
                    .client()
                    .map_err(std::io::Error::other)?;
                let document = Arc::clone(&app.state::<Arc<tools::native_host::NativeFileHost>>());
                tauri::async_runtime::spawn(forward_workspace_approval_wakeups(
                    app.handle().clone(),
                    document,
                    client,
                ));
            }

            let mut approvals = state.gate.subscribe();
            let approval_gate = Arc::clone(&state.gate);
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    match approvals.recv().await {
                        Ok(event) => {
                            // Tauri may queue delivery after this callback.
                            // Only a metadata-free wakeup crosses that boundary.
                            let _ = approval_gate.publish_pending_wakeup(&event.id, || {
                                let _ =
                                    handle.emit_to("main", "security-agent://tool-approval", ());
                            });
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });

            let server_state: Arc<AgentState> = state;
            tauri::async_runtime::spawn(agent::server::serve_with_retries(server_state));
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("Security Agent Tauri launch failed")
        .run(|app, event| {
            // This is Tauri's trusted process-lifecycle event, not a WebView
            // command. Hiding main in the tray does NOT close the inbox.
            if matches!(&event, tauri::RunEvent::Exit) {
                #[cfg(target_os = "macos")]
                if let Some(host) = app.try_state::<Arc<tools::native_host::NativeFileHost>>() {
                    host.close();
                }
                if let Some(state) = app.try_state::<Arc<AgentState>>() {
                    state.begin_shutdown();
                }
                #[cfg(target_os = "macos")]
                stop_workspace(app);
            }
            // macOS sends NSApplicationDelegate applicationShouldHandleReopen
            // when Finder/Dock reactivates the already running app. Reuse the
            // same trusted main WebView; never create a new privileged window.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = event {
                tray::show_main(app);
            }
            #[cfg(not(target_os = "macos"))]
            let _ = (app, event);
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_main_window_destruction_closes_approval_inbox() {
        assert!(is_trusted_main_destroyed("main", &WindowEvent::Destroyed));
        assert!(!is_trusted_main_destroyed(
            "second",
            &WindowEvent::Destroyed
        ));
        assert!(!is_trusted_main_destroyed(
            "main",
            &WindowEvent::Focused(true)
        ));
        assert!(!is_trusted_main_destroyed(
            "main",
            &WindowEvent::Focused(false)
        ));
        assert!(!is_trusted_main_destroyed(
            "second",
            &WindowEvent::Focused(false)
        ));
    }
}

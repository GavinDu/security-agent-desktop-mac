//! Native approval preview handoff; no account activation or model route.
use super::{native_host::NativeFileHost, native_route};
use crate::settings::workspace_worker::{WorkspaceApprovalLease, WorkspaceClient};
use axum::http::{Request, Response};
use std::{
    collections::BTreeSet,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

const DENIED: &str = "Approval context changed";
const TTL: Duration = Duration::from_secs(10);
const DECISION_TTL: Duration = Duration::from_secs(30);

struct Ticket {
    id: Uuid,
    expires: Instant,
    lease: WorkspaceApprovalLease,
}

struct Presentation {
    token: Uuid,
    expires: Instant,
    lease: WorkspaceApprovalLease,
    remaining: BTreeSet<Uuid>,
}

/// One bounded slot per process. Preparing a replacement invalidates the old
/// ticket; unknown tickets do not consume the current slot.
#[derive(Default)]
pub(crate) struct ApprovalTickets {
    slot: Mutex<Option<Ticket>>,
    presented: Mutex<Option<Presentation>>,
}

impl ApprovalTickets {
    // Fixture-only evidence: verify the actual retained slot and lease,
    // rather than inferring expiry from a timestamp taken after issuance.
    #[cfg(all(target_os = "macos", feature = "native-webkit-fixture"))]
    pub(crate) fn fixture_ticket_live(&self, id: Uuid) -> bool {
        self.slot.lock().is_ok_and(|slot| {
            slot.as_ref().is_some_and(|ticket| {
                ticket.id == id
                    && Instant::now() < ticket.expires
                    && ticket.lease.ensure_current().is_ok()
            })
        })
    }

    fn prepare(&self, document: &NativeFileHost, client: &WorkspaceClient) -> Result<Uuid, String> {
        document.with_workspace_document(|| {
            let mut slot = self.slot.lock().map_err(|_| DENIED)?;
            *slot = None;
            let signal = client.current_signal()?.ok_or(DENIED)?;
            let lease = client.approval_lease(&signal)?;
            let id = Uuid::new_v4();
            *slot = Some(Ticket {
                id,
                expires: Instant::now() + TTL,
                lease,
            });
            Ok(id)
        })
    }

    fn resolve(
        &self,
        document: &NativeFileHost,
        token: Uuid,
        id: Uuid,
        allow: bool,
    ) -> Result<bool, String> {
        document.with_workspace_document(|| {
            let mut presented = self.presented.lock().map_err(|_| DENIED)?;
            let Some(current) = presented.as_mut() else {
                return Ok(false);
            };
            if current.token != token {
                return Ok(false);
            }
            if Instant::now() >= current.expires {
                *presented = None;
                return Ok(false);
            }
            if !current.remaining.remove(&id) {
                return Ok(false);
            }
            // Consume before attempting the exact original lease. Even a
            // failed/stale gate response cannot be retried on another gate.
            let result = current.lease.resolve(id, allow).unwrap_or(false);
            if current.remaining.is_empty() {
                *presented = None;
            }
            Ok(result)
        })
    }

    fn dispatch(
        &self,
        document: &NativeFileHost,
        label: &str,
        trusted: bool,
        request: &Request<Vec<u8>>,
        respond: impl FnOnce(Response<Vec<u8>>),
    ) {
        native_route::dispatch_approval(
            label,
            trusted,
            request,
            |id, handoff| {
                document.with_workspace_document(|| {
                    let mut slot = self.slot.lock().map_err(|_| DENIED)?;
                    if !slot.as_ref().is_some_and(|ticket| ticket.id == id) {
                        return Err(DENIED.into());
                    }
                    let ticket = slot.take().ok_or(DENIED)?;
                    if Instant::now() >= ticket.expires {
                        return Err(DENIED.into());
                    }
                    let mut presented = self.presented.lock().map_err(|_| DENIED)?;
                    *presented = None;
                    let lease = ticket.lease.clone();
                    ticket.lease.publish(|snapshot| -> Result<(), String> {
                        // Authority is issued only for the exact published IDs.
                        // Never re-enter the workspace or gate in this callback.
                        let remaining = snapshot
                            .requests
                            .iter()
                            .map(|request| Uuid::parse_str(&request.id).map_err(|_| DENIED))
                            .collect::<Result<BTreeSet<_>, _>>()?;
                        let token = if remaining.is_empty() {
                            None
                        } else {
                            let token = Uuid::new_v4();
                            *presented = Some(Presentation {
                                token,
                                expires: Instant::now() + DECISION_TTL,
                                lease,
                                remaining,
                            });
                            Some(token)
                        };
                        handoff(serde_json::json!({
                            "requests": snapshot.requests,
                            "decision_token": token,
                        }));
                        Ok(())
                    })??;
                    drop(presented);
                    drop(slot);
                    Ok(())
                })
            },
            respond,
        );
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn prepare(window: &tauri::WebviewWindow) -> Result<String, String> {
    use crate::settings::workspace_worker::WorkspaceHost;
    use std::sync::Arc;
    use tauri::Manager;
    crate::navigation::ensure_privileged_webview(window).map_err(|_| DENIED)?;
    let app = window.app_handle();
    let document = app.try_state::<Arc<NativeFileHost>>().ok_or(DENIED)?;
    let host = app.try_state::<WorkspaceHost>().ok_or(DENIED)?;
    let tickets = app.try_state::<ApprovalTickets>().ok_or(DENIED)?;
    let client = host.client().map_err(|_| DENIED)?;
    tickets
        .prepare(&document, &client)
        .map(|id| id.to_string())
        .map_err(|_| DENIED.into())
}

#[cfg(target_os = "macos")]
pub(crate) fn resolve(
    window: &tauri::WebviewWindow,
    token: Uuid,
    id: Uuid,
    allow: bool,
) -> Result<bool, String> {
    use std::sync::Arc;
    use tauri::Manager;
    crate::navigation::ensure_privileged_webview(window).map_err(|_| DENIED)?;
    let app = window.app_handle();
    let document = app.try_state::<Arc<NativeFileHost>>().ok_or(DENIED)?;
    let tickets = app.try_state::<ApprovalTickets>().ok_or(DENIED)?;
    tickets
        .resolve(&document, token, id, allow)
        .map_err(|_| DENIED.into())
}

#[cfg(target_os = "macos")]
pub(crate) fn redeem(
    ctx: tauri::UriSchemeContext<'_, tauri::Wry>,
    request: Request<Vec<u8>>,
    respond: impl FnOnce(Response<Vec<u8>>),
) {
    use std::sync::Arc;
    use tauri::Manager;
    let label = ctx.webview_label();
    let app = ctx.app_handle();
    let trusted = label == "main"
        && app
            .get_webview_window("main")
            .is_some_and(|window| crate::navigation::ensure_privileged_webview(&window).is_ok());
    if let (Some(document), Some(tickets)) = (
        app.try_state::<Arc<NativeFileHost>>(),
        app.try_state::<ApprovalTickets>(),
    ) {
        tickets.dispatch(&document, label, trusted, &request, respond);
    } else {
        native_route::dispatch_approval(label, false, &request, |_, _| Err(DENIED.into()), respond);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        account_credentials::{CredentialError, Store},
        settings::workspace_worker::WorkspaceWorker,
        tools::{approvals::ApprovalGate, registry::ToolRegistry},
    };
    use axum::http::StatusCode;
    use std::{cell::RefCell, collections::HashMap, sync::Arc};
    use tauri::{webview::PageLoadEvent, Url};

    #[derive(Default)]
    struct Fixture(RefCell<HashMap<(String, String), String>>);

    impl Store for Fixture {
        fn read(&self, s: &str, a: &str) -> Result<String, CredentialError> {
            self.0
                .borrow()
                .get(&(s.into(), a.into()))
                .cloned()
                .ok_or(CredentialError::Missing)
        }
        fn write(&self, s: &str, a: &str, v: &str) -> Result<(), CredentialError> {
            self.0.borrow_mut().insert((s.into(), a.into()), v.into());
            Ok(())
        }
        fn delete(&self, s: &str, a: &str) -> Result<(), CredentialError> {
            self.0.borrow_mut().remove(&(s.into(), a.into()));
            Ok(())
        }
    }

    fn request(id: Uuid, path: &str) -> Request<Vec<u8>> {
        Request::builder()
            .method("POST")
            .uri(format!("security-agent-file://localhost{path}"))
            .header("Origin", "tauri://localhost")
            .header("Content-Type", "text/plain")
            .body(id.to_string().into_bytes())
            .unwrap()
    }

    fn check(tickets: &ApprovalTickets, document: &NativeFileHost, id: Uuid, status: StatusCode) {
        tickets.dispatch(document, "main", true, &request(id, "/approval"), |reply| {
            assert_eq!(reply.status(), status);
            assert_eq!(reply.headers()["cache-control"], "no-store");
            if status == StatusCode::OK {
                let value: serde_json::Value = serde_json::from_slice(reply.body()).unwrap();
                assert_eq!(value["requests"][0]["preview"], "fixture preview");
            } else {
                assert!(!String::from_utf8_lossy(reply.body()).contains("fixture preview"));
            }
        });
    }

    fn publish(
        tickets: &ApprovalTickets,
        document: &NativeFileHost,
        worker: &WorkspaceWorker,
    ) -> Uuid {
        let ticket = tickets.prepare(document, worker).unwrap();
        let mut token = None;
        tickets.dispatch(
            document,
            "main",
            true,
            &request(ticket, "/approval"),
            |reply| {
                assert_eq!(reply.status(), StatusCode::OK);
                let value: serde_json::Value = serde_json::from_slice(reply.body()).unwrap();
                token = Some(Uuid::parse_str(value["decision_token"].as_str().unwrap()).unwrap());
            },
        );
        token.unwrap()
    }

    async fn pending(
        gate: &Arc<ApprovalGate>,
    ) -> (Uuid, tokio::task::JoinHandle<Result<(), String>>) {
        let mut events = gate.subscribe();
        let gate = gate.clone();
        let ask = tokio::spawn(async move {
            gate.require_explicit_ask("local__read", "fixture preview")
                .await
        });
        let request = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        (Uuid::parse_str(&request.id).unwrap(), ask)
    }

    #[tokio::test]
    async fn bound_workspace_approval_survives_only_verified_legacy_file_retirement() {
        use crate::{
            agent::AgentState,
            settings::{workspace_worker::WorkspaceHost, AgentSettings},
            tools::registry::ToolCall,
        };

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("canary.txt");
        std::fs::write(&file, "legacy file canary").unwrap();
        let support = tempfile::tempdir().unwrap();
        let state = AgentState::new(
            "workspace-route-fixture".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings {
                allowed_roots: vec![dir.path().to_string_lossy().into_owned()],
                ..AgentSettings::default()
            },
        )
        .unwrap();
        let document = Arc::new(NativeFileHost::new(Arc::clone(&state.registry)));
        let worker = WorkspaceWorker::start_legacy_bound(
            support.path().to_owned(),
            Fixture::default(),
            &document,
            &state,
        )
        .await
        .unwrap();
        let account = worker.enroll().await.unwrap();
        let workspace = WorkspaceHost::new(worker);
        let client = workspace.client().unwrap();
        let tickets = ApprovalTickets::default();
        let url = Url::parse("tauri://localhost/index.html").unwrap();
        assert!(document.on_navigation(&url));
        document.on_page_load("main", &url, PageLoadEvent::Started);
        document.on_page_load("main", &url, PageLoadEvent::Finished);
        let file_session = document.active().unwrap();
        let call = ToolCall {
            name: "filesystem__read_file".into(),
            arguments: serde_json::json!({"path": file}),
        };
        let file_ticket = file_session.prepare("main", true, call).await.unwrap();
        assert!(tickets.prepare(&document, &client).is_err());
        let supervisor = crate::agent::server::serve_with_retries(Arc::clone(&state));
        let selection = workspace.select_initial_account(account, &document, &state);
        let drain = async {
            state.wait_listener_shutdown().await;
            supervisor.await;
        };
        let (selected, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(selection, drain)
        })
        .await
        .unwrap();
        let selected = selected.unwrap();
        assert!(state.ensure_running().is_err());
        assert!(document.active().is_none());
        assert!(document.with_active_document(|| Ok(())).is_err());
        let legacy_request = request(file_ticket, "/redeem");
        file_session.redeem("main", true, &legacy_request, |reply| {
            assert_eq!(reply.status(), StatusCode::FORBIDDEN);
            assert!(!String::from_utf8_lossy(reply.body()).contains("legacy file canary"));
        });
        let lease = client.approval_lease(&selected).unwrap();
        let mut wakeups = lease.subscribe().unwrap();
        let (id, ask) = pending(&selected.gate()).await;
        assert!(wakeups.wait_hint().await.unwrap());
        assert_eq!(
            wakeups.publish_native_wakeup(&document, || "wake").unwrap(),
            "wake"
        );
        let ticket = tickets.prepare(&document, &client).unwrap();
        let mut token = None;
        tickets.dispatch(
            &document,
            "main",
            true,
            &request(ticket, "/approval"),
            |reply| {
                assert_eq!(reply.status(), StatusCode::OK);
                let value: serde_json::Value = serde_json::from_slice(reply.body()).unwrap();
                assert_eq!(value["requests"][0]["preview"], "fixture preview");
                token = Some(Uuid::parse_str(value["decision_token"].as_str().unwrap()).unwrap());
            },
        );
        assert!(tickets
            .resolve(&document, token.unwrap(), id, true)
            .unwrap());
        assert!(ask.await.unwrap().is_ok());
        assert!(!wakeups.wait_hint().await.unwrap());
        selected.gate().rotate_after_dispatch().await.unwrap();
        assert!(wakeups
            .publish_native_wakeup(&document, || panic!("rotated workspace woke"))
            .is_err());
        let mut wakeups = client
            .approval_lease(&selected)
            .unwrap()
            .subscribe()
            .unwrap();
        let (next_id, next_ask) = pending(&selected.gate()).await;
        assert!(wakeups.wait_hint().await.unwrap());
        let next_ticket = tickets.prepare(&document, &client).unwrap();
        assert!(document.on_navigation(&url));
        assert!(document.workspace_document_closed());
        assert!(wakeups
            .publish_native_wakeup(&document, || panic!("reloaded document woke"))
            .is_err());
        check(&tickets, &document, next_ticket, StatusCode::FORBIDDEN);
        assert!(tickets.prepare(&document, &client).is_err());
        assert!(tickets
            .resolve(&document, token.unwrap(), next_id, true)
            .is_err());
        let mut worker = workspace.take_for_shutdown().unwrap();
        worker.stop().await.unwrap();
        assert!(next_ask.await.unwrap().is_err());
        assert!(document.with_workspace_document(|| Ok(())).is_err());
    }

    #[tokio::test]
    async fn legacy_retirement_does_not_activate_unverified_workspace_document() {
        use crate::{agent::AgentState, settings::AgentSettings};
        let state = AgentState::new(
            "unverified-document-fixture".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        let document = Arc::new(NativeFileHost::new(Arc::clone(&state.registry)));
        let url = Url::parse("tauri://localhost/index.html").unwrap();
        assert!(document.on_navigation(&url));
        document.on_page_load("main", &url, PageLoadEvent::Started);
        document.retire_legacy(&state).unwrap().await.unwrap();
        document.on_page_load("main", &url, PageLoadEvent::Finished);
        assert!(document.active().is_none());
        assert!(document.with_workspace_document(|| Ok(())).is_err());
        assert!(document.on_navigation(&url));
        document.on_page_load("main", &url, PageLoadEvent::Started);
        document.on_page_load("main", &url, PageLoadEvent::Finished);
        assert!(document.with_workspace_document(|| Ok(())).is_err());
    }

    #[tokio::test]
    async fn decisions_consume_only_displayed_ids_in_original_document_and_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        let legacy = ApprovalGate::new(HashMap::new());
        let registry = Arc::new(ToolRegistry::new(
            ToolRegistry::canonical_roots(&[]).unwrap(),
            legacy.clone(),
        ));
        let document = NativeFileHost::new(registry);
        let tickets = ApprovalTickets::default();
        let url = Url::parse("tauri://localhost/index.html").unwrap();
        assert!(document.on_navigation(&url));
        document.on_page_load("main", &url, PageLoadEvent::Started);
        document.on_page_load("main", &url, PageLoadEvent::Finished);
        let first = worker.activate(a).await.unwrap();
        let gate = first.gate();
        let (one, approve) = pending(&gate).await;
        let (two, deny) = pending(&gate).await;
        let (other, legacy_ask) = pending(&legacy).await;
        let token = publish(&tickets, &document, &worker);
        let (hidden, hidden_ask) = pending(&gate).await;
        assert!(!tickets
            .resolve(&document, Uuid::new_v4(), one, true)
            .unwrap());
        assert!(!tickets.resolve(&document, token, other, true).unwrap());
        assert!(!tickets.resolve(&document, token, hidden, true).unwrap());
        assert!(tickets.resolve(&document, token, one, true).unwrap());
        assert!(!tickets.resolve(&document, token, one, true).unwrap());
        assert!(tickets.resolve(&document, token, two, false).unwrap());
        assert!(approve.await.unwrap().is_ok());
        assert!(deny.await.unwrap().is_err());
        assert_eq!(legacy.pending_snapshot().unwrap().len(), 1);
        assert!(legacy.resolve(other, false).await);
        assert!(legacy_ask.await.unwrap().is_err());

        let old = publish(&tickets, &document, &worker);
        let fresh = publish(&tickets, &document, &worker);
        assert!(!tickets.resolve(&document, old, hidden, true).unwrap());
        tickets.presented.lock().unwrap().as_mut().unwrap().expires = Instant::now();
        assert!(!tickets.resolve(&document, fresh, hidden, true).unwrap());
        let stale = publish(&tickets, &document, &worker);
        gate.rotate_after_dispatch().await.unwrap();
        assert!(hidden_ask.await.unwrap().is_err());
        let (new_id, new_ask) = pending(&gate).await;
        assert!(!tickets.resolve(&document, stale, new_id, true).unwrap());
        assert!(!tickets.resolve(&document, stale, hidden, true).unwrap());
        let replaced = publish(&tickets, &document, &worker);
        let second = worker.replace(&first, b).await.unwrap();
        assert!(new_ask.await.unwrap().is_err());
        let (second_id, second_ask) = pending(&second.gate()).await;
        assert!(!tickets
            .resolve(&document, replaced, second_id, true)
            .unwrap());
        assert!(!tickets.resolve(&document, replaced, new_id, true).unwrap());
        let reload = publish(&tickets, &document, &worker);
        assert!(document.on_navigation(&url));
        assert!(tickets.resolve(&document, reload, second_id, true).is_err());
        assert_eq!(second.gate().pending_snapshot().unwrap().len(), 1);
        worker.stop().await.unwrap();
        assert!(second_ask.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn approval_ticket_is_one_use_and_bound_to_document_and_original_session() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        let registry = Arc::new(ToolRegistry::new(
            ToolRegistry::canonical_roots(&[]).unwrap(),
            ApprovalGate::new(HashMap::new()),
        ));
        let document = NativeFileHost::new(registry);
        let tickets = ApprovalTickets::default();
        let url = Url::parse("tauri://localhost/index.html").unwrap();
        assert!(tickets.prepare(&document, &worker).is_err());
        assert!(document.on_navigation(&url));
        document.on_page_load("main", &url, PageLoadEvent::Started);
        document.on_page_load("main", &url, PageLoadEvent::Finished);
        assert!(tickets.prepare(&document, &worker).is_err());
        let first = worker.activate(a).await.unwrap();
        let gate = first.gate();
        let mut events = gate.subscribe();
        let ask = tokio::spawn(async move {
            gate.require_explicit_ask("local__read", "fixture preview")
                .await
        });
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        let old = tickets.prepare(&document, &worker).unwrap();
        let live = tickets.prepare(&document, &worker).unwrap();
        check(&tickets, &document, old, StatusCode::FORBIDDEN);
        tickets.dispatch(
            &document,
            "main",
            true,
            &request(live, "/redeem"),
            |reply| {
                assert_eq!(reply.status(), StatusCode::FORBIDDEN);
            },
        );
        check(&tickets, &document, live, StatusCode::OK);
        check(&tickets, &document, live, StatusCode::FORBIDDEN);
        let expired = tickets.prepare(&document, &worker).unwrap();
        tickets.slot.lock().unwrap().as_mut().unwrap().expires = Instant::now();
        check(&tickets, &document, expired, StatusCode::FORBIDDEN);
        let stale = tickets.prepare(&document, &worker).unwrap();
        worker.replace(&first, b).await.unwrap();
        assert!(ask.await.unwrap().is_err());
        check(&tickets, &document, stale, StatusCode::FORBIDDEN);
        let reload = tickets.prepare(&document, &worker).unwrap();
        assert!(document.on_navigation(&url));
        check(&tickets, &document, reload, StatusCode::FORBIDDEN);
        assert!(tickets.prepare(&document, &worker).is_err());
        worker.stop().await.unwrap();
    }
}

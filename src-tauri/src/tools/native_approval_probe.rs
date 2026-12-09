//! Real native responder acceptance using synthetic workspace authority only.
use super::{native_approval, native_host::NativeFileHost};
use crate::{
    account_credentials::{CredentialError, Store},
    agent::AgentState,
    settings::{
        workspace_worker::{WorkspaceClient, WorkspaceHost, WorkspaceWorker},
        AgentSettings,
    },
    tools::approvals::{ApprovalEpoch, ApprovalGate},
};
use std::{
    cell::RefCell,
    collections::HashMap,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tauri::{
    http::{header, Method, Response, StatusCode},
    Manager, WebviewWindowBuilder, Wry,
};
use uuid::Uuid;

const DOCUMENT: &str =
    r#"<!doctype html><meta charset="utf-8"><script src="/approval-probe.js"></script>"#;
const SCRIPT: &str = r#"
const prepare = () => window.__TAURI_INTERNALS__.invoke('prepare_workspace_approvals');
const prepareCatalog = () => window.__TAURI_INTERNALS__.invoke('prepare_workspace_catalog');
const decide = (decisionToken, id, allow) =>
  window.__TAURI_INTERNALS__.invoke('respond_workspace_approval', {decisionToken, id, allow});
const redeem = (ticket, suffix = '') => fetch('security-agent-file://localhost/approval' + suffix, {
  method:'POST', credentials:'omit', cache:'no-store',
  headers:{'Content-Type':'text/plain'}, body:ticket
});
const redeemCatalog = ticket => fetch('security-agent-file://localhost/catalog', {
  method:'POST', credentials:'omit', cache:'no-store',
  headers:{'Content-Type':'text/plain'}, body:ticket
});
const denied = async (ticket) => {
  const r = await redeem(ticket);
  return r.status === 403 && (await r.json()).error === 'Approval context changed';
};
const fail = stage => location.replace('tauri://localhost/approval-fail-' + stage);
window.startApprovalProbe = async () => {
  let stage = 'prepare';
  try {
    const ticket = await prepare();
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(ticket)) throw Error();
    stage = 'malformed';
    if (!await redeem(ticket, '?extra=1').then(r => !r.ok, () => true)) throw Error();
    stage = 'preview';
    const first = await redeem(ticket);
    if (!first.ok || first.headers.get('cache-control') !== 'no-store') throw Error();
    const firstBody = await first.json();
    if (firstBody.requests.length !== 3 ||
        !firstBody.requests.every(r => r.tool === 'local__read')) throw Error();
    const id = preview => firstBody.requests.find(r => r.preview === preview).id;
    const approve = id('synthetic approval preview allow');
    const reject = id('synthetic approval preview deny');
    const retainedId = id('synthetic approval preview rotate');
    const token = firstBody.decision_token;
    if (typeof token !== 'string') throw Error();
    stage = 'decision';
    const unknown = '00000000-0000-0000-0000-000000000000';
    if (await decide(unknown, approve, true) !== false ||
        await decide(token, unknown, true) !== false ||
        await decide(token, approve, true) !== true ||
        await decide(token, approve, true) !== false ||
        await decide(token, reject, false) !== true) throw Error();
    stage = 'replay';
    if (!await denied(ticket)) throw Error();
    // Catalog tickets are bound to the current workspace approval epoch.
    // Exercise preparation, native fetch and one-use replay before the
    // approval rotation below intentionally invalidates that epoch.
    stage = 'catalog-ticket';
    const catalogTicket = await prepareCatalog();
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(catalogTicket)) throw Error();
    stage = 'catalog-fetch';
    const catalog = await redeemCatalog(catalogTicket);
    if (!catalog.ok || catalog.headers.get('cache-control') !== 'no-store') throw Error();
    stage = 'catalog-body';
    if (!Array.isArray(await catalog.json())) throw Error();
    stage = 'catalog-replay';
    if ((await redeemCatalog(catalogTicket)).status !== 403) throw Error();
    stage = 'rotate';
    const stale = await prepare();
    if (!(await fetch('/approval-probe-rotate', {method:'POST', cache:'no-store'})).ok) throw Error();
    if (!await denied(stale) || await decide(token, retainedId, true) !== false) throw Error();
    stage = 'fresh';
    const fresh = await redeem(await prepare());
    if (!fresh.ok || (await fresh.json()).requests.length !== 0) throw Error();
    stage = 'reload-save';
    const retained = await prepare();
    if (!(await fetch('/approval-probe-save', {method:'POST', cache:'no-store',
        headers:{'Content-Type':'text/plain'}, body:retained})).ok) throw Error();
    location.reload();
  } catch (_) { fail(stage); }
};
window.finishApprovalProbe = async ticket => {
  let stage = 'reload-denial';
  try {
    if (!await denied(ticket)) throw Error();
    stage = 'reload-prepare';
    if (!await prepare().then(() => false, () => true)) throw Error();
    location.replace('tauri://localhost/approval-pass');
  } catch (_) { fail(stage); }
};
"#;

const CATALOG_CHILD: &str = r#"
IFS= read -r line || exit 1
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}}'
IFS= read -r line || exit 2
IFS= read -r line || exit 3
printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"read","inputSchema":{"type":"object","additionalProperties":false}}]}}'
IFS= read -r line || exit 4
printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"fixture"}]}}'
IFS= read -r line
"#;

#[derive(Default)]
struct FixtureStore(RefCell<HashMap<(String, String), String>>);

impl Store for FixtureStore {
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

fn reply(status: StatusCode, content_type: &str, body: Vec<u8>) -> Response<Vec<u8>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; connect-src 'self' ipc: http://ipc.localhost security-agent-file:; frame-src 'none'; base-uri 'none'; form-action 'none'",
        )
        .body(body)
        .unwrap()
}

fn trusted(ctx: &tauri::UriSchemeContext<'_, Wry>) -> bool {
    ctx.webview_label() == "main"
        && ctx
            .app_handle()
            .get_webview_window("main")
            .is_some_and(|window| crate::navigation::ensure_privileged_webview(&window).is_ok())
}

#[derive(Default)]
struct Evidence {
    successes: AtomicUsize,
    denials: AtomicUsize,
    rotated: AtomicBool,
    decisions: AtomicBool,
    reload_finished: AtomicBool,
    reload_denied: AtomicBool,
    passed: AtomicBool,
    retained: Mutex<Option<(Uuid, Instant)>>,
    activation_started: AtomicBool,
}

type Waiters = Vec<tokio::task::JoinHandle<Result<(), String>>>;

struct FixtureSession {
    gate: Arc<ApprovalGate>,
    epoch: ApprovalEpoch,
    waiters: Option<Waiters>,
}

async fn activate_fixture(client: &WorkspaceClient, panel: bool) -> FixtureSession {
    let account = client.enroll().await.unwrap();
    let signal = client.activate(account).await.unwrap();
    let gate = signal.gate();
    let epoch = gate.current_epoch().unwrap();
    // The native catalog route must exercise the real worker-owned connector
    // catalog, not an empty workspace or a synthetic receipt. Keep the fixture
    // server credential-free and deterministic.
    client
        .add_stdio(
            signal.session(),
            "local".into(),
            "/bin/sh".into(),
            vec!["-c".into(), CATALOG_CHILD.into()],
            "/".into(),
        )
        .await
        .unwrap();
    client
        .set_policy(
            signal.session(),
            "local__read".into(),
            super::mcp_catalog::McpPolicy::Ask,
        )
        .await
        .unwrap();
    let mut events = gate.subscribe();
    let mut waiters = Vec::new();
    for preview in [
        if panel {
            "synthetic approval <b>literal</b>"
        } else {
            "synthetic approval preview allow"
        },
        "synthetic approval preview deny",
        "synthetic approval preview rotate",
    ] {
        let ask_gate = Arc::clone(&gate);
        waiters.push(tokio::spawn(async move {
            ask_gate.require_explicit_ask("local__read", preview).await
        }));
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
    }
    FixtureSession {
        gate,
        epoch,
        waiters: Some(waiters),
    }
}

pub fn run(context: tauri::Context<Wry>, root: &Path) -> i32 {
    // This mode is compiled only into the isolated fixture, never the app.
    let panel = std::env::var_os("SECURITY_AGENT_FIXTURE_PANEL").is_some();
    let (document, script) = if panel {
        let assets =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("target/native-approval-panel-fixture");
        (
            std::fs::read(assets.join("index.html")).expect("Build fixture HTML"),
            std::fs::read(assets.join("approval-probe.js")).expect("Build fixture JS"),
        )
    } else {
        (DOCUMENT.as_bytes().to_vec(), SCRIPT.as_bytes().to_vec())
    };
    let before_rotation = if panel { 3 } else { 1 };
    let expected_successes = before_rotation + 1;
    let expected_denials = if panel { 1 } else { 3 };
    let state = AgentState::new(
        "synthetic-fixture-only".into(),
        "127.0.0.1:8080".parse().unwrap(),
        AgentSettings::default(),
    )
    .expect("Create synthetic agent state");
    let worker = tauri::async_runtime::block_on(WorkspaceWorker::start(
        root.to_owned(),
        FixtureStore::default(),
    ))
    .expect("Start isolated workspace");
    let initial = if panel {
        assert!(worker.current_signal().unwrap().is_none());
        None
    } else {
        Some(tauri::async_runtime::block_on(activate_fixture(
            &worker, false,
        )))
    };
    let session = Arc::new(Mutex::new(initial));
    // NativeFileHost owns a Tokio expiry worker. Construct it inside the
    // runtime, not on the synchronous fixture event-loop thread.
    let host = tauri::async_runtime::block_on(async {
        Arc::new(NativeFileHost::new(Arc::clone(&state.registry)))
    });
    let evidence = Arc::new(Evidence::default());
    let fixture_evidence = Arc::clone(&evidence);
    let handler_evidence = Arc::clone(&evidence);
    let setup_evidence = Arc::clone(&evidence);
    let handler_host = Arc::clone(&host);
    let setup_host = Arc::clone(&host);
    let fixture_session = Arc::clone(&session);
    let handler_session = Arc::clone(&session);

    let app = tauri::Builder::default()
        .manage(state)
        .manage(WorkspaceHost::new(worker))
        .manage(native_approval::ApprovalTickets::default())
        .manage(super::native_catalog::CatalogTickets::new(&host))
        .manage(Arc::clone(&host))
        .invoke_handler(tauri::generate_handler![
            super::commands::prepare_workspace_approvals,
            super::commands::prepare_workspace_catalog,
            super::commands::respond_workspace_approval
        ])
        .register_asynchronous_uri_scheme_protocol("tauri", move |ctx, request, responder| {
            match (request.method(), request.uri().to_string().as_str()) {
                (&Method::GET, "tauri://localhost/" | "tauri://localhost/index.html") => {
                    responder.respond(reply(
                        StatusCode::OK,
                        "text/html; charset=utf-8",
                        document.clone(),
                    ));
                }
                (&Method::GET, "tauri://localhost/approval-probe.js") => {
                    responder.respond(reply(
                        StatusCode::OK,
                        "application/javascript",
                        script.clone(),
                    ));
                }
                (&Method::POST, "tauri://localhost/approval-probe-activate")
                    if panel
                        && trusted(&ctx)
                        && fixture_evidence.successes.load(Ordering::SeqCst) == 0
                        && !fixture_evidence.activation_started.swap(true, Ordering::SeqCst) =>
                {
                    let client = ctx.app_handle().state::<WorkspaceHost>().client();
                    let session = Arc::clone(&fixture_session);
                    tauri::async_runtime::spawn(async move {
                        let Ok(client) = client else {
                            responder.respond(reply(
                                StatusCode::FORBIDDEN,
                                "text/plain",
                                Vec::new(),
                            ));
                            return;
                        };
                        let active = activate_fixture(&client, true).await;
                        *session.lock().unwrap() = Some(active);
                        responder.respond(reply(StatusCode::OK, "text/plain", Vec::new()));
                    });
                }
                (&Method::POST, "tauri://localhost/approval-probe-rotate")
                    if trusted(&ctx)
                        && fixture_evidence.successes.load(Ordering::SeqCst) == before_rotation
                        && !fixture_evidence.rotated.load(Ordering::SeqCst) =>
                {
                    let evidence = Arc::clone(&fixture_evidence);
                    let active = fixture_session.lock().unwrap().as_mut().and_then(|active| {
                        active
                            .waiters
                            .take()
                            .map(|waiters| (Arc::clone(&active.gate), active.epoch, waiters))
                    });
                    tauri::async_runtime::spawn(async move {
                        let Some((gate, original_epoch, waiters)) = active else {
                            responder.respond(reply(
                                StatusCode::FORBIDDEN,
                                "text/plain",
                                Vec::new(),
                            ));
                            return;
                        };
                        let mut waiters = waiters.into_iter();
                        // Observe actual waiter results before rotation can
                        // cancel the retained Ask and mask a failed decision.
                        let approved =
                            tokio::time::timeout(Duration::from_secs(3), waiters.next().unwrap())
                                .await
                                .is_ok_and(|r| r.is_ok_and(|r| r.is_ok()));
                        let denied =
                            tokio::time::timeout(Duration::from_secs(3), waiters.next().unwrap())
                                .await
                                .is_ok_and(|r| matches!(r, Ok(Err(error)) if error == "Tool invocation denied"));
                        let pending = waiters.next().unwrap();
                        let still_pending = !pending.is_finished()
                            && gate.pending_snapshot().is_ok_and(|items| {
                                items.len() == 1
                                    && items[0].preview == "synthetic approval preview rotate"
                            });
                        let rotated = gate.rotate_after_dispatch().await.is_ok()
                            && gate
                                .current_epoch()
                                .is_ok_and(|epoch| epoch != original_epoch);
                        let canceled = tokio::time::timeout(Duration::from_secs(3), pending)
                            .await
                            .is_ok_and(|r| matches!(r, Ok(Err(error)) if error == "Approval channel was closed"));
                        let ok = approved && denied && still_pending && rotated && canceled;
                        evidence.decisions.store(ok, Ordering::SeqCst);
                        evidence.rotated.store(ok, Ordering::SeqCst);
                        responder.respond(reply(
                            if ok {
                                StatusCode::OK
                            } else {
                                StatusCode::FORBIDDEN
                            },
                            "text/plain",
                            Vec::new(),
                        ));
                    });
                }
                (&Method::POST, "tauri://localhost/approval-probe-save")
                    if trusted(&ctx)
                        && fixture_evidence.successes.load(Ordering::SeqCst)
                            == expected_successes =>
                {
                    let parsed = std::str::from_utf8(request.body())
                        .ok()
                        .and_then(|raw| Uuid::parse_str(raw).ok());
                    let mut retained = fixture_evidence.retained.lock().unwrap();
                    let ok = retained.is_none() && parsed.is_some();
                    if ok {
                        *retained = parsed.map(|id| (id, Instant::now()));
                    }
                    drop(retained);
                    responder.respond(reply(
                        if ok {
                            StatusCode::OK
                        } else {
                            StatusCode::FORBIDDEN
                        },
                        "text/plain",
                        Vec::new(),
                    ));
                }
                _ => responder.respond(reply(StatusCode::NOT_FOUND, "text/plain", Vec::new())),
            }
        })
        .register_asynchronous_uri_scheme_protocol(
            "security-agent-file",
            move |ctx, request, responder| {
                // Observe outside the production callback's document/gate locks.
                let trusted_document = trusted(&ctx);
                let reload = handler_evidence.reload_finished.load(Ordering::SeqCst);
                let closed = handler_host.active().is_none();
                let retained =
                    handler_evidence
                        .retained
                        .lock()
                        .unwrap()
                        .is_some_and(|(id, started)| {
                            started.elapsed() < Duration::from_secs(5)
                                && request.body().as_slice() == id.to_string().as_bytes()
                                && ctx
                                    .app_handle()
                                    .try_state::<native_approval::ApprovalTickets>()
                                    .is_some_and(|tickets| tickets.fixture_ticket_live(id))
                        });
                let gate_live = handler_session.lock().unwrap().as_ref().is_some_and(|active| {
                    active
                        .gate
                        .current_epoch()
                        .is_ok_and(|epoch| epoch != active.epoch)
                });
                if request.uri().path() == "/catalog" {
                    super::native_catalog::redeem(ctx, request, |response| {
                        responder.respond(response);
                    });
                    return;
                }
                native_approval::redeem(ctx, request, |response| {
                    let status = response.status();
                    if trusted_document && status == StatusCode::OK {
                        handler_evidence.successes.fetch_add(1, Ordering::SeqCst);
                    }
                    if trusted_document && status == StatusCode::FORBIDDEN {
                        handler_evidence.denials.fetch_add(1, Ordering::SeqCst);
                        if reload
                            && closed
                            && retained
                            && gate_live
                            && response.body().as_slice()
                                == br#"{"error":"Approval context changed"}"#
                        {
                            handler_evidence.reload_denied.store(true, Ordering::SeqCst);
                        }
                    }
                    // Actual synchronous native responder, never an IPC return.
                    responder.respond(response);
                });
            },
        )
        .setup(move |app| {
            let mut config = app
                .config()
                .app
                .windows
                .iter()
                .find(|window| window.label == "main")
                .ok_or_else(|| std::io::Error::other("Missing fixture window"))?
                .clone();
            config.url = tauri::WebviewUrl::CustomProtocol(
                tauri::Url::parse("tauri://localhost/index.html").unwrap(),
            );
            let handle = app.handle().clone();
            let nav_host = Arc::clone(&setup_host);
            let nav_evidence = Arc::clone(&setup_evidence);
            let load_host = Arc::clone(&setup_host);
            let load_evidence = Arc::clone(&setup_evidence);
            let window = WebviewWindowBuilder::from_config(app, &config)?
                .visible(true)
                .on_navigation(move |url| match url.as_str() {
                    "tauri://localhost/" | "tauri://localhost/index.html" => {
                        nav_host.on_navigation(url)
                    }
                    "tauri://localhost/approval-pass" => {
                        let ok = nav_evidence.successes.load(Ordering::SeqCst) == expected_successes
                            && nav_evidence.denials.load(Ordering::SeqCst) >= expected_denials
                            && nav_evidence.rotated.load(Ordering::SeqCst)
                            && nav_evidence.decisions.load(Ordering::SeqCst)
                            && nav_evidence.reload_denied.load(Ordering::SeqCst)
                            && nav_host.active().is_none();
                        nav_evidence.passed.store(ok, Ordering::SeqCst);
                        nav_host.close();
                        handle.exit(if ok { 0 } else { 1 });
                        false
                    }
                    _ => {
                        if url.path().starts_with("/approval-fail-") {
                            eprintln!("approval probe: fixed JS stage failed at {}", url.path());
                            handle.exit(1);
                        }
                        false
                    }
                })
                .on_page_load(move |window, payload| {
                    load_host.on_page_load(window.label(), payload.url(), payload.event());
                    if matches!(payload.event(), tauri::webview::PageLoadEvent::Finished) {
                        if load_host.active().is_some() {
                            window
                                .eval("window.startApprovalProbe()")
                                .expect("Start approval probe");
                        } else {
                            let retained = *load_evidence.retained.lock().unwrap();
                            if let Some((ticket, _)) = retained {
                                load_evidence.reload_finished.store(true, Ordering::SeqCst);
                                let script = format!(
                                    "window.finishApprovalProbe({})",
                                    serde_json::to_string(&ticket).unwrap()
                                );
                                window.eval(&script).expect("Start reload approval probe");
                            } else {
                                window.app_handle().exit(1);
                            }
                        }
                    }
                })
                .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny)
                .build()?;
            window.show()?;
            Ok(())
        })
        .build(context)
        .expect("Build isolated approval probe");
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(30));
        eprintln!("approval probe: watchdog expired");
        std::process::exit(2);
    });
    let code = app.run_return(|_, _| {});
    host.close();
    if code == 0 && evidence.passed.load(Ordering::SeqCst) {
        if panel {
            println!("approval panel probe: bundled DOM decisions, rotation and reload verified");
        } else {
            println!("approval probe: native preview, replay, rotated epoch and actual reload denial verified");
            println!("approval probe: actual IPC allow/deny, duplicate and stale decisions verified against Rust waiters");
        }
        0
    } else {
        1
    }
}

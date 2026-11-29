//! Native approval preview handoff; no account activation or model route.
use super::{native_host::NativeFileHost, native_route};
use crate::settings::workspace_worker::{WorkspaceApprovalLease, WorkspaceClient};
use axum::http::{Request, Response};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

const DENIED: &str = "Approval context changed";
const TTL: Duration = Duration::from_secs(10);

struct Ticket {
    id: Uuid,
    expires: Instant,
    lease: WorkspaceApprovalLease,
}

/// One bounded slot per process. Preparing a replacement invalidates the old
/// ticket; unknown tickets do not consume the current slot.
#[derive(Default)]
pub(crate) struct ApprovalTickets {
    slot: Mutex<Option<Ticket>>,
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
        document.with_active_document(|| {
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
                document.with_active_document(|| {
                    let mut slot = self.slot.lock().map_err(|_| DENIED)?;
                    if !slot.as_ref().is_some_and(|ticket| ticket.id == id) {
                        return Err(DENIED.into());
                    }
                    let ticket = slot.take().ok_or(DENIED)?;
                    if Instant::now() >= ticket.expires {
                        return Err(DENIED.into());
                    }
                    ticket.lease.publish(|snapshot| {
                        // Only the original lease can supply the data. No
                        // caller-selected account or raw epoch crosses IPC.
                        let value = serde_json::json!({ "requests": snapshot.requests });
                        handoff(value);
                    })?;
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

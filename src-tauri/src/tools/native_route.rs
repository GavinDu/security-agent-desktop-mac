//! Native file response protocol contract, deliberately not registered with
//! Tauri until platform-origin and lifecycle acceptance is verified.
use axum::http::{header, Method, Request, Response, StatusCode};
use serde_json::Value;
use uuid::Uuid;

const TRUSTED_ORIGIN: &str = "tauri://localhost";
#[cfg(test)]
const REDEEM_URI: &str = "security-agent-file://localhost/redeem";
#[cfg(test)]
const CATALOG_URI: &str = "security-agent-file://localhost/catalog";
const DENIED: &[u8] = br#"{"error":"File read authorization changed"}"#;
const CATALOG_DENIED: &[u8] = br#"{"error":"Workspace catalog unavailable"}"#;

/// The caller supplies the host-observed WebView identity and trusted
/// document check, never a label or URL claimed in a request body.
/// Require a simple credential-free POST; opaque tickets never enter a URI.
/// Missing, null, duplicate or unexpected Origin is denied, not normalized.
fn request_ticket(
    path: &str,
    webview_label: &str,
    trusted_document: bool,
    request: &Request<Vec<u8>>,
) -> Option<Uuid> {
    if webview_label != "main"
        || !trusted_document
        || request.method() != Method::POST
        || request.uri().scheme_str() != Some("security-agent-file")
        || request.uri().authority()?.as_str() != "localhost"
        || request.uri().path_and_query()?.as_str() != path
        || request.headers().contains_key(header::AUTHORIZATION)
        || request.headers().contains_key(header::COOKIE)
        || request.body().len() != 36
    {
        return None;
    }
    let mut origins = request.headers().get_all(header::ORIGIN).iter();
    if origins.next()?.to_str().ok()? != TRUSTED_ORIGIN || origins.next().is_some() {
        return None;
    }
    let mut types = request.headers().get_all(header::CONTENT_TYPE).iter();
    let content_type = types.next()?.to_str().ok()?;
    if !matches!(content_type, "text/plain" | "text/plain;charset=UTF-8") || types.next().is_some()
    {
        return None;
    }
    let raw = std::str::from_utf8(request.body()).ok()?;
    let ticket = Uuid::parse_str(raw).ok()?;
    // Only the canonical lowercase hyphenated representation is accepted.
    if ticket.to_string() != raw {
        return None;
    }
    Some(ticket)
}

fn response(status: StatusCode, body: Vec<u8>, trusted: bool) -> Response<Vec<u8>> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        "x-content-type-options",
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::VARY, header::HeaderValue::from_static("Origin"));
    if trusted {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            header::HeaderValue::from_static(TRUSTED_ORIGIN),
        );
    }
    response
}

/// The redemption implementation must invoke the supplied callback while
/// retaining the authoritative publication guard. The responder must be the
/// final synchronous platform handoff, never an asynchronous queue.
/// The response is emitted at most once, even if redemption is faulty.
pub(crate) fn dispatch(
    webview_label: &str,
    trusted_document: bool,
    request: &Request<Vec<u8>>,
    redeem: impl FnOnce(Uuid, &mut dyn FnMut(Value)) -> Result<(), String>,
    respond: impl FnOnce(Response<Vec<u8>>),
) {
    dispatch_for_path(
        "/redeem",
        DENIED,
        webview_label,
        trusted_document,
        request,
        redeem,
        respond,
    );
}

pub(crate) fn dispatch_approval(
    webview_label: &str,
    trusted_document: bool,
    request: &Request<Vec<u8>>,
    redeem: impl FnOnce(Uuid, &mut dyn FnMut(Value)) -> Result<(), String>,
    respond: impl FnOnce(Response<Vec<u8>>),
) {
    dispatch_for_path(
        "/approval",
        br#"{"error":"Approval context changed"}"#,
        webview_label,
        trusted_document,
        request,
        redeem,
        respond,
    );
}

fn dispatch_for_path(
    path: &str,
    denied: &[u8],
    webview_label: &str,
    trusted_document: bool,
    request: &Request<Vec<u8>>,
    redeem: impl FnOnce(Uuid, &mut dyn FnMut(Value)) -> Result<(), String>,
    respond: impl FnOnce(Response<Vec<u8>>),
) {
    let Some(ticket) = request_ticket(path, webview_label, trusted_document, request) else {
        respond(response(StatusCode::FORBIDDEN, denied.to_vec(), false));
        return;
    };
    let mut responder = Some(respond);
    let _result = redeem(ticket, &mut |value| {
        if let Some(respond) = responder.take() {
            let reply = match serde_json::to_vec(&value) {
                Ok(bytes) => response(StatusCode::OK, bytes, true),
                Err(_) => response(StatusCode::FORBIDDEN, denied.to_vec(), true),
            };
            respond(reply);
        }
    });
    // Do not expose arbitrary registry/transport errors or raw paths.
    if let Some(respond) = responder {
        respond(response(StatusCode::FORBIDDEN, denied.to_vec(), true));
    }
}

/// Strict one-use workspace catalog route. The ticket remains in the POST body,
/// and the final responder is called synchronously inside the broker fence.
pub(crate) fn dispatch_catalog(
    webview_label: &str,
    trusted_document: bool,
    request: &Request<Vec<u8>>,
    redeem: impl FnOnce(Uuid, &mut dyn FnMut(Vec<u8>)) -> Result<(), String>,
    respond: impl FnOnce(Response<Vec<u8>>),
) {
    let Some(ticket) = request_ticket("/catalog", webview_label, trusted_document, request) else {
        respond(response(
            StatusCode::FORBIDDEN,
            CATALOG_DENIED.to_vec(),
            false,
        ));
        return;
    };
    let mut responder = Some(respond);
    let _result = redeem(ticket, &mut |bytes| {
        if let Some(respond) = responder.take() {
            respond(response(StatusCode::OK, bytes, true));
        }
    });
    if let Some(respond) = responder {
        respond(response(
            StatusCode::FORBIDDEN,
            CATALOG_DENIED.to_vec(),
            true,
        ));
    }
}

/// Connect the strict route to the actual registry-backed ticket store.
/// The host supplies its own owner UUID; it is not parsed from the request.
pub(crate) fn dispatch_ticket(
    store: &super::native_delivery::NativeFileTickets,
    owner: Uuid,
    webview_label: &str,
    trusted_document: bool,
    request: &Request<Vec<u8>>,
    respond: impl FnOnce(Response<Vec<u8>>),
) {
    dispatch(
        webview_label,
        trusted_document,
        request,
        |ticket, handoff| store.redeem(owner, ticket, handoff),
        respond,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::Cell;

    fn valid(ticket: Uuid) -> Request<Vec<u8>> {
        Request::builder()
            .method(Method::POST)
            .uri(REDEEM_URI)
            .header(header::ORIGIN, TRUSTED_ORIGIN)
            .header(header::CONTENT_TYPE, "text/plain;charset=UTF-8")
            .body(ticket.to_string().into_bytes())
            .unwrap()
    }

    fn denied_before_redeem(label: &str, trusted: bool, request: Request<Vec<u8>>) {
        dispatch(
            label,
            trusted,
            &request,
            |_, _| panic!("untrusted request must not redeem a ticket"),
            |response| {
                assert_eq!(response.status(), StatusCode::FORBIDDEN);
                assert_eq!(response.body(), DENIED);
                assert!(!response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
            },
        );
    }

    #[test]
    fn strict_native_route_rejects_origin_uri_method_credentials_and_body() {
        let id = Uuid::new_v4();
        denied_before_redeem("other", true, valid(id));
        denied_before_redeem("main", false, valid(id));
        for origin in [
            "null",
            "https://example.com",
            "tauri://localhost.evil",
            "tauri://localhost/",
        ] {
            let mut request = valid(id);
            request
                .headers_mut()
                .insert(header::ORIGIN, origin.parse().unwrap());
            denied_before_redeem("main", true, request);
        }
        let mut request = valid(id);
        request.headers_mut().remove(header::ORIGIN);
        denied_before_redeem("main", true, request);
        let mut request = valid(id);
        request
            .headers_mut()
            .append(header::ORIGIN, TRUSTED_ORIGIN.parse().unwrap());
        denied_before_redeem("main", true, request);
        for uri in [
            "security-agent-file://evil/redeem",
            "security-agent-file://localhost:80/redeem",
            "security-agent-file://localhost/redeem?ticket=x",
            "security-agent-file://localhost/other",
            "https://localhost/redeem",
        ] {
            let mut request = valid(id);
            *request.uri_mut() = uri.parse().unwrap();
            denied_before_redeem("main", true, request);
        }
        for method in [Method::GET, Method::OPTIONS, Method::PUT] {
            let mut request = valid(id);
            *request.method_mut() = method;
            denied_before_redeem("main", true, request);
        }
        for credential in [header::AUTHORIZATION, header::COOKIE] {
            let mut request = valid(id);
            request
                .headers_mut()
                .insert(credential, "secret".parse().unwrap());
            denied_before_redeem("main", true, request);
        }
        let mut request = valid(id);
        request
            .headers_mut()
            .append(header::CONTENT_TYPE, "text/plain".parse().unwrap());
        denied_before_redeem("main", true, request);
        let mut request = valid(id);
        request.headers_mut().remove(header::CONTENT_TYPE);
        denied_before_redeem("main", true, request);
        for body in [vec![], vec![b'x'; 37], vec![0xff; 36], vec![b'x'; 36]] {
            let mut request = valid(id);
            *request.body_mut() = body;
            denied_before_redeem("main", true, request);
        }
    }

    #[test]
    fn strict_catalog_route_rejects_untrusted_requests_before_ticket_redemption() {
        let id = Uuid::new_v4();
        let valid = || {
            Request::builder()
                .method(Method::POST)
                .uri(CATALOG_URI)
                .header(header::ORIGIN, TRUSTED_ORIGIN)
                .header(header::CONTENT_TYPE, "text/plain;charset=UTF-8")
                .body(id.to_string().into_bytes())
                .unwrap()
        };
        let denied = |label: &str, trusted: bool, request: Request<Vec<u8>>| {
            dispatch_catalog(
                label,
                trusted,
                &request,
                |_, _| panic!("untrusted catalog request must not redeem"),
                |reply| {
                    assert_eq!(reply.status(), StatusCode::FORBIDDEN);
                    assert_eq!(reply.body(), CATALOG_DENIED);
                    assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
                    assert!(!reply
                        .headers()
                        .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
                },
            );
        };
        denied("other", true, valid());
        denied("main", false, valid());
        for uri in [
            "security-agent-file://evil/catalog",
            "security-agent-file://localhost:80/catalog",
            "security-agent-file://localhost/catalog?ticket=x",
            "security-agent-file://localhost/redeem",
            "https://localhost/catalog",
        ] {
            let mut request = valid();
            *request.uri_mut() = uri.parse().unwrap();
            denied("main", true, request);
        }
        for origin in ["null", "https://example.com", "tauri://localhost.evil"] {
            let mut request = valid();
            request
                .headers_mut()
                .insert(header::ORIGIN, origin.parse().unwrap());
            denied("main", true, request);
        }
        let mut request = valid();
        request
            .headers_mut()
            .append(header::ORIGIN, TRUSTED_ORIGIN.parse().unwrap());
        denied("main", true, request);
        for credential in [header::AUTHORIZATION, header::COOKIE] {
            let mut request = valid();
            request
                .headers_mut()
                .insert(credential, "secret".parse().unwrap());
            denied("main", true, request);
        }
        let mut request = valid();
        request.headers_mut().remove(header::CONTENT_TYPE);
        denied("main", true, request);
        let mut request = valid();
        request
            .headers_mut()
            .append(header::CONTENT_TYPE, "text/plain".parse().unwrap());
        denied("main", true, request);
        for method in [Method::GET, Method::OPTIONS, Method::PUT] {
            let mut request = valid();
            *request.method_mut() = method;
            denied("main", true, request);
        }
        for body in [vec![], vec![b'x'; 37], vec![0xff; 36], vec![b'x'; 36]] {
            let mut request = valid();
            *request.body_mut() = body;
            denied("main", true, request);
        }
    }

    #[test]
    fn catalog_response_is_synchronously_handed_off_once_without_cache() {
        let id = Uuid::new_v4();
        let inside = std::cell::Cell::new(false);
        let delivered = std::cell::Cell::new(false);
        let request = Request::builder()
            .method(Method::POST)
            .uri(CATALOG_URI)
            .header(header::ORIGIN, TRUSTED_ORIGIN)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(id.to_string().into_bytes())
            .unwrap();
        dispatch_catalog(
            "main",
            true,
            &request,
            |ticket, handoff| {
                assert_eq!(ticket, id);
                inside.set(true);
                handoff(b"[{\"function\":{\"name\":\"local__read\"}}]".to_vec());
                assert!(delivered.get());
                inside.set(false);
                Ok(())
            },
            |reply| {
                assert!(inside.get());
                assert!(!delivered.replace(true));
                assert_eq!(reply.status(), StatusCode::OK);
                assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
                assert_eq!(
                    reply.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                    TRUSTED_ORIGIN
                );
                assert_eq!(reply.body(), b"[{\"function\":{\"name\":\"local__read\"}}]");
            },
        );
        assert!(delivered.get());
    }

    #[test]
    fn large_native_response_is_handed_off_inside_redemption_and_not_cached() {
        let ticket = Uuid::new_v4();
        let inside = Cell::new(false);
        let delivered = Cell::new(false);
        let canary = "x".repeat(64 * 1024);
        dispatch(
            "main",
            true,
            &valid(ticket),
            |id, handoff| {
                assert_eq!(id, ticket);
                inside.set(true);
                handoff(json!({"content": canary}));
                assert!(delivered.get());
                inside.set(false);
                // A faulty second callback cannot send another response.
                handoff(json!({"content": "must-not-deliver"}));
                Ok(())
            },
            |response| {
                assert!(inside.get());
                assert!(!delivered.replace(true));
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                assert_eq!(
                    response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                    TRUSTED_ORIGIN
                );
                assert!(!response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
                let value: Value = serde_json::from_slice(response.body()).unwrap();
                assert_eq!(value["content"].as_str().unwrap().len(), 64 * 1024);
            },
        );
        assert!(delivered.get());
    }

    #[test]
    fn stale_ticket_returns_fixed_error_without_leaking_internal_detail() {
        dispatch(
            "main",
            true,
            &valid(Uuid::new_v4()),
            |_, _| Err("private path or content".into()),
            |response| {
                assert_eq!(response.status(), StatusCode::FORBIDDEN);
                assert_eq!(response.body(), DENIED);
                assert_eq!(
                    response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                    TRUSTED_ORIGIN
                );
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            },
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn real_ticket_route_fences_large_results_and_replay_after_clear() {
        use crate::tools::{
            approvals::ApprovalGate,
            native_delivery::NativeFileTickets,
            registry::{ToolCall, ToolRegistry},
        };
        use std::{collections::HashMap, sync::Arc};

        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("large.txt");
        let canary = "z".repeat(64 * 1024);
        std::fs::write(&file, &canary).unwrap();
        let registry = Arc::new(ToolRegistry::new(
            ToolRegistry::canonical_roots(&[root.path().to_string_lossy().into_owned()]).unwrap(),
            ApprovalGate::new(HashMap::new()),
        ));
        let store = NativeFileTickets::new(Arc::clone(&registry));
        let owner = Uuid::new_v4();
        let call = ToolCall {
            name: "filesystem__read_file".into(),
            arguments: json!({"path":file}),
        };
        let first = store.prepare(owner, call.clone()).await.unwrap();
        let stale = store.prepare(owner, call).await.unwrap();

        dispatch_ticket(&store, owner, "other", true, &valid(first), |reply| {
            assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        });
        dispatch_ticket(
            &store,
            Uuid::new_v4(),
            "main",
            true,
            &valid(first),
            |reply| assert_eq!(reply.status(), StatusCode::FORBIDDEN),
        );
        dispatch_ticket(&store, owner, "main", true, &valid(first), |reply| {
            assert_eq!(reply.status(), StatusCode::OK);
            let value: Value = serde_json::from_slice(reply.body()).unwrap();
            assert_eq!(value["content"].as_str().unwrap(), canary);
        });
        dispatch_ticket(&store, owner, "main", true, &valid(first), |reply| {
            assert_eq!(reply.status(), StatusCode::FORBIDDEN);
            assert_eq!(reply.body(), DENIED);
        });

        let writer = registry.reserve_root_publication().await;
        registry
            .commit_roots_transaction(Vec::new(), || Ok(()))
            .unwrap();
        drop(writer);
        dispatch_ticket(&store, owner, "main", true, &valid(stale), |reply| {
            assert_eq!(reply.status(), StatusCode::FORBIDDEN);
            assert_eq!(reply.body(), DENIED);
        });
    }
}

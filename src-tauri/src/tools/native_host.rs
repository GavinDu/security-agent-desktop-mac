//! Fail-closed host lifetime for the native file transport. This deliberately
//! allows only the first trusted document lifetime in a process. Legacy
//! retirement closes file admission, while an already verified document
//! may still present exact workspace approvals. Reload closes both.
use super::{native_session::NativeFileSession, registry::ToolRegistry};
use crate::{
    agent::{AgentState, LegacySettingsDrain},
    navigation::trusted_main_document,
};
use std::sync::{Arc, Mutex, Weak};
use tauri::{webview::PageLoadEvent, Url};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Initial,
    Navigating,
    Started,
    Active,
    WorkspaceOnly,
    Closed,
}

pub(crate) struct NativeFileHost {
    phase: Mutex<Phase>,
    session: Arc<NativeFileSession>,
    registry: Weak<ToolRegistry>,
}

/// Proof of terminal closure of the exact legacy file capability and
/// the original legacy settings/approval-dispatch drain. Not proof of
/// destruction of WKWebView or delivery of ordinary IPC/socket responses.
#[allow(dead_code)]
pub(crate) struct LegacyNativeDrain {
    settings: LegacySettingsDrain,
    host: Weak<NativeFileHost>,
}

#[allow(dead_code)]
impl LegacyNativeDrain {
    pub(crate) fn ensure_for(
        &self,
        host: &Arc<NativeFileHost>,
        state: &Arc<AgentState>,
    ) -> Result<(), String> {
        if !self.host.ptr_eq(&Arc::downgrade(host)) {
            return Err("Legacy document retirement identity changed".into());
        }
        self.settings.ensure_for(state)
    }
}

impl NativeFileHost {
    /// Must be constructed on the agent's async runtime before the native
    /// window is created. No sensitive command is registered by this type.
    pub(crate) fn new(registry: Arc<ToolRegistry>) -> Self {
        Self {
            phase: Mutex::new(Phase::Initial),
            registry: Arc::downgrade(&registry),
            session: Arc::new(NativeFileSession::new(registry)),
        }
    }

    /// A rejected navigation does not replace the trusted document.
    /// A second accepted navigation is terminal for file capability only.
    pub(crate) fn on_navigation(&self, url: &Url) -> bool {
        if !trusted_main_document(url) {
            return false;
        }
        if let Ok(mut phase) = self.phase.lock() {
            if *phase == Phase::Initial {
                *phase = Phase::Navigating;
            } else {
                self.close_locked(&mut phase);
            }
        } else {
            let _ = self.session.close();
        }
        true
    }

    /// Do not activate from a Finished notification alone. A later,
    /// duplicate, out-of-order or untrusted page event cannot revive a session.
    pub(crate) fn on_page_load(&self, label: &str, url: &Url, event: PageLoadEvent) {
        if label != "main" {
            return;
        }
        let Ok(mut phase) = self.phase.lock() else {
            let _ = self.session.close();
            return;
        };
        if !trusted_main_document(url) {
            self.close_locked(&mut phase);
            return;
        }
        match (*phase, event) {
            (Phase::Navigating, PageLoadEvent::Started) => *phase = Phase::Started,
            (Phase::Started, PageLoadEvent::Finished) => *phase = Phase::Active,
            _ => self.close_locked(&mut phase),
        }
    }

    /// Return a private host-owned session only when the first trusted load
    /// completed. No host lock survives an async operation or a response
    /// callback. A concurrently closed session independently denies admission.
    pub(crate) fn active(&self) -> Option<Arc<NativeFileSession>> {
        match self.phase.lock() {
            Ok(phase) if *phase == Phase::Active => Some(Arc::clone(&self.session)),
            Ok(_) => None,
            Err(_) => {
                let _ = self.session.close();
                None
            }
        }
    }

    /// First-document authority through a bounded synchronous handoff.
    /// No callback may await, re-enter this host, or defer the responder.
    pub(crate) fn with_active_document<T>(
        &self,
        operation: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let phase = self.phase.lock().map_err(|_| "Document unavailable")?;
        if *phase != Phase::Active {
            return Err("Document unavailable".into());
        }
        let result = operation();
        drop(phase);
        result
    }

    /// Workspace approval handoff for the original verified document.
    /// This never grants legacy file authority or revives a closed document.
    pub(crate) fn with_workspace_document<T>(
        &self,
        operation: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let phase = self.phase.lock().map_err(|_| "Document unavailable")?;
        if !matches!(*phase, Phase::Active | Phase::WorkspaceOnly) {
            return Err("Document unavailable".into());
        }
        let result = operation();
        drop(phase);
        result
    }

    /// Trusted Rust-only transition prerequisite, never an IPC command.
    /// Reject a mismatched host before retiring anything. The old authority
    /// and document close synchronously even if the waiter is never polled.
    #[allow(dead_code)]
    pub(crate) fn retire_legacy<'a>(
        self: &Arc<Self>,
        state: &'a Arc<AgentState>,
    ) -> Result<impl std::future::Future<Output = Result<LegacyNativeDrain, String>> + 'a, String>
    {
        self.ensure_registry_for(state)?;
        // Commit terminal agent intent before waiting for any synchronous
        // document handoff. No document mutex survives into the drain.
        let drain = state.retire_settings_writes();
        self.retire_file_checked()?;
        let host = Arc::downgrade(self);
        Ok(async move {
            let settings = drain.await?;
            Ok(LegacyNativeDrain { settings, host })
        })
    }

    pub(crate) fn ensure_registry_for(&self, state: &Arc<AgentState>) -> Result<(), String> {
        if !self.registry.ptr_eq(&Arc::downgrade(&state.registry)) {
            return Err("Legacy document registry identity changed".into());
        }
        Ok(())
    }

    fn retire_file_checked(&self) -> Result<(), String> {
        match self.phase.lock() {
            Ok(mut phase) => {
                let verified = matches!(*phase, Phase::Active | Phase::WorkspaceOnly);
                *phase = Phase::Closed;
                self.session.close()?;
                if verified {
                    *phase = Phase::WorkspaceOnly;
                }
                Ok(())
            }
            Err(_) => {
                let _ = self.session.close();
                Err("Document unavailable".into())
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture_document_locked(&self) -> bool {
        self.phase.try_lock().is_err()
    }

    /// Terminal documents cannot be revived; poison also ends forwarding.
    pub(crate) fn workspace_document_closed(&self) -> bool {
        self.phase
            .lock()
            .map_or(true, |phase| *phase == Phase::Closed)
    }

    pub(crate) fn close(&self) {
        if let Ok(mut phase) = self.phase.lock() {
            self.close_locked(&mut phase);
        } else {
            let _ = self.session.close();
        }
    }

    fn close_locked(&self, phase: &mut Phase) {
        *phase = Phase::Closed;
        // Infallible terminal latch is set before the ticket map is cleared.
        // No root publication guard or async wait is taken here.
        let _ = self.session.close();
    }
}

impl Drop for NativeFileHost {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{approvals::ApprovalGate, registry::ToolCall};
    use axum::http::{Request, StatusCode};
    use std::collections::HashMap;

    fn fixture() -> (tempfile::TempDir, NativeFileHost, ToolCall) {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("canary.txt");
        std::fs::write(&path, "host lifecycle canary").unwrap();
        let registry = Arc::new(ToolRegistry::new(
            ToolRegistry::canonical_roots(&[root.path().to_string_lossy().into_owned()]).unwrap(),
            ApprovalGate::new(HashMap::new()),
        ));
        (
            root,
            NativeFileHost::new(registry),
            ToolCall {
                name: "filesystem__read_file".into(),
                arguments: serde_json::json!({"path": path}),
            },
        )
    }

    fn document() -> Url {
        Url::parse("tauri://localhost/index.html").unwrap()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn legacy_document_drain_is_terminal_exact_and_cancel_safe() {
        use crate::settings::AgentSettings;
        use std::{
            future::Future,
            task::{Context, Poll, Waker},
            time::Duration,
        };

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("canary.txt");
        std::fs::write(&path, "retirement canary").unwrap();
        let state = AgentState::new(
            "legacy-document-fixture".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings {
                allowed_roots: vec![root.path().to_string_lossy().into_owned()],
                ..AgentSettings::default()
            },
        )
        .unwrap();
        let other = AgentState::new(
            "other-document-fixture".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        let host = Arc::new(NativeFileHost::new(Arc::clone(&state.registry)));
        let unrelated_host = Arc::new(NativeFileHost::new(Arc::clone(&other.registry)));
        let url = document();
        for document_host in [&host, &unrelated_host] {
            assert!(document_host.on_navigation(&url));
            document_host.on_page_load("main", &url, PageLoadEvent::Started);
            document_host.on_page_load("main", &url, PageLoadEvent::Finished);
            assert!(document_host.active().is_some());
        }
        assert!(host.retire_legacy(&other).is_err());
        assert!(unrelated_host.retire_legacy(&state).is_err());
        assert!(state.ensure_running().is_ok());
        assert!(other.ensure_running().is_ok());
        assert!(host.active().is_some());
        assert!(unrelated_host.active().is_some());

        let session = host.active().unwrap();
        let call = ToolCall {
            name: "filesystem__read_file".into(),
            arguments: serde_json::json!({"path": path}),
        };
        let ticket = session.prepare("main", true, call.clone()).await.unwrap();
        let epoch = state.gate.current_epoch().unwrap();
        let admitted = state.gate.try_owned_dispatch_for_epoch(epoch).unwrap();

        // Constructing and dropping an unpolled wait is already terminal.
        drop(host.retire_legacy(&state).unwrap());
        assert!(host.active().is_none());
        assert!(state.ensure_running().is_err());
        assert!(session.prepare("main", true, call).await.is_err());
        let request = Request::builder()
            .method("POST")
            .uri("security-agent-file://localhost/redeem")
            .header("Origin", "tauri://localhost")
            .header("Content-Type", "text/plain")
            .body(ticket.to_string().into_bytes())
            .unwrap();
        session.redeem("main", true, &request, |reply| {
            assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        });

        let mut waiting = Box::pin(host.retire_legacy(&state).unwrap());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(waiting.as_mut().poll(&mut cx), Poll::Pending));
        drop(waiting);
        let mut retry = Box::pin(host.retire_legacy(&state).unwrap());
        assert!(matches!(retry.as_mut().poll(&mut cx), Poll::Pending));
        drop(admitted);
        let receipt = tokio::time::timeout(Duration::from_secs(2), retry)
            .await
            .unwrap()
            .unwrap();
        assert!(receipt.ensure_for(&host, &state).is_ok());
        assert!(receipt.ensure_for(&host, &other).is_err());
        assert!(receipt.ensure_for(&unrelated_host, &state).is_err());
        let same_registry = Arc::new(NativeFileHost::new(Arc::clone(&state.registry)));
        assert!(receipt.ensure_for(&same_registry, &state).is_err());
        assert!(host.active().is_none());
        assert!(other.ensure_running().is_ok());
        assert!(unrelated_host.active().is_some());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn first_trusted_load_activates_then_reload_closes_even_retained_session() {
        let (_root, host, call) = fixture();
        let url = document();
        assert!(host.active().is_none());
        assert!(host.on_navigation(&url));
        assert!(host.active().is_none());
        host.on_page_load("main", &url, PageLoadEvent::Started);
        assert!(host.active().is_none());
        host.on_page_load("main", &url, PageLoadEvent::Finished);
        let session = host.active().unwrap();
        let ticket = session.prepare("main", true, call.clone()).await.unwrap();

        assert!(!host.on_navigation(&Url::parse("https://example.com").unwrap()));
        host.on_page_load("other", &url, PageLoadEvent::Started);
        assert!(host.active().is_some());

        assert!(host.on_navigation(&url));
        assert!(host.active().is_none());
        let request = Request::builder()
            .method("POST")
            .uri("security-agent-file://localhost/redeem")
            .header("Origin", "tauri://localhost")
            .header("Content-Type", "text/plain")
            .body(ticket.to_string().into_bytes())
            .unwrap();
        session.redeem("main", true, &request, |reply| {
            assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        });
        assert!(session.prepare("main", true, call).await.is_err());
        host.on_page_load("main", &url, PageLoadEvent::Started);
        host.on_page_load("main", &url, PageLoadEvent::Finished);
        assert!(host.active().is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn out_of_order_load_and_terminal_close_cannot_activate_host() {
        let (_root, host, _) = fixture();
        let url = document();
        host.on_page_load("main", &url, PageLoadEvent::Finished);
        assert!(host.on_navigation(&url));
        host.on_page_load("main", &url, PageLoadEvent::Started);
        host.on_page_load("main", &url, PageLoadEvent::Finished);
        assert!(host.active().is_none());

        let (_root, host, _) = fixture();
        assert!(host.on_navigation(&url));
        host.on_page_load("main", &url, PageLoadEvent::Started);
        host.close();
        host.on_page_load("main", &url, PageLoadEvent::Finished);
        assert!(host.active().is_none());
    }
}

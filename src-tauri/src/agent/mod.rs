pub(crate) mod local_model;
pub mod rate_limit;
pub mod server;

// Staged coordinator: no real registry/model data release until trusted
// identity, execution authorization and provider handoff are integrated.
#[allow(dead_code)]
pub(crate) mod tool_loop;

// Staged real HTTP planner, no production tool execution route.
#[allow(dead_code)]
pub(crate) mod structured_planner;

// Trusted-only integrated agent; no public route until global epoch fencing.
#[allow(dead_code)]
pub(crate) mod integrated_mcp;

use crate::{
    settings::AgentSettings,
    tools::{approvals::ApprovalGate, mcp_catalog::McpAuthority, registry::ToolRegistry},
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{atomic::AtomicBool, Arc},
};
use tokio::sync::{watch, Mutex, RwLock, Semaphore};
use uuid::Uuid;

/// Session-scoped revision is checked under the same mutex as native root writes.
/// A fresh incarnation prevents a restarted agent accepting an old counter (ABA).
#[derive(Debug)]
pub(crate) struct RootGrantRevision {
    incarnation: Uuid,
    sequence: u64,
}

impl RootGrantRevision {
    pub(crate) fn new() -> Self {
        Self {
            incarnation: Uuid::new_v4(),
            sequence: 0,
        }
    }

    pub(crate) fn token(&self) -> String {
        format!("{}:{}", self.incarnation, self.sequence)
    }

    pub(crate) fn ensure_current(&self, supplied: &str) -> Result<(), String> {
        if self.token() != supplied {
            return Err("Directory permissions changed; refresh and retry".into());
        }
        Ok(())
    }

    pub(crate) fn ensure_can_advance(&self) -> Result<(), String> {
        if self.sequence == u64::MAX {
            return Err("Directory permission revision exhausted".into());
        }
        Ok(())
    }

    pub(crate) fn advance(&mut self) {
        // Call only after ensure_can_advance and successful durable publication.
        self.sequence += 1;
    }
}

/// Maximum number of simultaneously admitted authenticated tool requests.
pub const MAX_CONCURRENT_TOOL_REQUESTS: usize = 16;

// A canceled Tokio future does not stop a blocking NFS/openat syscall.
// Each stalled native Grant validation retains a worker-owned slot until it exits.
pub(crate) const MAX_ROOT_VALIDATION_WORKERS: usize = 4;
// Bound native mutation callers independently of the blocking validator budget.
pub(crate) const MAX_ROOT_GRANT_REQUESTS: usize = 8;

pub struct AgentState {
    pub token: String,
    pub online: AtomicBool,
    pub bind: SocketAddr,
    pub registry: Arc<ToolRegistry>,
    /// One worker-owned MCP policy/catalog authority shared by native and HTTP discovery.
    pub(crate) mcp_authority: Arc<McpAuthority>,
    /// Trusted worker capability installed once after WorkspaceWorker startup.
    /// It never owns account identity or connector lifecycle.
    #[cfg(unix)]
    workspace_client: std::sync::RwLock<Option<crate::settings::workspace_worker::WorkspaceClient>>,
    pub(crate) local_model: Option<local_model::LocalModelProvider>,
    pub gate: Arc<ApprovalGate>,
    pub dispatch_permits: Arc<Semaphore>,
    pub(crate) model_delivery_slots: Arc<Semaphore>,
    pub(crate) source_rate_limiter: rate_limit::SourceRateLimiter,
    /// Separate unauthenticated readiness budget, so probe floods cannot
    /// steal authenticated tool/catalog request admission.
    pub(crate) health_rate_limiter: rate_limit::SourceRateLimiter,
    /// Serialize every native root-grant mutation before filesystem validation.
    pub(crate) root_mutations: Arc<Mutex<RootGrantRevision>>,
    pub(crate) root_validation_slots: Arc<Semaphore>,
    pub(crate) root_grant_requests: Arc<Semaphore>,
    pub(crate) root_clear_requests: Arc<Semaphore>,
    pub settings: Mutex<AgentSettings>,
    listener_error: RwLock<Option<String>>,
    listener_shutdown: watch::Sender<bool>,
    listener_lifecycle: watch::Sender<ListenerLifecycle>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListenerLifecycle {
    Unclaimed,
    Running,
    Drained,
    Unconfirmed,
}

/// Unique supervisor ownership. A dropped task is not a graceful drain.
struct ListenerSupervisor {
    state: Arc<AgentState>,
}

impl ListenerSupervisor {
    fn finish(self) {
        if *self.state.listener_shutdown.borrow() {
            self.state
                .listener_lifecycle
                .send_replace(ListenerLifecycle::Drained);
        }
    }
}

impl Drop for ListenerSupervisor {
    fn drop(&mut self) {
        self.state.listener_lifecycle.send_if_modified(|lifecycle| {
            if *lifecycle == ListenerLifecycle::Running {
                *lifecycle = ListenerLifecycle::Unconfirmed;
                true
            } else {
                false
            }
        });
    }
}

/// Narrow proof of the exact production supervisor's graceful termination.
/// Does not certify unrelated listeners or recall already handed-off bytes.
#[allow(dead_code)]
pub(crate) struct LegacyListenerDrain {
    state: std::sync::Weak<AgentState>,
}

#[allow(dead_code)]
impl LegacyListenerDrain {
    pub(crate) fn ensure_for(&self, state: &Arc<AgentState>) -> Result<(), String> {
        if !self.state.ptr_eq(&Arc::downgrade(state)) {
            return Err("Legacy listener retirement identity changed".into());
        }
        Ok(())
    }
}

/// Narrow proof that the exact legacy approval dispatch authority has
/// retired. Not a proof of root mutation, transport or OS process cleanup.
/// Weak identity avoids retaining the old state's credentials and settings.
#[allow(dead_code)]
pub(crate) struct LegacyDispatchDrain {
    state: std::sync::Weak<AgentState>,
}

#[allow(dead_code)]
impl LegacyDispatchDrain {
    pub(crate) fn ensure_for(&self, state: &Arc<AgentState>) -> Result<(), String> {
        if !self.state.ptr_eq(&Arc::downgrade(state)) {
            return Err("Legacy dispatch retirement identity changed".into());
        }
        Ok(())
    }
}

/// Proof of approval-dispatch and accepted legacy settings-write drain.
/// This does not certify native document or transport retirement.
#[allow(dead_code)]
pub(crate) struct LegacySettingsDrain {
    dispatch: LegacyDispatchDrain,
}

#[allow(dead_code)]
impl LegacySettingsDrain {
    pub(crate) fn ensure_for(&self, state: &Arc<AgentState>) -> Result<(), String> {
        self.dispatch.ensure_for(state)
    }
}

impl AgentState {
    pub fn new(
        token: String,
        bind: SocketAddr,
        settings: AgentSettings,
    ) -> Result<Arc<Self>, String> {
        Self::new_with_local_model(token, bind, settings, None)
    }

    pub(crate) fn new_with_local_model(
        token: String,
        bind: SocketAddr,
        settings: AgentSettings,
        local_model: Option<local_model::LocalModelProvider>,
    ) -> Result<Arc<Self>, String> {
        // Missing Authorization headers parse to empty, and direct callers
        // must not be able to construct an empty-token or LAN-bound server.
        if token.trim().is_empty() {
            return Err("Agent authentication token is unavailable".into());
        }
        if !allowed_agent_bind(bind) {
            return Err("Unsupported local agent bind address".into());
        }
        let roots = ToolRegistry::canonical_roots(&settings.allowed_roots)?;
        let gate = ApprovalGate::new(settings.policies.clone());
        let registry = Arc::new(ToolRegistry::new(roots, gate.clone()));
        Ok(Arc::new(Self {
            token,
            online: AtomicBool::new(false),
            bind,
            registry,
            mcp_authority: Arc::new(McpAuthority::default()),
            #[cfg(unix)]
            workspace_client: std::sync::RwLock::new(None),
            local_model,
            gate,
            dispatch_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_TOOL_REQUESTS)),
            model_delivery_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_TOOL_REQUESTS)),
            source_rate_limiter: rate_limit::SourceRateLimiter::default(),
            health_rate_limiter: rate_limit::SourceRateLimiter::with_limit(
                rate_limit::HEALTH_REQUESTS_PER_WINDOW,
            ),
            root_mutations: Arc::new(Mutex::new(RootGrantRevision::new())),
            root_validation_slots: Arc::new(Semaphore::new(MAX_ROOT_VALIDATION_WORKERS)),
            root_grant_requests: Arc::new(Semaphore::new(MAX_ROOT_GRANT_REQUESTS)),
            root_clear_requests: Arc::new(Semaphore::new(1)),
            settings: Mutex::new(settings),
            listener_error: RwLock::new(None),
            listener_shutdown: watch::channel(false).0,
            listener_lifecycle: watch::channel(ListenerLifecycle::Unclaimed).0,
        }))
    }

    /// One immutable, policy-filtered MCP discovery snapshot for every surface.
    /// Both the trusted Tauri command and Axum handler call this method on the
    /// same AgentState; no router-local or WebView-local registry is created.
    pub(crate) fn tool_catalog(&self) -> Result<Vec<serde_json::Value>, String> {
        let mut tools = self.registry.list();
        let mcp = self
            .mcp_authority
            .planning_functions()
            .map_err(|_| "MCP catalog unavailable".to_owned())?;
        tools.extend(mcp);
        Ok(tools)
    }

    /// Install the existing worker's bounded command capability exactly once.
    /// The client is a request lease, not a second owner or renderer-controlled input.
    #[cfg(unix)]
    pub(crate) fn install_workspace_client(
        &self,
        client: crate::settings::workspace_worker::WorkspaceClient,
    ) -> Result<(), String> {
        let mut slot = self
            .workspace_client
            .write()
            .map_err(|_| "Workspace capability unavailable")?;
        if slot.is_some() {
            return Err("Workspace capability already installed".into());
        }
        *slot = Some(client);
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn workspace_client(
        &self,
    ) -> Result<Option<crate::settings::workspace_worker::WorkspaceClient>, String> {
        self.workspace_client
            .read()
            .map(|slot| slot.clone())
            .map_err(|_| "Workspace capability unavailable".into())
    }

    /// Terminal only: this AgentState incarnation never reopens. The
    /// registry latch denies new root/file work; the gate drains pending Ask
    /// and prevents new epoch dispatch. Previously admitted effects may finish.
    pub(crate) fn begin_shutdown(&self) {
        self.registry.begin_shutdown();
        let _ = self.gate.cancel_pending_for_shutdown();
        self.listener_shutdown.send_replace(true);
    }

    // Sticky terminal notification: retirement before subscription must
    // also stop the listener. No reset or public IPC authority.
    pub(crate) async fn wait_listener_shutdown(&self) {
        let mut shutdown = self.listener_shutdown.subscribe();
        let _ = shutdown.wait_for(|retired| *retired).await;
    }

    // Synchronous claim, before spawning or polling the supervisor future.
    // A canceled or completed supervisor can never be restarted on this state.
    fn claim_listener(self: &Arc<Self>) -> Result<ListenerSupervisor, String> {
        let claimed = self.listener_lifecycle.send_if_modified(|lifecycle| {
            if *lifecycle != ListenerLifecycle::Unclaimed {
                return false;
            }
            *lifecycle = ListenerLifecycle::Running;
            true
        });
        if !claimed {
            return Err("Legacy listener supervisor already claimed".into());
        }
        Ok(ListenerSupervisor {
            state: Arc::clone(self),
        })
    }

    /// Wait only after terminal intent; a canceled waiter does not cancel
    /// the owner. An unclaimed or aborted supervisor cannot mint proof.
    #[allow(dead_code)]
    pub(crate) async fn wait_legacy_listener_drain(
        self: &Arc<Self>,
    ) -> Result<LegacyListenerDrain, String> {
        if !*self.listener_shutdown.borrow() {
            return Err("Legacy listener retirement required".into());
        }
        let mut lifecycle = self.listener_lifecycle.subscribe();
        let result = *lifecycle
            .wait_for(|status| *status != ListenerLifecycle::Running)
            .await
            .map_err(|_| "Legacy listener retirement unconfirmed")?;
        if result != ListenerLifecycle::Drained {
            return Err("Legacy listener retirement unconfirmed".into());
        }
        Ok(LegacyListenerDrain {
            state: Arc::downgrade(self),
        })
    }

    /// Trusted Rust-only prerequisite for a future account transition.
    /// Terminal intent commits synchronously even if the returned future is
    /// never polled. A canceled waiter may retry, but cannot reopen authority.
    /// Do not call from the native event thread to await unbounded I/O.
    #[allow(dead_code)]
    pub(crate) fn retire_approval_dispatch(
        self: &Arc<Self>,
    ) -> impl std::future::Future<Output = Result<LegacyDispatchDrain, String>> {
        self.registry.begin_shutdown();
        let closed = self.gate.cancel_pending_for_shutdown();
        self.listener_shutdown.send_replace(true);
        let state = Arc::clone(self);
        async move {
            closed?;
            state.gate.retire_after_dispatch().await?;
            Ok(LegacyDispatchDrain {
                state: Arc::downgrade(&state),
            })
        }
    }

    /// Trusted-only, staged account transition prerequisite. The terminal
    /// latch commits before polling. Never hold the dispatch writer while
    /// awaiting root mutations or settings; accepted writers may finish.
    #[allow(dead_code)]
    pub(crate) fn retire_settings_writes(
        self: &Arc<Self>,
    ) -> impl std::future::Future<Output = Result<LegacySettingsDrain, String>> + '_ {
        let drain = self.retire_approval_dispatch();
        async move {
            let dispatch = drain.await?;
            // Match native root commit/readback lock order. Policy writes
            // take only settings and recheck terminal state inside that lock.
            let revision = self.root_mutations.lock().await;
            let settings = self.settings.lock().await;
            drop(settings);
            drop(revision);
            Ok(LegacySettingsDrain { dispatch })
        }
    }

    pub(crate) fn ensure_running(&self) -> Result<(), String> {
        self.registry.ensure_running()?;
        self.gate.ensure_running()
    }

    /// Export an operator-safe status, without credentials or OS paths.
    pub async fn status_snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "binding": self.bind.to_string(),
            "vpn_active": false,
            "online": self.online.load(std::sync::atomic::Ordering::SeqCst),
            "error": self.listener_error.read().await.clone(),
        })
    }

    pub async fn mark_listener_online(&self) {
        *self.listener_error.write().await = None;
        self.online.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub async fn mark_listener_failed(&self, error: &std::io::Error) {
        let message = match error.kind() {
            std::io::ErrorKind::AddrInUse => "Local agent port 8080 is already in use",
            std::io::ErrorKind::AddrNotAvailable => "Local agent interface is unavailable",
            _ => "Local agent listener failed; see redacted application logs",
        };
        self.online
            .store(false, std::sync::atomic::Ordering::SeqCst);
        *self.listener_error.write().await = Some(message.into());
    }

    pub async fn mark_listener_stopped(&self) {
        self.online
            .store(false, std::sync::atomic::Ordering::SeqCst);
        *self.listener_error.write().await = Some("Local agent listener stopped".into());
    }

    pub fn source_allowed(&self, source: IpAddr) -> bool {
        match (self.bind.ip(), source) {
            (IpAddr::V4(bind), IpAddr::V4(ip)) if bind == Ipv4Addr::LOCALHOST => {
                ip == Ipv4Addr::LOCALHOST
            }
            (IpAddr::V4(bind), IpAddr::V4(ip)) if bind == Ipv4Addr::new(10, 8, 0, 1) => {
                let parts = ip.octets();
                parts[0] == 10 && parts[1] == 8 && parts[2] == 0
            }
            _ => false,
        }
    }
}

/// A wildcard, LAN, IPv6 or unexpected port is forbidden in every entry path.
fn allowed_agent_bind(bind: SocketAddr) -> bool {
    bind.port() == 8080
        && matches!(
            bind.ip(),
            IpAddr::V4(ip) if ip == Ipv4Addr::LOCALHOST || ip == Ipv4Addr::new(10, 8, 0, 1)
        )
}

/// A wildcard, LAN, or unexpected bind address is forbidden even in development.
pub fn bind_address() -> Result<SocketAddr, String> {
    let value = std::env::var("SECURITY_AGENT_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let bind: SocketAddr = value.parse().map_err(|_| "Invalid SECURITY_AGENT_BIND")?;
    if !allowed_agent_bind(bind) {
        return Err("Agent may bind only to 127.0.0.1:8080 or 10.8.0.1:8080".into());
    }
    Ok(bind)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn legacy_dispatch_retirement_is_terminal_and_receipt_is_incarnation_bound() {
        let old = AgentState::new(
            "old-test-token".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        let next = AgentState::new(
            "new-test-token".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        let epoch = old.gate.current_epoch().unwrap();
        let admitted = old.gate.try_owned_dispatch_for_epoch(epoch).unwrap();
        let mut events = old.gate.subscribe();
        let ask = old
            .gate
            .require_explicit_ask_for_epoch(epoch, "bash__run", "fixture");
        tokio::pin!(ask);
        let event = tokio::select! {
            event = events.recv() => event.unwrap(),
            _ = &mut ask => panic!("Ask unexpectedly completed"),
        };
        let id = Uuid::parse_str(&event.id).unwrap();

        // Merely constructing and dropping the wait commits retirement.
        drop(old.retire_approval_dispatch());
        assert!(old.ensure_running().is_err());
        assert!(old.registry.ensure_running().is_err());
        assert!(old.gate.try_owned_dispatch_for_epoch(epoch).is_err());
        assert!(!old.gate.resolve(id, true).await);
        assert_eq!(ask.await.unwrap_err(), "Approval channel was closed");

        // Cancellation of an actually queued drain also remains terminal.
        let mut waiting = Box::pin(old.retire_approval_dispatch());
        assert!(
            std::future::poll_fn(|cx| {
                std::task::Poll::Ready(std::future::Future::poll(waiting.as_mut(), cx).is_pending())
            })
            .await
        );
        drop(waiting);
        assert!(old.ensure_running().is_err());

        let mut retry = Box::pin(old.retire_approval_dispatch());
        assert!(
            std::future::poll_fn(|cx| {
                std::task::Poll::Ready(std::future::Future::poll(retry.as_mut(), cx).is_pending())
            })
            .await
        );
        drop(admitted);
        let receipt = tokio::time::timeout(std::time::Duration::from_secs(2), retry)
            .await
            .unwrap()
            .unwrap();
        assert!(receipt.ensure_for(&Arc::clone(&old)).is_ok());
        assert_eq!(
            receipt.ensure_for(&next).unwrap_err(),
            "Legacy dispatch retirement identity changed"
        );
        assert!(old.ensure_running().is_err());
        assert!(next.ensure_running().is_ok());
        let fresh = next.gate.current_epoch().unwrap();
        assert!(next.gate.try_owned_dispatch_for_epoch(fresh).is_ok());
        assert!(!next.gate.resolve(id, true).await);
    }

    #[tokio::test]
    async fn legacy_settings_drain_waits_for_settings_lock_and_survives_canceled_wait() {
        let state = AgentState::new(
            "settings-drain-fixture".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        let held = state.settings.lock().await;
        let mut waiting = Box::pin(state.retire_settings_writes());
        assert!(state.ensure_running().is_err());
        assert!(
            std::future::poll_fn(|cx| {
                std::task::Poll::Ready(std::future::Future::poll(waiting.as_mut(), cx).is_pending())
            })
            .await
        );
        assert!(state.root_mutations.try_lock().is_err());
        drop(waiting);
        assert!(state.root_mutations.try_lock().is_ok());
        assert!(state.ensure_running().is_err());
        let mut retry = Box::pin(state.retire_settings_writes());
        assert!(
            std::future::poll_fn(|cx| {
                std::task::Poll::Ready(std::future::Future::poll(retry.as_mut(), cx).is_pending())
            })
            .await
        );
        drop(held);
        let receipt = tokio::time::timeout(std::time::Duration::from_secs(2), retry)
            .await
            .unwrap()
            .unwrap();
        assert!(receipt.ensure_for(&state).is_ok());
        let other = AgentState::new(
            "other-fixture".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        assert!(receipt.ensure_for(&other).is_err());
        assert!(state.ensure_running().is_err());
        assert!(other.ensure_running().is_ok());
    }

    #[test]
    fn root_revision_is_unique_per_incarnation_and_explicitly_fails_on_wrap() {
        let left = RootGrantRevision::new();
        let right = RootGrantRevision::new();
        assert_ne!(left.token(), right.token());
        assert!(left.ensure_current(&left.token()).is_ok());
        assert_eq!(
            left.ensure_current(&right.token()).unwrap_err(),
            "Directory permissions changed; refresh and retry"
        );
        let mut exhausted = RootGrantRevision::new();
        exhausted.sequence = u64::MAX;
        assert_eq!(
            exhausted.ensure_can_advance().unwrap_err(),
            "Directory permission revision exhausted"
        );
    }

    #[test]
    fn unavailable_bearer_credentials_fail_closed_before_agent_setup() {
        let bind = "127.0.0.1:8080".parse().unwrap();
        for token in ["", " ", "\t\n", "\u{2003}"] {
            let error = AgentState::new(token.to_owned(), bind, AgentSettings::default())
                .err()
                .expect("missing or whitespace-only bearer credentials must fail");
            assert_eq!(error, "Agent authentication token is unavailable");
        }
        let state = AgentState::new(
            "nonempty-test-token".to_owned(),
            bind,
            AgentSettings::default(),
        )
        .expect("nonempty bearer credentials must remain supported");
        assert_eq!(state.token, "nonempty-test-token");
    }

    #[test]
    fn constructor_enforces_shared_loopback_and_tunnel_bind_allowlist() {
        for rejected in [
            "0.0.0.0:8080",
            "127.0.0.1:8081",
            "192.168.1.5:8080",
            "10.8.0.2:8080",
            "[::1]:8080",
            "[::ffff:127.0.0.1]:8080",
        ] {
            let bind = rejected.parse().unwrap();
            assert!(!allowed_agent_bind(bind));
            let result = AgentState::new("test-token".into(), bind, AgentSettings::default());
            let err = result.err().expect("unexpected bind must fail closed");
            assert_eq!(err, "Unsupported local agent bind address");
        }
        for allowed in ["127.0.0.1:8080", "10.8.0.1:8080"] {
            let bind = allowed.parse().unwrap();
            assert!(allowed_agent_bind(bind));
            let state = AgentState::new("test-token".into(), bind, AgentSettings::default())
                .expect("approved bind must remain usable");
            assert_eq!(state.bind, bind);
        }
    }

    #[test]
    fn checks_source_network() {
        let state = AgentState::new(
            "token".into(),
            "10.8.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        assert!(state.source_allowed("10.8.0.2".parse().unwrap()));
        assert!(state.source_allowed("10.8.0.1".parse().unwrap()));
        assert!(!state.source_allowed("192.168.1.2".parse().unwrap()));
        assert!(!state.source_allowed("10.8.1.2".parse().unwrap()));
        assert!(!state.source_allowed("127.0.0.1".parse().unwrap()));
        let local = AgentState::new(
            "token".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        assert!(local.source_allowed("127.0.0.1".parse().unwrap()));
        assert!(!local.source_allowed("10.8.0.2".parse().unwrap()));
    }
    #[tokio::test]
    async fn listener_status_tracks_failure_and_recovery_without_leaking_secrets() {
        let state = AgentState::new(
            "secret-token-must-never-leak".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        let initial = state.status_snapshot().await;
        assert_eq!(initial["online"], false);
        assert!(initial["error"].is_null());

        state
            .mark_listener_failed(&std::io::Error::from(std::io::ErrorKind::AddrInUse))
            .await;
        let failed = state.status_snapshot().await;
        assert_eq!(failed["online"], false);
        assert_eq!(failed["error"], "Local agent port 8080 is already in use");
        assert!(!failed.to_string().contains("secret-token"));

        state.mark_listener_online().await;
        let recovered = state.status_snapshot().await;
        assert_eq!(recovered["online"], true);
        assert!(recovered["error"].is_null());

        state.mark_listener_stopped().await;
        let stopped = state.status_snapshot().await;
        assert_eq!(stopped["online"], false);
        assert_eq!(stopped["error"], "Local agent listener stopped");
    }

    #[tokio::test]
    async fn native_snapshot_and_real_http_route_share_one_live_mcp_authority() {
        use crate::tools::mcp_catalog::{McpDescriptor, McpPolicy};
        use axum::{body::Body, extract::ConnectInfo, http::Request};
        use http_body_util::BodyExt;
        use serde_json::{json, Value};
        use std::net::SocketAddr;
        use tower::ServiceExt;

        let state = AgentState::new(
            "catalog-fixture".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        let authority = Arc::clone(&state.mcp_authority);
        assert!(Arc::ptr_eq(&authority, &state.mcp_authority));
        authority
            .replace(
                "fixture",
                vec![McpDescriptor {
                    name: "read".into(),
                    description: Some("bounded fixture".into()),
                    input_schema: json!({
                        "type":"object",
                        "properties":{"path":{"type":"string"}},
                        "required":["path"],
                        "additionalProperties":false
                    }),
                }],
            )
            .unwrap();

        let app = server::router(Arc::clone(&state));
        let request = || {
            let mut request = Request::builder()
                .uri("/tools")
                .header("Authorization", "Bearer catalog-fixture")
                .body(Body::empty())
                .unwrap();
            request.extensions_mut().insert(ConnectInfo(
                "127.0.0.1:43210".parse::<SocketAddr>().unwrap(),
            ));
            request
        };
        let http_names = |payload: &Value| {
            payload["tools"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|tool| tool["function"]["name"].as_str())
                .filter(|name| name.starts_with("fixture__"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let native_names = |tools: &[Value]| {
            tools
                .iter()
                .filter_map(|tool| tool["function"]["name"].as_str())
                .filter(|name| name.starts_with("fixture__"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };

        // This is the exact snapshot consumed by the trusted Tauri
        // list_tools command (commands.rs delegates to AgentState::tool_catalog).
        // The HTTP side invokes the actual Axum router and /tools handler.
        let native_default = state.tool_catalog().unwrap();
        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert!(native_names(&native_default).is_empty());
        assert_eq!(http_names(&payload), native_names(&native_default));

        // One mutation to the one AgentState-owned authority is visible on
        // both surfaces without rebuilding either the Tauri state or router.
        authority
            .set_policy("fixture__read", McpPolicy::Ask)
            .unwrap();
        let plan = authority
            .prepare("fixture__read", json!({"path":"/tmp/fixture"}))
            .unwrap();
        let native_enabled = state.tool_catalog().unwrap();
        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            native_names(&native_enabled),
            vec!["fixture__read".to_owned()]
        );
        assert_eq!(http_names(&payload), native_names(&native_enabled));

        // Disable is immediately removed from both discovery surfaces and
        // invalidates the previously prepared call before admission.
        authority
            .set_policy("fixture__read", McpPolicy::Disable)
            .unwrap();
        let native_disabled = state.tool_catalog().unwrap();
        let response = app.oneshot(request()).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert!(native_names(&native_disabled).is_empty());
        assert_eq!(http_names(&payload), native_names(&native_disabled));
        assert!(authority.recheck(&plan).is_err());
        assert!(authority
            .prepare("fixture__read", json!({"path":"/tmp/fixture"}))
            .is_err());
    }
}

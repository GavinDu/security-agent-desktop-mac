//! Trusted account lifecycle worker. One dedicated OS thread owns storage
//! and the async connector runtime; no arbitrary IPC commands or closures.
//! The independent retirement signal closes admission even during an Ask.
use super::workspace_runtime::WorkspaceRuntime;
use crate::{
    account_credentials::{AccountId, ActiveSession, Store},
    agent::{
        local_model::LocalModelProvider,
        tool_loop::{LoopAnswer, LoopError, LoopFailure},
    },
    tools::{
        approvals::{ApprovalEpoch, ApprovalGate, ApprovalRequest},
        mcp_catalog::McpPolicy,
    },
};
#[cfg(any(target_os = "macos", test))]
use crate::{
    agent::{AgentState, LegacyListenerDrain},
    tools::native_host::{LegacyNativeDrain, NativeFileHost},
};
#[cfg(any(target_os = "macos", test))]
use std::sync::Weak;
use std::{
    collections::BTreeSet,
    net::SocketAddrV4,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::sync::{broadcast, mpsc, oneshot, Notify};
use uuid::Uuid;

const CAPACITY: usize = 4;
type Reply<T> = oneshot::Sender<Result<T, String>>;

#[derive(Clone)]
pub(crate) struct SessionSignal {
    session: ActiveSession,
    gate: Arc<ApprovalGate>,
}

impl SessionSignal {
    pub(crate) fn session(&self) -> ActiveSession {
        self.session
    }
    pub(crate) fn gate(&self) -> Arc<ApprovalGate> {
        self.gate.clone()
    }
    // Only this exact session is affected, even if the signal is retained.
    pub(crate) fn request_retirement(&self) -> Result<(), String> {
        self.gate.cancel_pending_for_shutdown().map(|_| ())
    }
}

enum Command {
    Enroll(Reply<AccountId>),
    Accounts(Reply<Vec<AccountId>>),
    Catalog(ActiveSession, Reply<Vec<serde_json::Value>>),
    Activate(AccountId, Reply<ActivationOffer>),
    Replace(ActiveSession, AccountId, Reply<ActivationOffer>),
    AddStdio(
        ActiveSession,
        String,
        PathBuf,
        Vec<String>,
        PathBuf,
        Reply<()>,
    ),
    AddHttp(ActiveSession, String, SocketAddrV4, Reply<()>),
    Refresh(ActiveSession, String, Reply<()>),
    Remove(ActiveSession, String, Reply<()>),
    Policy(ActiveSession, String, McpPolicy, Reply<()>),
    Run(
        ActiveSession,
        Arc<LocalModelProvider>,
        String,
        BTreeSet<String>,
        oneshot::Sender<Result<LoopAnswer, LoopFailure>>,
    ),
    Retire(ActiveSession, Reply<()>),
    Stop(Reply<()>),
}

struct PendingActivation {
    signal: SessionSignal,
    canceled: Arc<Notify>,
}

// Bound before the worker thread starts. This is an irreversible admission
// prerequisite, not an account selection or a new active-session capability.
#[cfg(any(target_os = "macos", test))]
struct LegacyActivationBinding {
    host: Weak<NativeFileHost>,
    state: Weak<AgentState>,
    released: bool,
}

#[derive(Default)]
struct Control {
    #[cfg(any(target_os = "macos", test))]
    legacy_binding: Option<LegacyActivationBinding>,
    stopping: bool,
    stopped_cleanly: bool,
    active: Option<SessionSignal>,
    pending_activation: Option<PendingActivation>,
    catalog_revision: Uuid,
}

impl Control {
    fn legacy_activation_blocked(&self) -> bool {
        #[cfg(any(target_os = "macos", test))]
        {
            self.legacy_binding
                .as_ref()
                .is_some_and(|binding| !binding.released)
        }
        #[cfg(not(any(target_os = "macos", test)))]
        {
            false
        }
    }
}

/// Cloneable trusted command lease. Weak sender cannot keep an abandoned
/// worker alive; only the lifecycle owner holds the strong sender.
#[derive(Clone)]
pub(crate) struct WorkspaceClient {
    tx: mpsc::WeakSender<Command>,
    signal: Arc<Mutex<Control>>,
    #[cfg(any(target_os = "macos", test))]
    selection: Arc<tokio::sync::Mutex<()>>,
}

/// A buffered reply is not trusted acceptance. Until this move-only offer
/// is consumed, no session is visible through Control.active.
struct ActivationOffer {
    signal: SessionSignal,
    control: Arc<Mutex<Control>>,
    ack: Option<oneshot::Sender<()>>,
    accepted: bool,
}

impl ActivationOffer {
    fn accept(mut self, client: &WorkspaceClient) -> Result<SessionSignal, String> {
        if !Arc::ptr_eq(&self.control, &client.signal) {
            return Err("Workspace activation authority changed".into());
        }
        let mut control = client
            .signal
            .lock()
            .map_err(|_| "Workspace signal unavailable")?;
        if control.stopping || control.active.is_some() {
            return Err("Workspace activation unavailable".into());
        }
        if !control.pending_activation.as_ref().is_some_and(|pending| {
            pending.signal.session == self.signal.session
                && Arc::ptr_eq(&pending.signal.gate, &self.signal.gate)
        }) {
            return Err("Workspace activation unavailable".into());
        }
        self.signal.gate.ensure_running()?;
        // The worker cannot process another command until it receives the
        // ack. Its next control read is serialized by this same mutex.
        self.ack
            .take()
            .ok_or("Workspace activation unavailable")?
            .send(())
            .map_err(|_| "Workspace activation expired")?;
        control.pending_activation = None;
        control.catalog_revision = Uuid::new_v4();
        control.active = Some(self.signal.clone());
        self.accepted = true;
        Ok(self.signal.clone())
    }
}

impl Drop for ActivationOffer {
    fn drop(&mut self) {
        if !self.accepted {
            let _ = self.signal.request_retirement();
        }
    }
}

/// Trusted in-process approval capability. Cannot be deserialized or
/// redirected to the newest session, and does not keep the worker alive.
#[derive(Clone)]
pub(crate) struct WorkspaceApprovalLease {
    client: WorkspaceClient,
    signal: SessionSignal,
    epoch: ApprovalEpoch,
}

/// Point-in-time readback, tagged with the original authority. The native
/// publisher must revalidate before delivery; this is not a delivery lease.
pub(crate) struct WorkspaceApprovalSnapshot {
    pub(crate) session: ActiveSession,
    pub(crate) epoch: ApprovalEpoch,
    pub(crate) requests: Vec<ApprovalRequest>,
}

pub(crate) struct WorkspaceApprovalSubscription {
    lease: WorkspaceApprovalLease,
    events: broadcast::Receiver<ApprovalRequest>,
}

impl WorkspaceApprovalLease {
    pub(crate) fn ensure_current(&self) -> Result<(), String> {
        self.client.confirm_activation(self.signal.clone())?;
        self.signal.gate.ensure_epoch(self.epoch)
    }

    pub(crate) fn snapshot(&self) -> Result<WorkspaceApprovalSnapshot, String> {
        self.ensure_current()?;
        let requests = self.signal.gate.pending_snapshot_for_epoch(self.epoch)?;
        self.ensure_current()?;
        Ok(WorkspaceApprovalSnapshot {
            session: self.signal.session,
            epoch: self.epoch,
            requests,
        })
    }

    /// Actual synchronous responder boundary, not an IPC return value.
    /// Lock order matches replacement: workspace control, then gate.
    /// The callback must be bounded and must not re-enter either lock.
    pub(crate) fn publish<T>(
        &self,
        publish: impl FnOnce(WorkspaceApprovalSnapshot) -> T,
    ) -> Result<T, String> {
        let control = self
            .client
            .signal
            .lock()
            .map_err(|_| "Workspace signal unavailable")?;
        if control.stopping {
            return Err("Workspace worker stopping".into());
        }
        let current = control
            .active
            .as_ref()
            .filter(|current| {
                current.session == self.signal.session
                    && Arc::ptr_eq(&current.gate, &self.signal.gate)
            })
            .ok_or("Workspace session unavailable")?;
        let result = current
            .gate
            .publish_snapshot_for_epoch(self.epoch, |requests| {
                publish(WorkspaceApprovalSnapshot {
                    session: self.signal.session,
                    epoch: self.epoch,
                    requests,
                })
            });
        drop(control);
        result
    }

    /// Metadata-free synchronous hint; empty inboxes may also wake. The
    /// original workspace and epoch remain locked through the handoff.
    fn publish_wakeup<T>(&self, publish: impl FnOnce() -> T) -> Result<T, String> {
        let control = self
            .client
            .signal
            .lock()
            .map_err(|_| "Workspace signal unavailable")?;
        let current = control
            .active
            .as_ref()
            .filter(|current| {
                !control.stopping
                    && current.session == self.signal.session
                    && Arc::ptr_eq(&current.gate, &self.signal.gate)
            })
            .ok_or("Workspace session unavailable")?;
        let result = current.gate.publish_for_epoch(self.epoch, publish);
        drop(control);
        result
    }

    pub(crate) fn resolve(&self, id: Uuid, allow: bool) -> Result<bool, String> {
        self.ensure_current()?;
        Ok(self.signal.gate.resolve_for_epoch(self.epoch, id, allow))
    }

    pub(crate) fn subscribe(&self) -> Result<WorkspaceApprovalSubscription, String> {
        self.ensure_current()?;
        let events = self.signal.gate.subscribe();
        self.ensure_current()?;
        Ok(WorkspaceApprovalSubscription {
            lease: self.clone(),
            events,
        })
    }
}

impl WorkspaceApprovalSubscription {
    /// Wait for a refresh hint without retaining any synchronous locks.
    /// Timeout is not a notification; it only bounds retirement detection.
    pub(crate) async fn wait_hint(&mut self) -> Result<bool, String> {
        self.lease.ensure_current()?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), self.events.recv()).await {
            Ok(Err(broadcast::error::RecvError::Closed)) => {
                Err("Workspace approval subscription closed".into())
            }
            Ok(_) => Ok(true),
            Err(_) => {
                self.lease.ensure_current()?;
                Ok(false)
            }
        }
    }

    /// Acquire the document fence before workspace control and gate locks.
    /// A queued hint alone never permits publication.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn publish_native_wakeup<T>(
        &self,
        document: &NativeFileHost,
        publish: impl FnOnce() -> T,
    ) -> Result<T, String> {
        document.with_workspace_document(|| self.lease.publish_wakeup(publish))
    }

    /// Forward only a unit-like refresh hint, not the received event or a
    /// cloned pending snapshot. Lag and idle timeout can safely refresh.
    /// The bounded callback must not await, enqueue metadata or re-enter.
    pub(crate) async fn next_wakeup<T>(
        &mut self,
        publish: impl FnOnce() -> T,
    ) -> Result<T, String> {
        self.lease.ensure_current()?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), self.events.recv()).await {
            Ok(Err(broadcast::error::RecvError::Closed)) => {
                Err("Workspace approval subscription closed".into())
            }
            _ => self.lease.publish_wakeup(publish),
        }
    }

    /// Events are wake hints, never authority or raw UI payload. A lagged
    /// receiver recovers from the bounded map. A bounded idle wait also
    /// notices retirement even though a retained gate keeps the sender alive.
    pub(crate) async fn next_snapshot(&mut self) -> Result<WorkspaceApprovalSnapshot, String> {
        self.lease.ensure_current()?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), self.events.recv()).await {
            Ok(Err(broadcast::error::RecvError::Closed)) => {
                Err("Workspace approval subscription closed".into())
            }
            _ => self.lease.snapshot(),
        }
    }
}

/// Internal readback only, not a transport publication lease.
pub(crate) struct WorkspaceCatalogReceipt {
    client: WorkspaceClient,
    signal: SessionSignal,
    epoch: ApprovalEpoch,
    revision: Uuid,
    functions: Vec<serde_json::Value>,
}

impl WorkspaceCatalogReceipt {
    pub(crate) fn ensure_current(&self) -> Result<(), String> {
        let control = self
            .client
            .signal
            .lock()
            .map_err(|_| "Workspace catalog unavailable")?;
        let active = control
            .active
            .as_ref()
            .filter(|active| {
                !control.stopping
                    && active.session == self.signal.session
                    && Arc::ptr_eq(&active.gate, &self.signal.gate)
                    && control.catalog_revision == self.revision
            })
            .ok_or("Workspace catalog unavailable")?;
        active
            .gate
            .ensure_epoch(self.epoch)
            .map_err(|_| "Workspace catalog unavailable".into())
    }

    pub(crate) fn into_functions(self) -> Result<Vec<serde_json::Value>, String> {
        self.ensure_current()?;
        Ok(self.functions)
    }

    /// Consume the receipt at a bounded synchronous trusted handoff.
    /// Lock order: workspace control then approval pending-map. The caller
    /// must perform the handoff here, not enqueue it or re-enter either lock.
    /// This primitive is not itself an IPC/HTTP transport.
    pub(crate) fn publish<T>(
        self,
        publish: impl FnOnce(&[serde_json::Value]) -> T,
    ) -> Result<T, String> {
        let control = self
            .client
            .signal
            .lock()
            .map_err(|_| "Workspace catalog unavailable")?;
        let active = control
            .active
            .as_ref()
            .filter(|active| {
                !control.stopping
                    && active.session == self.signal.session
                    && Arc::ptr_eq(&active.gate, &self.signal.gate)
                    && control.catalog_revision == self.revision
            })
            .ok_or("Workspace catalog unavailable")?;
        let result = active
            .gate
            .publish_for_epoch(self.epoch, || publish(&self.functions))
            .map_err(|_| "Workspace catalog unavailable".to_owned());
        drop(control);
        result
    }
}

/// A completed run is not transferable to another account or epoch.
/// This is an in-process handoff fence, not final transport delivery.
/// Keep the answer private and consume the receipt exactly once.
pub(crate) struct WorkspaceRunReceipt {
    client: WorkspaceClient,
    signal: SessionSignal,
    epoch: ApprovalEpoch,
    answer: LoopAnswer,
}

impl WorkspaceRunReceipt {
    fn ensure_current(&self) -> Result<(), LoopFailure> {
        self.client
            .confirm_activation(self.signal.clone())
            .and_then(|signal| signal.gate.ensure_epoch(self.epoch))
            .map_err(|_| LoopFailure {
                reason: LoopError::InvalidAuthority,
                confirmed_executions: self.answer.confirmed_executions,
            })
    }

    pub(crate) fn into_answer(self) -> Result<LoopAnswer, LoopFailure> {
        self.ensure_current()?;
        Ok(self.answer)
    }

    /// Trusted synchronous handoff only. Keep the control and epoch locks
    /// through the callback; never await, re-enter or defer the actual send.
    /// Already admitted effects are not rolled back on a later retirement.
    pub(crate) fn publish<T>(
        self,
        publish: impl FnOnce(&LoopAnswer) -> T,
    ) -> Result<T, LoopFailure> {
        let invalid = || LoopFailure {
            reason: LoopError::InvalidAuthority,
            confirmed_executions: self.answer.confirmed_executions,
        };
        let control = self.client.signal.lock().map_err(|_| invalid())?;
        let active = control
            .active
            .as_ref()
            .filter(|active| {
                !control.stopping
                    && active.session == self.signal.session
                    && Arc::ptr_eq(&active.gate, &self.signal.gate)
            })
            .ok_or_else(invalid)?;
        let result = active
            .gate
            .publish_for_epoch(self.epoch, || publish(&self.answer))
            .map_err(|_| invalid());
        drop(control);
        result
    }
}

pub(crate) struct WorkspaceWorker {
    tx: mpsc::Sender<Command>,
    client: WorkspaceClient,
    exited: Option<oneshot::Receiver<()>>,
}

impl std::ops::Deref for WorkspaceWorker {
    type Target = WorkspaceClient;

    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

/// Process-owned dormant worker. Taking it is terminal and never waits for
/// storage or transport cleanup on the native event thread.
#[cfg(any(target_os = "macos", test))]
pub(crate) struct WorkspaceHost {
    worker: Mutex<Option<WorkspaceWorker>>,
}

#[cfg(any(target_os = "macos", test))]
impl WorkspaceHost {
    pub(crate) fn new(worker: WorkspaceWorker) -> Self {
        Self {
            worker: Mutex::new(Some(worker)),
        }
    }

    pub(crate) fn client(&self) -> Result<WorkspaceClient, String> {
        let slot = self
            .worker
            .lock()
            .map_err(|_| "Workspace host unavailable")?;
        let worker = slot.as_ref().ok_or("Workspace host unavailable")?;
        Ok(worker.client.clone())
    }

    /// Trusted native host entrypoint; never exposed directly to WebView
    /// or HTTP. The lifecycle owner is not locked while storage/drain awaits.
    pub(crate) async fn select_initial_account(
        &self,
        target: AccountId,
        old_host: &Arc<NativeFileHost>,
        old_state: &Arc<AgentState>,
    ) -> Result<SessionSignal, String> {
        self.client()?
            .select_initial_account(target, old_host, old_state)
            .await
    }

    pub(crate) fn take_for_shutdown(&self) -> Option<WorkspaceWorker> {
        let mut slot = self
            .worker
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let worker = slot.take()?;
        // Terminal intent is independent of the async stop acknowledgement.
        let _ = close_current(&worker.signal);
        Some(worker)
    }
}

impl WorkspaceWorker {
    pub(crate) async fn start<S: Store + Send + 'static>(
        support: PathBuf,
        store: S,
    ) -> Result<Self, String> {
        Self::start_with_control(support, store, Control::default()).await
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) async fn start_legacy_bound<S: Store + Send + 'static>(
        support: PathBuf,
        store: S,
        old_host: &Arc<NativeFileHost>,
        old_state: &Arc<AgentState>,
    ) -> Result<Self, String> {
        old_host.ensure_registry_for(old_state)?;
        Self::start_with_control(
            support,
            store,
            Control {
                legacy_binding: Some(LegacyActivationBinding {
                    host: Arc::downgrade(old_host),
                    state: Arc::downgrade(old_state),
                    released: false,
                }),
                ..Control::default()
            },
        )
        .await
    }

    async fn start_with_control<S: Store + Send + 'static>(
        support: PathBuf,
        store: S,
        initial: Control,
    ) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel(CAPACITY);
        let (ready, opened) = oneshot::channel::<Result<(), String>>();
        let (exit, exited) = oneshot::channel();
        let signal = Arc::new(Mutex::new(initial));
        let worker_signal = signal.clone();
        std::thread::Builder::new()
            .name("account-runtime".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(_) => {
                        let _ = ready.send(Err("Workspace runtime unavailable".into()));
                        return;
                    }
                };
                let host = match WorkspaceRuntime::open(&support, store) {
                    Ok(host) => host,
                    Err(_) => {
                        let _ = ready.send(Err("Workspace storage unavailable".into()));
                        return;
                    }
                };
                if ready.send(Ok(())).is_ok() {
                    runtime.block_on(serve(host, rx, worker_signal));
                }
                drop(runtime);
                let _ = exit.send(());
            })
            .map_err(|_| "Workspace worker unavailable")?;
        opened.await.map_err(|_| "Workspace worker unavailable")??;
        let client = WorkspaceClient {
            tx: tx.downgrade(),
            signal,
            #[cfg(any(target_os = "macos", test))]
            selection: Arc::new(tokio::sync::Mutex::new(())),
        };
        Ok(Self {
            tx,
            client,
            exited: Some(exited),
        })
    }
}

impl WorkspaceClient {
    fn submit(&self, command: Command) -> Result<(), String> {
        let control = self
            .signal
            .lock()
            .map_err(|_| "Workspace signal unavailable")?;
        if control.stopping || matches!(&command, Command::Stop(_)) {
            return Err("Workspace worker stopping".into());
        }
        if control.legacy_activation_blocked()
            && matches!(&command, Command::Activate(..) | Command::Replace(..))
        {
            return Err("Legacy workspace retirement required".into());
        }
        self.tx
            .upgrade()
            .ok_or("Workspace worker unavailable")?
            .try_send(command)
            .map_err(|_| "Workspace worker busy or unavailable".into())
    }

    // Validate before retiring anything and again before clearing admission.
    #[cfg(any(target_os = "macos", test))]
    fn legacy_selection_needs_drain(
        control: &Control,
        old_host: &Arc<NativeFileHost>,
        old_state: &Arc<AgentState>,
    ) -> Result<bool, String> {
        if control.stopping || control.active.is_some() || control.pending_activation.is_some() {
            return Err("Workspace activation unavailable".into());
        }
        let binding = control
            .legacy_binding
            .as_ref()
            .filter(|binding| {
                binding.host.ptr_eq(&Arc::downgrade(old_host))
                    && binding.state.ptr_eq(&Arc::downgrade(old_state))
            })
            .ok_or("Legacy workspace retirement identity changed")?;
        Ok(!binding.released)
    }

    #[cfg(any(target_os = "macos", test))]
    fn ensure_legacy_binding(
        control: &Control,
        old_host: &Arc<NativeFileHost>,
        old_state: &Arc<AgentState>,
    ) -> Result<(), String> {
        if !Self::legacy_selection_needs_drain(control, old_host, old_state)? {
            return Err("Legacy workspace already retired".into());
        }
        Ok(())
    }

    /// Explicit trusted initial choice. Validate enrollment before retiring
    /// any legacy authority. One selection at a time; canceling the caller
    /// drops admission, but never reopens an already retired incarnation.
    #[cfg(any(target_os = "macos", test))]
    async fn select_initial_account(
        &self,
        target: AccountId,
        old_host: &Arc<NativeFileHost>,
        old_state: &Arc<AgentState>,
    ) -> Result<SessionSignal, String> {
        let _selection = self
            .selection
            .try_lock()
            .map_err(|_| "Workspace selection busy")?;
        {
            let control = self
                .signal
                .lock()
                .map_err(|_| "Workspace signal unavailable")?;
            Self::legacy_selection_needs_drain(&control, old_host, old_state)?;
        }
        if !self.accounts().await?.contains(&target) {
            return Err("Workspace account unavailable".into());
        }
        let needs_drain = {
            let control = self
                .signal
                .lock()
                .map_err(|_| "Workspace signal unavailable")?;
            Self::legacy_selection_needs_drain(&control, old_host, old_state)?
        };
        if needs_drain {
            self.retire_legacy_and_release_activation(old_host, old_state)?
                .await?;
        }
        self.activate(target).await
    }

    // Trusted orchestration only; neither receipt is sufficient alone.
    // Calling commits exact legacy terminal intent before the returned
    // future is polled. Cancellation keeps admission closed until a retry
    // obtains both proofs. Never hold the worker mutex across a drain.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn retire_legacy_and_release_activation<'a>(
        &'a self,
        old_host: &'a Arc<NativeFileHost>,
        old_state: &'a Arc<AgentState>,
    ) -> Result<impl std::future::Future<Output = Result<(), String>> + 'a, String> {
        {
            let control = self
                .signal
                .lock()
                .map_err(|_| "Workspace signal unavailable")?;
            Self::ensure_legacy_binding(&control, old_host, old_state)?;
        }
        let native = old_host.retire_legacy(old_state)?;
        Ok(async move {
            let native = native.await?;
            let listener = old_state.wait_legacy_listener_drain().await?;
            self.release_legacy_activation(native, listener, old_host, old_state)
        })
    }

    // Private proof consumption. No session is published here.
    #[cfg(any(target_os = "macos", test))]
    fn release_legacy_activation(
        &self,
        native: LegacyNativeDrain,
        listener: LegacyListenerDrain,
        old_host: &Arc<NativeFileHost>,
        old_state: &Arc<AgentState>,
    ) -> Result<(), String> {
        native.ensure_for(old_host, old_state)?;
        listener.ensure_for(old_state)?;
        let mut control = self
            .signal
            .lock()
            .map_err(|_| "Workspace signal unavailable")?;
        Self::ensure_legacy_binding(&control, old_host, old_state)?;
        // Retain weak origin identity for cancellation-safe selection retry.
        control
            .legacy_binding
            .as_mut()
            .ok_or("Legacy workspace retirement identity changed")?
            .released = true;
        Ok(())
    }

    pub(crate) async fn enroll(&self) -> Result<AccountId, String> {
        let (tx, rx) = oneshot::channel();
        self.submit(Command::Enroll(tx))?;
        receive(rx).await
    }
    pub(crate) async fn activate(&self, account: AccountId) -> Result<SessionSignal, String> {
        let (tx, rx) = oneshot::channel();
        self.submit(Command::Activate(account, tx))?;
        receive(rx).await?.accept(self)
    }

    // Trusted host only. Close the exact old gate even when the queue is
    // full. No other command can run between retirement and activation.
    pub(crate) async fn replace(
        &self,
        expected: &SessionSignal,
        target: AccountId,
    ) -> Result<SessionSignal, String> {
        {
            let control = self
                .signal
                .lock()
                .map_err(|_| "Workspace signal unavailable")?;
            if control.stopping {
                return Err("Workspace worker stopping".into());
            }
            let old = control
                .active
                .as_ref()
                .filter(|current| {
                    current.session == expected.session
                        && Arc::ptr_eq(&current.gate, &expected.gate)
                })
                .ok_or("Workspace session unavailable")?;
            old.request_retirement()?;
        }
        let (tx, rx) = oneshot::channel();
        self.submit(Command::Replace(expected.session, target, tx))?;
        receive(rx).await?.accept(self)
    }

    pub(crate) fn approval_lease(
        &self,
        expected: &SessionSignal,
    ) -> Result<WorkspaceApprovalLease, String> {
        let signal = self.confirm_activation(expected.clone())?;
        let epoch = signal.gate.current_epoch()?;
        let lease = WorkspaceApprovalLease {
            client: self.clone(),
            signal,
            epoch,
        };
        lease.ensure_current()?;
        Ok(lease)
    }

    fn confirm_activation(&self, next: SessionSignal) -> Result<SessionSignal, String> {
        let control = self
            .signal
            .lock()
            .map_err(|_| "Workspace signal unavailable")?;
        if control.stopping {
            return Err("Workspace worker stopping".into());
        }
        let current = control
            .active
            .as_ref()
            .filter(|current| {
                current.session == next.session && Arc::ptr_eq(&current.gate, &next.gate)
            })
            .ok_or("Workspace session unavailable")?;
        current.gate.ensure_running()?;
        Ok(next)
    }
    // Trusted host readback only. Never use these snapshots as execution
    // authority or publish them to an external caller without a new fence.
    pub(crate) async fn accounts(&self) -> Result<Vec<AccountId>, String> {
        let (tx, rx) = oneshot::channel();
        self.submit(Command::Accounts(tx))?;
        let accounts = receive(rx).await?;
        let control = self
            .signal
            .lock()
            .map_err(|_| "Workspace signal unavailable")?;
        if control.stopping {
            return Err("Workspace worker stopping".into());
        }
        Ok(accounts)
    }

    pub(crate) async fn planning_catalog(
        &self,
        session: ActiveSession,
    ) -> Result<Vec<serde_json::Value>, String> {
        self.catalog_receipt(session).await?.into_functions()
    }

    pub(crate) async fn catalog_receipt(
        &self,
        session: ActiveSession,
    ) -> Result<WorkspaceCatalogReceipt, String> {
        let (signal, epoch, revision) = {
            let control = self
                .signal
                .lock()
                .map_err(|_| "Workspace catalog unavailable")?;
            let active = control
                .active
                .as_ref()
                .filter(|active| !control.stopping && active.session == session)
                .ok_or("Workspace catalog unavailable")?;
            (
                active.clone(),
                active.gate.current_epoch()?,
                control.catalog_revision,
            )
        };
        let (tx, rx) = oneshot::channel();
        self.submit(Command::Catalog(session, tx))?;
        let receipt = WorkspaceCatalogReceipt {
            client: self.clone(),
            signal,
            epoch,
            revision,
            functions: receive(rx).await?,
        };
        receipt.ensure_current()?;
        Ok(receipt)
    }

    pub(crate) async fn add_stdio(
        &self,
        session: ActiveSession,
        id: String,
        executable: PathBuf,
        args: Vec<String>,
        cwd: PathBuf,
    ) -> Result<(), String> {
        if id.len() > 32
            || args.len() > 32
            || args.iter().any(|a| a.len() > 4096)
            || executable.as_os_str().len() > 4096
            || cwd.as_os_str().len() > 4096
        {
            return Err("Workspace connector configuration rejected".into());
        }
        let (tx, rx) = oneshot::channel();
        self.submit(Command::AddStdio(session, id, executable, args, cwd, tx))?;
        receive(rx).await
    }
    pub(crate) async fn add_http(
        &self,
        session: ActiveSession,
        id: String,
        address: SocketAddrV4,
    ) -> Result<(), String> {
        if id.len() > 32 {
            return Err("Workspace connector configuration rejected".into());
        }
        let (tx, rx) = oneshot::channel();
        self.submit(Command::AddHttp(session, id, address, tx))?;
        receive(rx).await
    }
    pub(crate) async fn refresh_connector(
        &self,
        session: ActiveSession,
        id: String,
    ) -> Result<(), String> {
        if !crate::tools::mcp_catalog::valid_connector(&id) {
            return Err("Workspace connector configuration rejected".into());
        }
        let (tx, rx) = oneshot::channel();
        self.submit(Command::Refresh(session, id, tx))?;
        receive(rx).await
    }

    pub(crate) async fn remove_connector(
        &self,
        session: ActiveSession,
        id: String,
    ) -> Result<(), String> {
        if !crate::tools::mcp_catalog::valid_connector(&id) {
            return Err("Workspace connector configuration rejected".into());
        }
        let (tx, rx) = oneshot::channel();
        self.submit(Command::Remove(session, id, tx))?;
        receive(rx).await
    }

    pub(crate) async fn set_policy(
        &self,
        session: ActiveSession,
        function: String,
        policy: McpPolicy,
    ) -> Result<(), String> {
        if function.len() > 64 {
            return Err("Workspace policy rejected".into());
        }
        let (tx, rx) = oneshot::channel();
        self.submit(Command::Policy(session, function, policy, tx))?;
        receive(rx).await
    }
    pub(crate) async fn run(
        &self,
        session: ActiveSession,
        provider: Arc<LocalModelProvider>,
        prompt: String,
        names: BTreeSet<String>,
    ) -> Result<WorkspaceRunReceipt, LoopFailure> {
        let invalid = || LoopFailure {
            reason: LoopError::InvalidAuthority,
            confirmed_executions: 0,
        };
        if prompt.len() > 16 * 1024 || names.len() > 128 || names.iter().any(|name| name.len() > 64)
        {
            return Err(invalid());
        }
        let signal = self
            .current_signal()
            .map_err(|_| invalid())?
            .filter(|signal| signal.session == session)
            .ok_or_else(invalid)?;
        let signal = self.confirm_activation(signal).map_err(|_| invalid())?;
        let epoch = signal.gate.current_epoch().map_err(|_| invalid())?;
        let (tx, rx) = oneshot::channel();
        self.submit(Command::Run(session, provider, prompt, names, tx))
            .map_err(|_| invalid())?;
        let answer = rx.await.map_err(|_| invalid())??;
        let receipt = WorkspaceRunReceipt {
            client: self.clone(),
            signal,
            epoch,
            answer,
        };
        receipt.ensure_current()?;
        Ok(receipt)
    }
    // Close before attempting bounded queue admission. A full queue or
    // canceled receiver cannot reopen the old session; caller retries.
    pub(crate) async fn retire(&self, signal: &SessionSignal) -> Result<(), String> {
        {
            let control = self
                .signal
                .lock()
                .map_err(|_| "Workspace signal unavailable")?;
            if control.stopping {
                return Err("Workspace worker stopping".into());
            }
            let current = control
                .active
                .as_ref()
                .filter(|current| {
                    current.session == signal.session && Arc::ptr_eq(&current.gate, &signal.gate)
                })
                .ok_or("Workspace session unavailable")?;
            current.request_retirement()?;
        }
        let (tx, rx) = oneshot::channel();
        self.submit(Command::Retire(signal.session, tx))?;
        receive(rx).await
    }
    // Trusted readback of a consumed activation only. An unaccepted
    // offer is intentionally invisible, even after its reply was sent.
    pub(crate) fn current_signal(&self) -> Result<Option<SessionSignal>, String> {
        let control = self
            .signal
            .lock()
            .map_err(|_| "Workspace signal unavailable")?;
        if control.stopping {
            return Err("Workspace worker stopping".into());
        }
        Ok(control.active.clone())
    }
}

impl WorkspaceWorker {
    fn stopped_cleanly(&self) -> Result<bool, String> {
        self.signal
            .lock()
            .map(|control| control.stopped_cleanly)
            .map_err(|_| "Workspace signal unavailable".into())
    }

    pub(crate) async fn stop(&mut self) -> Result<(), String> {
        close_current(&self.signal)?;
        if !self.stopped_cleanly()? {
            let (tx, rx) = oneshot::channel();
            let result = match self.tx.try_send(Command::Stop(tx)) {
                Ok(()) => receive(rx).await,
                Err(_) => Err("Workspace worker busy or unavailable".into()),
            };
            // An earlier canceled stop may have completed while this
            // caller was submitting or waiting for its own acknowledgement.
            if !self.stopped_cleanly()? {
                result?;
                return Err("Workspace worker stop unconfirmed".into());
            }
        }
        if let Some(exit) = self.exited.as_mut() {
            exit.await
                .map_err(|_| "Workspace worker exit unconfirmed")?;
            self.exited = None;
        }
        Ok(())
    }
}

impl Drop for WorkspaceWorker {
    fn drop(&mut self) {
        let _ = close_current(&self.signal);
    }
}

fn close_current(signal: &Mutex<Control>) -> Result<(), String> {
    let mut guard = signal.lock().map_err(|_| "Workspace signal unavailable")?;
    guard.stopping = true;
    // The offered runtime is not active, but is still owned by this worker.
    // Retire it synchronously and wake the bounded ack wait even if the
    // consumer keeps its private offer alive.
    let pending = guard.pending_activation.as_ref().map(|pending| {
        let result = pending.signal.request_retirement();
        pending.canceled.notify_one();
        result
    });
    if let Some(active) = guard.active.as_ref() {
        active.request_retirement()?;
    }
    pending.unwrap_or(Ok(()))
}
async fn receive<T>(rx: oneshot::Receiver<Result<T, String>>) -> Result<T, String> {
    rx.await.map_err(|_| "Workspace worker unavailable")?
}

// Close before inspecting a timed-out acknowledgment. A sender that won
// the race before close is accepted; later sends cannot publish authority.
async fn await_activation_ack(
    mut accepted: oneshot::Receiver<()>,
    deadline: std::time::Duration,
) -> bool {
    match tokio::time::timeout(deadline, &mut accepted).await {
        Ok(result) => result.is_ok(),
        Err(_) => {
            accepted.close();
            accepted.try_recv().is_ok()
        }
    }
}

async fn publish_activation<S: Store>(
    host: &mut WorkspaceRuntime<S>,
    active: &mut Option<ActiveSession>,
    signal: &Arc<Mutex<Control>>,
    account: AccountId,
    reply: Reply<ActivationOffer>,
) {
    if reply.is_closed() {
        return;
    }
    let next = match host.activate(account).and_then(|session| {
        *active = Some(session);
        Ok(SessionSignal {
            session,
            gate: host.gate(&session)?,
        })
    }) {
        Ok(next) => next,
        Err(error) => {
            let _ = reply.send(Err(error));
            return;
        }
    };
    let canceled = Arc::new(Notify::new());
    let registered = signal
        .lock()
        .map(|mut control| {
            if control.stopping || control.active.is_some() || control.pending_activation.is_some()
            {
                return false;
            }
            control.pending_activation = Some(PendingActivation {
                signal: next.clone(),
                canceled: Arc::clone(&canceled),
            });
            true
        })
        .unwrap_or(false);
    let consumed = if registered {
        let (ack, accepted) = oneshot::channel();
        let offer = ActivationOffer {
            signal: next.clone(),
            control: Arc::clone(signal),
            ack: Some(ack),
            accepted: false,
        };
        let _ = reply.send(Ok(offer));

        // A terminal notification can only originate from the pending
        // slot. Acceptance clears that slot under the same control mutex.
        tokio::select! {
            biased;
            _ = canceled.notified() => false,
            result = await_activation_ack(accepted, std::time::Duration::from_secs(5)) => result,
        }
    } else {
        let _ = reply.send(Err("Workspace activation unavailable".into()));
        false
    };

    // Only a consumed offer may publish authority.
    if !consumed {
        let _ = next.request_retirement();
        if host.retire(&next.session).await.is_ok() {
            *active = None;
            if let Ok(mut current) = signal.lock() {
                if current.pending_activation.as_ref().is_some_and(|pending| {
                    pending.signal.session == next.session
                        && Arc::ptr_eq(&pending.signal.gate, &next.gate)
                }) {
                    current.pending_activation = None;
                }
                // A failed offer must never erase an unrelated session.
                if current.active.as_ref().is_some_and(|current| {
                    current.session == next.session && Arc::ptr_eq(&current.gate, &next.gate)
                }) {
                    current.active = None;
                }
            }
        }
    }
}

// Called by the sole worker before a catalog-changing operation. Retire
// old snapshots even if the operation fails after a partial mutation.
fn invalidate_catalog(signal: &Mutex<Control>, session: ActiveSession) -> Result<(), String> {
    let mut control = signal.lock().map_err(|_| "Workspace catalog unavailable")?;
    let active = control
        .active
        .as_ref()
        .filter(|active| !control.stopping && active.session == session)
        .ok_or("Workspace catalog unavailable")?;
    active.gate.ensure_running()?;
    control.catalog_revision = Uuid::new_v4();
    Ok(())
}

async fn serve<S: Store>(
    mut host: WorkspaceRuntime<S>,
    mut rx: mpsc::Receiver<Command>,
    signal: Arc<Mutex<Control>>,
) {
    let mut active: Option<ActiveSession> = None;
    while let Some(command) = rx.recv().await {
        let (stopping, legacy_blocked) = signal
            .lock()
            .map(|control| (control.stopping, control.legacy_activation_blocked()))
            .unwrap_or((true, true));
        if legacy_blocked && matches!(&command, Command::Activate(..) | Command::Replace(..)) {
            continue;
        }
        if stopping && !matches!(&command, Command::Stop(_) | Command::Retire(_, _)) {
            // Dropping the reply denies queued work after shutdown intent.
            continue;
        }
        match command {
            Command::Enroll(reply) => {
                if !reply.is_closed() {
                    let _ = reply.send(host.enroll());
                }
            }
            Command::Accounts(reply) => {
                if !reply.is_closed() {
                    let _ = reply.send(host.accounts().map(|accounts| accounts.to_vec()));
                }
            }
            Command::Catalog(session, reply) => {
                if !reply.is_closed() {
                    let _ = reply.send(
                        host.planning_catalog(&session)
                            .map(|catalog| catalog.openai_functions()),
                    );
                }
            }
            Command::Activate(account, reply) => {
                publish_activation(&mut host, &mut active, &signal, account, reply).await;
            }
            Command::Replace(expected, target, reply) => {
                // A canceled queued replacement still retires the old
                // session. It never activates a target without a receiver.
                if active != Some(expected) {
                    let _ = reply.send(Err("Workspace session unavailable".into()));
                    continue;
                }
                if let Err(error) = host.retire(&expected).await {
                    let _ = reply.send(Err(error));
                    continue;
                }
                active = None;
                let may_activate = signal
                    .lock()
                    .map(|mut control| {
                        control.active = None;
                        !control.stopping
                    })
                    .unwrap_or(false);
                if !may_activate {
                    let _ = reply.send(Err("Workspace worker stopping".into()));
                    continue;
                }
                publish_activation(&mut host, &mut active, &signal, target, reply).await;
            }
            Command::AddStdio(session, id, exe, args, cwd, reply) => {
                if !reply.is_closed() {
                    let result = match invalidate_catalog(&signal, session) {
                        Ok(()) => host.add_stdio(&session, id, &exe, &args, &cwd).await,
                        Err(error) => Err(error),
                    };
                    let _ = reply.send(result);
                }
            }
            Command::AddHttp(session, id, address, reply) => {
                if !reply.is_closed() {
                    let result = match invalidate_catalog(&signal, session) {
                        Ok(()) => host.add_http(&session, id, address).await,
                        Err(error) => Err(error),
                    };
                    let _ = reply.send(result);
                }
            }
            Command::Refresh(session, id, reply) => {
                if !reply.is_closed() {
                    let result = match invalidate_catalog(&signal, session) {
                        Ok(()) => host.refresh_connector(&session, &id).await,
                        Err(error) => Err(error),
                    };
                    let _ = reply.send(result);
                }
            }
            Command::Remove(session, id, reply) => {
                if !reply.is_closed() {
                    let result = match invalidate_catalog(&signal, session) {
                        Ok(()) => host.remove_connector(&session, &id).await,
                        Err(error) => Err(error),
                    };
                    let _ = reply.send(result);
                }
            }
            Command::Policy(session, function, policy, reply) => {
                if !reply.is_closed() {
                    let result = match invalidate_catalog(&signal, session) {
                        Ok(()) => host.set_connector_policy(&session, &function, policy),
                        Err(error) => Err(error),
                    };
                    let _ = reply.send(result);
                }
            }
            Command::Run(session, provider, prompt, names, mut reply) => {
                if !reply.is_closed() {
                    if invalidate_catalog(&signal, session).is_err() {
                        let _ = reply.send(Err(LoopFailure {
                            reason: LoopError::InvalidAuthority,
                            confirmed_executions: 0,
                        }));
                        continue;
                    }
                    // The owner must not continue an abandoned request. Drop
                    // the borrowed run future before accepting another command.
                    let result = tokio::select! {
                        biased;
                        _ = reply.closed() => None,
                        result = host.run_agent(&session, &provider, &prompt, &names) => Some(result),
                    };
                    if let Some(result) = result {
                        let _ = reply.send(result);
                    }
                }
            }
            // Retirement continues even if its acknowledgement is canceled.
            Command::Retire(session, reply) => {
                let result = host.retire(&session).await;
                if result.is_ok() {
                    active = None;
                    if let Ok(mut current) = signal.lock() {
                        current.active = None;
                    }
                }
                let _ = reply.send(result);
            }
            Command::Stop(reply) => {
                let result = match active {
                    Some(session) => host.retire(&session).await,
                    None => Ok(()),
                };
                if result.is_ok() {
                    if let Ok(mut current) = signal.lock() {
                        current.active = None;
                        current.stopped_cleanly = true;
                    }
                    let _ = reply.send(Ok(()));
                    return;
                }
                let _ = reply.send(result);
            }
        }
    }
    // Last sender dropped: best effort explicit retirement of tracked owners.
    // No claim of successful exit if cleanup failed.
    if let Some(session) = active {
        let _ = host.retire(&session).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_credentials::CredentialError;
    use axum::{routing::post, Json, Router};
    use serde_json::{json, Value};
    use std::{cell::RefCell, collections::HashMap, time::Duration};
    use tokio::net::TcpListener;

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
    const CHILD: &str = r#"
IFS= read -r line || exit 1
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}}'
IFS= read -r line || exit 2
IFS= read -r line || exit 3
printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"read","inputSchema":{"type":"object","additionalProperties":false}}]}}'
IFS= read -r line || exit 4
printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"fixture"}]}}'
IFS= read -r line
"#;
    #[tokio::test(flavor = "current_thread")]
    async fn legacy_bound_worker_requires_exact_native_and_http_drains() {
        use crate::settings::AgentSettings;
        use std::{
            future::Future,
            task::{Context, Poll, Waker},
        };

        let dir = tempfile::tempdir().unwrap();
        let state = AgentState::new(
            "legacy-activation-fixture".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        let host = Arc::new(NativeFileHost::new(Arc::clone(&state.registry)));
        let wrong_host = Arc::new(NativeFileHost::new(Arc::clone(&state.registry)));
        let other = AgentState::new(
            "other-legacy-fixture".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        let other_host = Arc::new(NativeFileHost::new(Arc::clone(&other.registry)));
        assert!(WorkspaceWorker::start_legacy_bound(
            dir.path().to_owned(),
            Fixture::default(),
            &host,
            &other,
        )
        .await
        .is_err());
        let mut worker = WorkspaceWorker::start_legacy_bound(
            dir.path().to_owned(),
            Fixture::default(),
            &host,
            &state,
        )
        .await
        .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        assert_eq!(
            worker.activate(a).await.err().unwrap(),
            "Legacy workspace retirement required"
        );
        assert!(worker.current_signal().unwrap().is_none());
        let (tx, rx) = oneshot::channel();
        worker.tx.send(Command::Activate(a, tx)).await.unwrap();
        assert!(receive(rx).await.is_err());

        assert!(worker
            .retire_legacy_and_release_activation(&other_host, &other)
            .is_err());
        assert!(worker
            .retire_legacy_and_release_activation(&wrong_host, &state)
            .is_err());
        assert!(other.ensure_running().is_ok());
        assert!(state.ensure_running().is_ok());
        // Claim the real supervisor before retirement, but hold its future
        // unpolled to make the second drain deterministic without port races.
        let supervisor = crate::agent::server::serve_with_retries(Arc::clone(&state));
        let epoch = state.gate.current_epoch().unwrap();
        let lease = state.gate.try_owned_dispatch_for_epoch(epoch).unwrap();
        let mut waiting = Box::pin(
            worker
                .retire_legacy_and_release_activation(&host, &state)
                .unwrap(),
        );
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(waiting.as_mut().poll(&mut cx), Poll::Pending));
        drop(waiting);
        assert!(state.ensure_running().is_err());
        assert!(worker.activate(a).await.is_err());
        assert!(worker.current_signal().unwrap().is_none());
        drop(lease);

        let other_supervisor = crate::agent::server::serve_with_retries(Arc::clone(&other));
        other.begin_shutdown();
        other_supervisor.await;
        let wrong_listener = other.wait_legacy_listener_drain().await.unwrap();
        let native = host.retire_legacy(&state).unwrap().await.unwrap();
        assert!(worker
            .release_legacy_activation(native, wrong_listener, &host, &state)
            .is_err());

        let mut waiting = Box::pin(
            worker
                .retire_legacy_and_release_activation(&host, &state)
                .unwrap(),
        );
        assert!(matches!(waiting.as_mut().poll(&mut cx), Poll::Pending));
        drop(waiting);
        assert!(worker.activate(a).await.is_err());
        supervisor.await;
        let listener = state.wait_legacy_listener_drain().await.unwrap();
        let wrong_native = wrong_host.retire_legacy(&state).unwrap().await.unwrap();
        assert!(worker
            .release_legacy_activation(wrong_native, listener, &host, &state)
            .is_err());
        assert!(worker.activate(a).await.is_err());
        worker
            .retire_legacy_and_release_activation(&host, &state)
            .unwrap()
            .await
            .unwrap();
        assert!(worker.current_signal().unwrap().is_none());
        let first = worker.activate(a).await.unwrap();
        let next = worker.replace(&first, b).await.unwrap();
        assert!(first.gate().ensure_running().is_err());
        assert!(next.gate().ensure_running().is_ok());
        worker.stop().await.unwrap();
        assert!(worker
            .retire_legacy_and_release_activation(&host, &state)
            .is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn legacy_activation_denies_unconfirmed_http_supervisor() {
        use crate::settings::AgentSettings;

        let dir = tempfile::tempdir().unwrap();
        let state = AgentState::new(
            "unconfirmed-listener-fixture".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        let host = Arc::new(NativeFileHost::new(Arc::clone(&state.registry)));
        let mut worker = WorkspaceWorker::start_legacy_bound(
            dir.path().to_owned(),
            Fixture::default(),
            &host,
            &state,
        )
        .await
        .unwrap();
        let account = worker.enroll().await.unwrap();
        let supervisor = crate::agent::server::serve_with_retries(Arc::clone(&state));
        drop(supervisor);
        assert!(worker
            .retire_legacy_and_release_activation(&host, &state)
            .unwrap()
            .await
            .is_err());
        assert!(state.ensure_running().is_err());
        assert!(worker.activate(account).await.is_err());
        assert!(worker.current_signal().unwrap().is_none());
        worker.stop().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn trusted_host_selects_enrolled_account_after_both_drains() {
        use crate::settings::AgentSettings;

        let dir = tempfile::tempdir().unwrap();
        let state = AgentState::new(
            "trusted-selection-fixture".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        let host = Arc::new(NativeFileHost::new(Arc::clone(&state.registry)));
        let wrong_host = Arc::new(NativeFileHost::new(Arc::clone(&state.registry)));
        let worker = WorkspaceWorker::start_legacy_bound(
            dir.path().to_owned(),
            Fixture::default(),
            &host,
            &state,
        )
        .await
        .unwrap();
        let account = worker.enroll().await.unwrap();
        let client = worker.client.clone();
        let workspace = WorkspaceHost::new(worker);
        let supervisor = crate::agent::server::serve_with_retries(Arc::clone(&state));
        assert!(workspace
            .select_initial_account(AccountId::issue(), &host, &state)
            .await
            .is_err());
        assert!(workspace
            .select_initial_account(account, &wrong_host, &state)
            .await
            .is_err());
        assert!(state.ensure_running().is_ok());
        let selection = client.selection.try_lock().unwrap();
        assert_eq!(
            workspace
                .select_initial_account(account, &host, &state)
                .await
                .err()
                .unwrap(),
            "Workspace selection busy"
        );
        drop(selection);

        let mut waiting = Box::pin(workspace.select_initial_account(account, &host, &state));
        tokio::select! {
            _ = state.wait_listener_shutdown() => {}
            _ = &mut waiting => panic!("Selection completed before listener drain"),
        }
        assert!(workspace
            .select_initial_account(account, &host, &state)
            .await
            .is_err());
        drop(waiting);
        assert!(state.ensure_running().is_err());
        assert!(client.current_signal().unwrap().is_none());
        supervisor.await;
        // Model cancellation after receipt release, before activation.
        client
            .retire_legacy_and_release_activation(&host, &state)
            .unwrap()
            .await
            .unwrap();
        assert!(workspace
            .select_initial_account(account, &wrong_host, &state)
            .await
            .is_err());
        let selected = workspace
            .select_initial_account(account, &host, &state)
            .await
            .unwrap();
        assert!(selected.gate().ensure_running().is_ok());
        assert!(client.confirm_activation(selected.clone()).is_ok());
        assert!(workspace
            .select_initial_account(account, &host, &state)
            .await
            .is_err());
        let mut worker = workspace.take_for_shutdown().unwrap();
        assert!(workspace
            .select_initial_account(account, &host, &state)
            .await
            .is_err());
        assert!(selected.gate().ensure_running().is_err());
        worker.stop().await.unwrap();
    }

    #[tokio::test]
    async fn activation_ack_deadline_denies_late_send_and_preserves_ready_ack() {
        let (ack, accepted) = oneshot::channel();
        ack.send(()).unwrap();
        assert!(await_activation_ack(accepted, Duration::ZERO).await);
        let (ack, accepted) = oneshot::channel();
        assert!(!await_activation_ack(accepted, Duration::ZERO).await);
        assert!(ack.send(()).is_err());
    }

    #[tokio::test]
    async fn shutdown_rejects_unaccepted_activation_offer() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let account = worker.enroll().await.unwrap();
        let (tx, rx) = oneshot::channel();
        worker.submit(Command::Activate(account, tx)).unwrap();
        let offer = tokio::time::timeout(Duration::from_secs(2), receive(rx))
            .await
            .unwrap()
            .unwrap();
        let old = offer.signal.clone();
        assert!(worker.current_signal().unwrap().is_none());
        close_current(&worker.signal).unwrap();
        assert!(old.gate().ensure_running().is_err());
        assert!(worker.current_signal().is_err());
        // Keep the raw offer alive through stop. The worker must not wait
        // for its five-second acknowledgment deadline or for offer Drop.
        tokio::time::timeout(Duration::from_secs(2), worker.stop())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            offer.accept(&worker.client).err().unwrap(),
            "Workspace activation unavailable"
        );
    }

    #[tokio::test]
    async fn abandoned_activation_offer_is_invisible_and_retired_before_next_activation() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();

        let (tx, rx) = oneshot::channel();
        worker.submit(Command::Activate(a, tx)).unwrap();
        let offer = tokio::time::timeout(Duration::from_secs(2), receive(rx))
            .await
            .unwrap()
            .unwrap();
        let abandoned = offer.signal.clone();
        assert!(worker.current_signal().unwrap().is_none());
        drop(offer);
        assert!(abandoned.gate().ensure_running().is_err());
        let fresh = worker.activate(b).await.unwrap();
        assert!(worker.current_signal().unwrap().unwrap().session() == fresh.session());
        assert!(worker.confirm_activation(abandoned).is_err());
        worker.retire(&fresh).await.unwrap();

        let (tx, rx) = oneshot::channel();
        worker.submit(Command::Activate(a, tx)).unwrap();
        let offer = tokio::time::timeout(Duration::from_secs(2), receive(rx))
            .await
            .unwrap()
            .unwrap();
        let rejected = offer.signal.clone();
        let other_dir = tempfile::tempdir().unwrap();
        let mut other = WorkspaceWorker::start(other_dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        assert_eq!(
            offer.accept(&other.client).err().unwrap(),
            "Workspace activation authority changed"
        );
        assert!(rejected.gate().ensure_running().is_err());
        assert!(other.current_signal().unwrap().is_none());
        let next = worker.activate(a).await.unwrap();
        let replaced = worker.replace(&next, b).await.unwrap();
        assert!(next.gate().ensure_running().is_err());
        assert!(replaced.gate().ensure_running().is_ok());
        worker.stop().await.unwrap();
        other.stop().await.unwrap();
    }

    #[tokio::test]
    async fn replacement_queue_pressure_closes_exact_old_gate_before_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        let first = worker.activate(a).await.unwrap();
        // Keep the receiver alive without consuming commands to make
        // saturation deterministic rather than racing the owner thread.
        let (tx, _rx) = mpsc::channel(CAPACITY);
        let saturated = WorkspaceClient {
            tx: tx.downgrade(),
            selection: Arc::new(tokio::sync::Mutex::new(())),
            signal: Arc::new(Mutex::new(Control {
                active: Some(first.clone()),
                ..Control::default()
            })),
        };
        for _ in 0..CAPACITY {
            let (tx, rx) = oneshot::channel();
            saturated.submit(Command::Enroll(tx)).unwrap();
            drop(rx);
        }
        assert!(saturated.replace(&first, b).await.is_err());
        assert!(first.gate().ensure_running().is_err());
        // The actual owner can still explicitly retry the transition.
        let second = worker.replace(&first, b).await.unwrap();
        assert!(second.gate().ensure_running().is_ok());
        worker.stop().await.unwrap();
    }

    #[tokio::test]
    async fn replacement_is_exact_session_and_failure_never_restores_old_authority() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        let first = worker.activate(a).await.unwrap();
        let second = worker.replace(&first, b).await.unwrap();
        assert!(first.gate().ensure_running().is_err());
        assert!(second.gate().ensure_running().is_ok());
        assert!(worker.replace(&first, a).await.is_err());
        assert!(second.gate().ensure_running().is_ok());
        assert!(worker.replace(&second, AccountId::issue()).await.is_err());
        assert!(second.gate().ensure_running().is_err());
        assert!(worker.current_signal().unwrap().is_none());

        let third = worker.activate(a).await.unwrap();
        // Model a dropped caller after admission but before the queued
        // command starts. Its target must not become active.
        third.request_retirement().unwrap();
        let (tx, rx) = oneshot::channel();
        drop(rx);
        worker
            .submit(Command::Replace(third.session(), b, tx))
            .unwrap();
        // Serialized activation is a barrier after canceled replacement.
        let fresh = worker.activate(a).await.unwrap();
        assert!(third.gate().ensure_running().is_err());
        assert!(fresh.gate().ensure_running().is_ok());
        assert!(worker.confirm_activation(third).is_err());
        worker.stop().await.unwrap();
        assert!(worker.replace(&fresh, b).await.is_err());
    }

    #[tokio::test]
    async fn trusted_readback_is_policy_filtered_and_exact_session_scoped() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        assert!(worker.accounts().await.unwrap().is_empty());
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        assert!(worker.accounts().await.unwrap() == vec![a, b]);
        let first = worker.activate(a).await.unwrap();
        let session = first.session();
        worker
            .add_stdio(
                session,
                "local".into(),
                "/bin/sh".into(),
                vec!["-c".into(), CHILD.into()],
                "/".into(),
            )
            .await
            .unwrap();
        assert!(worker.planning_catalog(session).await.unwrap().is_empty());
        worker
            .set_policy(session, "local__read".into(), McpPolicy::Ask)
            .await
            .unwrap();
        let functions = worker.planning_catalog(session).await.unwrap();
        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0]["function"]["name"], "local__read");
        first.request_retirement().unwrap();
        assert!(worker.planning_catalog(session).await.is_err());
        worker.retire(&first).await.unwrap();
        let second = worker.activate(b).await.unwrap();
        assert!(worker.planning_catalog(session).await.is_err());
        assert!(worker
            .planning_catalog(second.session())
            .await
            .unwrap()
            .is_empty());
        worker.retire(&second).await.unwrap();
        worker.stop().await.unwrap();
        assert!(worker.accounts().await.is_err());
    }

    #[tokio::test]
    async fn catalog_receipt_rejects_policy_epoch_replacement_and_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        let first = worker.activate(a).await.unwrap();
        let session = first.session();
        worker
            .add_stdio(
                session,
                "local".into(),
                "/bin/sh".into(),
                vec!["-c".into(), CHILD.into()],
                "/".into(),
            )
            .await
            .unwrap();
        assert!(worker
            .catalog_receipt(session)
            .await
            .unwrap()
            .into_functions()
            .unwrap()
            .is_empty());
        worker
            .set_policy(session, "local__read".into(), McpPolicy::Ask)
            .await
            .unwrap();
        let old = worker.catalog_receipt(session).await.unwrap();
        let fresh = worker
            .catalog_receipt(session)
            .await
            .unwrap()
            .into_functions()
            .unwrap();
        assert_eq!(fresh[0]["function"]["name"], "local__read");
        worker
            .set_policy(session, "local__read".into(), McpPolicy::Disable)
            .await
            .unwrap();
        assert!(old.into_functions().is_err());
        let failed_change = worker.catalog_receipt(session).await.unwrap();
        assert!(worker
            .set_policy(session, "missing__read".into(), McpPolicy::Ask)
            .await
            .is_err());
        assert!(failed_change.into_functions().is_err());
        let old = worker.catalog_receipt(session).await.unwrap();
        let second = worker.replace(&first, b).await.unwrap();
        assert!(old.into_functions().is_err());
        assert!(worker.catalog_receipt(session).await.is_err());
        let epoch = worker.catalog_receipt(second.session()).await.unwrap();
        second.gate().rotate_after_dispatch().await.unwrap();
        assert!(epoch.into_functions().is_err());
        // The transport registry is itself bound to its initial epoch.
        assert!(worker.catalog_receipt(second.session()).await.is_err());
        let third = worker.replace(&second, a).await.unwrap();
        let last = worker.catalog_receipt(third.session()).await.unwrap();
        worker.stop().await.unwrap();
        assert!(last.into_functions().is_err());
    }

    #[tokio::test]
    async fn catalog_publication_holds_control_and_denies_stale_receipts() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        let first = worker.activate(a).await.unwrap();
        let session = first.session();
        worker
            .add_stdio(
                session,
                "local".into(),
                "/bin/sh".into(),
                vec!["-c".into(), CHILD.into()],
                "/".into(),
            )
            .await
            .unwrap();
        worker
            .set_policy(session, "local__read".into(), McpPolicy::Ask)
            .await
            .unwrap();
        let live = worker.catalog_receipt(session).await.unwrap();
        let client = live.client.clone();
        live.publish(|functions| {
            assert!(client.signal.try_lock().is_err());
            assert_eq!(functions.len(), 1);
            assert_eq!(functions[0]["function"]["name"], "local__read");
        })
        .unwrap();
        let stale = worker.catalog_receipt(session).await.unwrap();
        worker
            .set_policy(session, "local__read".into(), McpPolicy::Disable)
            .await
            .unwrap();
        assert!(stale.publish(|_| panic!("stale revision")).is_err());
        let stale = worker.catalog_receipt(session).await.unwrap();
        let second = worker.replace(&first, b).await.unwrap();
        assert!(stale.publish(|_| panic!("stale session")).is_err());
        let stale = worker.catalog_receipt(second.session()).await.unwrap();
        second.gate().rotate_after_dispatch().await.unwrap();
        assert!(stale.publish(|_| panic!("stale epoch")).is_err());
        let third = worker.replace(&second, a).await.unwrap();
        let last = worker.catalog_receipt(third.session()).await.unwrap();
        worker.stop().await.unwrap();
        assert!(last.publish(|_| panic!("terminal session")).is_err());
    }

    #[tokio::test]
    async fn native_catalog_ticket_binds_document_revision_epoch_and_session() {
        use crate::{settings::AgentSettings, tools::native_catalog::CatalogTickets};
        use tauri::{webview::PageLoadEvent, Url};

        let dir = tempfile::tempdir().unwrap();
        let state = AgentState::new(
            "catalog-ticket-fixture".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        let document = Arc::new(NativeFileHost::new(Arc::clone(&state.registry)));
        let other = Arc::new(NativeFileHost::new(Arc::clone(&state.registry)));
        let url = Url::parse("tauri://localhost/index.html").unwrap();
        let tickets = CatalogTickets::new(&document);
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        assert!(tickets.prepare(&document, &worker).await.is_err());
        for host in [&document, &other] {
            assert!(host.on_navigation(&url));
            host.on_page_load("main", &url, PageLoadEvent::Started);
            host.on_page_load("main", &url, PageLoadEvent::Finished);
        }
        assert!(tickets.prepare(&document, &worker).await.is_err());
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        let first = worker.activate(a).await.unwrap();
        let session = first.session();
        worker
            .add_stdio(
                session,
                "local".into(),
                "/bin/sh".into(),
                vec!["-c".into(), CHILD.into()],
                "/".into(),
            )
            .await
            .unwrap();
        let empty = tickets.prepare(&document, &worker).await.unwrap();
        assert_eq!(
            tickets.redeem(&document, empty, |bytes| bytes).unwrap(),
            b"[]"
        );
        worker
            .set_policy(session, "local__read".into(), McpPolicy::Ask)
            .await
            .unwrap();
        let old = tickets.prepare(&document, &worker).await.unwrap();
        let live = tickets.prepare(&document, &worker).await.unwrap();
        for id in [old, Uuid::new_v4()] {
            assert!(tickets
                .redeem(&document, id, |_| panic!("wrong ticket"))
                .is_err());
        }
        assert!(tickets
            .redeem(&other, live, |_| panic!("wrong document"))
            .is_err());
        assert!(tickets.prepare(&other, &worker).await.is_err());
        let request = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("security-agent-file://localhost/catalog")
            .header(axum::http::header::ORIGIN, "tauri://localhost")
            .header(axum::http::header::CONTENT_TYPE, "text/plain")
            .body(live.to_string().into_bytes())
            .unwrap();
        tickets.dispatch(&document, "main", true, &request, |reply| {
            assert!(document.fixture_document_locked());
            assert!(tickets.fixture_slot_locked());
            assert!(worker.signal.try_lock().is_err());
            assert_eq!(reply.status(), axum::http::StatusCode::OK);
            assert_eq!(
                reply.headers()[axum::http::header::CACHE_CONTROL],
                "no-store"
            );
            let value: Value = serde_json::from_slice(reply.body()).unwrap();
            assert_eq!(value.as_array().unwrap().len(), 1);
            assert_eq!(value[0]["function"]["name"], "local__read");
        });
        assert!(tickets
            .redeem(&document, live, |_| panic!("replay"))
            .is_err());

        let expired = tickets.prepare(&document, &worker).await.unwrap();
        tickets.fixture_expire();
        assert!(tickets
            .redeem(&document, expired, |_| panic!("expired"))
            .is_err());

        let stale = tickets.prepare(&document, &worker).await.unwrap();
        worker
            .set_policy(session, "local__read".into(), McpPolicy::Disable)
            .await
            .unwrap();
        assert!(tickets
            .redeem(&document, stale, |_| panic!("stale revision"))
            .is_err());
        let stale = tickets.prepare(&document, &worker).await.unwrap();
        let second = worker.replace(&first, b).await.unwrap();
        assert!(tickets
            .redeem(&document, stale, |_| panic!("stale session"))
            .is_err());
        let stale = tickets.prepare(&document, &worker).await.unwrap();
        second.gate().rotate_after_dispatch().await.unwrap();
        assert!(tickets
            .redeem(&document, stale, |_| panic!("stale epoch"))
            .is_err());
        let _third = worker.replace(&second, a).await.unwrap();
        let stale = tickets.prepare(&document, &worker).await.unwrap();
        assert!(document.on_navigation(&url));
        assert!(tickets
            .redeem(&document, stale, |_| panic!("reloaded"))
            .is_err());
        assert!(tickets.prepare(&document, &worker).await.is_err());

        let terminal = CatalogTickets::new(&other);
        let stale = terminal.prepare(&other, &worker).await.unwrap();
        worker.stop().await.unwrap();
        assert!(terminal
            .redeem(&other, stale, |_| panic!("shutdown"))
            .is_err());
        assert!(terminal.prepare(&other, &worker).await.is_err());
    }

    #[tokio::test]
    async fn connector_refresh_and_remove_are_exact_session_operations() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        let first = worker.activate(a).await.unwrap();
        let session = first.session();
        let script = CHILD.replace(
            r#"{"content":[{"type":"text","text":"fixture"}]}"#,
            r#"{"tools":[{"name":"new","inputSchema":{"type":"object","additionalProperties":false}}]}"#,
        );
        let args = vec!["-c".into(), script];
        worker
            .add_stdio(
                session,
                "local".into(),
                "/bin/sh".into(),
                args.clone(),
                "/".into(),
            )
            .await
            .unwrap();
        worker
            .set_policy(session, "local__read".into(), McpPolicy::Ask)
            .await
            .unwrap();
        // A canceled queued removal must not mutate the owner.
        let (tx, rx) = oneshot::channel();
        drop(rx);
        worker
            .submit(Command::Remove(session, "local".into(), tx))
            .unwrap();
        worker
            .refresh_connector(session, "local".into())
            .await
            .unwrap();
        assert!(worker
            .set_policy(session, "local__read".into(), McpPolicy::Ask)
            .await
            .is_err());
        worker
            .set_policy(session, "local__new".into(), McpPolicy::Ask)
            .await
            .unwrap();
        assert!(worker
            .remove_connector(session, "bad__id".into())
            .await
            .is_err());
        worker
            .remove_connector(session, "local".into())
            .await
            .unwrap();
        assert!(worker
            .refresh_connector(session, "local".into())
            .await
            .is_err());
        worker
            .add_stdio(
                session,
                "local".into(),
                "/bin/sh".into(),
                args.clone(),
                "/".into(),
            )
            .await
            .unwrap();
        worker.retire(&first).await.unwrap();
        let second = worker.activate(b).await.unwrap();
        let fresh = second.session();
        worker
            .add_stdio(fresh, "local".into(), "/bin/sh".into(), args, "/".into())
            .await
            .unwrap();
        assert!(worker
            .refresh_connector(session, "local".into())
            .await
            .is_err());
        assert!(worker
            .remove_connector(session, "local".into())
            .await
            .is_err());
        worker
            .refresh_connector(fresh, "local".into())
            .await
            .unwrap();
        worker
            .remove_connector(fresh, "local".into())
            .await
            .unwrap();
        worker.retire(&second).await.unwrap();
        worker.stop().await.unwrap();
    }

    #[tokio::test]
    async fn trusted_clients_do_not_own_shutdown_or_keep_abandoned_worker_alive() {
        let dir = tempfile::tempdir().unwrap();
        let worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let host = WorkspaceHost::new(worker);
        let left = host.client().unwrap();
        let right = host.client().unwrap();
        let (a, b) = tokio::join!(left.enroll(), right.enroll());
        let (a, b) = (a.unwrap(), b.unwrap());
        assert!(a != b);
        drop(left);
        let first = right.activate(a).await.unwrap();
        let gate = first.gate();
        gate.set_policy("local__read", crate::tools::approvals::Policy::Ask);
        let mut events = gate.subscribe();
        let ask_gate = gate.clone();
        let ask = tokio::spawn(async move { ask_gate.require("local__read", "preview").await });
        let request = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        let mut worker = host.take_for_shutdown().unwrap();
        assert!(host.client().is_err());
        assert!(host.take_for_shutdown().is_none());
        assert!(right.enroll().await.is_err());
        assert!(right.activate(b).await.is_err());
        assert!(right.retire(&first).await.is_err());
        assert!(right.replace(&first, b).await.is_err());
        assert!(right.current_signal().is_err());
        assert!(right.accounts().await.is_err());
        assert!(right.planning_catalog(first.session()).await.is_err());
        assert!(
            !gate
                .resolve(uuid::Uuid::parse_str(&request.id).unwrap(), true)
                .await
        );
        assert!(tokio::time::timeout(Duration::from_secs(5), ask)
            .await
            .unwrap()
            .unwrap()
            .is_err());
        // Dropping the owner must close the channel despite retained clients.
        let exit = worker.exited.take().unwrap();
        drop(worker);
        tokio::time::timeout(Duration::from_secs(5), exit)
            .await
            .unwrap()
            .unwrap();
        let mut fresh = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        assert!(fresh.current_signal().unwrap().is_none());
        assert!(right.activate(b).await.is_err());
        fresh.stop().await.unwrap();
    }

    #[tokio::test]
    async fn process_owner_is_dormant_and_terminal_take_releases_enrollment_lock() {
        let dir = tempfile::tempdir().unwrap();
        let worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        assert!(worker.current_signal().unwrap().is_none());
        let host = WorkspaceHost::new(worker);
        assert!(
            WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
                .await
                .is_err()
        );
        let mut worker = host.take_for_shutdown().unwrap();
        assert!(host.take_for_shutdown().is_none());
        assert!(worker.enroll().await.is_err());
        assert!(worker.activate(AccountId::issue()).await.is_err());
        worker.stop().await.unwrap();
        let mut restarted = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        assert!(restarted.current_signal().unwrap().is_none());
        restarted.stop().await.unwrap();
    }

    #[tokio::test]
    async fn trusted_approval_lease_resolves_while_worker_is_busy() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        let first = worker.activate(a).await.unwrap();
        let session = first.session();
        worker
            .add_stdio(
                session,
                "local".into(),
                "/bin/sh".into(),
                vec!["-c".into(), CHILD.into()],
                "/".into(),
            )
            .await
            .unwrap();
        worker
            .set_policy(session, "local__read".into(), McpPolicy::Ask)
            .await
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            panic!("IPv4")
        };
        let server = tokio::spawn(async move {
            axum::serve(listener,Router::new().route("/v1/chat/completions",post(|Json(_):Json<Value>|async {
                Json(json!({"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"one","type":"function","function":{"name":"local__read","arguments":"{}"}}]}}]}))
            }))).await.unwrap();
        });
        let provider = Arc::new(LocalModelProvider::for_test(address));
        let gate = first.gate();
        let lease = worker.approval_lease(&first).unwrap();
        let mut events = lease.subscribe().unwrap();
        let legacy = ApprovalGate::new(HashMap::new());
        let mut legacy_events = legacy.subscribe();
        let legacy_gate = legacy.clone();
        let legacy_ask = tokio::spawn(async move {
            legacy_gate
                .require_explicit_ask("other__read", "legacy")
                .await
        });
        let unrelated = tokio::time::timeout(Duration::from_secs(5), legacy_events.recv())
            .await
            .unwrap()
            .unwrap();
        let (tx, run) = oneshot::channel();
        worker
            .submit(Command::Run(
                session,
                provider,
                "question".into(),
                BTreeSet::from(["local__read".into()]),
                tx,
            ))
            .unwrap();
        let snapshot = events.next_snapshot().await.unwrap();
        assert!(snapshot.session == session);
        assert!(snapshot.epoch == gate.current_epoch().unwrap());
        assert_eq!(snapshot.requests.len(), 1);
        let request = &snapshot.requests[0];
        assert_eq!(request.tool, "local__read");
        let id = Uuid::parse_str(&request.id).unwrap();
        // The worker is blocked on Ask. The resolver must not enqueue.
        for _ in 0..CAPACITY {
            let (tx, rx) = oneshot::channel();
            worker.submit(Command::Enroll(tx)).unwrap();
            drop(rx);
        }
        assert!(!lease
            .resolve(Uuid::parse_str(&unrelated.id).unwrap(), true)
            .unwrap());
        assert!(lease.resolve(id, false).unwrap());
        assert!(!lease.resolve(id, true).unwrap());
        let result = tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err());
        assert_eq!(legacy.pending_snapshot().unwrap().len(), 1);
        assert!(
            legacy
                .resolve(Uuid::parse_str(&unrelated.id).unwrap(), false)
                .await
        );
        assert!(legacy_ask.await.unwrap().is_err());
        // Drain the bounded queue before requesting replacement.
        let (tx, rx) = oneshot::channel();
        worker.tx.send(Command::Accounts(tx)).await.unwrap();
        receive(rx).await.unwrap();
        let second = worker.replace(&first, b).await.unwrap();
        assert!(lease.snapshot().is_err());
        assert!(lease.resolve(id, true).is_err());
        assert!(worker.approval_lease(&first).is_err());
        let fresh = worker.approval_lease(&second).unwrap();
        assert!(fresh.snapshot().unwrap().requests.is_empty());
        worker.stop().await.unwrap();
        assert!(fresh.snapshot().is_err());
        server.abort();
    }

    #[tokio::test]
    async fn approval_publication_rejects_stale_and_retired_leases() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        let first = worker.activate(a).await.unwrap();
        let lease = worker.approval_lease(&first).unwrap();
        let gate = first.gate();
        let mut events = gate.subscribe();
        let ask_gate = gate.clone();
        let ask = tokio::spawn(async move {
            ask_gate
                .require_explicit_ask("local__read", "preview")
                .await
        });
        let request = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        lease
            .publish(|snapshot| {
                assert!(lease.client.signal.try_lock().is_err());
                assert!(snapshot.session == first.session());
                assert_eq!(snapshot.requests.len(), 1);
                assert_eq!(snapshot.requests[0].id, request.id);
            })
            .unwrap();
        gate.rotate_after_dispatch().await.unwrap();
        assert!(lease
            .publish(|_| panic!("rotated preview published"))
            .is_err());
        assert!(ask.await.unwrap().is_err());
        let rotated = worker.approval_lease(&first).unwrap();
        let second = worker.replace(&first, b).await.unwrap();
        assert!(rotated
            .publish(|_| panic!("retired preview published"))
            .is_err());
        let fresh = worker.approval_lease(&second).unwrap();
        fresh
            .publish(|snapshot| assert!(snapshot.requests.is_empty()))
            .unwrap();
        worker.stop().await.unwrap();
        assert!(fresh
            .publish(|_| panic!("stopped preview published"))
            .is_err());
    }

    #[tokio::test]
    async fn trusted_approval_subscription_recovers_lag_and_rejects_rotated_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let account = worker.enroll().await.unwrap();
        let first = worker.activate(account).await.unwrap();
        let gate = first.gate();
        let lease = worker.approval_lease(&first).unwrap();
        let mut sub = lease.subscribe().unwrap();
        let mut observer = gate.subscribe();
        for _ in 0..65 {
            let ask_gate = gate.clone();
            let task = tokio::spawn(async move {
                ask_gate
                    .require_explicit_ask("local__read", "preview")
                    .await
            });
            let req = tokio::time::timeout(Duration::from_secs(5), observer.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(lease
                .resolve(Uuid::parse_str(&req.id).unwrap(), false)
                .unwrap());
            assert!(task.await.unwrap().is_err());
        }
        let ask_gate = gate.clone();
        let task =
            tokio::spawn(async move { ask_gate.require_explicit_ask("local__read", "live").await });
        let req = tokio::time::timeout(Duration::from_secs(5), observer.recv())
            .await
            .unwrap()
            .unwrap();
        sub.next_wakeup(|| ()).await.unwrap();
        let snapshot = sub.next_snapshot().await.unwrap();
        assert_eq!(snapshot.requests.len(), 1);
        assert_eq!(snapshot.requests[0].id, req.id);
        gate.rotate_after_dispatch().await.unwrap();
        assert!(task.await.unwrap().is_err());
        assert!(lease.snapshot().is_err());
        assert!(sub.next_snapshot().await.is_err());
        worker.stop().await.unwrap();
    }

    #[tokio::test]
    async fn metadata_free_workspace_wakeup_rejects_rotated_replaced_and_stopped_authority() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        let first = worker.activate(a).await.unwrap();
        let gate = first.gate();
        let lease = worker.approval_lease(&first).unwrap();
        let mut sub = lease.subscribe().unwrap();
        let ask_gate = gate.clone();
        let ask = tokio::spawn(async move {
            ask_gate
                .require_explicit_ask("local__read", "private preview")
                .await
        });
        let hint = tokio::time::timeout(
            Duration::from_secs(5),
            sub.next_wakeup(|| {
                assert!(lease.client.signal.try_lock().is_err());
                "refresh"
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(hint, "refresh");
        assert_eq!(lease.snapshot().unwrap().requests.len(), 1);
        gate.rotate_after_dispatch().await.unwrap();
        assert!(ask.await.unwrap().is_err());
        assert!(sub
            .next_wakeup(|| panic!("rotated hint published"))
            .await
            .is_err());
        let rotated = worker.approval_lease(&first).unwrap();
        let second = worker.replace(&first, b).await.unwrap();
        assert!(rotated
            .publish_wakeup(|| panic!("replaced hint published"))
            .is_err());
        let fresh = worker.approval_lease(&second).unwrap();
        fresh.publish_wakeup(|| ()).unwrap();
        // Isolate the poisoned control from the live worker so cleanup
        // still runs through its ordinary terminal lifecycle.
        let mut poisoned = fresh.clone();
        poisoned.client.signal = Arc::new(Mutex::new(Control {
            active: Some(second.clone()),
            ..Control::default()
        }));
        let control = Arc::clone(&poisoned.client.signal);
        assert!(std::thread::spawn(move || {
            let _guard = control.lock().unwrap();
            panic!("poison fixture");
        })
        .join()
        .is_err());
        assert!(poisoned
            .publish_wakeup(|| panic!("poisoned hint published"))
            .is_err());
        worker.stop().await.unwrap();
        assert!(fresh
            .publish_wakeup(|| panic!("stopped hint published"))
            .is_err());
    }

    async fn cancellation_provider(
        calls: Arc<std::sync::atomic::AtomicUsize>,
    ) -> (Arc<LocalModelProvider>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            panic!("IPv4")
        };
        let server = tokio::spawn(async move {
            axum::serve(listener, Router::new().route("/v1/chat/completions", post(move |Json(_): Json<Value>| {
                let calls = calls.clone();
                async move {
                    calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Json(json!({"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"one","type":"function","function":{"name":"local__read","arguments":"{}"}}]}}]}))
                }
            }))).await.unwrap();
        });
        (Arc::new(LocalModelProvider::for_test(address)), server)
    }

    #[tokio::test]
    async fn native_catalog_preparation_is_exclusive_and_cancellation_safe() {
        use crate::{settings::AgentSettings, tools::native_catalog::CatalogTickets};
        use std::{
            future::Future,
            task::{Context, Poll, Waker},
        };
        use tauri::{webview::PageLoadEvent, Url};

        let dir = tempfile::tempdir().unwrap();
        let state = AgentState::new(
            "catalog-cancellation-fixture".into(),
            "127.0.0.1:8080".parse().unwrap(),
            AgentSettings::default(),
        )
        .unwrap();
        let document = Arc::new(NativeFileHost::new(Arc::clone(&state.registry)));
        let url = Url::parse("tauri://localhost/index.html").unwrap();
        assert!(document.on_navigation(&url));
        document.on_page_load("main", &url, PageLoadEvent::Started);
        document.on_page_load("main", &url, PageLoadEvent::Finished);
        let tickets = CatalogTickets::new(&document);
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let account = worker.enroll().await.unwrap();
        let first = worker.activate(account).await.unwrap();
        let session = first.session();
        worker
            .add_stdio(
                session,
                "local".into(),
                "/bin/sh".into(),
                vec!["-c".into(), CHILD.into()],
                "/".into(),
            )
            .await
            .unwrap();
        worker
            .set_policy(session, "local__read".into(), McpPolicy::Ask)
            .await
            .unwrap();
        let old = tickets.prepare(&document, &worker).await.unwrap();
        let (provider, server) =
            cancellation_provider(Arc::new(std::sync::atomic::AtomicUsize::new(0))).await;
        let gate = first.gate();
        let mut events = gate.subscribe();
        let (tx, run) = oneshot::channel();
        worker
            .submit(Command::Run(
                session,
                provider,
                "question".into(),
                BTreeSet::from(["local__read".into()]),
                tx,
            ))
            .unwrap();
        let request = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request.tool, "local__read");
        // The worker is awaiting Ask and cannot answer the catalog request.
        let mut preparing = Box::pin(tickets.prepare(&document, &worker));
        assert!(matches!(
            preparing
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Pending
        ));
        assert!(!document.fixture_document_locked());
        assert!(!tickets.fixture_slot_locked());
        assert!(worker.signal.try_lock().is_ok());
        assert!(tickets.prepare(&document, &worker).await.is_err());
        assert!(tickets
            .redeem(&document, old, |_| panic!("old ticket"))
            .is_err());
        drop(preparing);
        drop(run);
        // The canceled response receiver cannot install a ticket. A fresh
        // preparation can complete after the busy worker drains its queue.
        let live = tickets.prepare(&document, &worker).await.unwrap();
        tickets.redeem(&document, live, |_| ()).unwrap();
        let live = tickets.prepare(&document, &worker).await.unwrap();
        tickets.fixture_poison();
        assert!(tickets
            .redeem(&document, live, |_| panic!("poisoned slot"))
            .is_err());
        assert!(tickets.prepare(&document, &worker).await.is_err());
        worker.stop().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn abandoned_run_removes_only_its_pending_ask() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let account = worker.enroll().await.unwrap();
        let first = worker.activate(account).await.unwrap();
        let session = first.session();
        let marker = dir.path().join("called");
        let script = CHILD.replace(
            "IFS= read -r line || exit 4",
            "IFS= read -r line || exit 4\nprintf called > \"$1\"",
        );
        worker
            .add_stdio(
                session,
                "local".into(),
                "/bin/sh".into(),
                vec![
                    "-c".into(),
                    script,
                    "fixture".into(),
                    marker.to_str().unwrap().into(),
                ],
                "/".into(),
            )
            .await
            .unwrap();
        worker
            .set_policy(session, "local__read".into(), McpPolicy::Ask)
            .await
            .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let (provider, server) = cancellation_provider(calls.clone()).await;
        let gate = first.gate();
        let mut events = gate.subscribe();
        let independent_gate = gate.clone();
        let independent = tokio::spawn(async move {
            independent_gate
                .require_explicit_ask("other__read", "independent")
                .await
        });
        let other = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(other.tool, "other__read");
        let (tx, discarded) = oneshot::channel();
        drop(discarded);
        worker
            .submit(Command::Run(
                session,
                provider.clone(),
                "discarded".into(),
                BTreeSet::from(["local__read".into()]),
                tx,
            ))
            .unwrap();
        let (tx, run) = oneshot::channel();
        worker
            .submit(Command::Run(
                session,
                provider,
                "question".into(),
                BTreeSet::from(["local__read".into()]),
                tx,
            ))
            .unwrap();
        let request = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request.tool, "local__read");
        drop(run);
        let catalog =
            tokio::time::timeout(Duration::from_secs(5), worker.planning_catalog(session))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(catalog[0]["function"]["name"], "local__read");
        let pending = gate.pending_snapshot().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, other.id);
        assert!(
            gate.resolve(uuid::Uuid::parse_str(&other.id).unwrap(), false)
                .await
        );
        assert!(independent.await.unwrap().is_err());
        assert!(gate.pending_snapshot().unwrap().is_empty());
        assert!(
            !gate
                .resolve(uuid::Uuid::parse_str(&request.id).unwrap(), true)
                .await
        );
        assert!(gate.ensure_running().is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(!marker.exists());
        worker.stop().await.unwrap();
        assert!(!marker.exists());
        server.abort();
    }

    #[tokio::test]
    async fn abandoned_admitted_http_call_leaves_owner_poisoned() {
        use axum::{http::StatusCode, response::IntoResponse};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let account = worker.enroll().await.unwrap();
        let first = worker.activate(account).await.unwrap();
        let session = first.session();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let tool_calls = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            panic!("IPv4")
        };
        let seen = tool_calls.clone();
        let signal = entered.clone();
        let finish = release.clone();
        let router = Router::new().route("/mcp", post(move |Json(body): Json<Value>| {
            let seen = seen.clone();
            let signal = signal.clone();
            let finish = finish.clone();
            async move {
                let id = body["id"].as_u64().unwrap_or_default();
                match body["method"].as_str().unwrap() {
                    "initialize" => Json(json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}})).into_response(),
                    "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
                    "tools/list" => Json(json!({"jsonrpc":"2.0","id":id,"result":{"tools":[{"name":"read","inputSchema":{"type":"object","additionalProperties":false}}]}})).into_response(),
                    "tools/call" => {
                        seen.fetch_add(1, Ordering::SeqCst);
                        signal.notify_one();
                        finish.notified().await;
                        Json(json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":"fixture"}]}})).into_response()
                    }
                    _ => panic!("unexpected method"),
                }
            }
        }));
        let mcp = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        worker
            .add_http(session, "local".into(), address)
            .await
            .unwrap();
        worker
            .set_policy(session, "local__read".into(), McpPolicy::Auto)
            .await
            .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let (provider, server) = cancellation_provider(calls.clone()).await;
        let (tx, run) = oneshot::channel();
        worker
            .submit(Command::Run(
                session,
                provider,
                "question".into(),
                BTreeSet::from(["local__read".into()]),
                tx,
            ))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        drop(run);
        tokio::time::timeout(Duration::from_secs(5), worker.accounts())
            .await
            .unwrap()
            .unwrap();
        assert!(first.gate().ensure_running().is_ok());
        assert!(worker.planning_catalog(session).await.is_err());
        assert!(worker
            .refresh_connector(session, "local".into())
            .await
            .is_err());
        release.notify_one();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(tool_calls.load(Ordering::SeqCst), 1);
        assert!(first.gate().pending_snapshot().unwrap().is_empty());
        worker
            .remove_connector(session, "local".into())
            .await
            .unwrap();
        worker
            .add_http(session, "local".into(), address)
            .await
            .unwrap();
        assert!(worker.planning_catalog(session).await.unwrap().is_empty());
        worker.stop().await.unwrap();
        server.abort();
        mcp.abort();
    }

    #[tokio::test]
    async fn workspace_run_receipt_fences_replacement_rotation_and_shutdown() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        let first = worker.activate(a).await.unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            panic!("IPv4");
        };
        let server = tokio::spawn(async move {
            axum::serve(listener, Router::new().route("/v1/chat/completions", post(move |Json(_): Json<Value>| {
                let seen = seen.clone();
                async move {
                    seen.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"fixture answer"}}]}))
                }
            }))).await.unwrap();
        });
        let provider = Arc::new(LocalModelProvider::for_test(address));
        let request = |session| {
            worker.run(
                session,
                provider.clone(),
                "question".into(),
                BTreeSet::new(),
            )
        };
        let live = request(first.session())
            .await
            .unwrap()
            .into_answer()
            .unwrap();
        assert_eq!(live.text, "fixture answer");
        assert_eq!(live.confirmed_executions, 0);
        let live = request(first.session()).await.unwrap();
        let client = live.client.clone();
        live.publish(|answer| {
            assert!(client.signal.try_lock().is_err());
            assert_eq!(answer.text, "fixture answer");
            assert_eq!(answer.confirmed_executions, 0);
        })
        .unwrap();
        let held = request(first.session()).await.unwrap();
        let held_publish = request(first.session()).await.unwrap();
        // Exercise accounting independently of the zero-tool HTTP fixture.
        let synthetic = WorkspaceRunReceipt {
            client: worker.client.clone(),
            signal: first.clone(),
            epoch: first.gate().current_epoch().unwrap(),
            answer: LoopAnswer {
                text: "must not be released".into(),
                confirmed_executions: 2,
            },
        };
        let second = worker.replace(&first, b).await.unwrap();
        assert_eq!(
            held.into_answer().unwrap_err().reason,
            LoopError::InvalidAuthority
        );
        let denied = synthetic
            .publish(|_| panic!("stale answer disclosure"))
            .unwrap_err();
        assert_eq!(denied.reason, LoopError::InvalidAuthority);
        assert_eq!(denied.confirmed_executions, 2);
        assert_eq!(
            held_publish
                .publish(|_| panic!("replaced answer disclosure"))
                .unwrap_err()
                .reason,
            LoopError::InvalidAuthority
        );
        assert!(request(first.session()).await.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        let held = request(second.session()).await.unwrap();
        let held_publish = request(second.session()).await.unwrap();
        second.gate().rotate_after_dispatch().await.unwrap();
        assert_eq!(
            held.into_answer().unwrap_err().reason,
            LoopError::InvalidAuthority
        );
        assert_eq!(
            held_publish
                .publish(|_| panic!("rotated answer disclosure"))
                .unwrap_err()
                .reason,
            LoopError::InvalidAuthority
        );
        let third = worker.replace(&second, a).await.unwrap();
        let held = request(third.session()).await.unwrap();
        let held_publish = request(third.session()).await.unwrap();
        // Isolate a poisoned control from the actual worker's lifecycle.
        let mut poisoned = request(third.session()).await.unwrap();
        poisoned.client.signal = Arc::new(Mutex::new(Control {
            active: Some(third.clone()),
            ..Control::default()
        }));
        let control = poisoned.client.signal.clone();
        assert!(std::thread::spawn(move || {
            let _guard = control.lock().unwrap();
            panic!("fixture poison");
        })
        .join()
        .is_err());
        assert_eq!(
            poisoned
                .publish(|_| panic!("poisoned answer disclosure"))
                .unwrap_err()
                .reason,
            LoopError::InvalidAuthority
        );
        worker.stop().await.unwrap();
        assert_eq!(
            held.into_answer().unwrap_err().reason,
            LoopError::InvalidAuthority
        );
        assert_eq!(
            held_publish
                .publish(|_| panic!("terminal answer disclosure"))
                .unwrap_err()
                .reason,
            LoopError::InvalidAuthority
        );
        assert_eq!(calls.load(Ordering::SeqCst), 9);
        server.abort();
    }

    #[tokio::test]
    async fn retirement_signal_interrupts_busy_agent_and_queue_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = WorkspaceWorker::start(dir.path().to_owned(), Fixture::default())
            .await
            .unwrap();
        let a = worker.enroll().await.unwrap();
        let b = worker.enroll().await.unwrap();
        let first = worker.activate(a).await.unwrap();
        let session = first.session();
        worker
            .add_stdio(
                session,
                "local".into(),
                "/bin/sh".into(),
                vec!["-c".into(), CHILD.into()],
                "/".into(),
            )
            .await
            .unwrap();
        worker
            .set_policy(session, "local__read".into(), McpPolicy::Ask)
            .await
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            panic!("IPv4")
        };
        let server = tokio::spawn(async move {
            axum::serve(listener,Router::new().route("/v1/chat/completions",post(|Json(_):Json<Value>|async {
                Json(json!({"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"one","type":"function","function":{"name":"local__read","arguments":"{}"}}]}}]}))
            }))).await.unwrap();
        });
        let provider = Arc::new(LocalModelProvider::for_test(address));
        let gate = first.gate();
        let mut events = gate.subscribe();
        let (tx, run) = oneshot::channel();
        worker
            .submit(Command::Run(
                session,
                provider,
                "question".into(),
                BTreeSet::from(["local__read".into()]),
                tx,
            ))
            .unwrap();
        let request = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request.tool, "local__read");
        for _ in 0..CAPACITY {
            let (tx, rx) = oneshot::channel::<Result<AccountId, String>>();
            worker.submit(Command::Enroll(tx)).unwrap();
            drop(rx);
        }
        // Queue full, but retirement must close the gate independently.
        let (tx, rx) = oneshot::channel();
        assert!(worker.submit(Command::Enroll(tx)).is_err());
        drop(rx);
        let _ = worker.retire(&first).await;
        assert!(gate.current_epoch().is_err());
        assert!(
            !gate
                .resolve(uuid::Uuid::parse_str(&request.id).unwrap(), true)
                .await
        );
        assert!(tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .unwrap()
            .unwrap()
            .is_err());
        // Barrier queued after all canceled enrollment work.
        let (tx, rx) = oneshot::channel();
        worker.tx.send(Command::Retire(session, tx)).await.unwrap();
        // A first retirement may have raced the queue drain and succeeded.
        let _ = receive(rx).await;
        let second = worker.activate(b).await.unwrap();
        assert!(first.request_retirement().is_ok());
        assert!(second.gate().current_epoch().is_ok());
        worker.retire(&second).await.unwrap();
        worker.stop().await.unwrap();
        worker.stop().await.unwrap();
        assert!(worker.current_signal().is_err());
        assert!(worker.activate(a).await.is_err());
        server.abort();
    }
}

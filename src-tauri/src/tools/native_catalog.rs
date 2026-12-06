//! Trusted-only, document-scoped catalog delivery broker. No public route.
use super::native_host::NativeFileHost;
use crate::settings::workspace_worker::{WorkspaceCatalogReceipt, WorkspaceClient};
use std::{
    io::{self, Write},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use uuid::Uuid;

const DENIED: &str = "Workspace catalog unavailable";
const PREPARE_TIMEOUT: Duration = Duration::from_secs(3);
const TTL: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 512 * 1024;

struct Ticket {
    id: Uuid,
    expires: Instant,
    receipt: WorkspaceCatalogReceipt,
}

// Only one in-flight preparation and one retained receipt. The async guard
// is cancellation-safe and never acquired by a synchronous responder.
pub(crate) struct CatalogTickets {
    document: Weak<NativeFileHost>,
    preparing: tokio::sync::Mutex<()>,
    slot: Mutex<Option<Ticket>>,
}

impl CatalogTickets {
    pub(crate) fn new(document: &Arc<NativeFileHost>) -> Self {
        Self {
            document: Arc::downgrade(document),
            preparing: tokio::sync::Mutex::new(()),
            slot: Mutex::new(None),
        }
    }

    fn ensure_document(&self, document: &Arc<NativeFileHost>) -> Result<(), String> {
        if !self.document.ptr_eq(&Arc::downgrade(document)) {
            return Err(DENIED.into());
        }
        Ok(())
    }

    pub(crate) async fn prepare(
        &self,
        document: &Arc<NativeFileHost>,
        client: &WorkspaceClient,
    ) -> Result<Uuid, String> {
        self.ensure_document(document)?;
        let _preparing = self.preparing.try_lock().map_err(|_| DENIED)?;
        let session = document
            .with_workspace_document(|| {
                let mut slot = self.slot.lock().map_err(|_| DENIED)?;
                *slot = None;
                let signal = client.current_signal()?.ok_or(DENIED)?;
                Ok(signal.session())
            })
            .map_err(|_| DENIED)?;
        // No synchronous document, slot, control or gate lock across await.
        let receipt = tokio::time::timeout(PREPARE_TIMEOUT, client.catalog_receipt(session))
            .await
            .map_err(|_| DENIED)?
            .map_err(|_| DENIED)?;
        document
            .with_workspace_document(|| {
                let mut slot = self.slot.lock().map_err(|_| DENIED)?;
                receipt.ensure_current()?;
                let id = Uuid::new_v4();
                *slot = Some(Ticket {
                    id,
                    expires: Instant::now() + TTL,
                    receipt,
                });
                Ok(id)
            })
            .map_err(|_| DENIED.into())
    }

    /// Matching tickets are consumed even if stale, expired or too large.
    /// Unknown tickets do not consume the slot. The callback must perform a
    /// bounded synchronous handoff, never re-enter or defer it.
    pub(crate) fn redeem<T>(
        &self,
        document: &Arc<NativeFileHost>,
        id: Uuid,
        respond: impl FnOnce(Vec<u8>) -> T,
    ) -> Result<T, String> {
        self.ensure_document(document)?;
        document
            .with_workspace_document(|| {
                let mut slot = self.slot.lock().map_err(|_| DENIED)?;
                if !slot.as_ref().is_some_and(|ticket| ticket.id == id) {
                    return Err(DENIED.into());
                }
                let ticket = slot.take().ok_or(DENIED)?;
                if Instant::now() >= ticket.expires {
                    return Err(DENIED.into());
                }
                // Document -> slot -> workspace control -> gate. Serialize
                // only within the original receipt's publication fence.
                let result = ticket.receipt.publish(|functions| {
                    let bytes = encode(functions)?;
                    Ok(respond(bytes))
                })?;
                drop(slot);
                result
            })
            .map_err(|_| DENIED.into())
    }

    #[cfg(test)]
    pub(crate) fn fixture_slot_locked(&self) -> bool {
        self.slot.try_lock().is_err()
    }

    #[cfg(test)]
    pub(crate) fn fixture_poison(&self) {
        std::thread::scope(|scope| {
            assert!(scope
                .spawn(|| {
                    let _slot = self.slot.lock().unwrap();
                    panic!("poison fixture");
                })
                .join()
                .is_err());
        });
    }

    #[cfg(test)]
    pub(crate) fn fixture_expire(&self) {
        self.slot.lock().unwrap().as_mut().unwrap().expires = Instant::now();
    }
}

#[derive(Default)]
struct BoundedBytes(Vec<u8>);

impl Write for BoundedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_RESPONSE_BYTES - self.0.len() {
            return Err(io::Error::other(DENIED));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode(functions: &[serde_json::Value]) -> Result<Vec<u8>, String> {
    let mut bytes = BoundedBytes::default();
    serde_json::to_writer(&mut bytes, functions).map_err(|_| DENIED)?;
    Ok(bytes.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn aggregate_budget_counts_actual_json_bytes_including_escaping() {
        let exact = json!("a".repeat(MAX_RESPONSE_BYTES - 4));
        assert_eq!(encode(&[exact]).unwrap().len(), MAX_RESPONSE_BYTES);
        let too_large = json!("a".repeat(MAX_RESPONSE_BYTES - 3));
        assert_eq!(encode(&[too_large]).unwrap_err(), DENIED);
        let escaped = json!("\\n".repeat(MAX_RESPONSE_BYTES / 2));
        assert_eq!(encode(&[escaped]).unwrap_err(), DENIED);
        assert_eq!(encode(&[]).unwrap(), b"[]");
    }
}

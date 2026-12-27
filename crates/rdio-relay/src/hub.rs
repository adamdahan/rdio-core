use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use rdio_protocol::RelayEvent;
use tokio::sync::broadcast;

/// Per-workspace in-memory fanout hub for real-time SSE and WebSocket delivery of opaque ciphertext envelopes.
#[derive(Clone, Default)]
pub struct WorkspaceHub {
    channels: Arc<RwLock<HashMap<String, broadcast::Sender<RelayEvent>>>>,
}

impl std::fmt::Debug for WorkspaceHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkspaceHub(..)")
    }
}

impl WorkspaceHub {
    pub(crate) fn subscribe(&self, workspace_id: &str) -> broadcast::Receiver<RelayEvent> {
        if let Ok(read) = self.channels.read() {
            if let Some(tx) = read.get(workspace_id) {
                return tx.subscribe();
            }
        }
        if let Ok(mut write) = self.channels.write() {
            let tx = write
                .entry(workspace_id.to_owned())
                .or_insert_with(|| broadcast::channel(512).0);
            return tx.subscribe();
        }
        broadcast::channel(1).1
    }

    pub(crate) fn publish(&self, workspace_id: &str, event: RelayEvent) {
        if let Ok(read) = self.channels.read() {
            if let Some(tx) = read.get(workspace_id) {
                let _ = tx.send(event);
            }
        }
    }
}

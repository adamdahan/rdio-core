use std::{
    collections::HashMap,
    sync::{Arc, PoisonError, RwLock},
};

use rdio_protocol::RelayEvent;
use tokio::sync::broadcast;

use crate::push::PushNotifier;

/// Enough for bursts; a connection that falls behind checks its session instead.
const LOGOUT_BACKLOG: usize = 256;

/// In-memory fanout to open connections: opaque ciphertext envelopes per workspace, and logouts.
#[derive(Clone)]
pub struct WorkspaceHub {
    channels: Arc<RwLock<HashMap<String, broadcast::Sender<RelayEvent>>>>,
    /// Token hashes of sessions that have just ended.
    logouts: broadcast::Sender<String>,
    push: Option<PushNotifier>,
}

impl Default for WorkspaceHub {
    fn default() -> Self {
        Self {
            channels: Arc::default(),
            logouts: broadcast::channel(LOGOUT_BACKLOG).0,
            push: None,
        }
    }
}

impl std::fmt::Debug for WorkspaceHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkspaceHub(..)")
    }
}

impl WorkspaceHub {
    /// Also alerts phones that are not connected.
    #[must_use]
    pub fn with_push(mut self, push: PushNotifier) -> Self {
        self.push = Some(push);
        self
    }

    pub(crate) fn watch_logouts(&self) -> broadcast::Receiver<String> {
        self.logouts.subscribe()
    }

    /// Closes the session's open connections. Call after deleting the session.
    pub(crate) fn announce_logout(&self, token_hash: &str) {
        // An error only means that nothing is connected.
        let _ = self.logouts.send(token_hash.to_owned());
    }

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

    /// Closes every connection to a workspace that no longer exists.
    pub(crate) fn close_workspace(&self, workspace_id: &str) {
        self.channels
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(workspace_id);
    }

    pub(crate) fn publish(&self, workspace_id: &str, event: RelayEvent) {
        if let (Some(push), RelayEvent::Envelope(envelope)) = (&self.push, &event) {
            push.message_arrived(envelope);
        }
        if let Ok(read) = self.channels.read() {
            if let Some(tx) = read.get(workspace_id) {
                let _ = tx.send(event);
            }
        }
    }
}

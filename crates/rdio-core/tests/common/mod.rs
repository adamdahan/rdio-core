//! A Mac connected to a real relay in this process.

// Not every test file uses everything.
#![allow(dead_code)]

use std::path::PathBuf;

use axum::{extract::Request, http::Method, Router};
use rdio_core::{LocalStore, RdioEngine, RelayClient, SyncError};
use rdio_crypto::{DeviceIdentity, WorkspaceRootKey};
use rdio_protocol::DecryptedMessage;
use rdio_relay::{build_router, AppState, RelayDb, SocialSignIn, WorkspaceHub};
use tokio::net::TcpListener;
use uuid::Uuid;

pub(crate) async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{address}")
}

pub(crate) struct Mac {
    pub(crate) relay: RelayClient,
    pub(crate) engine: RdioEngine,
    relay_db: PathBuf,
}

impl Mac {
    pub(crate) async fn new() -> Self {
        Self::behind(|relay| relay).await
    }

    /// Reaches the relay through `proxy`.
    pub(crate) async fn behind(proxy: impl FnOnce(Router) -> Router) -> Self {
        let dir = std::env::temp_dir().join(format!("rdio-storage-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let relay_db = dir.join("relay.db");
        let url = serve(proxy(build_router(AppState {
            db: RelayDb::open(&relay_db).unwrap(),
            hub: WorkspaceHub::default(),
            social: SocialSignIn::default(),
        })))
        .await;
        let session = RelayClient::new(&url, None)
            .signup("owner@example.com", "correct-horse-battery")
            .await
            .unwrap();
        let relay = RelayClient::new(&url, Some(session.access_token));
        let workspace = relay.create_workspace("Home").await.unwrap();
        let device = DeviceIdentity::generate();
        relay
            .register_device(
                &workspace.workspace_id,
                &device.public_identity(),
                "Mac",
                rdio_protocol::DeviceKind::Mac,
            )
            .await
            .unwrap();
        let store = LocalStore::open(&dir.join("mac.db")).unwrap();
        let key = WorkspaceRootKey::generate();
        let engine =
            RdioEngine::new(&workspace.workspace_id, 0, device, key, store, "Mac").unwrap();
        Self {
            relay,
            engine,
            relay_db,
        }
    }

    pub(crate) fn set_limit(&self, bytes: i64) {
        rusqlite::Connection::open(&self.relay_db)
            .unwrap()
            .execute("UPDATE workspaces SET storage_limit_bytes = ?1", [bytes])
            .unwrap();
    }

    pub(crate) async fn share(
        &self,
        channel: &str,
        sizes: &[usize],
    ) -> Result<DecryptedMessage, SyncError> {
        let files = sizes
            .iter()
            .map(|size| {
                (
                    "a.bin".into(),
                    "application/octet-stream".into(),
                    vec![7; *size],
                )
            })
            .collect();
        self.relay
            .send_encrypted_message(&self.engine, channel, "owner", "files", vec![], files)
            .await
    }

    /// From now on, the relay only takes messages sealed with the workspace key of `epoch`.
    pub(crate) fn set_relay_epoch(&self, epoch: u32) {
        let changed = rusqlite::Connection::open(&self.relay_db)
            .unwrap()
            .execute("UPDATE workspaces SET key_epoch = ?1", [epoch])
            .unwrap();
        assert_eq!(changed, 1);
    }

    /// How many messages the relay has.
    pub(crate) async fn stored(&self) -> usize {
        let workspace = self.engine.workspace_id();
        let messages = self.relay.list_envelopes(workspace, None, 0, 100).await;
        messages.unwrap().len()
    }

    pub(crate) async fn used(&self) -> i64 {
        let usage = self.relay.storage_usage(self.engine.workspace_id()).await;
        usage.unwrap().unwrap().used_bytes
    }
}

pub(crate) fn is_publish(request: &Request) -> bool {
    request.method() == Method::POST && request.uri().path().ends_with("/envelopes")
}

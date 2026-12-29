//! Deleting an account against a live relay, and what is left on the devices afterwards.
//!
//! Every test only touches its own new folder in the system's temporary directory.

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::{fs, path::PathBuf};

use axum::{http::StatusCode, routing::post, Router};
use common::serve;
use rdio_core::{
    account_deletion::{delete_account, deletion_options, DeleteAccountError},
    open_file,
    sign_in::{sign_in, sign_up, SignIn, SignedIn},
    FileKeyVault, KeptFiles, KeyVault, LocalStore, LostAccess, RdioEngine, RelayClient,
    SavedSession, WsRelayClient, LOCAL_WORKSPACE,
};
use rdio_crypto::ChannelKey;
use rdio_protocol::OwnershipProof;
use rdio_relay::{build_router, AppState, RelayDb, SocialSignIn, WorkspaceHub};
use uuid::Uuid;

const EMAIL: &str = "sam@example.com";
const PASSWORD: &str = "correct-horse-battery-staple";

struct Device {
    dir: PathBuf,
    vault: FileKeyVault,
    files: KeptFiles,
    session: SavedSession,
}

fn password(password: &str) -> OwnershipProof {
    OwnershipProof::Password {
        password: password.into(),
    }
}

fn new_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rdio-deletion-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn relay() -> Router {
    build_router(AppState {
        db: RelayDb::open(&new_dir().join("relay.db")).unwrap(),
        hub: WorkspaceHub::default(),
        social: SocialSignIn::default(),
    })
}

impl Device {
    /// Signs up on a new device and saves a message with a file.
    async fn sign_up(url: &str) -> Self {
        let dir = new_dir();
        let vault = FileKeyVault::new(dir.join("vault.json"));
        let signed_in = sign_up(&vault, url, EMAIL, PASSWORD, "Home", "mac")
            .await
            .unwrap();
        let device = Self {
            files: KeptFiles::new(dir.join("blob_cache")),
            dir,
            vault,
            session: signed_in.session.clone(),
        };
        device.save_a_file(signed_in).await;
        device
    }

    async fn save_a_file(&self, signed_in: SignedIn) {
        let SignedIn { relay, session, .. } = signed_in;
        let engine = self.engine(&session.workspace_id);
        let file = ("notes.txt".into(), "text/plain".into(), b"secret".to_vec());
        let message = relay
            .send_encrypted_message(&engine, "general", "sam", "a file", vec![], vec![file])
            .await
            .unwrap();
        open_file(
            Some(&self.files),
            &engine,
            Some(&relay),
            &message.payload.attachments[0],
        )
        .await
        .unwrap();
    }

    fn engine(&self, workspace_id: &str) -> RdioEngine {
        RdioEngine::new(
            workspace_id,
            0,
            self.vault.load_or_create_identity().unwrap(),
            self.vault
                .load_workspace_key(workspace_id)
                .unwrap()
                .unwrap(),
            LocalStore::open_for_workspace(&self.dir, workspace_id).unwrap(),
            "mac",
        )
        .unwrap()
    }

    fn device_id(&self) -> String {
        self.vault.load_or_create_identity().unwrap().device_id()
    }

    fn kept_files(&self) -> usize {
        let folders = fs::read_dir(self.dir.join("blob_cache")).unwrap();
        folders
            .map(|folder| fs::read_dir(folder.unwrap().path()).unwrap().count())
            .sum()
    }

    fn databases(&self) -> usize {
        let files = fs::read_dir(&self.dir).unwrap();
        let paths = files.map(|file| file.unwrap().path());
        paths
            .filter(|path| path.extension().is_some_and(|e| e == "db"))
            .count()
    }

    fn has_everything(&self) -> bool {
        let home = &self.session.workspace_id;
        self.vault.load_session().unwrap().as_ref() == Some(&self.session)
            && self.vault.load_workspace_key(home).unwrap().is_some()
            && self.dir.join("local.db").exists()
            && self.kept_files() == 1
    }
}

/// The relay as `session` is signed in to it.
fn relay_of(session: &SavedSession) -> RelayClient {
    RelayClient::new(&session.relay_url, Some(session.access_token.clone()))
}

#[tokio::test]
async fn a_deleted_account_leaves_nothing_on_this_device() {
    let url = serve(relay()).await;
    let mac = Device::sign_up(&url).await;
    assert!(mac.has_everything());
    let (home, old_identity) = (&mac.session.workspace_id, mac.device_id());

    // A channel that this account is visiting, although its host has deleted it, and one that
    // another account used on this device before.
    for workspace in ["ws-theirs", "ws-other-account"] {
        let key = ChannelKey::generate();
        mac.vault
            .save_channel_key(workspace, "shared", 0, &key)
            .unwrap();
        drop(LocalStore::open_for_workspace(&mac.dir, workspace).unwrap());
    }
    assert_eq!(mac.databases(), 3);
    let visiting = SavedSession {
        workspace_id: "ws-theirs".into(),
        home_workspace_id: Some(home.clone()),
        ..mac.session.clone()
    };

    let gone = delete_account(&relay_of(&mac.session), password(PASSWORD))
        .await
        .unwrap();
    assert!(!gone.apple_still_connected);
    assert!(mac.has_everything(), "forgetting is a separate step");
    // The app still has its database open at this moment.
    let open = LocalStore::open_for_workspace(&mac.dir, home).unwrap();
    gone.forget(&visiting, &mac.vault, &mac.dir, Some(&mac.files))
        .unwrap();
    drop(open);

    assert_eq!(mac.vault.load_session().unwrap(), None);
    assert!(mac.vault.load_workspace_key(home).unwrap().is_none());
    assert_ne!(mac.device_id(), old_identity);
    for name in ["local.db", "local.db-wal", "local.db-shm"] {
        assert!(!mac.dir.join(name).exists(), "{name} is still there");
    }
    assert_eq!(mac.kept_files(), 0);
    let keys_of = |workspace| mac.vault.load_channel_keys(workspace).unwrap().len();
    assert_eq!(keys_of("ws-theirs"), 0);
    assert_eq!(keys_of("ws-other-account"), 1);
    assert_eq!(mac.databases(), 1);

    // Signed out, the app opens its local workspace, which is empty.
    let local = LocalStore::open_for_workspace(&mac.dir, LOCAL_WORKSPACE).unwrap();
    assert_eq!(local.list_channels().unwrap().len(), 0);

    // The email can start over, in a new workspace.
    let again = sign_up(&mac.vault, &url, EMAIL, PASSWORD, "Home", "mac")
        .await
        .unwrap();
    assert_ne!(&again.session.workspace_id, home);
    let store = LocalStore::open_for_workspace(&mac.dir, &again.session.workspace_id).unwrap();
    let messages = store.list_feed_messages("general", 0, 10).unwrap();
    assert_eq!(messages.len(), 0);
}

#[tokio::test]
async fn nothing_on_this_device_goes_without_confirmation() {
    let url = serve(relay()).await;
    let mac = Device::sign_up(&url).await;
    let refused = delete_account(&relay_of(&mac.session), password("wrong-password")).await;
    assert!(matches!(refused, Err(DeleteAccountError::WrongPassword)));

    let offline = SavedSession {
        relay_url: "http://127.0.0.1:1".into(),
        ..mac.session.clone()
    };
    let unreachable = delete_account(&relay_of(&offline), password(PASSWORD)).await;
    assert!(matches!(unreachable, Err(DeleteAccountError::Sync(_))));
    assert!(mac.has_everything());
}

#[tokio::test]
async fn a_lost_answer_is_not_taken_for_a_yes_or_a_no() {
    // A proxy that gives up although the relay goes on.
    let behind = serve(relay()).await;
    let proxy = {
        let behind = behind.clone();
        Router::new()
            .route(
                "/v1/account/deletion",
                post(
                    move |headers: axum::http::HeaderMap, body: String| async move {
                        let answer = reqwest::Client::new()
                            .post(format!("{behind}/v1/account/deletion"))
                            .header("authorization", headers["authorization"].clone())
                            .header("content-type", "application/json")
                            .body(body)
                            .send()
                            .await
                            .unwrap();
                        assert!(answer.status().is_success());
                        StatusCode::SERVICE_UNAVAILABLE
                    },
                ),
            )
            .route(
                "/v1/workspaces",
                axum::routing::get(|| async { r#"{"workspaces":[]}"# }),
            )
    };
    let proxied = serve(proxy).await;
    let mac = Device::sign_up(&behind).await;
    let session = SavedSession {
        relay_url: proxied,
        ..mac.session.clone()
    };
    let lost = delete_account(&relay_of(&session), password(PASSWORD)).await;
    assert!(matches!(lost, Err(DeleteAccountError::Unconfirmed)));
    let again = delete_account(&relay_of(&mac.session), password(PASSWORD)).await;
    assert!(matches!(again, Err(DeleteAccountError::SessionEnded)));
    assert!(mac.has_everything());
}

#[tokio::test]
async fn an_older_relay_is_said_to_need_an_update() {
    let url = serve(Router::new().route(
        "/v1/workspaces",
        axum::routing::get(|| async { r#"{"workspaces":[]}"# }),
    ))
    .await;
    let session = SavedSession {
        relay_url: url,
        email: EMAIL.into(),
        access_token: "token".into(),
        workspace_id: "ws".into(),
        workspace_name: "Home".into(),
        device_label: "mac".into(),
        home_workspace_id: None,
    };
    let options = deletion_options(&relay_of(&session)).await;
    assert!(matches!(options, Err(DeleteAccountError::NotSupported)));
    let deleted = delete_account(&relay_of(&session), password(PASSWORD)).await;
    assert!(matches!(deleted, Err(DeleteAccountError::NotSupported)));
}

#[tokio::test]
async fn other_devices_learn_that_their_session_is_over_and_keep_their_data() {
    let url = serve(relay()).await;
    let mac = Device::sign_up(&url).await;
    let SignIn::Ready(other) = sign_in(&mac.vault, &url, EMAIL, PASSWORD, "Home", "mini")
        .await
        .unwrap()
    else {
        panic!("this device has the key");
    };
    let (home, other_session) = (&mac.session.workspace_id, &other.session);
    let mut socket = WsRelayClient::connect(&url, &other_session.access_token, home, None, None)
        .await
        .unwrap();
    let _gone = delete_account(&relay_of(&mac.session), password(PASSWORD))
        .await
        .unwrap();

    let engine = mac.engine(home);
    while socket.next_event(&engine).await.is_ok() {}
    let refused = WsRelayClient::connect(&url, &other_session.access_token, home, None, None)
        .await
        .unwrap_err();
    assert_eq!(refused.lost_access(), Some(LostAccess::SessionEnded));
    let refused = other.relay.catch_up_workspace(&engine).await.unwrap_err();
    assert_eq!(refused.lost_access(), Some(LostAccess::SessionEnded));
    assert_eq!(
        engine
            .store()
            .list_feed_messages("general", 0, 10)
            .unwrap()
            .len(),
        1
    );
}

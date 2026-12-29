//! Signing a new device in to an existing account against a live relay.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;

use rdio_core::{
    device_pairing::{approve, find_pending_device, PairingRequester},
    sign_in::{sign_in, sign_up, PendingSignIn, SignIn, SignInError, SignedIn},
    FileKeyVault, KeyVault, LocalStore, RdioEngine, RelayClient, SyncError,
};
use rdio_crypto::DeviceIdentity;
use rdio_protocol::DeviceKind;
use rdio_relay::{build_router, AppState, RelayDb, SocialSignIn, WorkspaceHub};
use tokio::net::TcpListener;
use uuid::Uuid;

const EMAIL: &str = "owner@example.com";
const PASSWORD: &str = "correct-horse-battery-staple";

/// A relay with one account, signed in on the "old" device.
struct Fixture {
    dir: PathBuf,
    url: String,
    old: SignedIn,
    old_engine: RdioEngine,
    new_vault: FileKeyVault,
}

impl Fixture {
    async fn start() -> Self {
        let dir = std::env::temp_dir().join(format!("rdio-sign-in-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let app = build_router(AppState {
            db: RelayDb::open(&dir.join("relay.db")).unwrap(),
            hub: WorkspaceHub::default(),
            social: SocialSignIn::default(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        let old_vault = FileKeyVault::new(dir.join("old.json"));
        let old = sign_up(&old_vault, &url, EMAIL, PASSWORD, "Test", "old")
            .await
            .unwrap();
        let old_engine = RdioEngine::new(
            &old.session.workspace_id,
            0,
            old_vault.load_or_create_identity().unwrap(),
            old.key.clone(),
            LocalStore::open(&dir.join("old.db")).unwrap(),
            "old",
        )
        .unwrap();
        let new_vault = FileKeyVault::new(dir.join("new.json"));
        Self {
            dir,
            url,
            old,
            old_engine,
            new_vault,
        }
    }

    async fn sign_in(&self) -> Result<SignIn, SignInError> {
        sign_in(&self.new_vault, &self.url, EMAIL, PASSWORD, "Unused", "new").await
    }

    async fn start_pairing(&self) -> PendingSignIn {
        match self.sign_in().await.unwrap() {
            SignIn::NeedsPairing(pending) => *pending,
            SignIn::Ready(_) => panic!("signed in without the workspace key"),
        }
    }

    async fn approve_new_device(&self) {
        let device_id = self
            .new_vault
            .load_or_create_identity()
            .unwrap()
            .device_id();
        let device = find_pending_device(&self.old.relay, &self.old_engine, &device_id)
            .await
            .unwrap();
        approve(&self.old.relay, &self.old_engine, &device)
            .await
            .unwrap();
    }

    fn assert_nothing_saved(&self) {
        let workspace_id = &self.old.session.workspace_id;
        assert!(self
            .new_vault
            .load_workspace_key(workspace_id)
            .unwrap()
            .is_none());
        assert!(self.new_vault.load_session().unwrap().is_none());
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn new_device_pairs_and_then_signs_in_without_pairing() {
    let f = Fixture::start().await;
    let mut pending = f.start_pairing().await;
    assert_eq!(pending.approvers().len(), 1);
    assert_eq!(pending.approvers()[0].label, "old");
    let shown = pending.approvers()[0].safety_number.clone();
    assert!(pending.poll().await.unwrap().is_none());
    f.assert_nothing_saved();

    f.approve_new_device().await;
    assert_eq!(pending.poll().await.unwrap().unwrap().safety_number, shown);
    f.assert_nothing_saved();

    let new = pending.confirm(&f.new_vault, &shown).await.unwrap();
    assert_eq!(new.key.as_bytes(), f.old.key.as_bytes());
    assert_eq!(new.session.workspace_id, f.old.session.workspace_id);
    assert_eq!(f.new_vault.load_session().unwrap(), Some(new.session));
    let devices = f
        .old
        .relay
        .list_devices(&f.old.session.workspace_id)
        .await
        .unwrap();
    assert_eq!(devices.len(), 2);

    assert!(matches!(f.sign_in().await.unwrap(), SignIn::Ready(_)));
}

#[tokio::test]
async fn confirming_too_early_or_with_another_number_keeps_waiting() {
    let f = Fixture::start().await;
    let mut pending = f.start_pairing().await;
    let shown = pending.approvers()[0].safety_number.clone();
    let error = pending.confirm(&f.new_vault, &shown).await.unwrap_err();
    assert!(matches!(error, SignInError::NotApprovedYet), "{error}");

    f.approve_new_device().await;
    pending.poll().await.unwrap().unwrap();
    let error = pending
        .confirm(&f.new_vault, "0000 0000 0000 0000 0000 0000")
        .await
        .unwrap_err();
    assert!(
        matches!(error, SignInError::SafetyNumberMismatch),
        "{error}"
    );
    f.assert_nothing_saved();

    pending.confirm(&f.new_vault, &shown).await.unwrap();
}

#[tokio::test]
async fn cancelling_saves_nothing_and_allows_another_attempt() {
    let f = Fixture::start().await;
    let mut pending = f.start_pairing().await;
    f.approve_new_device().await;
    pending.poll().await.unwrap().unwrap();
    pending.cancel().await.unwrap();
    f.assert_nothing_saved();

    assert_eq!(f.start_pairing().await.approvers().len(), 1);
}

#[tokio::test]
async fn cancelling_a_waiting_sign_in_withdraws_its_request() {
    let f = Fixture::start().await;
    let pending = f.start_pairing().await;
    let workspace_id = &f.old.session.workspace_id;
    let requests = || f.old.relay.list_pairing_requests(workspace_id);
    assert_eq!(requests().await.unwrap().len(), 1);
    pending.cancel().await.unwrap();
    assert_eq!(requests().await.unwrap(), []);
}

#[tokio::test]
async fn logout_ends_the_session() {
    let f = Fixture::start().await;
    f.old.relay.logout().await.unwrap();
    let error = f.old.relay.list_workspaces().await.unwrap_err();
    assert!(
        matches!(error, SyncError::RelayStatus { status: 401, .. }),
        "{error}"
    );
}

#[tokio::test]
async fn mac_skips_agents_before_requesting_and_keeps_legacy_devices() {
    let f = Fixture::start().await;
    let relay = &f.old.relay;
    let workspace = &f.old.session.workspace_id;
    // The oldest device has a plausible Mac label but is actually an agent.
    relay
        .register_device(
            workspace,
            &f.old_engine.public_identity(),
            "Mac mini",
            DeviceKind::Agent,
        )
        .await
        .unwrap();
    assert!(matches!(f.sign_in().await, Err(SignInError::NoApprovers)));
    assert_eq!(relay.list_pairing_requests(workspace).await.unwrap(), []);
    f.assert_nothing_saved();

    for (label, kind) in [
        ("Claude", DeviceKind::Unknown),
        ("Phone", DeviceKind::Iphone),
        ("Worker", DeviceKind::Agent),
        ("Laptop", DeviceKind::Mac),
    ] {
        relay
            .register_device(
                workspace,
                &DeviceIdentity::generate().public_identity(),
                label,
                kind,
            )
            .await
            .unwrap();
    }

    // The general requester (CLI and iPhone) still lists every device.
    let identity = f.new_vault.load_or_create_identity().unwrap();
    let all = PairingRequester::new(relay, &identity, workspace)
        .approvers()
        .await
        .unwrap();
    assert_eq!(
        all.iter()
            .map(|peer| peer.label.as_str())
            .collect::<Vec<_>>(),
        ["Mac mini", "Claude", "Phone", "Worker", "Laptop"]
    );
    let pending = f.start_pairing().await;
    // Preserve the relay order, IDs and Safety Numbers, including the default selection.
    let shown = pending.approvers();
    assert_eq!(shown.len(), 3);
    assert_eq!(shown[0], all[1]);
    assert_eq!(shown[1], all[2]);
    assert_eq!(shown[2], all[4]);
    pending.cancel().await.unwrap();
}

#[tokio::test]
async fn workspace_without_devices_cannot_be_paired_with() {
    let f = Fixture::start().await;
    let auth = RelayClient::new(&f.url, None)
        .signup("empty@example.com", PASSWORD)
        .await
        .unwrap();
    RelayClient::new(&f.url, Some(auth.access_token))
        .create_workspace("Empty")
        .await
        .unwrap();
    let error = sign_in(
        &f.new_vault,
        &f.url,
        "empty@example.com",
        PASSWORD,
        "Unused",
        "new",
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SignInError::NoApprovers), "{error}");
    f.assert_nothing_saved();
}

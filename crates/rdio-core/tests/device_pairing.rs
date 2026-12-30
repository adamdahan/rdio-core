//! Second-device pairing against a live relay, including the failure paths.

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use axum::{
    extract::Request,
    http::StatusCode,
    middleware::{from_fn, Next},
    response::{IntoResponse, Response},
    Router,
};
use rdio_core::{
    create_workspace_key,
    device_pairing::{
        approve, decline, find_pending_device, waiting_device_ids, DeclineOutcome, PairingError,
        PairingPeer, PairingRequester,
    },
    require_workspace_key, FileKeyVault, KeyVault, LocalStore, RdioEngine, RelayClient, SyncError,
};
use rdio_crypto::{DeviceIdentity, WorkspaceRootKey};
use rdio_protocol::SubmitPairingRequest;
use rdio_relay::{build_router, AppState, RelayDb, SocialSignIn, WorkspaceHub};
use tokio::net::TcpListener;
use uuid::Uuid;

/// A workspace with one set-up device ("old") and one signed-in device without the key ("new").
struct Fixture {
    dir: PathBuf,
    relay: RelayClient,
    workspace_id: String,
    old_engine: RdioEngine,
    old_vault: FileKeyVault,
    new_identity: DeviceIdentity,
    new_vault: FileKeyVault,
}

/// Makes a relay answer as those did that could not end a request.
async fn without_ending_requests(request: Request, next: Next) -> Response {
    if request.uri().path().contains("/pairing/requests/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    next.run(request).await
}

impl Fixture {
    async fn start() -> Self {
        Self::start_with(|relay| relay).await
    }

    async fn start_with(change: impl FnOnce(Router) -> Router) -> Self {
        let dir = std::env::temp_dir().join(format!("rdio-pairing-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let app = change(build_router(AppState {
            db: RelayDb::open(&dir.join("relay.db")).unwrap(),
            hub: WorkspaceHub::default(),
            social: SocialSignIn::default(),
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        let auth = RelayClient::new(&url, None)
            .signup("owner@example.com", "correct-horse-battery-staple")
            .await
            .unwrap();
        let relay = RelayClient::new(&url, Some(auth.access_token));
        let workspace_id = relay.create_workspace("Test").await.unwrap().workspace_id;

        let old_vault = FileKeyVault::new(dir.join("old.json"));
        let key = create_workspace_key(&old_vault, &workspace_id).unwrap();
        let old_engine = open_engine(&dir, "old", &old_vault, &workspace_id, key);
        relay
            .register_device(
                &workspace_id,
                &old_engine.public_identity(),
                "old",
                rdio_protocol::DeviceKind::Mac,
            )
            .await
            .unwrap();

        let new_vault = FileKeyVault::new(dir.join("new.json"));
        let new_identity = new_vault.load_or_create_identity().unwrap();
        Self {
            dir,
            relay,
            workspace_id,
            old_engine,
            old_vault,
            new_identity,
            new_vault,
        }
    }

    fn requester(&self) -> PairingRequester<'_> {
        PairingRequester::new(&self.relay, &self.new_identity, &self.workspace_id)
    }

    async fn decline(&self) -> DeclineOutcome {
        decline(
            &self.relay,
            &self.workspace_id,
            &self.new_identity.device_id(),
        )
        .await
        .unwrap()
    }

    /// As if the new device had not been heard from for an hour.
    fn let_the_request_expire(&self) {
        let an_hour_ago = (rdio_protocol::Timestamp::now() - time::Duration::hours(1)).to_rfc3339();
        rusqlite::Connection::open(self.dir.join("relay.db"))
            .unwrap()
            .execute(
                "UPDATE pairing_requests SET last_seen_at = ?1",
                [an_hour_ago],
            )
            .unwrap();
    }

    fn new_device_has_key(&self) -> bool {
        self.new_vault
            .load_workspace_key(&self.workspace_id)
            .unwrap()
            .is_some()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn open_engine(
    dir: &std::path::Path,
    name: &str,
    vault: &FileKeyVault,
    workspace_id: &str,
    key: WorkspaceRootKey,
) -> RdioEngine {
    let store = LocalStore::open(&dir.join(format!("{name}.db"))).unwrap();
    let identity = vault.load_or_create_identity().unwrap();
    RdioEngine::new(workspace_id, 0, identity, key, store, name).unwrap()
}

#[tokio::test]
async fn paired_device_receives_the_existing_key() {
    let f = Fixture::start().await;
    let requester = f.requester();
    requester.request("new").await.unwrap();
    assert!(requester.poll_offer().await.unwrap().is_none());

    let shown_on_new = requester.approvers().await.unwrap();
    let pending = find_pending_device(&f.relay, &f.old_engine, &f.new_identity.device_id())
        .await
        .unwrap();
    assert_eq!(shown_on_new.len(), 1);
    assert_eq!(shown_on_new[0].label, "old");
    assert_eq!(pending.peer().label, "new");
    assert_eq!(shown_on_new[0].safety_number, pending.peer().safety_number);

    approve(&f.relay, &f.old_engine, &pending).await.unwrap();
    let offer = requester.poll_offer().await.unwrap().unwrap();
    assert_eq!(offer.approver(), &shown_on_new[0]);
    offer.accept(&f.new_vault).unwrap();

    let old_key = require_workspace_key(&f.old_vault, &f.workspace_id).unwrap();
    let new_key = require_workspace_key(&f.new_vault, &f.workspace_id).unwrap();
    assert_eq!(old_key.as_bytes(), new_key.as_bytes());
}

#[tokio::test]
async fn devices_still_waiting_for_the_key_are_not_offered_as_approvers() {
    let f = Fixture::start().await;
    let waiting = DeviceIdentity::generate();
    f.relay
        .register_device(
            &f.workspace_id,
            &waiting.public_identity(),
            "waiting",
            rdio_protocol::DeviceKind::Mac,
        )
        .await
        .unwrap();
    PairingRequester::new(&f.relay, &waiting, &f.workspace_id)
        .request("waiting")
        .await
        .unwrap();
    let labels = |peers: Vec<PairingPeer>| peers.into_iter().map(|p| p.label).collect::<Vec<_>>();
    assert_eq!(labels(f.requester().approvers().await.unwrap()), ["old"]);

    let pending = find_pending_device(&f.relay, &f.old_engine, &waiting.device_id())
        .await
        .unwrap();
    approve(&f.relay, &f.old_engine, &pending).await.unwrap();
    assert_eq!(
        labels(f.requester().approvers().await.unwrap()),
        ["old", "waiting"]
    );
}

#[tokio::test]
async fn declining_an_offer_stores_nothing() {
    let f = Fixture::start().await;
    let requester = f.requester();
    requester.request("new").await.unwrap();
    let pending = find_pending_device(&f.relay, &f.old_engine, &f.new_identity.device_id())
        .await
        .unwrap();
    approve(&f.relay, &f.old_engine, &pending).await.unwrap();

    drop(requester.poll_offer().await.unwrap().unwrap());
    assert!(!f.new_device_has_key());
}

#[tokio::test]
async fn offer_from_an_unregistered_device_is_rejected() {
    let f = Fixture::start().await;
    let requester = f.requester();
    requester.request("new").await.unwrap();

    let rogue_vault = FileKeyVault::new(f.dir.join("rogue.json"));
    let rogue = open_engine(
        &f.dir,
        "rogue",
        &rogue_vault,
        &f.workspace_id,
        WorkspaceRootKey::generate(),
    );
    let pending = find_pending_device(&f.relay, &rogue, &f.new_identity.device_id())
        .await
        .unwrap();
    approve(&f.relay, &rogue, &pending).await.unwrap();

    assert!(matches!(
        requester.poll_offer().await,
        Err(PairingError::UnknownApprover(id)) if id == rogue.device_id()
    ));
    assert!(!f.new_device_has_key());
}

#[tokio::test]
async fn altered_request_is_rejected_before_approval() {
    let f = Fixture::start().await;
    f.requester().request("new").await.unwrap();
    let signed = f
        .relay
        .list_pairing_requests(&f.workspace_id)
        .await
        .unwrap()
        .remove(0);
    f.relay
        .submit_pairing_request(
            &f.workspace_id,
            &SubmitPairingRequest {
                device_id: signed.device_id,
                label: "altered".to_owned(),
                ed25519_public_b64: signed.ed25519_public_b64,
                x25519_public_b64: signed.x25519_public_b64,
                signature_b64: signed.signature_b64,
            },
        )
        .await
        .unwrap();

    assert!(matches!(
        find_pending_device(&f.relay, &f.old_engine, &f.new_identity.device_id()).await,
        Err(PairingError::Crypto(_))
    ));
}

#[tokio::test]
async fn only_devices_that_still_wait_are_listed() {
    const NOBODY: [&str; 0] = [];
    let f = Fixture::start().await;
    let waiting = || async { waiting_device_ids(&f.relay, &f.old_engine).await.unwrap() };
    let id = f.new_identity.device_id();
    assert_eq!(waiting().await, NOBODY);

    f.requester().request("new").await.unwrap();
    assert_eq!(waiting().await, std::slice::from_ref(&id));
    f.let_the_request_expire();
    assert_eq!(waiting().await, NOBODY);

    f.requester().request("new").await.unwrap();
    let pending = find_pending_device(&f.relay, &f.old_engine, &id)
        .await
        .unwrap();
    approve(&f.relay, &f.old_engine, &pending).await.unwrap();
    assert_eq!(waiting().await, NOBODY);
}

#[tokio::test]
async fn approving_an_unknown_device_fails() {
    let f = Fixture::start().await;
    assert!(matches!(
        find_pending_device(&f.relay, &f.old_engine, "missing").await,
        Err(PairingError::RequestNotFound(id)) if id == "missing"
    ));
}

#[tokio::test]
async fn a_declined_device_learns_it_and_can_ask_again() {
    let f = Fixture::start().await;
    let requester = f.requester();
    requester.request("new").await.unwrap();
    let pending = find_pending_device(&f.relay, &f.old_engine, &f.new_identity.device_id())
        .await
        .unwrap();
    assert_eq!(f.decline().await, DeclineOutcome::Declined);
    assert!(matches!(
        requester.poll_offer().await,
        Err(PairingError::Sync(SyncError::PairingDeclined))
    ));
    // Another device that still shows the request cannot approve it anymore.
    assert!(matches!(
        approve(&f.relay, &f.old_engine, &pending).await,
        Err(PairingError::Sync(SyncError::PairingRequestClosed))
    ));

    requester.request("new").await.unwrap();
    assert!(requester.poll_offer().await.unwrap().is_none());
    approve(&f.relay, &f.old_engine, &pending).await.unwrap();
    assert!(requester.poll_offer().await.unwrap().is_some());
    assert_eq!(f.decline().await, DeclineOutcome::AlreadyApproved);
    assert!(requester.poll_offer().await.unwrap().is_some());
}

#[tokio::test]
async fn an_expired_request_tells_the_device_to_ask_again() {
    let f = Fixture::start().await;
    let requester = f.requester();
    requester.request("new").await.unwrap();
    f.let_the_request_expire();
    assert!(matches!(
        requester.poll_offer().await,
        Err(PairingError::Sync(SyncError::PairingExpired))
    ));
    requester.request("new").await.unwrap();
    assert!(requester.poll_offer().await.unwrap().is_none());
}

#[tokio::test]
async fn cancelling_withdraws_the_request() {
    let f = Fixture::start().await;
    let requester = f.requester();
    requester.request("new").await.unwrap();
    requester.cancel().await.unwrap();
    let requests = f.relay.list_pairing_requests(&f.workspace_id).await;
    assert_eq!(requests.unwrap(), []);
    requester.cancel().await.unwrap();
}

#[tokio::test]
async fn an_older_relay_leaves_the_device_waiting_until_it_is_approved() {
    let f = Fixture::start_with(|relay| relay.layer(from_fn(without_ending_requests))).await;
    let requester = f.requester();
    requester.request("new").await.unwrap();
    assert_eq!(f.decline().await, DeclineOutcome::Declined);
    requester.cancel().await.unwrap();
    assert!(requester.poll_offer().await.unwrap().is_none());

    let pending = find_pending_device(&f.relay, &f.old_engine, &f.new_identity.device_id())
        .await
        .unwrap();
    approve(&f.relay, &f.old_engine, &pending).await.unwrap();
    assert!(requester.poll_offer().await.unwrap().is_some());
}

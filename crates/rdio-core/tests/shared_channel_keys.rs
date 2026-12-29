//! Keys of shared channels, as they travel between a member's devices over a real relay.

#![allow(clippy::unwrap_used)]

use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use axum::{
    extract::Request,
    http::StatusCode,
    middleware::{from_fn, Next},
    response::IntoResponse as _,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rdio_core::{
    EngineError, FileKeyVault, KeyVault as _, LocalStore, RdioEngine, RelayClient, SyncError,
};
use rdio_crypto::{sign_invite_enrollment, ChannelKey, DeviceIdentity, WorkspaceRootKey};
use rdio_protocol::{
    AcceptChannelInviteRequest, CreateChannelInviteRequest, PlaintextMessagePayload,
    RelayChannelKeyGrant,
};
use rdio_relay::{build_router, AppState, RelayDb, SocialSignIn, WorkspaceHub};
use rusqlite::{params, Connection};
use tokio::net::TcpListener;
use uuid::Uuid;

const PASSWORD: &str = "correct-horse-battery";

/// A relay and the workspace of one person.
struct Home {
    url: String,
    dir: PathBuf,
    owner: RelayClient,
    workspace: String,
    root: WorkspaceRootKey,
    /// While set, the relay does not know about channel keys, as before this feature.
    is_old: Arc<AtomicBool>,
}

struct Device {
    relay: RelayClient,
    engine: RdioEngine,
    store_path: PathBuf,
}

impl Home {
    async fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("rdio-keys-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let is_old = Arc::new(AtomicBool::new(false));
        let app = build_router(AppState {
            db: RelayDb::open(&dir.join("relay.db")).unwrap(),
            hub: WorkspaceHub::default(),
            social: SocialSignIn::default(),
        });
        let old = is_old.clone();
        let app = app.layer(from_fn(move |request: Request, next: Next| {
            let hidden = old.load(Ordering::Relaxed);
            async move {
                if hidden && request.uri().path().ends_with("/channel-keys") {
                    return StatusCode::NOT_FOUND.into_response();
                }
                next.run(request).await
            }
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let owner = sign_up(&url, "owner@example.com").await;
        let workspace = owner.create_workspace("Home").await.unwrap().workspace_id;
        Self {
            url,
            dir,
            owner,
            workspace,
            root: WorkspaceRootKey::generate(),
            is_old,
        }
    }

    fn set_old(&self, is_old: bool) {
        self.is_old.store(is_old, Ordering::Relaxed);
    }

    fn vault(&self) -> FileKeyVault {
        FileKeyVault::new(self.dir.join(format!("{}.json", Uuid::now_v7())))
    }

    /// A paired device of the owner, with these channel keys already in its vault.
    async fn device(&self, saved: &[(&str, &ChannelKey)]) -> Device {
        let vault = self.vault();
        vault
            .save_workspace_key(&self.workspace, &self.root)
            .unwrap();
        for (channel, key) in saved {
            vault
                .save_channel_key(&self.workspace, channel, 0, key)
                .unwrap();
        }
        let device = open(self, self.owner.clone(), &vault, self.root.clone());
        self.register(&device).await;
        device
    }

    async fn register(&self, device: &Device) {
        let identity = device.engine.public_identity();
        device
            .relay
            .register_device(
                &self.workspace,
                &identity,
                "device",
                rdio_protocol::DeviceKind::Mac,
            )
            .await
            .unwrap();
    }

    fn relay_db(&self) -> Connection {
        Connection::open(self.dir.join("relay.db")).unwrap()
    }

    /// Invites a new person to a channel that `host` shared.
    async fn invite(&self, host: &Device, channel: &str) -> Device {
        let inviter = host.engine.public_identity();
        let request = CreateChannelInviteRequest {
            inviter_device_id: inviter.device_id.clone(),
            inviter_label: "Mac".into(),
            inviter_ed25519_public_b64: B64.encode(inviter.ed25519_public),
            inviter_x25519_public_b64: B64.encode(inviter.x25519_public),
            wakeup_policy: "approve_first".into(),
            max_turns: 10,
        };
        let invite = host
            .relay
            .create_channel_invite(&self.workspace, channel, &request)
            .await
            .unwrap();

        let relay = sign_up(&self.url, &format!("{}@example.com", Uuid::now_v7())).await;
        let guest = open(self, relay, &self.vault(), WorkspaceRootKey::generate());
        let identity = guest.engine.public_identity();
        let nonce = Uuid::new_v4().simple().to_string();
        let expires_at = (rdio_protocol::Timestamp::now() + time::Duration::hours(1)).to_rfc3339();
        let signature = sign_invite_enrollment(
            guest.engine.identity(),
            &invite.invite_code,
            &self.workspace,
            channel,
            "guest",
            &nonce,
            &expires_at,
        );
        let acceptance = AcceptChannelInviteRequest {
            device_id: identity.device_id.clone(),
            label: "guest".into(),
            ed25519_public_b64: B64.encode(identity.ed25519_public),
            x25519_public_b64: B64.encode(identity.x25519_public),
            enrollment_nonce: nonce,
            enrollment_expires_at: expires_at,
            enrollment_signature_b64: signature,
        };
        guest
            .relay
            .accept_channel_invite(&invite.invite_code, &acceptance)
            .await
            .unwrap();

        host.engine.trust_peer(&identity, "guest").unwrap();
        let grant = host
            .engine
            .create_channel_grant(&identity, channel)
            .unwrap();
        let wire = RelayChannelKeyGrant {
            workspace_id: grant.workspace_id.clone(),
            channel_id: grant.channel_id.clone(),
            key_epoch: grant.key_epoch,
            grantor_device_id: grant.grantor_device_id.clone(),
            recipient_device_id: grant.recipient_device_id.clone(),
            ephemeral_x25519_public_b64: B64.encode(grant.ephemeral_x25519_public),
            nonce_b64: grant.nonce_b64.clone(),
            ciphertext_b64: grant.ciphertext_b64.clone(),
            signature_b64: grant.signature_b64.clone(),
        };
        host.relay
            .grant_channel_invite(&invite.invite_code, &wire)
            .await
            .unwrap();
        guest
            .engine
            .accept_channel_grant(&inviter, "Mac", &grant)
            .unwrap();
        self.register(&guest).await;
        guest
    }
}

async fn sign_up(url: &str, email: &str) -> RelayClient {
    let anonymous = RelayClient::new(url, None);
    let session = anonymous.signup(email, PASSWORD).await.unwrap();
    RelayClient::new(url, Some(session.access_token))
}

fn open(home: &Home, relay: RelayClient, vault: &FileKeyVault, root: WorkspaceRootKey) -> Device {
    let store_path = home.dir.join(format!("{}.db", Uuid::now_v7()));
    let store = LocalStore::open(&store_path).unwrap();
    let identity = DeviceIdentity::generate();
    let engine = RdioEngine::new(&home.workspace, 0, identity, root, store, "device").unwrap();
    Device {
        relay,
        engine: engine.with_saved_keys(vault).unwrap(),
        store_path,
    }
}

impl Device {
    /// What the apps do when they connect. Returns the texts that arrived.
    async fn sync(&self) -> Vec<String> {
        self.relay.sync_peers(&self.engine).await.unwrap();
        let caught_up = self.relay.catch_up_workspace(&self.engine).await.unwrap();
        let mut arrived = caught_up.recovered;
        arrived.extend(self.relay.unlock_channels(&self.engine).await.unwrap());
        let retried = self.relay.retry_unpersisted_gaps(&self.engine).await;
        arrived.extend(retried.unwrap());
        self.relay.catch_up_deletions(&self.engine).await.unwrap();
        arrived.into_iter().map(|m| m.payload.body).collect()
    }

    /// Like a version from before devices exchanged keys: only fetches messages.
    async fn sync_like_before(&self) {
        self.relay.sync_peers(&self.engine).await.unwrap();
        self.relay.catch_up_workspace(&self.engine).await.unwrap();
    }

    async fn send(&self, channel: &str, text: &str) -> Result<(), SyncError> {
        self.relay
            .send_encrypted_message(&self.engine, channel, "me", text, vec![], vec![])
            .await
            .map(|_| ())
    }

    async fn share(&self, channel: &str) -> ChannelKey {
        self.relay
            .share_channel(&self.engine, channel)
            .await
            .unwrap()
    }

    async fn delete_channel(&self, channel: &str) {
        let workspace = self.engine.workspace_id();
        self.relay.delete_channel(workspace, channel).await.unwrap();
        self.engine.remove_channel_key(channel);
        self.engine.store().delete_channel(channel).unwrap();
    }

    fn texts(&self, channel: &str) -> Vec<String> {
        let messages = self.engine.store().list_messages(Some(channel), 0, 100);
        let messages = messages.unwrap().into_iter();
        messages.map(|m| m.payload.body).collect()
    }

    fn gaps(&self) -> usize {
        self.engine.store().list_unpersisted_gaps().unwrap().len()
    }

    fn is_locked(&self, channel: &str) -> bool {
        self.engine.is_channel_locked(channel).unwrap()
    }

    async fn assert_refuses_to_send(&self, channel: &str) {
        let error = self.send(channel, "lost?").await.unwrap_err();
        assert!(
            matches!(&error, SyncError::Engine(EngineError::ChannelLocked(name)) if name == channel),
            "{error}"
        );
        let payload = PlaintextMessagePayload::chat("me", "lost?");
        let offline = self.engine.seal_message(channel, &payload);
        assert!(matches!(offline, Err(EngineError::ChannelLocked(_))));
    }
}

#[tokio::test]
async fn an_updated_mac_gives_its_old_keys_to_devices_paired_before() {
    let home = Home::new().await;
    home.set_old(true);
    let mac = home.device(&[]).await;
    let phone = home.device(&[]).await;
    mac.sync().await;
    let key = mac.share("shared").await;
    let guest = home.invite(&mac, "shared").await;
    guest.sync().await;
    mac.sync().await;
    mac.send("shared", "from the Mac").await.unwrap();
    guest.send("shared", "from the guest").await.unwrap();
    phone.sync_like_before().await;
    assert_eq!(phone.texts("shared"), [] as [&str; 0]);
    assert_eq!(phone.gaps(), 2);

    // The relay is updated first, then the Mac connects by itself.
    home.set_old(false);
    mac.sync().await;
    assert_eq!(phone.sync().await, ["from the Mac", "from the guest"]);
    assert_eq!(phone.sync().await, [] as [&str; 0]);
    assert_eq!(phone.texts("shared"), ["from the Mac", "from the guest"]);
    assert_eq!(phone.gaps(), 0);

    phone.send("shared", "from the phone").await.unwrap();
    for reader in [&mac, &guest] {
        reader.sync().await;
        assert_eq!(
            reader.texts("shared"),
            ["from the Mac", "from the guest", "from the phone"]
        );
    }
    // The guest's key did not change.
    assert_eq!(mac.share("shared").await.as_bytes(), key.as_bytes());
}

#[tokio::test]
async fn sharing_after_pairing_reaches_the_other_device_before_it_sends() {
    let home = Home::new().await;
    let (mac, phone) = (home.device(&[]).await, home.device(&[]).await);
    mac.sync().await;
    phone.sync().await;
    mac.send("plans", "before sharing").await.unwrap();
    mac.share("plans").await;
    let guest = home.invite(&mac, "plans").await;
    guest.sync().await;

    // Without a sync in between.
    phone.send("plans", "right after").await.unwrap();
    assert_eq!(guest.sync().await, ["right after"]);
    // What was written before with the workspace's key can still be read.
    assert_eq!(phone.sync().await, ["before sharing", "right after"]);
}

#[tokio::test]
async fn a_device_paired_after_sharing_reads_everything_that_is_still_there() {
    let home = Home::new().await;
    let mac = home.device(&[]).await;
    mac.share("shared").await;
    mac.send("shared", "early").await.unwrap();
    let phone = home.device(&[]).await;
    phone.sync().await;
    assert_eq!(phone.texts("shared"), ["early"]);
    assert!(!phone.is_locked("shared"));
}

#[tokio::test]
async fn a_channel_without_a_key_is_locked_until_the_key_arrives() {
    let home = Home::new().await;
    home.set_old(true);
    let mac = home.device(&[]).await;
    mac.share("shared").await;
    home.invite(&mac, "shared").await;
    home.set_old(false);

    // The Mac has not been updated yet, but the relay knows of the invite.
    let phone = home.device(&[]).await;
    phone.assert_refuses_to_send("shared").await;
    assert_eq!(phone.engine.locked_channels().unwrap(), ["shared"]);
    let shared = phone.relay.share_channel(&phone.engine, "shared").await;
    assert!(shared.is_err(), "a second key would lock out the guest");
    phone.send("general", "still works").await.unwrap();

    mac.sync().await;
    phone.send("shared", "now it works").await.unwrap();
    assert_eq!(phone.engine.locked_channels().unwrap(), [] as [&str; 0]);
}

#[tokio::test]
async fn on_an_old_relay_an_unreadable_message_is_proof_enough() {
    let home = Home::new().await;
    home.set_old(true);
    let (mac, phone) = (home.device(&[]).await, home.device(&[]).await);
    mac.share("shared").await;
    mac.send("shared", "secret").await.unwrap();
    mac.send("general", "hello").await.unwrap();
    phone.sync().await;
    phone.assert_refuses_to_send("shared").await;
    phone.send("general", "hello yourself").await.unwrap();
    assert_eq!(phone.gaps(), 1);
}

#[tokio::test]
async fn a_message_from_an_unknown_device_does_not_lock_a_channel() {
    let home = Home::new().await;
    let (mac, phone) = (home.device(&[]).await, home.device(&[]).await);
    mac.send("general", "hello").await.unwrap();
    phone.relay.catch_up_workspace(&phone.engine).await.unwrap();
    assert_eq!(phone.gaps(), 1);
    assert!(!phone.is_locked("general"));
    phone.send("general", "hi").await.unwrap();
}

#[tokio::test]
async fn messages_given_up_on_are_replaced_once_the_key_arrives() {
    let home = Home::new().await;
    home.set_old(true);
    let (mac, phone) = (home.device(&[]).await, home.device(&[]).await);
    mac.share("shared").await;
    mac.send("shared", "patience").await.unwrap();
    phone.sync().await;
    Connection::open(&phone.store_path)
        .unwrap()
        .execute(
            "UPDATE ws_unpersisted_gaps SET recorded_at = '2020-01-01T00:00:00+00:00'",
            [],
        )
        .unwrap();
    phone.engine.evaluate_delivery_ack(i64::MAX).unwrap();
    assert_eq!(phone.gaps(), 0);
    assert!(phone.texts("shared")[0].contains("could not be decrypted"));

    home.set_old(false);
    mac.sync().await;
    assert_eq!(phone.sync().await, ["patience"]);
    assert_eq!(phone.texts("shared"), ["patience"]);
}

#[tokio::test]
async fn long_channels_are_read_again_completely() {
    let home = Home::new().await;
    home.set_old(true);
    let (mac, phone) = (home.device(&[]).await, home.device(&[]).await);
    mac.share("shared").await;
    for n in 0..450 {
        let payload = PlaintextMessagePayload::chat("me", n.to_string());
        let sealed = mac.engine.seal_message("shared", &payload).unwrap();
        let sent = mac.relay.publish_envelope(&home.workspace, &sealed).await;
        sent.unwrap();
    }
    phone.sync().await;
    home.set_old(false);
    mac.sync().await;
    assert_eq!(phone.sync().await.len(), 450);
    assert_eq!(phone.gaps(), 0);
}

#[tokio::test]
async fn messages_an_old_version_sealed_with_the_wrong_key_appear_on_the_mac() {
    let home = Home::new().await;
    home.set_old(true);
    let (mac, phone) = (home.device(&[]).await, home.device(&[]).await);
    mac.share("shared").await;
    phone.send("shared", "misdirected").await.unwrap();
    mac.sync().await;
    assert_eq!(mac.texts("shared"), ["misdirected"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_that_share_a_channel_at_once_end_up_with_one_key() {
    let home = Home::new().await;
    for round in 0..5 {
        let channel = format!("race-{round}");
        let (a, b) = (home.device(&[]).await, home.device(&[]).await);
        let (key_a, key_b) = tokio::join!(a.share(&channel), b.share(&channel));
        assert_eq!(key_a.as_bytes(), key_b.as_bytes());
    }
}

#[tokio::test]
async fn of_two_old_keys_the_first_one_uploaded_wins() {
    let home = Home::new().await;
    let (first, second) = (ChannelKey::generate(), ChannelKey::generate());
    let a = home.device(&[("shared", &first)]).await;
    let b = home.device(&[("shared", &second)]).await;
    a.sync().await;
    b.sync().await;
    b.send("shared", "with your key").await.unwrap();
    assert_eq!(b.share("shared").await.as_bytes(), first.as_bytes());
    assert_eq!(a.sync().await, ["with your key"]);
}

#[tokio::test]
async fn keys_the_relay_changed_or_swapped_are_refused() {
    let home = Home::new().await;
    let mac = home.device(&[]).await;
    mac.share("one").await;
    mac.share("two").await;
    let db = home.relay_db();
    db.execute_batch(
        "UPDATE channel_keys SET
             nonce_b64 = (SELECT nonce_b64 FROM channel_keys WHERE channel_id = 'one'),
             ciphertext_b64 = (SELECT ciphertext_b64 FROM channel_keys WHERE channel_id = 'one')
         WHERE channel_id = 'two';
         UPDATE channel_keys SET ciphertext_b64 = 'AAAA' WHERE channel_id = 'one';",
    )
    .unwrap();
    let phone = home.device(&[]).await;
    phone.sync().await;
    phone.assert_refuses_to_send("one").await;
    phone.assert_refuses_to_send("two").await;
    // A device that has the real keys is not fooled.
    mac.sync().await;
    mac.send("one", "still fine").await.unwrap();

    // Neither is it by a "newer" key that nobody made.
    db.execute("UPDATE channel_keys SET generation = 9", [])
        .unwrap();
    mac.sync().await;
    mac.assert_refuses_to_send("one").await;
}

#[tokio::test]
async fn a_channel_deleted_and_shared_again_never_gets_its_old_key_back() {
    let home = Home::new().await;
    let (mac, phone) = (home.device(&[]).await, home.device(&[]).await);
    let old = mac.share("shared").await;
    let former_guest = home.invite(&mac, "shared").await;
    phone.sync().await;
    let (nonce, ciphertext): (String, String) = home
        .relay_db()
        .query_row(
            "SELECT nonce_b64, ciphertext_b64 FROM channel_keys",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();

    mac.delete_channel("shared").await;
    // The phone still has the old key and must not bring it back.
    phone.sync().await;
    assert!(!phone.engine.is_shared_channel("shared"));
    assert!(!phone.is_locked("shared"));
    let new = mac.share("shared").await;
    assert_ne!(old.as_bytes(), new.as_bytes());
    phone.sync().await;

    // The relay replays the old key, as somebody working with the former guest would like.
    home.relay_db()
        .execute(
            "UPDATE channel_keys SET generation = 1, nonce_b64 = ?1, ciphertext_b64 = ?2",
            params![nonce, ciphertext],
        )
        .unwrap();
    phone.sync().await;
    phone.send("shared", "private again").await.unwrap();
    assert_eq!(phone.share("shared").await.as_bytes(), new.as_bytes());
    assert_eq!(former_guest.sync().await, [] as [&str; 0]);
    mac.sync().await;
    assert_eq!(mac.texts("shared"), ["private again"]);
}

#[tokio::test]
async fn a_deleted_channel_can_be_used_again_without_sharing_it() {
    let home = Home::new().await;
    let (mac, phone) = (home.device(&[]).await, home.device(&[]).await);
    mac.share("shared").await;
    home.invite(&mac, "shared").await;
    phone.sync().await;
    mac.delete_channel("shared").await;
    phone.send("shared", "just us").await.unwrap();
    assert_eq!(mac.sync().await, ["just us"]);
}

#[tokio::test]
async fn invites_left_over_from_a_deleted_channel_do_not_lock_its_successor() {
    let home = Home::new().await;
    home.set_old(true);
    let (mac, phone) = (home.device(&[]).await, home.device(&[]).await);
    mac.share("shared").await;
    home.invite(&mac, "shared").await;
    // The relay of that time kept the invite, and no longer knows of the deletion.
    mac.engine.remove_channel_key("shared");
    home.set_old(false);
    mac.send("shared", "just us").await.unwrap();
    phone.sync().await;
    phone.send("shared", "indeed").await.unwrap();
    mac.sync().await;
    assert_eq!(mac.texts("shared"), ["just us", "indeed"]);
}

#[tokio::test]
async fn keys_survive_a_restart_without_a_connection() {
    let home = Home::new().await;
    let mac = home.device(&[]).await;
    let key = mac.share("shared").await;
    let stale = ChannelKey::generate();
    let vault = home.vault();
    vault
        .save_workspace_key(&home.workspace, &home.root)
        .unwrap();
    vault
        .save_channel_key(&home.workspace, "shared", 0, &stale)
        .unwrap();
    let reopened = RdioEngine::new(
        &home.workspace,
        0,
        DeviceIdentity::generate(),
        home.root.clone(),
        LocalStore::open(&mac.store_path).unwrap(),
        "Mac",
    )
    .unwrap()
    .with_saved_keys(&vault)
    .unwrap();
    // The key all devices agreed on, not the one that lost.
    let current = reopened.ensure_shared_channel_key("shared");
    assert_eq!(current.as_bytes(), key.as_bytes());
}

#[tokio::test]
async fn a_guest_never_uploads_or_asks_for_keys() {
    let home = Home::new().await;
    let mac = home.device(&[]).await;
    mac.share("shared").await;
    let guest = home.invite(&mac, "shared").await;
    let stored = |home: &Home| -> i64 {
        home.relay_db()
            .query_row("SELECT COUNT(*) FROM channel_keys", [], |row| row.get(0))
            .unwrap()
    };
    let another = ChannelKey::generate();
    guest.engine.install_channel_key("another", 0, another);
    assert!(!guest.relay.sync_channel_keys(&guest.engine).await.unwrap());
    guest.send("shared", "hello").await.unwrap();
    assert_eq!(stored(&home), 1);
}

#[tokio::test]
async fn only_shared_channels_can_be_granted() {
    let home = Home::new().await;
    let mac = home.device(&[]).await;
    let guest = DeviceIdentity::generate().public_identity();
    let grant = mac.engine.create_channel_grant(&guest, "general");
    assert!(matches!(grant, Err(EngineError::ChannelNotShared(_))));
}

#[tokio::test]
async fn channel_names_with_special_characters_work() {
    let home = Home::new().await;
    home.set_old(true);
    let (mac, phone) = (home.device(&[]).await, home.device(&[]).await);
    mac.share("r&d + ops").await;
    mac.send("r&d + ops", "hello").await.unwrap();
    phone.sync().await;
    home.set_old(false);
    mac.sync().await;
    assert_eq!(phone.sync().await, ["hello"]);
}

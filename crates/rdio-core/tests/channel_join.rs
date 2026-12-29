//! Joining a channel in somebody else's workspace against a live relay, some of whose records are
//! then changed to stand in for a hostile one.

#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rdio_core::{
    build_live_mcp_router,
    channel_join::{JoinError, PendingJoin},
    join_request::{JoinRequest, JoinRequestError},
    sign_in::{sign_up, SignedIn},
    workspaces::{
        home_workspace, list_workspaces, open_home, open_workspace, switch_workspace, OpenError,
        SwitchError,
    },
    FileKeyVault, KeyVault, LocalMcpState, LocalRealtimeEvent, LocalStore, OpenWorkspace,
    RdioEngine, RelayClient, SavedSession, WsRelayClient,
};
use rdio_crypto::{
    create_channel_key_grant, sign_invite_enrollment, ChannelKey, DeviceIdentity, WorkspaceRootKey,
};
use rdio_protocol::Timestamp;
use rdio_protocol::{
    ChannelInvite, CreateChannelInviteRequest, DelegationGrant, OwnerAttestation,
    RelayChannelKeyGrant, TaskRecord, TaskStatus,
};
use rdio_relay::{build_router, AppState, RelayDb, SocialSignIn, WorkspaceHub};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use time::Duration;
use tokio::net::TcpListener;
use uuid::Uuid;

const CHANNEL: &str = "general";
const PASSWORD: &str = "correct-horse-battery-staple";

/// Somebody with their own account and workspace, on their own computer.
struct Person {
    data_dir: PathBuf,
    vault: FileKeyVault,
    home: SavedSession,
}

impl Person {
    async fn sign_up(dir: &Path, url: &str, name: &str) -> (Self, RdioEngine, RelayClient) {
        let data_dir = dir.join(name);
        let vault = FileKeyVault::new(data_dir.join("vault.json"));
        let email = format!("{name}@example.com");
        let signed_in = sign_up(&vault, url, &email, PASSWORD, "My Macs", name)
            .await
            .unwrap();
        let person = Self {
            data_dir,
            vault,
            home: signed_in.session.clone(),
        };
        let engine = person.open(&signed_in);
        (person, engine, signed_in.relay)
    }

    /// Opens a workspace the way the apps do.
    fn open(&self, signed_in: &SignedIn) -> RdioEngine {
        let workspace_id = &signed_in.session.workspace_id;
        let engine = RdioEngine::new(
            workspace_id,
            0,
            self.vault.load_or_create_identity().unwrap(),
            signed_in.key.clone(),
            LocalStore::open_for_workspace(&self.data_dir, workspace_id).unwrap(),
            &signed_in.session.device_label,
        )
        .unwrap();
        for (channel, epoch, key) in self.vault.load_channel_keys(workspace_id).unwrap() {
            engine.install_channel_key(&channel, epoch, key);
        }
        engine
    }

    async fn request(&self, invite: &str) -> Result<PendingJoin, JoinError> {
        PendingJoin::request(&self.vault, &self.home, invite, "guest-mac").await
    }
}

/// A host with a shared channel, and a guest who has a workspace of their own.
struct Fixture {
    dir: PathBuf,
    url: String,
    host_engine: RdioEngine,
    host_relay: RelayClient,
    guest: Person,
    guest_engine: RdioEngine,
    guest_relay: RelayClient,
}

impl Fixture {
    async fn start() -> Self {
        let dir = std::env::temp_dir().join(format!("rdio-channel-join-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let app = build_router(AppState {
            db: RelayDb::open(&dir.join("relay.db")).unwrap(),
            hub: WorkspaceHub::default(),
            social: SocialSignIn::default(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        let (_, host_engine, host_relay) = Person::sign_up(&dir, &url, "host").await;
        host_engine.ensure_shared_channel_key(CHANNEL);
        let (guest, guest_engine, guest_relay) = Person::sign_up(&dir, &url, "guest").await;
        Self {
            dir,
            url,
            host_engine,
            host_relay,
            guest,
            guest_engine,
            guest_relay,
        }
    }

    async fn invite_to(&self, channel: &str) -> String {
        let keys = self.host_engine.public_identity();
        let request = CreateChannelInviteRequest {
            inviter_device_id: keys.device_id,
            inviter_label: "host-mac".into(),
            inviter_ed25519_public_b64: B64.encode(keys.ed25519_public),
            inviter_x25519_public_b64: B64.encode(keys.x25519_public),
            wakeup_policy: "approve_first".into(),
            max_turns: 10,
        };
        self.host_relay
            .create_channel_invite(self.host_engine.workspace_id(), channel, &request)
            .await
            .unwrap()
            .invite_code
    }

    async fn invite(&self) -> String {
        self.invite_to(CHANNEL).await
    }

    fn link(&self, code: &str) -> String {
        let host = self.url.strip_prefix("http://").unwrap();
        format!("rdio://join/{host}/{code}")
    }

    async fn approve(&self, code: &str) {
        let invite = self.host_relay.get_channel_invite(code).await.unwrap();
        let request = JoinRequest::verify(&self.host_engine, &invite).unwrap();
        request
            .approve(&self.host_relay, &self.host_engine)
            .await
            .unwrap();
    }

    /// A key that `signer` made for the guest, as the relay would pass it on.
    fn forged_grant(
        &self,
        signer: &DeviceIdentity,
        workspace_id: &str,
        channel_id: &str,
        key_epoch: u32,
    ) -> RelayChannelKeyGrant {
        let guest = self.guest_engine.public_identity();
        let key = ChannelKey::generate();
        to_wire(
            create_channel_key_grant(signer, &guest, workspace_id, channel_id, key_epoch, &key)
                .unwrap(),
        )
    }

    /// Changes what the relay says about an invite, which a hostile relay could do.
    fn tamper(&self, code: &str, column: &str, value: &str) {
        let relay_db = Connection::open(self.dir.join("relay.db")).unwrap();
        relay_db.pragma_update(None, "foreign_keys", false).unwrap();
        let sql = format!("UPDATE channel_invites SET {column} = ?1 WHERE invite_code = ?2");
        assert_eq!(relay_db.execute(&sql, params![value, code]).unwrap(), 1);
    }

    /// Joins the channel, and returns the guest's view of the host's workspace.
    async fn join(&self) -> (SignedIn, RdioEngine) {
        let code = self.invite().await;
        let pending = self.guest.request(&code).await.unwrap();
        self.approve(&code).await;
        let joined = pending
            .poll(&self.guest.vault, rdio_protocol::DeviceKind::Mac)
            .await
            .unwrap()
            .unwrap();
        let engine = self.guest.open(&joined);
        joined.relay.sync_peers(&engine).await.unwrap();
        self.host_relay.sync_peers(&self.host_engine).await.unwrap();
        (joined, engine)
    }

    fn assert_nothing_joined(&self) {
        let host_workspace = self.host_engine.workspace_id();
        let keys = self.guest.vault.load_channel_keys(host_workspace).unwrap();
        assert!(keys.is_empty());
        assert_eq!(
            self.guest.vault.load_session().unwrap().as_ref(),
            Some(&self.guest.home)
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn to_wire(grant: rdio_crypto::ChannelKeyGrant) -> RelayChannelKeyGrant {
    RelayChannelKeyGrant {
        workspace_id: grant.workspace_id,
        channel_id: grant.channel_id,
        key_epoch: grant.key_epoch,
        grantor_device_id: grant.grantor_device_id,
        recipient_device_id: grant.recipient_device_id,
        ephemeral_x25519_public_b64: B64.encode(grant.ephemeral_x25519_public),
        nonce_b64: grant.nonce_b64,
        ciphertext_b64: grant.ciphertext_b64,
        signature_b64: grant.signature_b64,
    }
}

async fn say(relay: &RelayClient, engine: &RdioEngine, body: &str) {
    relay
        .send_encrypted_message(engine, CHANNEL, "someone", body, vec![], vec![])
        .await
        .unwrap();
}

fn heard(engine: &RdioEngine) -> Vec<String> {
    let messages = engine.store().list_messages(Some(CHANNEL), 0, 10).unwrap();
    messages.into_iter().map(|m| m.payload.body).collect()
}

fn task(id: &str) -> TaskRecord {
    TaskRecord {
        task_id: id.into(),
        channel_id: CHANNEL.into(),
        title: id.into(),
        description: None,
        status: TaskStatus::Todo,
        assignee: None,
        assigned_by: None,
        assigned_at: None,
        priority: None,
        created_by: "guest".into(),
        source_seq_id: None,
        tags: vec![],
        updated_at: Timestamp::now(),
        deleted: false,
        revision: 1,
        claim: None,
        required_capabilities: Vec::new(),
        candidate_sha: None,
        ci_status: None,
        qa_status: None,
        artifact: None,
    }
}

#[tokio::test]
async fn host_and_guest_talk_after_joining() {
    let f = Fixture::start().await;
    let code = f.invite().await;
    let pending = f.guest.request(&f.link(&code)).await.unwrap();
    assert_eq!(pending.channel_id(), CHANNEL);
    assert_eq!(pending.inviter().label, "host-mac");
    let guest_keys = f.guest_engine.public_identity();
    assert_eq!(
        pending.inviter().safety_number,
        f.host_engine.safety_number_with(&guest_keys.ed25519_public)
    );
    assert!(pending
        .poll(&f.guest.vault, rdio_protocol::DeviceKind::Mac)
        .await
        .unwrap()
        .is_none());
    f.assert_nothing_joined();

    f.approve(&code).await;
    let joined = pending
        .poll(&f.guest.vault, rdio_protocol::DeviceKind::Mac)
        .await
        .unwrap()
        .unwrap();
    assert!(!joined.is_new_workspace);
    assert_eq!(joined.session.workspace_id, f.host_engine.workspace_id());
    assert_eq!(joined.session.workspace_name, "#general");
    assert_eq!(joined.session.device_label, "guest-mac");
    assert_eq!(
        joined.session.home_workspace_id,
        Some(f.guest.home.workspace_id.clone())
    );
    let saved = f.guest.vault.load_session().unwrap();
    assert_eq!(saved.as_ref(), Some(&joined.session));

    let engine = f.guest.open(&joined);
    joined.relay.sync_peers(&engine).await.unwrap();
    say(&f.host_relay, &f.host_engine, "welcome").await;
    joined.relay.catch_up_workspace(&engine).await.unwrap();
    say(&joined.relay, &engine, "thanks").await;
    f.host_relay.sync_peers(&f.host_engine).await.unwrap();
    f.host_relay
        .catch_up_workspace(&f.host_engine)
        .await
        .unwrap();
    assert_eq!(heard(&engine), ["welcome", "thanks"]);
    assert_eq!(heard(&f.host_engine), ["welcome", "thanks"]);
}

#[tokio::test]
async fn channels_with_the_same_name_stay_apart() {
    let f = Fixture::start().await;
    say(&f.guest_relay, &f.guest_engine, "a note to myself").await;
    let own = f.guest_engine.store();
    own.upsert_task(&task("my-task")).unwrap();
    own.set_channel_strict_grants(CHANNEL, true).unwrap();
    own.upsert_grant(&DelegationGrant {
        grant_id: "my-grant".into(),
        workspace_id: f.guest.home.workspace_id.clone(),
        channel_id: CHANNEL.into(),
        grantee: "claude".into(),
        directed_by: vec![],
        scopes: vec!["tasks:write".into()],
        expires_at: None,
        revoked: false,
        attestation: OwnerAttestation {
            owner_pubkey_b64: String::new(),
            fingerprint: String::new(),
            signature_b64: String::new(),
            signed_at: Timestamp::now(),
            auth_method: "touch_id".into(),
        },
    })
    .unwrap();

    let (joined, engine) = f.join().await;
    let shared = engine.store();
    assert_eq!(heard(&engine), [] as [&str; 0]);
    assert_eq!(shared.list_tasks(None).unwrap(), [] as [TaskRecord; 0]);
    assert_eq!(
        shared.list_grants(None).unwrap(),
        [] as [DelegationGrant; 0]
    );
    assert!(!shared.is_channel_strict_grants(CHANNEL).unwrap());

    say(&joined.relay, &engine, "hello").await;
    shared.upsert_task(&task("their-task")).unwrap();
    assert_eq!(heard(&f.guest_engine), ["a note to myself"]);
    let own_tasks = own.list_tasks(Some(CHANNEL)).unwrap();
    assert_eq!(own_tasks.len(), 1);
    assert_eq!(own_tasks[0].task_id, "my-task");
    assert_eq!(own.list_grants(Some(CHANNEL)).unwrap().len(), 1);
}

#[tokio::test]
async fn the_same_device_can_use_its_link_again() {
    let f = Fixture::start().await;
    let code = f.invite().await;
    let first = f.guest.request(&code).await.unwrap();
    let again = f.guest.request(&f.link(&code)).await.unwrap();
    assert_eq!(again.inviter(), first.inviter());
    drop((first, again));

    // Approved while the app was closed, which leaves nothing but the vault.
    f.approve(&code).await;
    let vault = FileKeyVault::new(f.guest.vault.path());
    for _ in 0..2 {
        let session = vault.load_session().unwrap().unwrap();
        let pending = PendingJoin::request(&vault, &session, &code, "guest-mac")
            .await
            .unwrap();
        let joined = pending
            .poll(&vault, rdio_protocol::DeviceKind::Mac)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(joined.session.workspace_id, f.host_engine.workspace_id());
    }
}

#[tokio::test]
async fn an_invite_works_for_one_device_and_account() {
    let f = Fixture::start().await;
    let code = f.invite().await;
    f.guest.request(&code).await.unwrap();

    let other_vault = FileKeyVault::new(f.dir.join("other.json"));
    let error = PendingJoin::request(&other_vault, &f.guest.home, &code, "other")
        .await
        .unwrap_err();
    assert!(matches!(error, JoinError::TakenByAnotherDevice), "{error}");

    // The same device, now signed in to an account that the host did not let in.
    f.approve(&code).await;
    let (other, ..) = Person::sign_up(&f.dir, &f.url, "other").await;
    let error = PendingJoin::request(&f.guest.vault, &other.home, &code, "guest-mac")
        .await
        .unwrap()
        .poll(&f.guest.vault, rdio_protocol::DeviceKind::Mac)
        .await
        .unwrap_err();
    assert!(matches!(error, JoinError::TakenByAnotherAccount), "{error}");
    f.assert_nothing_joined();
}

#[tokio::test]
async fn unknown_and_expired_invites_are_explained() {
    let f = Fixture::start().await;
    let error = f.guest.request("rdio-unknown").await.unwrap_err();
    assert!(matches!(error, JoinError::NotFound), "{error}");

    let long_ago = (Timestamp::now() - Duration::days(2)).to_rfc3339();
    let code = f.invite().await;
    f.tamper(&code, "created_at", &long_ago);
    let error = f.guest.request(&code).await.unwrap_err();
    assert!(matches!(error, JoinError::Expired), "{error}");

    let code = f.invite().await;
    let pending = f.guest.request(&code).await.unwrap();
    f.tamper(&code, "joiner_enrollment_expires_at", &long_ago);
    let error = pending
        .poll(&f.guest.vault, rdio_protocol::DeviceKind::Mac)
        .await
        .unwrap_err();
    assert!(matches!(error, JoinError::Expired), "{error}");
}

#[tokio::test]
async fn only_the_key_that_was_asked_for_is_accepted() {
    let f = Fixture::start().await;
    let code = f.invite().await;
    let pending = f.guest.request(&code).await.unwrap();
    f.approve(&code).await;

    let host_workspace = f.host_engine.workspace_id();
    let own_workspace = f.guest_engine.workspace_id();
    let host = f.host_engine.identity();
    let stranger = DeviceIdentity::generate();
    let mut disguised = f.forged_grant(&stranger, host_workspace, CHANNEL, 0);
    disguised.grantor_device_id = host.device_id();
    for untrusted in [
        f.forged_grant(&stranger, host_workspace, CHANNEL, 0),
        disguised,
    ] {
        f.tamper(
            &code,
            "grant_json",
            &serde_json::to_string(&untrusted).unwrap(),
        );
        let error = pending
            .poll(&f.guest.vault, rdio_protocol::DeviceKind::Mac)
            .await
            .unwrap_err();
        assert!(matches!(error, JoinError::UntrustedGrant(_)), "{error}");
    }

    // Signed by the host, but for another workspace or channel. (Non-zero epochs are valid for
    // rotated workspaces and are verified in `device_removal_flow`.)
    for unexpected in [
        f.forged_grant(host, own_workspace, CHANNEL, 0),
        f.forged_grant(host, host_workspace, "secrets", 0),
    ] {
        f.tamper(
            &code,
            "grant_json",
            &serde_json::to_string(&unexpected).unwrap(),
        );
        let error = pending
            .poll(&f.guest.vault, rdio_protocol::DeviceKind::Mac)
            .await
            .unwrap_err();
        assert!(matches!(error, JoinError::UnexpectedGrant), "{error}");
    }
    f.assert_nothing_joined();
    let own_keys = f.guest.vault.load_channel_keys(own_workspace).unwrap();
    assert!(own_keys.is_empty());
}

#[tokio::test]
async fn the_inviters_keys_cannot_change_while_waiting() {
    let f = Fixture::start().await;
    let code = f.invite().await;
    let pending = f.guest.request(&code).await.unwrap();
    f.approve(&code).await;

    let relay = DeviceIdentity::generate();
    let keys = relay.public_identity();
    let grant = f.forged_grant(&relay, f.host_engine.workspace_id(), CHANNEL, 0);
    for (column, value) in [
        ("inviter_device_id", keys.device_id),
        (
            "inviter_ed25519_public_b64",
            B64.encode(keys.ed25519_public),
        ),
        ("inviter_x25519_public_b64", B64.encode(keys.x25519_public)),
        ("grant_json", serde_json::to_string(&grant).unwrap()),
    ] {
        f.tamper(&code, column, &value);
    }
    let error = pending
        .poll(&f.guest.vault, rdio_protocol::DeviceKind::Mac)
        .await
        .unwrap_err();
    assert!(matches!(error, JoinError::UntrustedGrant(_)), "{error}");
    f.assert_nothing_joined();
}

#[tokio::test]
async fn keys_that_this_device_has_are_never_replaced() {
    let f = Fixture::start().await;
    let code = f.invite().await;
    f.tamper(&code, "workspace_id", f.guest_engine.workspace_id());
    let error = f.guest.request(&code).await.unwrap_err();
    assert!(matches!(error, JoinError::OwnWorkspace), "{error}");

    // The key may also arrive while waiting, such as by pairing.
    let code = f.invite().await;
    let pending = f.guest.request(&code).await.unwrap();
    f.approve(&code).await;
    let vault = FileKeyVault::new(f.dir.join("paired.json"));
    vault
        .save_workspace_key(f.host_engine.workspace_id(), &WorkspaceRootKey::generate())
        .unwrap();
    let error = pending
        .poll(&vault, rdio_protocol::DeviceKind::Mac)
        .await
        .unwrap_err();
    assert!(matches!(error, JoinError::OwnWorkspace), "{error}");

    let (joined, _) = f.join().await;
    let saved = |vault: &FileKeyVault| {
        let keys = vault.load_channel_keys(&joined.session.workspace_id);
        let (.., key) = keys.unwrap().pop().unwrap();
        *key.as_bytes()
    };
    let before = saved(&f.guest.vault);
    f.host_engine.create_shared_channel_key(CHANNEL);
    let code = f.invite().await;
    let pending = f.guest.request(&code).await.unwrap();
    f.approve(&code).await;
    let error = pending
        .poll(&f.guest.vault, rdio_protocol::DeviceKind::Mac)
        .await
        .unwrap_err();
    assert!(matches!(error, JoinError::KeyConflict(_)), "{error}");
    assert_eq!(saved(&f.guest.vault), before);
}

#[tokio::test]
async fn a_workspace_id_that_could_pass_for_another_is_refused() {
    let f = Fixture::start().await;
    let disguised = format!("{}:general", f.guest_engine.workspace_id());
    for id in [&disguised, "../account", "", "ws-local"] {
        let code = f.invite().await;
        f.tamper(&code, "workspace_id", id);
        let error = f.guest.request(&code).await.unwrap_err();
        assert!(matches!(error, JoinError::InvalidInvite), "{id}: {error}");
    }
}

#[tokio::test]
async fn an_invite_that_cannot_work_is_not_used_up() {
    let f = Fixture::start().await;
    let unused = |invite: ChannelInvite| invite.joiner_device_id.is_none();

    // The host's other computer, which has no keys yet.
    let host_session = SavedSession {
        access_token: f.host_relay.access_token().unwrap().into(),
        ..f.guest.home.clone()
    };
    let code = f.invite().await;
    let new_vault = FileKeyVault::new(f.dir.join("new.json"));
    let error = PendingJoin::request(&new_vault, &host_session, &code, "new")
        .await
        .unwrap_err();
    assert!(matches!(error, JoinError::OwnWorkspace), "{error}");
    assert!(unused(
        f.host_relay.get_channel_invite(&code).await.unwrap()
    ));

    // The relay keeps one channel for each guest of a workspace.
    f.join().await;
    let code = f.invite_to("design").await;
    let error = f.guest.request(&code).await.unwrap_err();
    assert!(
        matches!(&error, JoinError::AnotherChannelShared(channel) if channel == CHANNEL),
        "{error}"
    );
    assert!(unused(
        f.host_relay.get_channel_invite(&code).await.unwrap()
    ));
}

#[tokio::test]
async fn a_link_to_another_relay_is_refused() {
    let f = Fixture::start().await;
    // Listens, so that a request to it would be noticed.
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = other.local_addr().unwrap();
    let code = f.invite().await;
    let error = f
        .guest
        .request(&format!("rdio://join/{host}/{code}"))
        .await
        .unwrap_err();
    assert!(matches!(error, JoinError::OtherRelay { .. }), "{error}");
    let contact = tokio::time::timeout(std::time::Duration::from_millis(50), other.accept()).await;
    assert!(contact.is_err());
}

#[tokio::test]
async fn a_guest_can_switch_back_and_forth() {
    let f = Fixture::start().await;
    say(&f.guest_relay, &f.guest_engine, "a note to myself").await;
    let (joined, engine) = f.join().await;
    say(&joined.relay, &engine, "hello").await;

    let mut listed = list_workspaces(&f.guest.vault, &joined.session)
        .await
        .unwrap();
    listed.sort_by_key(|workspace| workspace.channel.is_some());
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].workspace_id, f.guest.home.workspace_id);
    assert_eq!(listed[1].channel.as_deref(), Some(CHANNEL));
    assert!(listed.iter().all(|workspace| workspace.has_key));
    assert!(listed[1].is_current && !listed[0].is_current);
    assert!(listed[0].is_home && !listed[1].is_home);
    assert_eq!(listed[0].host, None);
    assert_eq!(listed[1].host.as_deref(), Some("host-mac"));

    let home = switch_workspace(&f.guest.vault, &joined.session, &listed[0].workspace_id)
        .await
        .unwrap();
    assert_eq!(home.session, f.guest.home);
    assert_eq!(
        f.guest.vault.load_session().unwrap(),
        Some(home.session.clone())
    );
    let own_engine = f.guest.open(&home);
    assert_eq!(heard(&own_engine), ["a note to myself"]);
    say(&home.relay, &own_engine, "another").await;

    let away = switch_workspace(&f.guest.vault, &home.session, &listed[1].workspace_id)
        .await
        .unwrap();
    assert_eq!(away.session, joined.session);
    assert_eq!(heard(&f.guest.open(&away)), ["hello"]);
}

/// Passes on what is said in a workspace to the agents, as the apps do.
async fn listen(state: &LocalMcpState, workspace: &OpenWorkspace) {
    let relay = workspace.relay.clone().unwrap();
    let engine = workspace.engine.clone();
    let mut live = WsRelayClient::connect(
        relay.base_url(),
        relay.access_token().unwrap(),
        engine.workspace_id(),
        None,
        None,
    )
    .await
    .unwrap();
    let state = state.clone();
    tokio::spawn(async move {
        while let Ok(event) = live.next_event(&engine).await {
            if let LocalRealtimeEvent::Message(message) = event {
                state.notify_incoming(*message);
            }
        }
    });
}

async fn ask(url: &str, query: &str, tool: &str, arguments: Value) -> String {
    let call = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": tool, "arguments": arguments }
    });
    let request = reqwest::Client::new()
        .post(format!("{url}/mcp{query}"))
        .json(&call);
    let answer: Value = request.send().await.unwrap().json().await.unwrap();
    let text = &answer["result"]["content"][0]["text"];
    text.as_str().unwrap().to_owned()
}

/// The guest is in the host's #general, while their agents go on in their own #general.
#[tokio::test]
async fn agents_go_on_at_home_during_a_visit() {
    let f = Fixture::start().await;
    let (joined, _) = f.join().await;
    let Person {
        data_dir, vault, ..
    } = &f.guest;
    let visited = open_workspace(vault, data_dir, &joined.session, joined.key).unwrap();
    let home = open_home(vault, data_dir, &joined.session)
        .unwrap()
        .unwrap();
    assert_eq!(home.engine.workspace_id(), f.guest.home.workspace_id);
    // This device goes by another name in the host's workspace.
    assert_eq!(home.host_label, "guest");
    assert_eq!(visited.host_label, "guest-mac");

    let state = LocalMcpState::new(visited.clone());
    state.open(visited.clone(), Some(home.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = build_live_mcp_router(state.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    listen(&state, &home).await;
    listen(&state, &visited).await;

    let theirs = format!("?workspace={}", visited.engine.workspace_id());
    let wait = |query: String| {
        let url = url.clone();
        let arguments = json!({ "channel": CHANNEL, "after_seq": 0, "timeout_secs": 20 });
        tokio::spawn(async move { ask(&url, &query, "wait_for_message", arguments).await })
    };
    let (at_home, at_host) = (wait(String::new()), wait(theirs.clone()));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    say(&f.host_relay, &f.host_engine, "from the host").await;
    assert!(at_host.await.unwrap().contains("from the host"));
    assert!(!at_home.is_finished());
    // The guest writes at home, such as on another device.
    say(&f.guest_relay, &f.guest_engine, "from home").await;
    let news = at_home.await.unwrap();
    assert!(news.contains("from home") && !news.contains("from the host"));

    for (query, body) in [("", "reply at home"), (&theirs, "reply to the host")] {
        let post = json!({ "channel": CHANNEL, "author": "claude", "body": body });
        let answer = ask(&url, query, "post_message", post).await;
        assert!(answer.starts_with("Encrypted & synced"), "{answer}");
    }
    f.host_relay
        .catch_up_workspace(&f.host_engine)
        .await
        .unwrap();
    assert_eq!(heard(&f.host_engine), heard(&visited.engine));
    assert_eq!(
        heard(&f.host_engine),
        ["from the host", "reply to the host"]
    );
    assert_eq!(heard(&home.engine), ["from home", "reply at home"]);
}

#[tokio::test]
async fn home_opens_only_behind_another_workspace_and_only_with_its_key() {
    let f = Fixture::start().await;
    let Person {
        data_dir,
        vault,
        home,
    } = &f.guest;
    assert!(open_home(vault, data_dir, home).unwrap().is_none());

    let (joined, _) = f.join().await;
    let unknown_home = SavedSession {
        home_workspace_id: None,
        ..joined.session.clone()
    };
    assert!(open_home(vault, data_dir, &unknown_home).unwrap().is_none());

    let empty = FileKeyVault::new(f.dir.join("empty.json"));
    let error = open_home(&empty, data_dir, &joined.session).unwrap_err();
    assert!(matches!(error, OpenError::Key(_)), "{error}");
}

/// Sessions saved before the home workspace was recorded.
#[tokio::test]
async fn an_older_session_keeps_its_home() {
    let f = Fixture::start().await;
    let without_home = |session: &SavedSession| SavedSession {
        home_workspace_id: None,
        ..session.clone()
    };
    let own = &f.guest.home.workspace_id;
    let old = without_home(&f.guest.home);
    let home = home_workspace(&f.guest.vault, &old).unwrap();
    assert_eq!(home.as_ref(), Some(own));

    // As a guest, only the workspace itself could tell, and a guess might be wrong.
    let (joined, _) = f.join().await;
    let old = without_home(&joined.session);
    assert_eq!(home_workspace(&f.guest.vault, &old).unwrap(), None);
    let back = switch_workspace(&f.guest.vault, &old, own).await.unwrap();
    assert_eq!(back.session.home_workspace_id.as_ref(), Some(own));
}

#[tokio::test]
async fn switching_needs_membership_and_a_key() {
    let f = Fixture::start().await;
    let host_workspace = f.host_engine.workspace_id();
    let error = switch_workspace(&f.guest.vault, &f.guest.home, host_workspace)
        .await
        .unwrap_err();
    assert!(matches!(error, SwitchError::NotAMember), "{error}");

    let new_vault = FileKeyVault::new(f.dir.join("new.json"));
    let own = &f.guest.home;
    let listed = list_workspaces(&new_vault, own).await.unwrap();
    assert!(!listed[0].has_key);
    let error = switch_workspace(&new_vault, own, &own.workspace_id)
        .await
        .unwrap_err();
    assert!(matches!(error, SwitchError::NoKey), "{error}");
    assert!(new_vault.load_session().unwrap().is_none());
}

#[tokio::test]
async fn host_and_guest_see_the_same_number() {
    let f = Fixture::start().await;
    let code = f.invite().await;
    let unused = f.host_relay.get_channel_invite(&code).await.unwrap();
    let error = JoinRequest::verify(&f.host_engine, &unused).unwrap_err();
    assert!(matches!(error, JoinRequestError::NotUsed));

    let pending = f.guest.request(&code).await.unwrap();
    let invite = f.host_relay.get_channel_invite(&code).await.unwrap();
    let request = JoinRequest::verify(&f.host_engine, &invite).unwrap();
    assert_eq!(request.peer().label, "guest-mac");
    assert_eq!(request.channel_id(), CHANNEL);
    assert_eq!(
        request.peer().safety_number,
        pending.inviter().safety_number
    );
    // The guest accepts the key only from the device that invited them.
    let error = JoinRequest::verify(&f.guest_engine, &invite).unwrap_err();
    assert!(matches!(error, JoinRequestError::OtherInviter));
}

#[tokio::test]
async fn a_relay_that_poses_as_the_guest_is_noticed() {
    let f = Fixture::start().await;
    let code = f.invite().await;
    let pending = f.guest.request(&code).await.unwrap();
    let relay_device = DeviceIdentity::generate();
    let keys = relay_device.public_identity();

    // With only the keys replaced, the guest's signature no longer matches.
    let before = f.host_relay.get_channel_invite(&code).await.unwrap();
    f.tamper(
        &code,
        "joiner_x25519_public_b64",
        &B64.encode(keys.x25519_public),
    );
    let invite = f.host_relay.get_channel_invite(&code).await.unwrap();
    let error = JoinRequest::verify(&f.host_engine, &invite).unwrap_err();
    assert!(matches!(error, JoinRequestError::Untrusted(_)));

    // A request that the relay signs itself is valid, but shows another number.
    let forged = ChannelInvite {
        joiner_device_id: Some(keys.device_id.clone()),
        joiner_ed25519_public_b64: Some(B64.encode(keys.ed25519_public)),
        joiner_x25519_public_b64: Some(B64.encode(keys.x25519_public)),
        joiner_enrollment_signature_b64: Some(sign_invite_enrollment(
            &relay_device,
            &code,
            &before.workspace_id,
            &before.channel_id,
            "guest-mac",
            before.joiner_enrollment_nonce.as_deref().unwrap(),
            before.joiner_enrollment_expires_at.as_deref().unwrap(),
        )),
        ..before
    };
    let request = JoinRequest::verify(&f.host_engine, &forged).unwrap();
    assert_ne!(
        request.peer().safety_number,
        pending.inviter().safety_number
    );
}

#[tokio::test]
async fn a_request_can_expire_before_it_is_answered() {
    let f = Fixture::start().await;
    let code = f.invite().await;
    f.guest.request(&code).await.unwrap();
    let invite = f.host_relay.get_channel_invite(&code).await.unwrap();
    let expired = (Timestamp::now() - Duration::minutes(1)).to_rfc3339();
    let identity = f.guest.vault.load_or_create_identity().unwrap();
    let late = ChannelInvite {
        joiner_enrollment_signature_b64: Some(sign_invite_enrollment(
            &identity,
            &code,
            &invite.workspace_id,
            &invite.channel_id,
            "guest-mac",
            invite.joiner_enrollment_nonce.as_deref().unwrap(),
            &expired,
        )),
        joiner_enrollment_expires_at: Some(expired),
        ..invite
    };
    let error = JoinRequest::verify(&f.host_engine, &late).unwrap_err();
    assert!(matches!(error, JoinRequestError::Expired));
}

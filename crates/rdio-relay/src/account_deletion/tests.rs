//! Uses the Postgres server in `RDIO_TEST_POSTGRES_URL` if set, and SQLite otherwise.

#![allow(clippy::unwrap_used)]

use std::future::Future;

use rdio_protocol::{
    AcceptChannelInviteRequest, ChannelInvite, CreateChannelInviteRequest, DeviceRegistration,
    PublishEnvelopeRequest, RegisterDeviceRequest, RelayChannelKey, RelayChannelKeyGrant,
    SealedChannelKey, SubmitPairingBundle, SubmitPairingRequest, Timestamp,
};
use time::Duration;
use uuid::Uuid;

use super::*;
use crate::{push::PushTarget, storage::Transfer, RelayDb};

/// An owner with a workspace, and a guest of its channel "shared". Every ID contains `id`, because
/// tests share the Postgres database.
struct Relay {
    db: RelayDb,
    id: String,
    owner: String,
    guest: String,
    workspace: String,
}

impl Relay {
    async fn new() -> Self {
        let id = Uuid::now_v7().to_string();
        let db = match std::env::var("RDIO_TEST_POSTGRES_URL") {
            Ok(url) => RelayDb::connect_postgres(&url).await.unwrap(),
            Err(_) => {
                RelayDb::open(&std::env::temp_dir().join(format!("rdio-gone-{id}.db"))).unwrap()
            }
        };
        let owner = sign_up(&db, "owner", &id).await;
        let guest = sign_up(&db, "guest", &id).await;
        let workspace = db.create_workspace(&owner, "Home").await.unwrap();
        let relay = Self {
            db,
            owner,
            guest,
            workspace: workspace.workspace_id,
            id,
        };
        let mac = device(&relay.device("mac"));
        relay
            .db
            .register_device(&relay.workspace, &relay.owner, &mac)
            .await
            .unwrap();
        let invite = relay.invite().await.unwrap();
        relay.accept(&invite, &relay.guest).await.unwrap();
        relay.grant(&invite).await.unwrap();
        relay
    }

    fn device(&self, name: &str) -> String {
        format!("{name}-{}", self.id)
    }

    fn token(&self, name: &str) -> String {
        format!("{name}-token-{}", self.id)
    }

    async fn invite(&self) -> Result<String, String> {
        let invite = CreateChannelInviteRequest {
            inviter_device_id: self.device("mac"),
            inviter_label: "mac".into(),
            inviter_ed25519_public_b64: "e".into(),
            inviter_x25519_public_b64: "x".into(),
            wakeup_policy: "approve_first".into(),
            max_turns: 10,
        };
        let invite = self
            .db
            .create_channel_invite(&self.workspace, "shared", &invite)
            .await;
        Ok(invite?.invite_code)
    }

    /// Accepts with the guest's phone.
    async fn accept(&self, invite: &str, account: &str) -> Result<ChannelInvite, String> {
        let phone = device(&self.device("phone"));
        let acceptance = AcceptChannelInviteRequest {
            device_id: phone.device_id,
            label: phone.label,
            ed25519_public_b64: phone.ed25519_public_b64,
            x25519_public_b64: phone.x25519_public_b64,
            enrollment_nonce: "nonce".into(),
            enrollment_expires_at: (Timestamp::now() + Duration::hours(1)).to_rfc3339(),
            enrollment_signature_b64: "s".into(),
        };
        self.db
            .accept_channel_invite(invite, account, &acceptance)
            .await
    }

    async fn grant(&self, invite: &str) -> Result<ChannelInvite, String> {
        let grant = RelayChannelKeyGrant {
            workspace_id: self.workspace.clone(),
            channel_id: "shared".into(),
            key_epoch: 0,
            grantor_device_id: self.device("mac"),
            recipient_device_id: self.device("phone"),
            ephemeral_x25519_public_b64: "e".into(),
            nonce_b64: "n".into(),
            ciphertext_b64: "c".into(),
            signature_b64: "s".into(),
        };
        self.db.grant_channel_invite(invite, &grant).await
    }

    async fn publish(
        &self,
        device: &str,
        account: &str,
    ) -> Result<i64, crate::publish::PublishError> {
        let message = PublishEnvelopeRequest {
            protocol_version: 1,
            workspace_id: self.workspace.clone(),
            channel_id: "shared".into(),
            message_id: Uuid::now_v7().to_string(),
            sender_device_id: self.device(device),
            key_epoch: 0,
            nonce_b64: "n".into(),
            ciphertext_b64: "c".into(),
            signature_b64: "s".into(),
        };
        let stored = self.db.insert_envelope(&message, account).await?;
        Ok(stored.seq_id)
    }

    /// Asks for the workspace key with a device, which counts as having none from then on.
    async fn ask_for_key(&self, name: &str, account: &str) -> Result<(), String> {
        let request = SubmitPairingRequest {
            device_id: self.device(name),
            label: name.into(),
            ed25519_public_b64: "e".into(),
            x25519_public_b64: "x".into(),
            signature_b64: "s".into(),
        };
        let saved = self
            .db
            .save_pairing_request(&self.workspace, account, &request)
            .await;
        saved.map(|_| ())
    }

    async fn devices(&self) -> Vec<DeviceRegistration> {
        self.db.list_devices(&self.workspace).await.unwrap()
    }

    async fn message_count(&self) -> usize {
        let messages = self.db.list_envelopes(&self.workspace, None, 0, 200).await;
        messages.unwrap().len()
    }

    async fn assert_no_trace_of(&self, value: &str) {
        assert_eq!(self.db.columns_with(value).await, Ok(vec![]));
    }
}

async fn sign_up(db: &RelayDb, name: &str, id: &str) -> String {
    let (email, token) = (
        format!("{name}-{id}@example.com"),
        format!("{name}-token-{id}"),
    );
    db.create_account(&email, "hash", &token).await.unwrap()
}

fn device(id: &str) -> RegisterDeviceRequest {
    RegisterDeviceRequest {
        device_id: id.into(),
        label: format!("label of {id}"),
        ed25519_public_b64: format!("ed of {id}"),
        x25519_public_b64: format!("x of {id}"),
        kind: rdio_protocol::DeviceKind::Unknown,
        keys_signature_b64: None,
    }
}

/// Puts something of the owner into every table.
async fn fill(relay: &Relay) {
    let (db, workspace) = (&relay.db, &relay.workspace);
    db.link_identity("apple", &relay.id, &relay.owner)
        .await
        .unwrap();
    let target = PushTarget::from_row(relay.device("push"), "sandbox");
    db.save_push_subscription(&relay.token("owner"), &relay.device("mac"), &target)
        .await
        .unwrap();
    relay.publish("mac", &relay.owner).await.unwrap();
    db.save_blob(workspace, &relay.owner, &[7; 100])
        .await
        .unwrap();
    db.add_transfer(workspace, "2026-12", Transfer::upload(100))
        .await
        .unwrap();
    db.delete_channel_envelopes(workspace, "old").await.unwrap();
    // One request is declined, one expired and one approved.
    for name in ["declined", "expired", "mini"] {
        relay.ask_for_key(name, &relay.owner).await.unwrap();
    }
    db.decline_pairing_request(workspace, &relay.device("declined"))
        .await
        .unwrap();
    let long_ago = Timestamp::now() - Duration::days(1);
    db.set_pairing_request_seen(workspace, &relay.device("expired"), long_ago)
        .await;
    let bundle = SubmitPairingBundle {
        key_epoch: 0,
        approver_device_id: relay.device("mac"),
        requester_device_id: relay.device("mini"),
        ephemeral_x25519_public_b64: "e".into(),
        nonce_b64: "n".into(),
        ciphertext_b64: "c".into(),
        signature_b64: "s".into(),
    };
    db.approve_pairing_request(workspace, &bundle)
        .await
        .unwrap();
    let key = RelayChannelKey {
        channel_id: "shared".into(),
        key_epoch: 0,
        generation: 0,
        sealed: Some(SealedChannelKey {
            nonce_b64: "n".into(),
            ciphertext_b64: "c".into(),
        }),
    };
    db.save_channel_key(workspace, &key).await.unwrap();
    let grant = RelayChannelKeyGrant {
        workspace_id: workspace.into(),
        channel_id: "shared".into(),
        key_epoch: 1,
        grantor_device_id: relay.device("mac"),
        recipient_device_id: relay.device("phone"),
        ephemeral_x25519_public_b64: "ephem".into(),
        nonce_b64: "n".into(),
        ciphertext_b64: "c".into(),
        signature_b64: "s".into(),
    };
    db.save_channel_key_grant(workspace, &relay.owner, &grant)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_owner_leaves_nothing_behind() {
    let relay = Relay::new().await;
    fill(&relay).await;
    let mentioned = relay.db.columns_with(&relay.workspace).await.unwrap();
    for table in [
        "blobs",
        "channel_invites",
        "channel_key_grants",
        "channel_keys",
        "deletions",
        "devices",
        "envelopes",
        "pairing_bundles",
        "pairing_requests",
        "workspace_members",
        "workspace_transfer",
        "workspaces",
    ] {
        let column = format!("{table}.workspace_id");
        assert!(mentioned.contains(&column), "nothing in {table} to delete");
    }

    let deleted = relay.db.delete_account(&relay.owner).await.unwrap();
    assert_eq!(
        deleted,
        Some(DeletedAccount {
            session_hashes: vec![relay.token("owner")],
            workspace_ids: vec![relay.workspace.clone()],
        })
    );
    let email = format!("owner-{}@example.com", relay.id);
    for value in [
        &relay.owner,
        &relay.workspace,
        &email,
        &relay.id,
        &relay.token("owner"),
        &relay.device("push"),
        &relay.device("mac"),
        &relay.device("phone"),
        &relay.device("declined"),
        &relay.device("expired"),
        &relay.device("mini"),
    ] {
        relay.assert_no_trace_of(value).await;
    }
    // Others keep their accounts, and doing it twice changes nothing.
    assert!(relay
        .db
        .account_owner(&relay.guest)
        .await
        .unwrap()
        .is_some());
    assert_eq!(relay.db.delete_account(&relay.owner).await, Ok(None));
}

#[tokio::test]
async fn what_a_guest_sent_stays_verifiable_without_naming_them() {
    let relay = Relay::new().await;
    let (db, workspace) = (&relay.db, &relay.workspace);
    relay.publish("phone", &relay.guest).await.unwrap();
    let tablet = device(&relay.device("tablet"));
    db.register_device(workspace, &relay.guest, &tablet)
        .await
        .unwrap();
    let file = db
        .save_blob(workspace, &relay.guest, &[7; 100])
        .await
        .unwrap();
    db.save_channel_key_grant(
        workspace,
        &relay.owner,
        &RelayChannelKeyGrant {
            workspace_id: workspace.into(),
            channel_id: "shared".into(),
            key_epoch: 1,
            grantor_device_id: relay.device("mac"),
            recipient_device_id: relay.device("phone"),
            ephemeral_x25519_public_b64: "ephem".into(),
            nonce_b64: "n".into(),
            ciphertext_b64: "c".into(),
            signature_b64: "s".into(),
        },
    )
    .await
    .unwrap();

    let deleted = db.delete_account(&relay.guest).await.unwrap().unwrap();
    assert_eq!(deleted.workspace_ids, Vec::<String>::new());
    let leftover_grants = db
        .list_channel_key_grants(
            workspace,
            &relay.owner,
            None,
            Some(&relay.device("phone")),
            0,
        )
        .await
        .unwrap();
    assert_eq!(leftover_grants, Vec::new());

    relay.assert_no_trace_of(&relay.guest).await;
    relay.assert_no_trace_of(&tablet.device_id).await;
    let phone = device(&relay.device("phone"));
    relay.assert_no_trace_of(&phone.label).await;
    assert_eq!(relay.message_count().await, 1);
    assert!(db.get_blob(workspace, &file).await.unwrap().is_some());
    let kept = relay.devices().await;
    let kept = kept
        .iter()
        .find(|d| d.device_id == phone.device_id)
        .unwrap();
    assert_eq!(kept.ed25519_public_b64, phone.ed25519_public_b64);
    assert_eq!(kept.label, "Deleted account");

    // Nobody can take over the device, and the channel still counts as shared.
    let stranger = sign_up(db, "stranger", &relay.id).await;
    assert!(db
        .register_device(workspace, &stranger, &phone)
        .await
        .is_err());
    let keys = db.list_channel_keys(workspace).await.unwrap();
    assert_eq!(keys.shared_channels.len(), 1);
}

#[tokio::test]
async fn a_kept_key_goes_with_the_last_message_it_signed() {
    let relay = Relay::new().await;
    let seq_id = relay.publish("phone", &relay.guest).await.unwrap();
    relay.db.delete_account(&relay.guest).await.unwrap();

    relay.db.purge_former_devices().await.unwrap();
    assert_eq!(relay.devices().await.len(), 2);

    // The deleted guest's phone will never confirm anything, and must not be waited for.
    let mac = relay.device("mac");
    let purged = relay
        .db
        .ack_device_delivery(&relay.workspace, &relay.owner, &mac, seq_id)
        .await;
    assert_eq!(purged, Ok(1));
    relay.db.purge_former_devices().await.unwrap();
    assert_eq!(relay.devices().await.len(), 1);
}

#[tokio::test]
async fn a_device_that_waited_for_the_workspace_key_keeps_its_messages_verifiable() {
    let relay = Relay::new().await;
    relay.publish("phone", &relay.guest).await.unwrap();
    relay.ask_for_key("phone", &relay.guest).await.unwrap();
    assert_eq!(relay.devices().await.len(), 1);

    relay.db.delete_account(&relay.guest).await.unwrap();
    relay.assert_no_trace_of(&relay.guest).await;
    assert_eq!(relay.devices().await.len(), 2);
    let open = relay.db.list_pairing_requests(&relay.workspace).await;
    assert_eq!(open.unwrap().len(), 0);
}

#[tokio::test]
async fn an_invite_waiting_for_approval_is_withdrawn() {
    let relay = Relay::new().await;
    let invite = relay.invite().await.unwrap();
    relay.accept(&invite, &relay.guest).await.unwrap();
    relay.db.delete_account(&relay.guest).await.unwrap();

    let withdrawn = relay.db.get_channel_invite(&invite).await.unwrap().unwrap();
    assert_eq!(withdrawn.status, "withdrawn");
    assert_eq!(withdrawn.joiner_label, None);
    assert!(relay.grant(&invite).await.is_err());
    assert!(relay.accept(&invite, &relay.owner).await.is_err());
}

#[tokio::test]
async fn a_deleted_account_can_store_nothing() {
    let relay = Relay::new().await;
    let invite = relay.invite().await.unwrap();
    relay.db.delete_account(&relay.guest).await.unwrap();

    let (db, workspace, guest) = (&relay.db, &relay.workspace, &relay.guest);
    assert!(relay.publish("phone", guest).await.is_err());
    assert!(db.save_blob(workspace, guest, &[7]).await.is_err());
    let phone = device(&relay.device("phone"));
    assert!(db.register_device(workspace, guest, &phone).await.is_err());
    assert!(relay.accept(&invite, guest).await.is_err());
    assert!(relay.ask_for_key("phone", guest).await.is_err());
    assert!(db.create_session(guest, "token").await.is_err());
    assert!(db.create_workspace(guest, "Again").await.is_err());
    assert!(db.link_identity("google", &relay.id, guest).await.is_err());
    relay.assert_no_trace_of(guest).await;
}

/// Repeats `request` until it fails, which it must once the account is gone.
async fn repeat<F, T, E>(request: impl Fn() -> F)
where
    F: Future<Output = Result<T, E>>,
{
    while request().await.is_ok() {
        tokio::task::yield_now().await;
    }
}

/// Runs everything that stores something in the name of `account` while the account is deleted.
async fn delete_under_load(relay: &Relay, account: &str, device_name: &str) {
    let (db, workspace) = (&relay.db, relay.workspace.as_str());
    let phone = device(&relay.device(device_name));
    let deletion = async {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(db.delete_account(account).await.unwrap().is_some());
    };
    tokio::join!(
        deletion,
        repeat(|| relay.publish(device_name, account)),
        repeat(|| relay.publish(device_name, account)),
        repeat(|| db.save_blob(workspace, account, &[7; 100])),
        repeat(|| db.register_device(workspace, account, &phone)),
        repeat(|| relay.ask_for_key(device_name, account)),
        repeat(|| async {
            db.create_session(account, &Uuid::now_v7().to_string())
                .await
        }),
        repeat(|| async {
            let subject = Uuid::now_v7().to_string();
            db.link_identity("google", &subject, account).await
        }),
        repeat(|| db.create_workspace(account, "Another")),
        repeat(|| async {
            let invite = relay.invite().await?;
            relay.accept(&invite, account).await?;
            relay.grant(&invite).await
        }),
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_reappears_when_an_owner_is_deleted_while_busy() {
    for _ in 0..10 {
        let relay = Relay::new().await;
        tokio::join!(
            delete_under_load(&relay, &relay.owner, "mac"),
            // The guest is busy too, until the workspace is gone.
            repeat(|| relay.publish("phone", &relay.guest)),
            repeat(|| relay
                .db
                .save_blob(&relay.workspace, &relay.guest, &[7; 100])),
        );
        relay.assert_no_trace_of(&relay.owner).await;
        relay.assert_no_trace_of(&relay.workspace).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_message_keeps_its_key_when_a_guest_is_deleted_while_busy() {
    for _ in 0..10 {
        let relay = Relay::new().await;
        delete_under_load(&relay, &relay.guest, "phone").await;
        relay.assert_no_trace_of(&relay.guest).await;
        assert!(relay.message_count().await > 0);
        let phone = relay.device("phone");
        assert!(relay.devices().await.iter().any(|d| d.device_id == phone));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_and_a_guest_can_be_deleted_at_the_same_time() {
    for _ in 0..10 {
        let relay = Relay::new().await;
        for _ in 0..5 {
            relay.publish("phone", &relay.guest).await.unwrap();
        }
        let (owner, guest) = tokio::join!(
            relay.db.delete_account(&relay.owner),
            relay.db.delete_account(&relay.guest),
        );
        assert!(owner.unwrap().is_some() && guest.unwrap().is_some());
        relay.assert_no_trace_of(&relay.workspace).await;
        relay.assert_no_trace_of(&relay.guest).await;
    }
}

//! Uses the Postgres server in `RDIO_TEST_POSTGRES_URL` if set, and SQLite otherwise.

#![allow(clippy::unwrap_used)]

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use rdio_protocol::{SealedRootKey, SubmitPairingBundle};
use serde_json::json;
use uuid::Uuid;

use super::*;
use crate::{auth::hash_token, blob_routes::tests::Fixture};

/// Signs in to the owner's account once more.
async fn sign_in(relay: &Fixture) -> String {
    let token = format!("session-{}", Uuid::now_v7());
    let owner = relay.db.session_account(&hash_token(&relay.owner)).await;
    let account = owner.unwrap().unwrap();
    relay
        .db
        .create_session(&account, &hash_token(&token))
        .await
        .unwrap();
    token
}

async fn register(relay: &Fixture, token: &str, device: &str) -> StatusCode {
    let request = json!({
        "device_id": device, "label": device, "ed25519_public_b64": "e", "x25519_public_b64": "x",
    });
    relay.post(token, "devices", &request).await.status
}

fn owner_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(key: &SigningKey) -> String {
    B64.encode(key.verifying_key().to_bytes())
}

/// A removal that fits the workspace as it is now, not signed yet.
async fn removal(relay: &Fixture) -> RemoveDeviceRequest {
    let epoch = relay.db.list_key_changes(&relay.workspace, 0).await;
    let messages = relay.get(&relay.owner, "envelopes").await.json();
    let last = messages["envelopes"].as_array().unwrap().last().cloned();
    let new_epoch = u32::try_from(epoch.unwrap().len()).unwrap() + 1;
    RemoveDeviceRequest {
        new_epoch,
        last_seq_id: last.map_or(0, |message| message["seq_id"].as_i64().unwrap()),
        withdrawn_owner_pubkey_b64: None,
        key_bundles: vec![SubmitPairingBundle {
            key_epoch: new_epoch,
            approver_device_id: "mac".into(),
            requester_device_id: "tablet".into(),
            ephemeral_x25519_public_b64: "e".into(),
            nonce_b64: "n".into(),
            ciphertext_b64: "c".into(),
            signature_b64: "s".into(),
        }],
        former_key: SealedRootKey {
            nonce_b64: "n".into(),
            ciphertext_b64: "c".into(),
        },
        signed_at: "2026-12-28T00:00:00+00:00".into(),
        owner_pubkey_b64: String::new(),
        signature_b64: String::new(),
    }
}

fn sign(
    relay: &Fixture,
    device: &str,
    key: &SigningKey,
    mut request: RemoveDeviceRequest,
) -> RemoveDeviceRequest {
    let keys = removal_keys_bytes(&request.key_bundles, &request.former_key);
    let hash: [u8; 32] = Sha256::digest(keys).into();
    let payload = request
        .statement(&relay.workspace, device, &hash)
        .signing_payload();
    request.owner_pubkey_b64 = public(key);
    request.signature_b64 = B64.encode(key.sign(&payload).to_bytes());
    request
}

async fn send(
    relay: &Fixture,
    token: &str,
    device: &str,
    request: &RemoveDeviceRequest,
) -> StatusCode {
    let request = serde_json::to_value(request).unwrap();
    let path = format!("devices/{device}/removal");
    relay.post(token, &path, &request).await.status
}

/// Registers the owner's key if there is none yet.
async fn with_owner_key(relay: &Fixture) -> SigningKey {
    let owner = relay.db.session_account(&hash_token(&relay.owner)).await;
    let (owner, key) = (owner.unwrap().unwrap(), owner_key(1));
    let added = relay.db.add_first_owner_key(&owner, &public(&key)).await;
    added.unwrap();
    key
}

async fn remove(relay: &Fixture, token: &str, device: &str) -> StatusCode {
    let key = with_owner_key(relay).await;
    let request = sign(relay, device, &key, removal(relay).await);
    send(relay, token, device, &request).await
}

async fn ask_to_pair(relay: &Fixture, device: &str) -> StatusCode {
    let request = json!({
        "device_id": device, "label": device, "ed25519_public_b64": "e",
        "x25519_public_b64": "x", "signature_b64": "s",
    });
    let reply = relay.post(&relay.owner, "pairing/requests", &request);
    reply.await.status
}

async fn publish(relay: &Fixture, token: &str, device: &str) -> StatusCode {
    let epoch = relay.db.list_key_changes(&relay.workspace, 0).await;
    let epoch = epoch.unwrap().len();
    let message = json!({
        "protocol_version": 1, "workspace_id": relay.workspace, "channel_id": "home",
        "message_id": Uuid::now_v7(), "sender_device_id": device, "key_epoch": epoch,
        "nonce_b64": "n", "ciphertext_b64": "c", "signature_b64": "s",
    });
    relay.post(token, "envelopes", &message).await.status
}

async fn can_read(relay: &Fixture, token: &str) -> bool {
    relay.get(token, "envelopes").await.status == StatusCode::OK
}

/// The listed devices, and whether each was removed.
async fn listed(relay: &Fixture) -> Vec<(String, bool)> {
    let devices = relay.db.list_devices(&relay.workspace).await.unwrap();
    devices
        .into_iter()
        .map(|device| (device.device_id, device.is_removed))
        .collect()
}

#[tokio::test]
async fn a_removed_device_is_signed_out_and_the_others_are_not() {
    let relay = Fixture::new().await;
    let (lost, tablet) = (sign_in(&relay).await, sign_in(&relay).await);
    for (token, device) in [(&relay.owner, "mac"), (&lost, "lost"), (&tablet, "tablet")] {
        assert_eq!(register(&relay, token, device).await, StatusCode::CREATED);
    }
    let mut logouts = relay.hub.watch_logouts();

    assert_eq!(
        remove(&relay, &relay.owner, "lost").await,
        StatusCode::NO_CONTENT
    );
    assert!(!can_read(&relay, &lost).await);
    assert!(can_read(&relay, &tablet).await);
    assert!(can_read(&relay, &relay.owner).await);
    assert_eq!(logouts.try_recv().unwrap(), hash_token(&lost));
    assert!(logouts.try_recv().is_err());
}

#[tokio::test]
async fn a_session_that_never_named_its_device_is_signed_out_too() {
    let relay = Fixture::new().await;
    let (unknown, lost) = (sign_in(&relay).await, sign_in(&relay).await);
    register(&relay, &lost, "lost").await;

    // The session that asks has not named its device either, and stays.
    assert_eq!(
        remove(&relay, &relay.owner, "lost").await,
        StatusCode::NO_CONTENT
    );
    assert!(!can_read(&relay, &unknown).await);
    assert!(!can_read(&relay, &lost).await);
    assert!(can_read(&relay, &relay.owner).await);
    assert!(can_read(&relay, &relay.guest).await);
}

#[tokio::test]
async fn a_removed_device_cannot_come_back_under_its_id() {
    let relay = Fixture::new().await;
    register(&relay, &relay.owner, "mac").await;
    register(&relay, &relay.owner, "lost").await;
    assert_eq!(
        publish(&relay, &relay.owner, "lost").await,
        StatusCode::CREATED
    );
    remove(&relay, &relay.owner, "lost").await;

    // As if whoever has it signed in to the account again.
    let again = sign_in(&relay).await;
    assert_eq!(
        register(&relay, &again, "lost").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(publish(&relay, &again, "lost").await, StatusCode::FORBIDDEN);
    assert_eq!(ask_to_pair(&relay, "lost").await, StatusCode::FORBIDDEN);
    assert_eq!(
        publish(&relay, &relay.owner, "mac").await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn a_removed_device_stays_listed_so_its_messages_can_be_checked() {
    let relay = Fixture::new().await;
    register(&relay, &relay.owner, "mac").await;
    register(&relay, &relay.owner, "lost").await;
    remove(&relay, &relay.owner, "lost").await;
    let listed = listed(&relay).await;
    assert!(listed.contains(&("lost".into(), true)), "{listed:?}");
    assert!(listed.contains(&("mac".into(), false)), "{listed:?}");
}

#[tokio::test]
async fn removing_twice_succeeds_and_an_unknown_device_is_not_found() {
    let relay = Fixture::new().await;
    register(&relay, &relay.owner, "lost").await;
    for _ in 0..2 {
        assert_eq!(
            remove(&relay, &relay.owner, "lost").await,
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(
        remove(&relay, &relay.owner, "nothing").await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn nobody_removes_the_device_of_somebody_else() {
    let relay = Fixture::new().await;
    register(&relay, &relay.owner, "mac").await;
    for token in [&relay.guest, &relay.stranger] {
        assert_eq!(remove(&relay, token, "mac").await, StatusCode::FORBIDDEN);
    }
    // "phone" belongs to the guest.
    assert_eq!(
        remove(&relay, &relay.owner, "phone").await,
        StatusCode::NOT_FOUND
    );
    assert!(listed(&relay).await.iter().all(|(_, removed)| !removed));
    assert!(can_read(&relay, &relay.guest).await);
}

#[tokio::test]
async fn a_session_without_the_owners_signature_removes_nothing() {
    let relay = Fixture::new().await;
    register(&relay, &relay.owner, "mac").await;
    register(&relay, &relay.owner, "lost").await;
    let request = removal(&relay).await;
    // Nobody can sign before a key was registered.
    let key = owner_key(1);
    let signed = sign(&relay, "mac", &key, request.clone());
    let refused = StatusCode::FORBIDDEN;
    assert_eq!(send(&relay, &relay.owner, "mac", &signed).await, refused);

    with_owner_key(&relay).await;
    let forged = sign(&relay, "mac", &owner_key(2), request.clone());
    assert_eq!(send(&relay, &relay.owner, "mac", &forged).await, refused);
    // Signed for another device, or changed afterwards.
    assert_eq!(send(&relay, &relay.owner, "lost", &signed).await, refused);
    let mut changed = signed.clone();
    changed.key_bundles.clear();
    assert_eq!(send(&relay, &relay.owner, "mac", &changed).await, refused);
    assert!(listed(&relay).await.iter().all(|(_, removed)| !removed));
    assert_eq!(
        send(&relay, &relay.owner, "mac", &signed).await,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn a_removal_replaces_the_key_and_can_be_repeated() {
    let relay = Fixture::new().await;
    register(&relay, &relay.owner, "mac").await;
    register(&relay, &relay.owner, "lost").await;
    let key = with_owner_key(&relay).await;
    let request = sign(&relay, "lost", &key, removal(&relay).await);
    for _ in 0..2 {
        assert_eq!(
            send(&relay, &relay.owner, "lost", &request).await,
            StatusCode::NO_CONTENT
        );
    }
    let changes = relay.get(&relay.owner, "key-changes").await.json();
    let changes: Vec<KeyChange> = serde_json::from_value(changes).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].removed_device_id, "lost");
    assert_eq!(changes[0].removal.signature_b64, request.signature_b64);
    let missed = relay.get(&relay.owner, "key-changes?after_epoch=1").await;
    assert_eq!(missed.json(), json!([]));
    let guest = relay.get(&relay.guest, "key-changes").await;
    assert_eq!(guest.status, StatusCode::FORBIDDEN);
    // Sealed with the new key.
    assert_eq!(
        publish(&relay, &relay.owner, "mac").await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn a_removal_counts_only_for_the_workspace_as_it_was_signed() {
    let relay = Fixture::new().await;
    register(&relay, &relay.owner, "mac").await;
    register(&relay, &relay.owner, "lost").await;
    let key = with_owner_key(&relay).await;
    let request = removal(&relay).await;
    publish(&relay, &relay.owner, "mac").await;
    let now = removal(&relay).await;
    assert!(now.last_seq_id > request.last_seq_id);

    let with = |new_epoch: u32, last_seq_id: i64| {
        let mut request = now.clone();
        (request.new_epoch, request.last_seq_id) = (new_epoch, last_seq_id);
        request.key_bundles[0].key_epoch = new_epoch;
        sign(&relay, "lost", &key, request)
    };
    let (last, epoch) = (now.last_seq_id, now.new_epoch);
    for outdated in [
        with(epoch, request.last_seq_id),
        with(epoch, last + MAX_SEQ_AHEAD + 1),
        with(epoch - 1, last),
        with(epoch + 1, last),
    ] {
        assert_eq!(
            send(&relay, &relay.owner, "lost", &outdated).await,
            StatusCode::CONFLICT
        );
    }
    assert!(listed(&relay).await.iter().all(|(_, removed)| !removed));
    // Messages may arrive while the owner signs.
    assert_eq!(
        send(
            &relay,
            &relay.owner,
            "lost",
            &with(epoch, last + MAX_SEQ_AHEAD)
        )
        .await,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn the_owner_key_of_a_removed_device_stops_counting() {
    let relay = Fixture::new().await;
    for device in ["mac", "lost", "other"] {
        register(&relay, &relay.owner, device).await;
    }
    let key = with_owner_key(&relay).await;
    for withdrawn in [public(&key), format!("  {}  ", public(&key))] {
        let mut own = removal(&relay).await;
        own.withdrawn_owner_pubkey_b64 = Some(withdrawn);
        let own = sign(&relay, "lost", &key, own);
        assert_eq!(
            send(&relay, &relay.owner, "lost", &own).await,
            StatusCode::BAD_REQUEST
        );
    }

    let lost_key = owner_key(9);
    let owner = relay.db.session_account(&hash_token(&relay.owner)).await;
    let owner = owner.unwrap().unwrap();
    relay
        .db
        .add_owner_key(&owner, &public(&lost_key))
        .await
        .unwrap();
    let mut request = removal(&relay).await;
    request.withdrawn_owner_pubkey_b64 = Some(public(&lost_key));
    let request = sign(&relay, "lost", &key, request);
    assert_eq!(
        send(&relay, &relay.owner, "lost", &request).await,
        StatusCode::NO_CONTENT
    );
    let revenge = sign(&relay, "mac", &lost_key, removal(&relay).await);
    assert_eq!(
        send(&relay, &relay.owner, "mac", &revenge).await,
        StatusCode::FORBIDDEN
    );
}

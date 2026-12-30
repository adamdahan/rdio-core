//! End-to-end device removal, signed encryption key publication, key-change sync, and
//! `KeyReplaced` re-encryption/resend over a real `rdio-relay` HTTP server.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

mod common;

use std::path::PathBuf;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rdio_core::{
    device_removal::{execute_device_removal, prepare_device_removal, PreparedRemoval},
    FileKeyVault, KeyVault as _, LocalStore, RdioEngine, RelayClient, SyncError,
};
use rdio_crypto::{owner_key_fingerprint, DeviceIdentity, WorkspaceRootKey};
use rdio_protocol::{
    DeviceKind, OwnershipProof, PlaintextMessagePayload, RegisterOwnerKeyRequest,
    RemoveDeviceRequest,
};
use rdio_relay::{build_router, AppState, RelayDb, SocialSignIn, WorkspaceHub};
use uuid::Uuid;

const PASSWORD: &str = "correct-horse-battery";
const EMAIL: &str = "owner@example.com";

fn pub_b64(key: &DeviceIdentity) -> String {
    B64.encode(key.public_identity().ed25519_public)
}

fn sign_removal(prepared: PreparedRemoval, owner: &DeviceIdentity) -> RemoveDeviceRequest {
    let payload = prepared.statement_payload();
    let signature_b64 = B64.encode(owner.sign_detached(&payload));
    prepared.finish(pub_b64(owner), signature_b64)
}

struct Peer {
    relay: RelayClient,
    engine: RdioEngine,
    vault: FileKeyVault,
    db_path: PathBuf,
    label: String,
}

impl Peer {
    fn restart(&self) -> RdioEngine {
        let key = self
            .vault
            .load_workspace_key(self.engine.workspace_id())
            .unwrap()
            .unwrap();
        let (signing, agreement) = self.engine.identity().export_secret_bytes();
        let identity = DeviceIdentity::from_raw_bytes(signing, agreement);
        let store = LocalStore::open(&self.db_path).unwrap();
        RdioEngine::new(
            self.engine.workspace_id(),
            0,
            identity,
            key,
            store,
            &self.label,
        )
        .unwrap()
        .with_saved_keys(&self.vault)
        .unwrap()
    }
}

struct Cluster {
    dir: PathBuf,
    relay_db: PathBuf,
    url: String,
    workspace_id: String,
    root_key: WorkspaceRootKey,
    owner: DeviceIdentity,
}

impl Cluster {
    async fn start() -> Self {
        let dir = std::env::temp_dir().join(format!("rdio-removal-flow-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let relay_db = dir.join("relay.db");
        let url = common::serve(build_router(AppState {
            db: RelayDb::open(&relay_db).unwrap(),
            hub: WorkspaceHub::default(),
            social: SocialSignIn::default(),
        }))
        .await;
        let auth = RelayClient::new(&url, None)
            .signup(EMAIL, PASSWORD)
            .await
            .unwrap();
        let relay = RelayClient::new(&url, Some(auth.access_token.clone()));
        let workspace = relay.create_workspace("Home").await.unwrap();

        let owner = DeviceIdentity::generate();
        let register_owner = RegisterOwnerKeyRequest {
            owner_pubkey_b64: pub_b64(&owner),
            proof: OwnershipProof::Password {
                password: PASSWORD.into(),
            },
        };
        let resp = reqwest::Client::new()
            .post(format!("{url}/v1/account/owner-key"))
            .header("Authorization", format!("Bearer {}", auth.access_token))
            .json(&register_owner)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{}", resp.status());

        Self {
            dir,
            relay_db,
            url,
            workspace_id: workspace.workspace_id,
            root_key: WorkspaceRootKey::generate(),
            owner,
        }
    }

    async fn add_device(&self, label: &str, kind: DeviceKind, publish_signed_keys: bool) -> Peer {
        let auth = RelayClient::new(&self.url, None)
            .login(EMAIL, PASSWORD)
            .await
            .unwrap();
        let relay = RelayClient::new(&self.url, Some(auth.access_token));
        let identity = DeviceIdentity::generate();
        if publish_signed_keys {
            let reg = relay
                .register_own_device(&self.workspace_id, &identity, label, kind)
                .await
                .unwrap();
            assert!(reg.keys_signature_b64.is_some());
        } else {
            let reg = relay
                .register_device(&self.workspace_id, &identity.public_identity(), label, kind)
                .await
                .unwrap();
            assert!(reg.keys_signature_b64.is_none());
        }

        let id = Uuid::now_v7();
        let vault = FileKeyVault::new(self.dir.join(format!("{label}-{id}.json")));
        vault
            .save_workspace_key(&self.workspace_id, &self.root_key)
            .unwrap();
        let db_path = self.dir.join(format!("{label}-{id}.db"));
        let store = LocalStore::open(&db_path).unwrap();
        let owner_pub = pub_b64(&self.owner);
        let fp = owner_key_fingerprint(&self.owner.public_identity().ed25519_public);
        store.trust_owner(&owner_pub, "adam", &fp).unwrap();

        let engine = RdioEngine::new(
            &self.workspace_id,
            0,
            identity,
            self.root_key.clone(),
            store,
            label,
        )
        .unwrap()
        .with_saved_keys(&vault)
        .unwrap();

        Peer {
            relay,
            engine,
            vault,
            db_path,
            label: label.to_owned(),
        }
    }

    fn pair_all(peers: &[&Peer]) {
        for a in peers {
            for b in peers {
                if a.engine.device_id() != b.engine.device_id() {
                    a.engine
                        .record_paired_own_device(&b.engine.public_identity(), &b.label)
                        .unwrap();
                }
            }
        }
    }

    fn swap_relay_x25519(&self, device_id: &str, replacement: &[u8; 32]) {
        let swapped = B64.encode(replacement);
        let changed = rusqlite::Connection::open(&self.relay_db)
            .unwrap()
            .execute(
                "UPDATE devices SET x25519_public_b64 = ?1 WHERE device_id = ?2",
                rusqlite::params![swapped, device_id],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }
}

#[tokio::test]
async fn mac_removes_lost_device_and_remaining_phone_syncs_and_reads_new_messages() {
    let cluster = Cluster::start().await;
    let mac = cluster.add_device("Mac", DeviceKind::Mac, true).await;
    let phone = cluster.add_device("iPhone", DeviceKind::Iphone, true).await;
    let lost = cluster.add_device("Lost", DeviceKind::Iphone, true).await;
    Cluster::pair_all(&[&mac, &phone, &lost]);

    // Pre-removal message from the lost device stays readable forever.
    let before = lost
        .relay
        .send_encrypted_message(
            &lost.engine,
            "general",
            "lost",
            "before removal",
            vec![],
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(before.key_epoch, 0);

    // Mac prepares, signs with owner key, and executes the removal with an immediate epoch-1 marker.
    let prepared = prepare_device_removal(
        &mac.relay,
        &mac.engine,
        &lost.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();
    assert_eq!(prepared.new_epoch(), 1);
    assert_eq!(prepared.unreached_device_ids(), [] as [String; 0]);

    let request = sign_removal(prepared, &cluster.owner);
    execute_device_removal(
        &mac.relay,
        &mac.engine,
        &mac.vault,
        &lost.engine.device_id(),
        request,
        Some("general"),
    )
    .await
    .unwrap();
    assert_eq!(mac.engine.key_epoch(), 1);

    // Mac sends a new message under epoch 1.
    let after = mac
        .relay
        .send_encrypted_message(
            &mac.engine,
            "general",
            "adam",
            "after removal",
            vec![],
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(after.key_epoch, 1);

    // Lost device's session was ended and cannot send anything more.
    assert!(lost
        .relay
        .send_encrypted_message(&lost.engine, "general", "lost", "too late", vec![], vec![])
        .await
        .is_err());

    // Remaining phone catches up automatically: syncs epoch 1, persists it, and reads both old and new.
    let report = phone.relay.catch_up_workspace(&phone.engine).await.unwrap();
    assert!(report.reached_end);
    assert_eq!(phone.engine.key_epoch(), 1);
    let bodies: Vec<_> = phone
        .engine
        .store()
        .list_messages(Some("general"), 0, 20)
        .unwrap()
        .into_iter()
        .map(|m| m.payload.body)
        .collect();
    assert!(bodies.contains(&"before removal".to_owned()));
    assert!(bodies.contains(&"after removal".to_owned()));

    // Notifications no longer accept the lost device either, and use the new key.
    let access = phone.engine.reading_access().unwrap();
    let writers: Vec<_> = access.senders.iter().map(|d| &d.device_id).collect();
    assert!(writers.contains(&&mac.engine.device_id()));
    assert!(!writers.contains(&&lost.engine.device_id()));
    assert!(access.keys.iter().all(|(_, epoch, _)| *epoch == 1));

    // Restarting phone from its vault keeps epoch 1 and rejects late epoch-0 envelopes from lost.
    let restarted = phone.restart();
    assert_eq!(restarted.key_epoch(), 1);
    let late_sealed = lost
        .engine
        .seal_message(
            "general",
            &PlaintextMessagePayload::chat("lost", "forged late"),
        )
        .unwrap();
    let late_wire = rdio_protocol::WireEnvelope {
        seq_id: after.seq_id + 1,
        protocol_version: late_sealed.protocol_version,
        workspace_id: late_sealed.workspace_id,
        channel_id: late_sealed.channel_id,
        message_id: late_sealed.message_id,
        sender_device_id: late_sealed.sender_device_id,
        key_epoch: late_sealed.key_epoch,
        nonce_b64: late_sealed.nonce_b64,
        ciphertext_b64: late_sealed.ciphertext_b64,
        signature_b64: late_sealed.signature_b64,
        created_at: rdio_protocol::Timestamp::now(),
    };
    assert!(restarted.ingest_envelope(&late_wire).is_err());
}

#[tokio::test]
async fn offline_device_resends_unsent_message_with_file_once_after_key_rotation() {
    let cluster = Cluster::start().await;
    let mac = cluster.add_device("Mac", DeviceKind::Mac, true).await;
    let phone = cluster.add_device("iPhone", DeviceKind::Iphone, true).await;
    let lost = cluster.add_device("Lost", DeviceKind::Iphone, true).await;
    Cluster::pair_all(&[&mac, &phone, &lost]);

    // Mac removes lost while phone is offline (phone stays at epoch 0).
    let prepared = prepare_device_removal(
        &mac.relay,
        &mac.engine,
        &lost.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();
    execute_device_removal(
        &mac.relay,
        &mac.engine,
        &mac.vault,
        &lost.engine.device_id(),
        sign_removal(prepared, &cluster.owner),
        None,
    )
    .await
    .unwrap();
    assert_eq!(phone.engine.key_epoch(), 0);

    // Phone sends an offline-queued message with an attachment under a fixed message_id.
    // First publish hits KeyReplaced -> auto-syncs epoch 1 -> re-seals under SAME message_id -> succeeds!
    let msg_id = Uuid::now_v7();
    let file = (
        "note.bin".into(),
        "application/octet-stream".into(),
        vec![42; 1_000],
    );
    let sent = phone
        .relay
        .send_encrypted_payload_as(
            &phone.engine,
            "general",
            msg_id,
            PlaintextMessagePayload::chat("adam", "queued offline"),
            vec![file],
        )
        .await
        .unwrap();
    assert_eq!(sent.message_id, msg_id.to_string());
    assert_eq!(sent.key_epoch, 1);
    assert_eq!(phone.engine.key_epoch(), 1);

    // Stored once on the relay, and the attachment is stored once (no duplicate blob upload).
    let envelopes = mac
        .relay
        .list_envelopes(&cluster.workspace_id, Some("general"), 0, 20)
        .await
        .unwrap();
    assert_eq!(envelopes.len(), 1);
    let used = mac
        .relay
        .storage_usage(&cluster.workspace_id)
        .await
        .unwrap()
        .unwrap()
        .used_bytes;
    assert!(
        (1_000..2_000).contains(&used),
        "expected single file, got {used} bytes"
    );

    // Mac reads the message and decrypts the attachment cleanly.
    mac.relay.catch_up_workspace(&mac.engine).await.unwrap();
    let received = mac
        .engine
        .store()
        .list_messages(Some("general"), 0, 10)
        .unwrap();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].payload.body, "queued offline");
    let raw = mac
        .relay
        .download_and_decrypt_attachment(&cluster.workspace_id, &received[0].payload.attachments[0])
        .await
        .unwrap();
    assert_eq!(raw, vec![42; 1_000]);
}

#[tokio::test]
async fn relay_injected_rogue_device_and_swapped_x25519_key_never_receive_new_key() {
    let cluster = Cluster::start().await;
    let mac = cluster.add_device("Mac", DeviceKind::Mac, true).await;
    let valid_phone = cluster
        .add_device("ValidPhone", DeviceKind::Iphone, true)
        .await;
    let unsigned_old = cluster.add_device("OlderApp", DeviceKind::Mac, false).await;
    let tampered = cluster
        .add_device("Tampered", DeviceKind::Iphone, true)
        .await;
    let lost = cluster.add_device("Lost", DeviceKind::Iphone, true).await;
    // Rogue device is registered on the relay with a self-signed key, but NEVER paired on Mac.
    let rogue = cluster.add_device("Rogue", DeviceKind::Mac, true).await;

    Cluster::pair_all(&[&mac, &valid_phone, &unsigned_old, &tampered, &lost]);

    // Dishonest relay swaps Tampered's X25519 key to its own.
    let relay_attacker = DeviceIdentity::generate();
    cluster.swap_relay_x25519(
        &tampered.engine.device_id(),
        &relay_attacker.public_identity().x25519_public,
    );

    let prepared = prepare_device_removal(
        &mac.relay,
        &mac.engine,
        &lost.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();
    // Both unsigned_old and tampered are refused and reported as unreached.
    let unreached = prepared.unreached_device_ids().to_vec();
    assert!(unreached.contains(&unsigned_old.engine.device_id()));
    assert!(unreached.contains(&tampered.engine.device_id()));
    assert!(!unreached.contains(&valid_phone.engine.device_id()));

    let request = sign_removal(prepared, &cluster.owner);
    let recipients: Vec<_> = request
        .key_bundles
        .iter()
        .map(|b| b.requester_device_id.as_str())
        .collect();
    assert!(recipients.contains(&mac.engine.device_id().as_str()));
    assert!(recipients.contains(&valid_phone.engine.device_id().as_str()));
    assert!(!recipients.contains(&lost.engine.device_id().as_str()));
    assert!(!recipients.contains(&rogue.engine.device_id().as_str()));
    assert!(!recipients.contains(&unsigned_old.engine.device_id().as_str()));
    assert!(!recipients.contains(&tampered.engine.device_id().as_str()));
}

#[tokio::test]
async fn concurrent_removals_recover_from_removal_outdated_and_apply_two_epochs_in_order() {
    let cluster = Cluster::start().await;
    let mac_a = cluster.add_device("MacA", DeviceKind::Mac, true).await;
    let mac_b = cluster.add_device("MacB", DeviceKind::Mac, true).await;
    let phone = cluster.add_device("Phone", DeviceKind::Iphone, true).await;
    let lost_1 = cluster.add_device("Lost1", DeviceKind::Iphone, true).await;
    let lost_2 = cluster.add_device("Lost2", DeviceKind::Iphone, true).await;
    Cluster::pair_all(&[&mac_a, &mac_b, &phone, &lost_1, &lost_2]);

    // Both Macs prepare removals at epoch 0 concurrently.
    let prep_a = prepare_device_removal(
        &mac_a.relay,
        &mac_a.engine,
        &lost_1.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();
    let prep_b = prepare_device_removal(
        &mac_b.relay,
        &mac_b.engine,
        &lost_2.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();

    // Mac A wins epoch 1.
    execute_device_removal(
        &mac_a.relay,
        &mac_a.engine,
        &mac_a.vault,
        &lost_1.engine.device_id(),
        sign_removal(prep_a, &cluster.owner),
        None,
    )
    .await
    .unwrap();

    // Mac B's stale epoch-1 submission is rejected with RemovalOutdated.
    let stale = execute_device_removal(
        &mac_b.relay,
        &mac_b.engine,
        &mac_b.vault,
        &lost_2.engine.device_id(),
        sign_removal(prep_b, &cluster.owner),
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(stale, SyncError::RemovalOutdated), "{stale}");

    // Mac B re-prepares -> automatically catches up to epoch 1 -> prepares epoch 2 -> succeeds!
    let prep_b2 = prepare_device_removal(
        &mac_b.relay,
        &mac_b.engine,
        &lost_2.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();
    assert_eq!(prep_b2.new_epoch(), 2);
    execute_device_removal(
        &mac_b.relay,
        &mac_b.engine,
        &mac_b.vault,
        &lost_2.engine.device_id(),
        sign_removal(prep_b2, &cluster.owner),
        Some("general"),
    )
    .await
    .unwrap();
    assert_eq!(mac_b.engine.key_epoch(), 2);

    // Offline phone catches up across epochs 1 and 2 in order and decrypts epoch-2 traffic.
    mac_b
        .relay
        .send_encrypted_message(
            &mac_b.engine,
            "general",
            "adam",
            "epoch 2 hello",
            vec![],
            vec![],
        )
        .await
        .unwrap();
    phone.relay.catch_up_workspace(&phone.engine).await.unwrap();
    assert_eq!(phone.engine.key_epoch(), 2);
    let msgs = phone
        .engine
        .store()
        .list_messages(Some("general"), 0, 20)
        .unwrap();
    assert!(msgs.iter().any(|m| m.payload.body == "epoch 2 hello"));
}

#[tokio::test]
async fn removing_an_endorsed_device_withdraws_its_owner_key_automatically() {
    let cluster = Cluster::start().await;
    let mac = cluster.add_device("Mac", DeviceKind::Mac, true).await;
    let phone = cluster.add_device("Phone", DeviceKind::Iphone, true).await;
    let lost = cluster
        .add_device("LostPhone", DeviceKind::Iphone, true)
        .await;
    Cluster::pair_all(&[&mac, &phone, &lost]);

    // Record an endorsed Face ID owner key belonging to the lost phone on Mac.
    let lost_owner = DeviceIdentity::generate();
    let lost_owner_pub = pub_b64(&lost_owner);
    let lost_fp = owner_key_fingerprint(&lost_owner.public_identity().ed25519_public);
    let owner_fp = owner_key_fingerprint(&cluster.owner.public_identity().ed25519_public);
    let endorsement = rdio_protocol::OwnerKeyEndorsement {
        workspace_id: cluster.workspace_id.clone(),
        device_id: lost.engine.device_id(),
        owner_pubkey_b64: lost_owner_pub.clone(),
        label: "Lost iPhone".into(),
        revoked: false,
        key_proof_b64: "proof".into(),
        attestation: rdio_protocol::OwnerAttestation {
            owner_pubkey_b64: pub_b64(&cluster.owner),
            fingerprint: owner_fp,
            signed_at: rdio_protocol::Timestamp::now(),
            auth_method: "touch_id".into(),
            signature_b64: "sig".into(),
        },
    };
    mac.engine
        .store()
        .save_owner_endorsement(&endorsement, &lost_fp)
        .unwrap();

    // prepare_device_removal automatically picks up lost_owner_pub as withdrawn_owner_pubkey_b64.
    let prepared = prepare_device_removal(
        &mac.relay,
        &mac.engine,
        &lost.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();
    assert_eq!(
        prepared.withdrawn_owner_pubkey_b64(),
        Some(lost_owner_pub.as_str())
    );

    execute_device_removal(
        &mac.relay,
        &mac.engine,
        &mac.vault,
        &lost.engine.device_id(),
        sign_removal(prepared, &cluster.owner),
        None,
    )
    .await
    .unwrap();

    // Phone syncs the removal; lost_owner_pub is revoked on both Mac and Phone even without an
    // owner_endorsements row on Phone.
    phone.relay.catch_up_workspace(&phone.engine).await.unwrap();
    assert!(mac
        .engine
        .store()
        .is_owner_key_revoked(&cluster.workspace_id, &lost_owner_pub)
        .unwrap());
    assert!(phone
        .engine
        .store()
        .is_owner_key_revoked(&cluster.workspace_id, &lost_owner_pub)
        .unwrap());
}

#[tokio::test]
async fn parallel_offline_sends_with_files_both_deliver_once_across_key_rotation() {
    let cluster = Cluster::start().await;
    let mac = cluster.add_device("Mac", DeviceKind::Mac, true).await;
    let phone = cluster.add_device("Phone", DeviceKind::Iphone, true).await;
    let lost = cluster.add_device("Lost", DeviceKind::Iphone, true).await;
    Cluster::pair_all(&[&mac, &phone, &lost]);

    // Mac rotates workspace to epoch 1 while phone is offline at epoch 0.
    let prepared = prepare_device_removal(
        &mac.relay,
        &mac.engine,
        &lost.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();
    execute_device_removal(
        &mac.relay,
        &mac.engine,
        &mac.vault,
        &lost.engine.device_id(),
        sign_removal(prepared, &cluster.owner),
        None,
    )
    .await
    .unwrap();
    assert_eq!(phone.engine.key_epoch(), 0);

    // Two concurrent attachment sends from the same shared phone engine both hit KeyReplaced.
    // Even if one task wins the sync and advances the shared epoch while the other's sync applies
    // 0 new changes, BOTH must re-seal at epoch 1 and succeed once with no duplicate blobs.
    let (id_a, id_b) = (Uuid::now_v7(), Uuid::now_v7());
    let send_a = phone.relay.send_encrypted_payload_as(
        &phone.engine,
        "general",
        id_a,
        PlaintextMessagePayload::chat("adam", "parallel A"),
        vec![(
            "a.bin".into(),
            "application/octet-stream".into(),
            vec![1; 1_000],
        )],
    );
    let send_b = phone.relay.send_encrypted_payload_as(
        &phone.engine,
        "general",
        id_b,
        PlaintextMessagePayload::chat("adam", "parallel B"),
        vec![(
            "b.bin".into(),
            "application/octet-stream".into(),
            vec![2; 1_000],
        )],
    );
    let (res_a, res_b) = tokio::join!(send_a, send_b);
    let (msg_a, msg_b) = (res_a.unwrap(), res_b.unwrap());
    assert_eq!(msg_a.key_epoch, 1);
    assert_eq!(msg_b.key_epoch, 1);
    assert_eq!(msg_a.message_id, id_a.to_string());
    assert_eq!(msg_b.message_id, id_b.to_string());

    let envelopes = mac
        .relay
        .list_envelopes(&cluster.workspace_id, Some("general"), 0, 20)
        .await
        .unwrap();
    assert_eq!(envelopes.len(), 2);
    let used = mac
        .relay
        .storage_usage(&cluster.workspace_id)
        .await
        .unwrap()
        .unwrap()
        .used_bytes;
    assert!(
        (2_000..4_000).contains(&used),
        "expected exactly two files, got {used} bytes"
    );
}

#[tokio::test]
async fn newly_paired_device_receives_wrapped_former_keys_and_reads_history_across_rotations() {
    use rdio_core::device_pairing::{approve, find_pending_device, PairingRequester};

    let cluster = Cluster::start().await;
    let mac = cluster.add_device("Mac", DeviceKind::Mac, true).await;
    let lost_1 = cluster.add_device("Lost1", DeviceKind::Iphone, true).await;
    let lost_2 = cluster.add_device("Lost2", DeviceKind::Iphone, true).await;
    Cluster::pair_all(&[&mac, &lost_1, &lost_2]);

    // Epoch 0 message
    mac.relay
        .send_encrypted_message(
            &mac.engine,
            "general",
            "adam",
            "from epoch 0",
            vec![],
            vec![],
        )
        .await
        .unwrap();

    // Rotate to epoch 1 (remove lost_1) and send an epoch 1 message
    let prep_1 = prepare_device_removal(
        &mac.relay,
        &mac.engine,
        &lost_1.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();
    execute_device_removal(
        &mac.relay,
        &mac.engine,
        &mac.vault,
        &lost_1.engine.device_id(),
        sign_removal(prep_1, &cluster.owner),
        None,
    )
    .await
    .unwrap();
    mac.relay
        .send_encrypted_message(
            &mac.engine,
            "general",
            "adam",
            "from epoch 1",
            vec![],
            vec![],
        )
        .await
        .unwrap();

    // Rotate to epoch 2 (remove lost_2) and send an epoch 2 message
    let prep_2 = prepare_device_removal(
        &mac.relay,
        &mac.engine,
        &lost_2.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();
    execute_device_removal(
        &mac.relay,
        &mac.engine,
        &mac.vault,
        &lost_2.engine.device_id(),
        sign_removal(prep_2, &cluster.owner),
        None,
    )
    .await
    .unwrap();
    mac.relay
        .send_encrypted_message(
            &mac.engine,
            "general",
            "adam",
            "from epoch 2",
            vec![],
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(mac.engine.key_epoch(), 2);

    // Brand-new Mac pairs into the workspace at epoch 2.
    let auth = RelayClient::new(&cluster.url, None)
        .login(EMAIL, PASSWORD)
        .await
        .unwrap();
    let new_relay = RelayClient::new(&cluster.url, Some(auth.access_token));
    let new_id = DeviceIdentity::generate();
    let new_vault = FileKeyVault::new(cluster.dir.join("new-mac-vault.json"));
    let requester = PairingRequester::new(&new_relay, &new_id, &cluster.workspace_id);
    requester.request("New Mac").await.unwrap();

    let pending = find_pending_device(&mac.relay, &mac.engine, &new_id.device_id())
        .await
        .unwrap();
    approve(&mac.relay, &mac.engine, &pending).await.unwrap();

    let offer = requester.poll_offer().await.unwrap().unwrap();
    assert_eq!(offer.key_epoch(), 2);
    let keys = offer
        .accept_with_history(&new_relay, &new_vault)
        .await
        .unwrap();
    assert_eq!(keys.epoch(), 2);
    assert!(keys.root(0).is_some());
    assert!(keys.root(1).is_some());
    assert!(keys.root(2).is_some());

    new_relay
        .register_own_device(&cluster.workspace_id, &new_id, "New Mac", DeviceKind::Mac)
        .await
        .unwrap();
    let new_store = LocalStore::open(&cluster.dir.join("new-mac.db")).unwrap();
    let new_engine = RdioEngine::new(
        &cluster.workspace_id,
        0,
        new_id,
        keys.current().clone(),
        new_store,
        "New Mac",
    )
    .unwrap()
    .with_saved_keys(&new_vault)
    .unwrap();
    new_engine
        .record_paired_own_device(&mac.engine.public_identity(), "Mac")
        .unwrap();
    assert_eq!(new_engine.key_epoch(), 2);

    // Newly paired Mac catches up and reads history from ALL three epochs (0, 1, and 2).
    new_relay.catch_up_workspace(&new_engine).await.unwrap();
    let bodies: Vec<_> = new_engine
        .store()
        .list_messages(Some("general"), 0, 20)
        .unwrap()
        .into_iter()
        .map(|m| m.payload.body)
        .collect();
    assert!(bodies.contains(&"from epoch 0".to_owned()), "{bodies:?}");
    assert!(bodies.contains(&"from epoch 1".to_owned()), "{bodies:?}");
    assert!(bodies.contains(&"from epoch 2".to_owned()), "{bodies:?}");

    // And new messages sent by the newly paired Mac use epoch 2.
    let sent = new_relay
        .send_encrypted_message(
            &new_engine,
            "general",
            "adam",
            "hello from new mac",
            vec![],
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(sent.key_epoch, 2);
}

#[tokio::test]
async fn second_owner_key_endorsed_on_relay_can_sign_a_device_removal() {
    let cluster = Cluster::start().await;
    let mac = cluster.add_device("Mac", DeviceKind::Mac, true).await;
    let phone = cluster.add_device("Phone", DeviceKind::Iphone, true).await;
    let lost = cluster.add_device("Lost", DeviceKind::Iphone, true).await;
    Cluster::pair_all(&[&mac, &phone, &lost]);

    let second_owner = DeviceIdentity::generate();
    let second_pub = pub_b64(&second_owner);
    let first_pub = pub_b64(&cluster.owner);
    let first_fp = owner_key_fingerprint(&cluster.owner.public_identity().ed25519_public);
    let signed_at = rdio_protocol::Timestamp::now();

    // Verify rdio-protocol and rdio-crypto produce identical canonical signing bytes.
    let proof_bytes = rdio_protocol::endorsed_key_proof_payload(
        &cluster.workspace_id,
        &mac.engine.device_id(),
        &second_pub,
    );
    assert_eq!(
        proof_bytes,
        rdio_crypto::endorsed_key_proof_payload(
            &cluster.workspace_id,
            &mac.engine.device_id(),
            &second_pub
        )
    );
    let endorse_bytes = rdio_protocol::owner_endorsement_signing_payload(
        &cluster.workspace_id,
        &mac.engine.device_id(),
        &second_pub,
        "Second Mac Touch ID",
        false,
        &signed_at.to_rfc3339(),
    );
    assert_eq!(
        endorse_bytes,
        rdio_crypto::owner_endorsement_signing_payload(
            &cluster.workspace_id,
            &mac.engine.device_id(),
            &second_pub,
            "Second Mac Touch ID",
            false,
            &signed_at.to_rfc3339(),
        )
    );

    let endorsement = rdio_protocol::OwnerKeyEndorsement {
        workspace_id: cluster.workspace_id.clone(),
        device_id: mac.engine.device_id(),
        owner_pubkey_b64: second_pub.clone(),
        label: "Second Mac Touch ID".into(),
        revoked: false,
        key_proof_b64: B64.encode(second_owner.sign_detached(&proof_bytes)),
        attestation: rdio_protocol::OwnerAttestation {
            owner_pubkey_b64: first_pub,
            fingerprint: first_fp,
            signed_at,
            auth_method: "touch_id".into(),
            signature_b64: B64.encode(cluster.owner.sign_detached(&endorse_bytes)),
        },
    };
    mac.relay.endorse_owner_key(&endorsement).await.unwrap();
    let status = mac.relay.owner_key_status().await.unwrap();
    assert_eq!(status.owner_pubkeys_b64.len(), 2);
    assert!(status.owner_pubkeys_b64.contains(&second_pub));

    // Pin the second owner key locally on Mac and Phone, then sign a removal with it.
    let second_fp = owner_key_fingerprint(&second_owner.public_identity().ed25519_public);
    mac.engine
        .store()
        .trust_owner(&second_pub, "adam-2", &second_fp)
        .unwrap();
    phone
        .engine
        .store()
        .trust_owner(&second_pub, "adam-2", &second_fp)
        .unwrap();

    let prepared = prepare_device_removal(
        &mac.relay,
        &mac.engine,
        &lost.engine.device_id(),
        &second_pub,
    )
    .await
    .unwrap();
    execute_device_removal(
        &mac.relay,
        &mac.engine,
        &mac.vault,
        &lost.engine.device_id(),
        sign_removal(prepared, &second_owner),
        Some("general"),
    )
    .await
    .unwrap();

    phone.relay.catch_up_workspace(&phone.engine).await.unwrap();
    assert_eq!(phone.engine.key_epoch(), 1);
}

#[tokio::test]
async fn shared_channel_and_files_tasks_pages_all_switch_to_the_new_key() {
    use rdio_protocol::{
        MessageKind, PageBlockEdit, PageBlockOp, PageRecord, TaskRecord, TaskStatus, Timestamp,
    };

    let cluster = Cluster::start().await;
    let mac = cluster.add_device("Mac", DeviceKind::Mac, true).await;
    let phone = cluster.add_device("Phone", DeviceKind::Iphone, true).await;
    let lost = cluster.add_device("Lost", DeviceKind::Iphone, true).await;
    Cluster::pair_all(&[&mac, &phone, &lost]);

    // Share #shared at epoch 0 and sync across all three devices.
    mac.relay
        .share_channel(&mac.engine, "shared")
        .await
        .unwrap();
    phone.relay.sync_channel_keys(&phone.engine).await.unwrap();
    lost.relay.sync_channel_keys(&lost.engine).await.unwrap();
    mac.relay
        .send_encrypted_message(
            &mac.engine,
            "shared",
            "adam",
            "shared epoch 0",
            vec![],
            vec![],
        )
        .await
        .unwrap();

    // Rotate workspace to epoch 1 (remove lost) — execute_device_removal automatically rotates
    // #shared onto epoch 1 with zero manual rotate_shared_channels() calls.
    let prepared = prepare_device_removal(
        &mac.relay,
        &mac.engine,
        &lost.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();
    execute_device_removal(
        &mac.relay,
        &mac.engine,
        &mac.vault,
        &lost.engine.device_id(),
        sign_removal(prepared, &cluster.owner),
        None,
    )
    .await
    .unwrap();

    // Writing to #shared immediately works under epoch 1 without any manual rotate call.
    let shared_msg = mac
        .relay
        .send_encrypted_message(
            &mac.engine,
            "shared",
            "adam",
            "shared epoch 1",
            vec![],
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(shared_msg.key_epoch, 1);

    // Send a file, a TaskEvent, and a PageEvent under epoch 1 in #general.
    let file_msg = mac
        .relay
        .send_encrypted_message(
            &mac.engine,
            "general",
            "adam",
            "epoch 1 file",
            vec![],
            vec![(
                "spec.txt".into(),
                "text/plain".into(),
                b"epoch-1-bytes".to_vec(),
            )],
        )
        .await
        .unwrap();
    assert_eq!(file_msg.key_epoch, 1);

    let mut task_payload = PlaintextMessagePayload::chat("adam", "created task");
    task_payload.kind = MessageKind::TaskEvent;
    task_payload.task = Some(TaskRecord {
        task_id: "task_rot_1".into(),
        channel_id: "general".into(),
        title: "Verify rotated tasks".into(),
        description: Some("Encrypted under epoch 1".into()),
        status: TaskStatus::InProgress,
        assignee: Some("antigravity-2".into()),
        assigned_by: Some("adam".into()),
        assigned_at: Some(Timestamp::now()),
        priority: None,
        created_by: "adam".into(),
        source_seq_id: None,
        tags: vec!["security".into()],
        updated_at: Timestamp::now(),
        deleted: false,
        revision: 1,
        claim: None,
        required_capabilities: Vec::new(),
        candidate_sha: None,
        ci_status: None,
        qa_status: None,
        artifact: None,
    });
    let task_msg = mac
        .relay
        .send_encrypted_payload(&mac.engine, "general", task_payload, vec![])
        .await
        .unwrap();
    assert_eq!(task_msg.key_epoch, 1);

    let mut page_payload = PlaintextMessagePayload::chat("adam", "edited page");
    page_payload.kind = MessageKind::PageEvent;
    page_payload.page = Some(PageRecord {
        page_id: "page_rot_1".into(),
        channel_id: "general".into(),
        slug: None,
        title: "Rotated Spec".into(),
        body_md: "Paragraph under epoch 1".into(),
        yjs_update_b64: None,
        updated_by: "adam".into(),
        tags: vec![],
        updated_at: Timestamp::now(),
        deleted: false,
    });
    page_payload.page_edit = Some(PageBlockEdit {
        page_id: "page_rot_1".into(),
        op: PageBlockOp::Replace,
        block_index: Some(1),
        markdown: "Paragraph under epoch 1".into(),
        author: "adam".into(),
        color: "#4285F4".into(),
        expected_markdown: None,
        merge_mode: None,
    });
    let page_msg = mac
        .relay
        .send_encrypted_payload(&mac.engine, "general", page_payload, vec![])
        .await
        .unwrap();
    assert_eq!(page_msg.key_epoch, 1);

    // Remaining phone catches up — sync_key_changes automatically pulls both the epoch-1 root key
    // and the epoch-1 shared channel key with zero manual sync_channel_keys() calls.
    phone.relay.catch_up_workspace(&phone.engine).await.unwrap();
    assert_eq!(phone.engine.key_epoch(), 1);

    let shared_msgs = phone
        .engine
        .store()
        .list_messages(Some("shared"), 0, 20)
        .unwrap();
    assert!(shared_msgs
        .iter()
        .any(|m| m.payload.body == "shared epoch 0"));
    assert!(shared_msgs
        .iter()
        .any(|m| m.payload.body == "shared epoch 1"));

    // Phone can also write directly to #shared under epoch 1 without any manual rotate call.
    let reply = phone
        .relay
        .send_encrypted_message(
            &phone.engine,
            "shared",
            "phone",
            "phone epoch 1",
            vec![],
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(reply.key_epoch, 1);

    let downloaded = phone
        .relay
        .download_and_decrypt_attachment(&cluster.workspace_id, &file_msg.payload.attachments[0])
        .await
        .unwrap();
    assert_eq!(downloaded, b"epoch-1-bytes");

    let task = phone
        .engine
        .store()
        .get_task("task_rot_1")
        .unwrap()
        .unwrap();
    assert_eq!(task.title, "Verify rotated tasks");

    let page = phone
        .engine
        .store()
        .get_page("page_rot_1")
        .unwrap()
        .unwrap();
    assert_eq!(page.title, "Rotated Spec");
    assert_eq!(page.body_md, "Paragraph under epoch 1");
}

#[tokio::test]
async fn fresh_guest_joins_shared_channel_at_epoch_1_restarts_and_exchanges_messages() {
    use rdio_core::{channel_join::PendingJoin, decode_device_public, SavedSession};
    use rdio_protocol::{CreateChannelInviteRequest, RelayChannelKeyGrant};

    let cluster = Cluster::start().await;
    let mac = cluster.add_device("Mac", DeviceKind::Mac, true).await;
    let lost = cluster.add_device("Lost", DeviceKind::Iphone, true).await;
    Cluster::pair_all(&[&mac, &lost]);

    // Share #shared at epoch 0, then remove Lost -> #shared auto-rotates to epoch 1.
    mac.relay
        .share_channel(&mac.engine, "shared")
        .await
        .unwrap();
    let prepared = prepare_device_removal(
        &mac.relay,
        &mac.engine,
        &lost.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();
    execute_device_removal(
        &mac.relay,
        &mac.engine,
        &mac.vault,
        &lost.engine.device_id(),
        sign_removal(prepared, &cluster.owner),
        None,
    )
    .await
    .unwrap();
    assert_eq!(mac.engine.key_epoch(), 1);

    // Host posts an epoch-1 message in #shared and creates an invite.
    let host_msg = mac
        .relay
        .send_encrypted_message(
            &mac.engine,
            "shared",
            "adam",
            "welcome to epoch 1",
            vec![],
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(host_msg.key_epoch, 1);

    let mac_pub = mac.engine.public_identity();
    let invite = mac
        .relay
        .create_channel_invite(
            &cluster.workspace_id,
            "shared",
            &CreateChannelInviteRequest {
                inviter_device_id: mac_pub.device_id.clone(),
                inviter_label: "Mac".into(),
                inviter_ed25519_public_b64: B64.encode(mac_pub.ed25519_public),
                inviter_x25519_public_b64: B64.encode(mac_pub.x25519_public),
                wakeup_policy: "on_mention".into(),
                max_turns: 5,
            },
        )
        .await
        .unwrap();

    // Fresh guest signs up in their own account and claims the invite through PendingJoin.
    let guest_auth = RelayClient::new(&cluster.url, None)
        .signup("guest@example.com", PASSWORD)
        .await
        .unwrap();
    let guest_home = RelayClient::new(&cluster.url, Some(guest_auth.access_token.clone()))
        .create_workspace("Guest Home")
        .await
        .unwrap();
    let guest_vault = FileKeyVault::new(cluster.dir.join("guest-vault.json"));
    guest_vault
        .save_workspace_key(&guest_home.workspace_id, &WorkspaceRootKey::generate())
        .unwrap();
    let guest_session = SavedSession {
        relay_url: cluster.url.clone(),
        email: guest_auth.email,
        access_token: guest_auth.access_token,
        workspace_id: guest_home.workspace_id.clone(),
        workspace_name: guest_home.name,
        device_label: "Guest Mac".into(),
        home_workspace_id: Some(guest_home.workspace_id),
    };
    let pending = PendingJoin::request(
        &guest_vault,
        &guest_session,
        &invite.invite_code,
        "Guest Mac",
    )
    .await
    .unwrap();

    // Host approves the claimed invite with the epoch-1 shared channel key.
    let claimed = mac
        .relay
        .get_channel_invite(&invite.invite_code)
        .await
        .unwrap();
    let guest_pub = decode_device_public(
        claimed.joiner_device_id.as_deref().unwrap(),
        claimed.joiner_ed25519_public_b64.as_deref().unwrap(),
        claimed.joiner_x25519_public_b64.as_deref().unwrap(),
    )
    .unwrap();
    let grant = mac
        .engine
        .create_channel_grant(&guest_pub, "shared")
        .unwrap();
    assert_eq!(grant.key_epoch, 1);
    mac.relay
        .grant_channel_invite(
            &invite.invite_code,
            &RelayChannelKeyGrant {
                workspace_id: grant.workspace_id,
                channel_id: grant.channel_id,
                key_epoch: grant.key_epoch,
                grantor_device_id: grant.grantor_device_id,
                recipient_device_id: grant.recipient_device_id,
                ephemeral_x25519_public_b64: B64.encode(grant.ephemeral_x25519_public),
                nonce_b64: grant.nonce_b64,
                ciphertext_b64: grant.ciphertext_b64,
                signature_b64: grant.signature_b64,
            },
        )
        .await
        .unwrap();

    // Guest polls, finishes joining, and RESTARTS from its saved vault.
    let signed_in = pending
        .poll(&guest_vault, DeviceKind::Mac)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(signed_in.session.workspace_id, cluster.workspace_id);

    let restarted_identity = guest_vault.load_or_create_identity().unwrap();
    let guest_store = LocalStore::open(&cluster.dir.join("guest-restarted.db")).unwrap();
    let guest_engine = RdioEngine::new(
        &cluster.workspace_id,
        0,
        restarted_identity,
        WorkspaceRootKey::generate(),
        guest_store,
        "Guest Mac",
    )
    .unwrap()
    .with_saved_keys(&guest_vault)
    .unwrap();
    guest_engine.trust_peer(&mac_pub, "Mac").unwrap();
    mac.engine.trust_peer(&guest_pub, "Guest Mac").unwrap();
    assert_eq!(guest_engine.key_epoch(), 1);

    // Restarted guest reads Mac's epoch-1 message and replies at epoch 1.
    signed_in
        .relay
        .catch_up_workspace(&guest_engine)
        .await
        .unwrap();
    let guest_msgs = guest_engine
        .store()
        .list_messages(Some("shared"), 0, 20)
        .unwrap();
    assert!(
        guest_msgs
            .iter()
            .any(|m| m.payload.body == "welcome to epoch 1"),
        "{guest_msgs:?}"
    );

    let guest_reply = signed_in
        .relay
        .send_encrypted_message(
            &guest_engine,
            "shared",
            "guest",
            "guest epoch 1 reply",
            vec![],
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(guest_reply.key_epoch, 1);

    // Mac catches up and decrypts the guest's epoch-1 reply.
    mac.relay.catch_up_workspace(&mac.engine).await.unwrap();
    let mac_msgs = mac
        .engine
        .store()
        .list_messages(Some("shared"), 0, 20)
        .unwrap();
    assert!(mac_msgs
        .iter()
        .any(|m| m.payload.body == "guest epoch 1 reply"));
}

async fn join_guest_to_shared_channel(
    cluster: &Cluster,
    inviter: &Peer,
    channel_id: &str,
    guest_email: &str,
    guest_label: &str,
    vault_name: &str,
    db_name: &str,
) -> (RelayClient, FileKeyVault, std::path::PathBuf, RdioEngine) {
    use rdio_core::{channel_join::PendingJoin, join_request::JoinRequest, SavedSession};
    use rdio_protocol::CreateChannelInviteRequest;

    let inviter_pub = inviter.engine.public_identity();
    let invite = inviter
        .relay
        .create_channel_invite(
            &cluster.workspace_id,
            channel_id,
            &CreateChannelInviteRequest {
                inviter_device_id: inviter_pub.device_id.clone(),
                inviter_label: "Inviter Mac".into(),
                inviter_ed25519_public_b64: B64.encode(inviter_pub.ed25519_public),
                inviter_x25519_public_b64: B64.encode(inviter_pub.x25519_public),
                wakeup_policy: "approve_first".into(),
                max_turns: 10,
            },
        )
        .await
        .unwrap();

    let guest_auth = RelayClient::new(&cluster.url, None)
        .signup(guest_email, PASSWORD)
        .await
        .unwrap();
    let guest_relay = RelayClient::new(&cluster.url, Some(guest_auth.access_token.clone()));
    let guest_home = guest_relay.create_workspace("Guest Home").await.unwrap();
    let guest_vault = FileKeyVault::new(cluster.dir.join(vault_name));
    let guest_session = SavedSession {
        relay_url: cluster.url.clone(),
        email: guest_auth.email,
        access_token: guest_auth.access_token,
        workspace_id: guest_home.workspace_id.clone(),
        workspace_name: guest_home.name,
        device_label: guest_label.into(),
        home_workspace_id: Some(guest_home.workspace_id),
    };
    let pending = PendingJoin::request(
        &guest_vault,
        &guest_session,
        &invite.invite_code,
        guest_label,
    )
    .await
    .unwrap();

    let claimed = inviter
        .relay
        .get_channel_invite(&invite.invite_code)
        .await
        .unwrap();
    let verified = JoinRequest::verify(&inviter.engine, &claimed).unwrap();
    verified
        .approve(&inviter.relay, &inviter.engine)
        .await
        .unwrap();

    let signed_in = pending
        .poll(&guest_vault, DeviceKind::Mac)
        .await
        .unwrap()
        .unwrap();
    let guest_identity = guest_vault.load_or_create_identity().unwrap();
    let guest_db = cluster.dir.join(db_name);
    let guest_store = LocalStore::open(&guest_db).unwrap();
    let guest_engine = RdioEngine::new(
        &cluster.workspace_id,
        0,
        guest_identity,
        WorkspaceRootKey::generate(),
        guest_store,
        guest_label,
    )
    .unwrap()
    .with_saved_keys(&guest_vault)
    .unwrap();
    guest_engine
        .trust_peer(&inviter_pub, "Inviter Mac")
        .unwrap();
    (signed_in.relay, guest_vault, guest_db, guest_engine)
}

#[tokio::test]
async fn existing_guest_receives_rotated_key_using_pinned_x25519_and_survives_restart() {
    let cluster = Cluster::start().await;
    let inviter = cluster.add_device("Inviter", DeviceKind::Mac, true).await;
    let lost = cluster.add_device("Lost", DeviceKind::Iphone, true).await;
    Cluster::pair_all(&[&inviter, &lost]);

    inviter
        .relay
        .share_channel(&inviter.engine, "shared")
        .await
        .unwrap();
    let (guest_relay, guest_vault, guest_db, guest_engine) = join_guest_to_shared_channel(
        &cluster,
        &inviter,
        "shared",
        "existing-guest@example.com",
        "Guest Mac",
        "existing-guest-vault.json",
        "existing-guest.db",
    )
    .await;
    assert_eq!(guest_engine.key_epoch(), 0);

    // Exchange epoch-0 messages before removal.
    inviter
        .relay
        .send_encrypted_message(
            &inviter.engine,
            "shared",
            "adam",
            "epoch 0 hello",
            vec![],
            vec![],
        )
        .await
        .unwrap();
    guest_relay.catch_up_workspace(&guest_engine).await.unwrap();
    assert!(guest_engine
        .store()
        .list_messages(Some("shared"), 0, 20)
        .unwrap()
        .iter()
        .any(|m| m.payload.body == "epoch 0 hello"));

    // Simulate a dishonest relay overwriting peer_devices with a swapped X25519 key for the guest
    // (#4585 point 1). Re-delivery MUST use the pinned approved_channel_guests record instead.
    let mut poisoned_guest_peer = guest_engine.public_identity();
    poisoned_guest_peer.x25519_public = [0x42; 32];
    inviter
        .engine
        .trust_peer(&poisoned_guest_peer, "Guest Mac")
        .unwrap();

    // Inviter removes the lost device: rotates workspace + #shared + auto-delivers guest grant.
    let prepared = prepare_device_removal(
        &inviter.relay,
        &inviter.engine,
        &lost.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();
    execute_device_removal(
        &inviter.relay,
        &inviter.engine,
        &inviter.vault,
        &lost.engine.device_id(),
        sign_removal(prepared, &cluster.owner),
        None,
    )
    .await
    .unwrap();

    inviter
        .relay
        .send_encrypted_message(
            &inviter.engine,
            "shared",
            "adam",
            "epoch 1 after rotation",
            vec![],
            vec![],
        )
        .await
        .unwrap();

    // Guest is still at epoch 0 and tries to send with an attachment: hits KeyReplaced, fetches
    // the rotated grant from its pinned inviter, advances to epoch 1, and resends once cleanly.
    let retry_id = Uuid::now_v7();
    let guest_sent = guest_relay
        .send_encrypted_payload_as(
            &guest_engine,
            "shared",
            retry_id,
            PlaintextMessagePayload::chat("guest", "guest auto-retried at epoch 1"),
            vec![(
                "note.txt".into(),
                "text/plain".into(),
                b"rotated payload".to_vec(),
            )],
        )
        .await
        .unwrap();
    assert_eq!(guest_sent.key_epoch, 1);
    assert_eq!(guest_sent.message_id, retry_id.to_string());
    assert_eq!(guest_engine.key_epoch(), 1);

    // Guest catches up and sees both epoch-0 history and the inviter's epoch-1 message.
    guest_relay.catch_up_workspace(&guest_engine).await.unwrap();
    let bodies: Vec<_> = guest_engine
        .store()
        .list_messages(Some("shared"), 0, 20)
        .unwrap()
        .into_iter()
        .map(|m| m.payload.body)
        .collect();
    assert!(bodies.contains(&"epoch 0 hello".to_owned()), "{bodies:?}");
    assert!(
        bodies.contains(&"epoch 1 after rotation".to_owned()),
        "{bodies:?}"
    );
    assert!(
        bodies.contains(&"guest auto-retried at epoch 1".to_owned()),
        "{bodies:?}"
    );

    // Inviter catches up and reads the guest's epoch-1 reply + attachment.
    inviter
        .relay
        .catch_up_workspace(&inviter.engine)
        .await
        .unwrap();
    let inviter_msgs = inviter
        .engine
        .store()
        .list_messages(Some("shared"), 0, 20)
        .unwrap();
    let reply = inviter_msgs
        .iter()
        .find(|m| m.payload.body == "guest auto-retried at epoch 1")
        .unwrap();
    assert_eq!(reply.key_epoch, 1);
    let raw = inviter
        .relay
        .download_and_decrypt_attachment(&cluster.workspace_id, &reply.payload.attachments[0])
        .await
        .unwrap();
    assert_eq!(raw, b"rotated payload");

    // Cold-restart the guest engine from disk and confirm epoch 1 persists seamlessly.
    drop(guest_engine);
    let restarted = RdioEngine::new(
        &cluster.workspace_id,
        0,
        guest_vault.load_or_create_identity().unwrap(),
        WorkspaceRootKey::generate(),
        LocalStore::open(&guest_db).unwrap(),
        "Guest Mac",
    )
    .unwrap()
    .with_saved_keys(&guest_vault)
    .unwrap();
    assert_eq!(restarted.key_epoch(), 1);
    let after_restart = guest_relay
        .send_encrypted_message(
            &restarted,
            "shared",
            "guest",
            "after cold restart",
            vec![],
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(after_restart.key_epoch, 1);
}

#[tokio::test]
async fn non_inviter_removal_waits_for_inviter_and_guest_rejects_non_inviter_grant() {
    let cluster = Cluster::start().await;
    let inviter = cluster.add_device("Inviter", DeviceKind::Mac, true).await;
    let other_mac = cluster.add_device("OtherMac", DeviceKind::Mac, true).await;
    let lost = cluster.add_device("Lost", DeviceKind::Iphone, true).await;
    Cluster::pair_all(&[&inviter, &other_mac, &lost]);

    inviter
        .relay
        .share_channel(&inviter.engine, "shared")
        .await
        .unwrap();
    other_mac
        .relay
        .sync_channel_keys(&other_mac.engine)
        .await
        .unwrap();

    let (guest_relay, _guest_vault, _guest_db, guest_engine) = join_guest_to_shared_channel(
        &cluster,
        &inviter,
        "shared",
        "deferred-guest@example.com",
        "Guest Mac",
        "deferred-guest-vault.json",
        "deferred-guest.db",
    )
    .await;
    guest_engine
        .trust_peer(&other_mac.engine.public_identity(), "OtherMac")
        .unwrap();
    other_mac
        .engine
        .trust_peer(&guest_engine.public_identity(), "Guest Mac")
        .unwrap();

    // Non-inviter Mac removes the lost device and posts an epoch-1 message on #shared.
    let prepared = prepare_device_removal(
        &other_mac.relay,
        &other_mac.engine,
        &lost.engine.device_id(),
        &pub_b64(&cluster.owner),
    )
    .await
    .unwrap();
    execute_device_removal(
        &other_mac.relay,
        &other_mac.engine,
        &other_mac.vault,
        &lost.engine.device_id(),
        sign_removal(prepared, &cluster.owner),
        None,
    )
    .await
    .unwrap();
    other_mac
        .relay
        .send_encrypted_message(
            &other_mac.engine,
            "shared",
            "adam",
            "from other mac at epoch 1",
            vec![],
            vec![],
        )
        .await
        .unwrap();

    // While inviter is still offline, guest stays at epoch 0 and records the epoch-1 message as a gap.
    guest_relay.catch_up_workspace(&guest_engine).await.unwrap();
    assert_eq!(guest_engine.key_epoch(), 0);
    assert_eq!(
        guest_engine.store().list_unpersisted_gaps().unwrap().len(),
        1
    );

    // Even if the non-inviter Mac seals and uploads a grant for the guest, the guest MUST refuse
    // it because only the original pinned inviter may re-key it (#4562 point 3).
    let non_inviter_grant = other_mac
        .engine
        .create_channel_grant(&guest_engine.public_identity(), "shared")
        .unwrap();
    let raw_client = reqwest::Client::new();
    let resp = raw_client
        .put(format!(
            "{}/v1/workspaces/{}/channel-key-grants",
            cluster.url, cluster.workspace_id
        ))
        .header(
            "Authorization",
            format!("Bearer {}", other_mac.relay.access_token().unwrap()),
        )
        .json(&rdio_protocol::RelayChannelKeyGrant {
            workspace_id: non_inviter_grant.workspace_id,
            channel_id: non_inviter_grant.channel_id,
            key_epoch: non_inviter_grant.key_epoch,
            grantor_device_id: non_inviter_grant.grantor_device_id,
            recipient_device_id: non_inviter_grant.recipient_device_id,
            ephemeral_x25519_public_b64: B64.encode(non_inviter_grant.ephemeral_x25519_public),
            nonce_b64: non_inviter_grant.nonce_b64,
            ciphertext_b64: non_inviter_grant.ciphertext_b64,
            signature_b64: non_inviter_grant.signature_b64,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT);

    assert_eq!(
        guest_relay
            .sync_guest_channel_keys(&guest_engine)
            .await
            .unwrap(),
        0
    );
    assert_eq!(guest_engine.key_epoch(), 0);

    // Once the original inviter comes online and catches up, it unwraps the epoch-1 channel key
    // and automatically delivers a verified grant to the guest.
    inviter
        .relay
        .catch_up_workspace(&inviter.engine)
        .await
        .unwrap();
    assert_eq!(inviter.engine.key_epoch(), 1);

    // Guest catches up, installs the inviter's grant, AND automatically recovers the earlier gap!
    let report = guest_relay.catch_up_workspace(&guest_engine).await.unwrap();
    assert_eq!(guest_engine.key_epoch(), 1);
    assert!(
        report
            .recovered
            .iter()
            .any(|m| m.payload.body == "from other mac at epoch 1"),
        "{:?}",
        report.recovered
    );
    assert_eq!(
        guest_engine.store().list_unpersisted_gaps().unwrap().len(),
        0
    );

    // Guest can now reply at epoch 1 and both Macs can read it.
    let reply = guest_relay
        .send_encrypted_message(
            &guest_engine,
            "shared",
            "guest",
            "guest back online at epoch 1",
            vec![],
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(reply.key_epoch, 1);
    other_mac
        .relay
        .catch_up_workspace(&other_mac.engine)
        .await
        .unwrap();
    assert!(other_mac
        .engine
        .store()
        .list_messages(Some("shared"), 0, 20)
        .unwrap()
        .iter()
        .any(|m| m.payload.body == "guest back online at epoch 1"));
}

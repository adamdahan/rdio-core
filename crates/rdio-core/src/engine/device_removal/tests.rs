#![allow(clippy::unwrap_used)]

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rdio_crypto::{create_new_key_bundle, sign_device_keys, wrap_former_root_key, DeviceIdentity};
use rdio_protocol::{PlaintextMessagePayload, PublishEnvelopeRequest, SealedRootKey, WireEnvelope};
use uuid::Uuid;

use super::*;
use crate::store::LocalStore;

const WORKSPACE: &str = "ws";
const LAST_OLD: i64 = 10;

struct Device {
    engine: RdioEngine,
    vault: FileKeyVault,
}

impl Device {
    fn new(key: &WorkspaceRootKey) -> Self {
        let name = std::env::temp_dir().join(format!("rdio-removal-{}", Uuid::now_v7()));
        let store = LocalStore::open(&name.with_extension("db")).unwrap();
        let identity = DeviceIdentity::generate();
        let engine = RdioEngine::new(WORKSPACE, 0, identity, key.clone(), store, "device");
        Self {
            engine: engine.unwrap().as_full_member().unwrap(),
            vault: FileKeyVault::new(name.with_extension("json")),
        }
    }

    fn apply(&self, change: &KeyChange) -> Result<bool, EngineError> {
        self.engine.apply_key_change(change, &self.vault)
    }

    /// Asserts that `change` is refused for `reason` and changes nothing.
    fn refuses(&self, change: &KeyChange, reason: RemovalError) {
        let error = self.apply(change).unwrap_err();
        assert!(
            matches!(error, EngineError::Removal(found) if found == reason),
            "{error}"
        );
        assert_eq!(self.engine.key_epoch(), 0);
        assert!(self.vault.load_workspace_keys(WORKSPACE).unwrap().is_none());
    }
}

/// The owner's Mac and iPhone, and a second Mac that got lost. All were paired with each other.
struct Home {
    mac: Device,
    phone: Device,
    lost: Device,
    owner: DeviceIdentity,
    old_key: WorkspaceRootKey,
    new_key: WorkspaceRootKey,
}

fn public_b64(key: &DeviceIdentity) -> String {
    B64.encode(key.public_identity().ed25519_public)
}

impl Home {
    fn new() -> Self {
        let old_key = WorkspaceRootKey::generate();
        let home = Self {
            mac: Device::new(&old_key),
            phone: Device::new(&old_key),
            lost: Device::new(&old_key),
            owner: DeviceIdentity::generate(),
            old_key,
            new_key: WorkspaceRootKey::generate(),
        };
        let devices = [&home.mac, &home.phone, &home.lost];
        for device in devices {
            for other in devices {
                if device.engine.device_id() != other.engine.device_id() {
                    let peer = other.engine.public_identity();
                    device
                        .engine
                        .record_paired_own_device(&peer, "other")
                        .unwrap();
                }
            }
            let store = &device.engine.store;
            store
                .trust_owner(&public_b64(&home.owner), "adam", "")
                .unwrap();
        }
        home
    }

    fn bundle(&self, sender: &Device, receiver: &Device) -> SubmitPairingBundle {
        let signature = sign_device_keys(&receiver.engine.identity, WORKSPACE);
        let bundle = create_new_key_bundle(
            &sender.engine.identity,
            &receiver.engine.public_identity(),
            &signature,
            WORKSPACE,
            1,
            &self.new_key,
        )
        .unwrap();
        crate::device_pairing::encode_bundle(bundle)
    }

    /// The removal of the lost Mac by the other one.
    fn removal(&self) -> KeyChange {
        let context = FormerRootKeyContext {
            workspace_id: WORKSPACE,
            former_epoch: 0,
            current_epoch: 1,
        };
        let former = wrap_former_root_key(&self.new_key, &context, &self.old_key).unwrap();
        let mut change = KeyChange {
            removed_device_id: self.lost.engine.device_id(),
            removal: RemoveDeviceRequest {
                new_epoch: 1,
                last_seq_id: LAST_OLD,
                withdrawn_owner_pubkey_b64: None,
                key_bundles: vec![
                    self.bundle(&self.mac, &self.mac),
                    self.bundle(&self.mac, &self.phone),
                ],
                former_key: SealedRootKey {
                    nonce_b64: former.nonce_b64,
                    ciphertext_b64: former.ciphertext_b64,
                },
                signed_at: "2026-12-28T00:00:00Z".into(),
                owner_pubkey_b64: String::new(),
                signature_b64: String::new(),
            },
        };
        sign(&mut change, &self.owner);
        change
    }
}

fn sign(change: &mut KeyChange, owner: &DeviceIdentity) {
    let removal = &change.removal;
    let keys: [u8; 32] = Sha256::digest(removal_keys_bytes(
        &removal.key_bundles,
        &removal.former_key,
    ))
    .into();
    let signed = removal
        .statement(WORKSPACE, &change.removed_device_id, &keys)
        .signing_payload();
    change.removal.signature_b64 = B64.encode(owner.sign_detached(&signed));
    change.removal.owner_pubkey_b64 = public_b64(owner);
}

fn seal(device: &Device) -> PublishEnvelopeRequest {
    let hello = PlaintextMessagePayload::chat("adam", "hello");
    device.engine.seal_message("home", &hello).unwrap()
}

fn arrives_as(seq_id: i64, sent: &PublishEnvelopeRequest) -> WireEnvelope {
    let mut wire = serde_json::to_value(sent).unwrap();
    wire["seq_id"] = seq_id.into();
    wire["created_at"] = "2026-12-28T00:00:00Z".into();
    serde_json::from_value(wire).unwrap()
}

#[test]
fn devices_that_stay_get_the_new_key_and_keep_it() {
    let home = Home::new();
    let old = seal(&home.lost);
    let change = home.removal();
    for device in [&home.mac, &home.phone] {
        assert!(device.apply(&change).unwrap());
        assert!(!device.apply(&change).unwrap());
        let saved = device.vault.load_workspace_keys(WORKSPACE).unwrap();
        assert_eq!(saved.unwrap().epoch(), 1);
    }
    let new = arrives_as(LAST_OLD + 1, &seal(&home.mac));
    assert!(home.phone.engine.ingest_envelope(&new).is_ok());
    assert!(home.lost.engine.ingest_envelope(&new).is_err());
    let earlier = arrives_as(LAST_OLD, &old);
    assert!(home.phone.engine.ingest_envelope(&earlier).is_ok());
}

#[test]
fn only_a_pinned_owner_key_counts() {
    let home = Home::new();
    let mut change = home.removal();
    sign(&mut change, &DeviceIdentity::generate());
    home.phone.refuses(&change, RemovalError::NotSignedByOwner);

    // Signed by the very key that it withdraws, as somebody with a stolen Mac could do.
    let mut change = home.removal();
    change.removal.withdrawn_owner_pubkey_b64 = Some(public_b64(&home.owner));
    sign(&mut change, &home.owner);
    home.phone.refuses(&change, RemovalError::NotSignedByOwner);
}

#[test]
fn nothing_can_be_changed_after_signing() {
    let home = Home::new();
    let changes: [fn(&mut KeyChange, &Home); 6] = [
        |change, home| change.removed_device_id = home.mac.engine.device_id(),
        |change, _| change.removal.last_seq_id += 1,
        |change, _| change.removal.new_epoch += 1,
        |change, _| change.removal.withdrawn_owner_pubkey_b64 = Some("key".into()),
        |change, home| change.removal.key_bundles[1] = home.bundle(&home.mac, &home.phone),
        |change, _| {
            change.removal.key_bundles.pop();
        },
    ];
    for tamper in changes {
        let mut change = home.removal();
        tamper(&mut change, &home);
        home.phone.refuses(&change, RemovalError::NotSignedByOwner);
    }
}

#[test]
fn the_new_key_has_to_come_from_a_paired_device() {
    let home = Home::new();
    // The relay lists this device, and messages from it can be read, but nobody checked it.
    let stranger = Device::new(&home.old_key);
    let peer = stranger.engine.public_identity();
    home.phone.engine.trust_peer(&peer, "stranger").unwrap();
    for sender in [&stranger, &home.lost] {
        let mut change = home.removal();
        change.removal.key_bundles[1] = home.bundle(sender, &home.phone);
        sign(&mut change, &home.owner);
        home.phone.refuses(&change, RemovalError::UnknownSender);
    }
}

#[test]
fn a_device_without_a_key_keeps_its_old_one() {
    let home = Home::new();
    let mut change = home.removal();
    change.removal.key_bundles.pop();
    sign(&mut change, &home.owner);
    home.phone
        .refuses(&change, RemovalError::NoKeyForThisDevice);
    home.lost.refuses(&change, RemovalError::ThisDevice);
}

#[test]
fn a_wrong_former_key_is_refused() {
    let mut home = Home::new();
    home.old_key = WorkspaceRootKey::generate();
    home.phone.refuses(&home.removal(), RemovalError::WrongKey);
}

#[test]
fn a_removed_device_is_not_believed_later_whichever_key_it_uses() {
    let home = Home::new();
    let change = home.removal();
    home.phone.apply(&change).unwrap();
    // As if it had found the new key some other way.
    home.lost
        .engine
        .replace_workspace_key(1, home.new_key.clone(), LAST_OLD)
        .unwrap();
    let late = arrives_as(LAST_OLD + 1, &seal(&home.lost));
    assert!(home.phone.engine.ingest_envelope(&late).is_err());
    let paired = home.phone.engine.store.list_paired_own_devices(WORKSPACE);
    let lost = home.lost.engine.device_id();
    assert!(paired.unwrap().iter().all(|(d, _)| d.device_id != lost));
}

#[test]
fn the_owner_key_of_the_removed_device_stops_counting() {
    let home = Home::new();
    let withdrawn = public_b64(&DeviceIdentity::generate());
    let store = &home.phone.engine.store;
    store.trust_owner(&withdrawn, "lost Mac", "").unwrap();
    let mut change = home.removal();
    change.removal.withdrawn_owner_pubkey_b64 = Some(withdrawn.clone());
    sign(&mut change, &home.owner);
    home.phone.apply(&change).unwrap();
    assert_eq!(
        store.find_authorized_owner(WORKSPACE, &withdrawn).unwrap(),
        None
    );
    assert!(store.is_owner_key_revoked(WORKSPACE, &withdrawn).unwrap());
    assert!(store
        .is_owner_key_revoked(WORKSPACE, &format!("  {withdrawn}  "))
        .unwrap());
    let owner = public_b64(&home.owner);
    assert!(store.find_trusted_owner(&owner).unwrap().is_some());
    assert!(!store.is_owner_key_revoked(WORKSPACE, &owner).unwrap());
}

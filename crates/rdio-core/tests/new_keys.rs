//! What devices can still read and write after the workspace's key was replaced.

#![allow(clippy::unwrap_used)]

use rdio_core::{EngineError, FileKeyVault, LocalStore, RdioEngine, WorkspaceKeysError};
use rdio_crypto::{ChannelKey, DeviceIdentity, WorkspaceRootKey};
use rdio_protocol::{PlaintextMessagePayload, PublishEnvelopeRequest, WireEnvelope};
use uuid::Uuid;

const WORKSPACE: &str = "ws";
const LAST_OLD: i64 = 10;

fn device(key: &WorkspaceRootKey) -> RdioEngine {
    let path = std::env::temp_dir().join(format!("rdio-new-keys-{}.db", Uuid::now_v7()));
    let store = LocalStore::open(&path).unwrap();
    RdioEngine::new(
        WORKSPACE,
        0,
        DeviceIdentity::generate(),
        key.clone(),
        store,
        "device",
    )
    .unwrap()
    .as_full_member()
    .unwrap()
}

/// Two devices that know each other, and share one key.
fn pair() -> (RdioEngine, RdioEngine) {
    let key = WorkspaceRootKey::generate();
    let (one, two) = (device(&key), device(&key));
    one.trust_peer(&two.public_identity(), "two").unwrap();
    two.trust_peer(&one.public_identity(), "one").unwrap();
    (one, two)
}

fn seal(engine: &RdioEngine, channel: &str) -> Result<PublishEnvelopeRequest, EngineError> {
    engine.seal_message(channel, &PlaintextMessagePayload::chat("adam", "hello"))
}

fn arrives_as(seq_id: i64, sent: &PublishEnvelopeRequest) -> WireEnvelope {
    let mut wire = serde_json::to_value(sent).unwrap();
    wire["seq_id"] = seq_id.into();
    wire["created_at"] = "2026-12-28T00:00:00Z".into();
    serde_json::from_value(wire).unwrap()
}

#[test]
fn the_former_key_stops_counting_after_its_last_message() {
    let (mac, lost) = pair();
    let (before, after) = (seal(&lost, "home").unwrap(), seal(&lost, "home").unwrap());
    mac.replace_workspace_key(1, WorkspaceRootKey::generate(), LAST_OLD)
        .unwrap();

    assert!(mac.ingest_envelope(&arrives_as(LAST_OLD, &before)).is_ok());
    let refused = mac.ingest_envelope(&arrives_as(LAST_OLD + 1, &after));
    assert!(matches!(
        refused,
        Err(EngineError::WorkspaceKeys(WorkspaceKeysError::Replaced(0)))
    ));
}

#[test]
fn a_device_without_the_new_key_reads_nothing_new_until_it_gets_it() {
    let (mac, phone) = pair();
    let new_key = WorkspaceRootKey::generate();
    mac.replace_workspace_key(1, new_key.clone(), LAST_OLD)
        .unwrap();
    let sent = seal(&mac, "home").unwrap();
    assert_eq!(sent.key_epoch, 1);
    let message = arrives_as(LAST_OLD + 1, &sent);

    let refused = phone.ingest_envelope(&message);
    assert!(matches!(
        refused,
        Err(EngineError::WorkspaceKeys(WorkspaceKeysError::NotHereYet(
            1
        )))
    ));
    // Waiting for a key must not look like a channel that needs unlocking.
    assert_eq!(phone.locked_channels().unwrap(), [] as [String; 0]);

    phone.replace_workspace_key(1, new_key, LAST_OLD).unwrap();
    assert!(phone.ingest_envelope(&message).is_ok());
}

#[test]
fn every_clone_writes_with_the_new_key() {
    let (mac, _) = pair();
    let agent = mac.clone();
    mac.replace_workspace_key(1, WorkspaceRootKey::generate(), LAST_OLD)
        .unwrap();
    assert_eq!(seal(&agent, "home").unwrap().key_epoch, 1);
}

#[test]
fn a_shared_channel_waits_for_its_own_new_key() {
    let (mac, _) = pair();
    mac.install_channel_key("shared", 0, ChannelKey::generate());
    mac.replace_workspace_key(1, WorkspaceRootKey::generate(), LAST_OLD)
        .unwrap();
    assert!(matches!(
        seal(&mac, "shared"),
        Err(EngineError::ChannelLocked(_))
    ));
    assert!(seal(&mac, "home").is_ok());
    // Its guests are still there, so what they write must not count as the owner's.
    assert!(mac.is_shared_channel("shared"));

    mac.install_channel_key("shared", 1, ChannelKey::generate());
    assert_eq!(seal(&mac, "shared").unwrap().key_epoch, 1);
}

#[test]
fn a_restarted_device_goes_on_with_the_new_key() {
    let (mac, lost) = pair();
    let vault = FileKeyVault::new(
        std::env::temp_dir().join(format!("rdio-new-keys-{}.json", Uuid::now_v7())),
    );
    let old = arrives_as(LAST_OLD + 1, &seal(&lost, "home").unwrap());
    let keys = mac
        .replace_workspace_key(1, WorkspaceRootKey::generate(), LAST_OLD)
        .unwrap();
    vault.save_workspace_keys(WORKSPACE, &keys).unwrap();

    // Opens as the apps do: with the current key, as if it were the first.
    let restarted = device(keys.current()).with_saved_keys(&vault).unwrap();
    restarted
        .trust_peer(&lost.public_identity(), "lost")
        .unwrap();
    restarted.trust_peer(&mac.public_identity(), "mac").unwrap();
    let new = arrives_as(LAST_OLD + 2, &seal(&mac, "home").unwrap());
    assert!(restarted.ingest_envelope(&new).is_ok());
    assert!(restarted.ingest_envelope(&old).is_err());
    assert_eq!(seal(&restarted, "home").unwrap().key_epoch, 1);
}

#[test]
fn the_former_key_ends_at_the_first_new_message_also_after_a_restart() {
    let (mac, lost) = pair();
    let phone = device(&mac.workspace_key());
    for sender in [&mac, &lost] {
        phone.trust_peer(&sender.public_identity(), "peer").unwrap();
    }
    let old = seal(&lost, "home").unwrap();
    let new_key = WorkspaceRootKey::generate();
    // The owner allowed for messages that arrive while signing.
    let signed = LAST_OLD + 200;
    mac.replace_workspace_key(1, new_key.clone(), signed)
        .unwrap();
    let keys = phone.replace_workspace_key(1, new_key, signed).unwrap();
    let vault = FileKeyVault::new(
        std::env::temp_dir().join(format!("rdio-new-keys-{}.json", Uuid::now_v7())),
    );
    vault.save_workspace_keys(WORKSPACE, &keys).unwrap();

    let first_new = arrives_as(LAST_OLD + 1, &seal(&mac, "home").unwrap());
    phone.ingest_envelope(&first_new).unwrap();
    let late = arrives_as(LAST_OLD + 2, &old);
    assert!(phone.ingest_envelope(&late).is_err());
    let restarted = phone.with_saved_keys(&vault).unwrap();
    assert!(restarted.ingest_envelope(&late).is_err());
    assert!(restarted
        .ingest_envelope(&arrives_as(LAST_OLD, &old))
        .is_ok());
}

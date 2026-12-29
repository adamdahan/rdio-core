//! Preparing and executing an owner-signed device removal with a fresh workspace root key.
//!
//! The relay supplies the list of devices and their X25519 keys, so nothing is encrypted to a
//! device unless:
//!   1. This device has verified and saved that peer's Ed25519 key during pairing, AND
//!   2. That peer signed its own X25519 key for this workspace with that exact Ed25519 key.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rdio_crypto::{
    create_new_key_bundle, sign_device_keys, wrap_former_root_key, DevicePublicIdentity,
    FormerRootKeyContext, WorkspaceRootKey,
};
use rdio_protocol::{
    removal_keys_bytes, DeviceRegistration, KeyChange, MessageKind, PlaintextMessagePayload,
    RemoveDeviceRequest, SealedRootKey, SubmitPairingBundle, Timestamp, MAX_SEQ_AHEAD,
};
use sha2::{Digest as _, Sha256};

use crate::{
    device_pairing::encode_bundle,
    engine::{EngineError, RdioEngine, RemovalError},
    sync::{RelayClient, SyncError},
    vault::FileKeyVault,
};

/// A fresh workspace key sealed for every remaining paired device that signed its encryption key,
/// ready for the owner to sign with Touch ID.
#[derive(Clone, Debug)]
pub struct PreparedRemoval {
    workspace_id: String,
    removed_device_id: String,
    withdrawn_owner_pubkey_b64: Option<String>,
    new_epoch: u32,
    last_seq_id: i64,
    key_bundles: Vec<SubmitPairingBundle>,
    former_key: SealedRootKey,
    signed_at: String,
    /// Remaining paired devices that had no valid signed X25519 key and will have to pair again.
    unreached_device_ids: Vec<String>,
}

impl PreparedRemoval {
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    pub fn removed_device_id(&self) -> &str {
        &self.removed_device_id
    }

    pub fn new_epoch(&self) -> u32 {
        self.new_epoch
    }

    pub fn last_seq_id(&self) -> i64 {
        self.last_seq_id
    }

    pub fn withdrawn_owner_pubkey_b64(&self) -> Option<&str> {
        self.withdrawn_owner_pubkey_b64.as_deref()
    }

    /// Remaining paired devices that could not be sent the new key (for example, older versions
    /// that have not published a signed X25519 key yet) and will need to pair again.
    pub fn unreached_device_ids(&self) -> &[String] {
        &self.unreached_device_ids
    }

    /// Exact canonical bytes that the owner's Touch ID key must sign (`rdio-device-removal-v1`).
    #[must_use]
    pub fn statement_payload(&self) -> Vec<u8> {
        let keys_hash: [u8; 32] =
            Sha256::digest(removal_keys_bytes(&self.key_bundles, &self.former_key)).into();
        let template = RemoveDeviceRequest {
            new_epoch: self.new_epoch,
            last_seq_id: self.last_seq_id,
            withdrawn_owner_pubkey_b64: self.withdrawn_owner_pubkey_b64.clone(),
            key_bundles: self.key_bundles.clone(),
            former_key: self.former_key.clone(),
            signed_at: self.signed_at.clone(),
            owner_pubkey_b64: String::new(),
            signature_b64: String::new(),
        };
        template
            .statement(&self.workspace_id, &self.removed_device_id, &keys_hash)
            .signing_payload()
    }

    /// Combines the prepared key bundles with the owner's Touch ID signature.
    #[must_use]
    pub fn finish(self, owner_pubkey_b64: String, signature_b64: String) -> RemoveDeviceRequest {
        RemoveDeviceRequest {
            new_epoch: self.new_epoch,
            last_seq_id: self.last_seq_id,
            withdrawn_owner_pubkey_b64: self.withdrawn_owner_pubkey_b64,
            key_bundles: self.key_bundles,
            former_key: self.former_key,
            signed_at: self.signed_at,
            owner_pubkey_b64,
            signature_b64,
        }
    }
}

/// Syncs the workspace to the latest epoch and message number, generates a new workspace root key,
/// seals it for this device and every remaining paired device with a verified signed X25519 key,
/// and returns a [`PreparedRemoval`] ready for Touch ID signing.
pub async fn prepare_device_removal(
    relay: &RelayClient,
    engine: &RdioEngine,
    removed_device_id: &str,
    signer_owner_pubkey_b64: &str,
) -> Result<PreparedRemoval, SyncError> {
    if !engine.is_full_member() {
        return Err(EngineError::NotAFullMember.into());
    }
    if removed_device_id == engine.device_id() {
        return Err(EngineError::Removal(RemovalError::ThisDevice).into());
    }

    // Catch up first (which also applies any prior key changes if a vault is attached) so the
    // new epoch and last_seq_id reflect the relay's current state.
    relay.catch_up_workspace(engine).await?;

    let workspace_id = engine.workspace_id();
    let devices = relay.list_devices(workspace_id).await?;
    let current_epoch = engine.key_epoch();
    let new_epoch = current_epoch
        .checked_add(1)
        .ok_or_else(|| EngineError::Removal(RemovalError::WrongKey))?;
    let new_key = WorkspaceRootKey::generate();

    let former_wrapped = wrap_former_root_key(
        &new_key,
        &FormerRootKeyContext {
            workspace_id,
            former_epoch: current_epoch,
            current_epoch: new_epoch,
        },
        &engine.workspace_key(),
    )?;
    let former_key = SealedRootKey {
        nonce_b64: former_wrapped.nonce_b64,
        ciphertext_b64: former_wrapped.ciphertext_b64,
    };

    // Always seal to self so this device can verify and apply its own KeyChange uniformly.
    let own_sig = sign_device_keys(engine.identity(), workspace_id);
    let own_bundle = create_new_key_bundle(
        engine.identity(),
        &engine.public_identity(),
        &own_sig,
        workspace_id,
        new_epoch,
        &new_key,
    )?;
    let mut key_bundles = vec![encode_bundle(own_bundle)];
    let mut unreached_device_ids = Vec::new();

    let paired = engine
        .store()
        .list_paired_own_devices(workspace_id)
        .map_err(EngineError::Store)?;
    for (trusted_peer, _label) in paired {
        if trusted_peer.device_id == removed_device_id
            || trusted_peer.device_id == engine.device_id()
        {
            continue;
        }
        let Some(listed) = devices
            .iter()
            .find(|device| device.device_id == trusted_peer.device_id)
        else {
            continue;
        };
        if listed.is_removed {
            continue;
        }
        match seal_for_paired_device(engine, &trusted_peer, listed, new_epoch, &new_key) {
            Some(bundle) => key_bundles.push(bundle),
            None => unreached_device_ids.push(trusted_peer.device_id),
        }
    }

    let signer_trimmed = signer_owner_pubkey_b64.trim();
    let withdrawn_owner_pubkey_b64 = engine
        .store()
        .list_endorsed_owner_keys(workspace_id)
        .map_err(EngineError::Store)?
        .into_iter()
        .find(|endorsed| {
            endorsed.device_id == removed_device_id
                && endorsed.key.owner_pubkey_b64.trim() != signer_trimmed
        })
        .map(|endorsed| endorsed.key.owner_pubkey_b64);

    let last_known_seq = engine
        .store()
        .ws_last_received_seq(workspace_id)
        .map_err(EngineError::Store)?
        .max(0);
    let last_seq_id = last_known_seq.saturating_add(MAX_SEQ_AHEAD);

    Ok(PreparedRemoval {
        workspace_id: workspace_id.to_owned(),
        removed_device_id: removed_device_id.to_owned(),
        withdrawn_owner_pubkey_b64,
        new_epoch,
        last_seq_id,
        key_bundles,
        former_key,
        signed_at: Timestamp::now().to_rfc3339(),
        unreached_device_ids,
    })
}

/// Submits a signed removal to the relay, applies the new key locally (persisting to `vault`),
/// and optionally posts an immediate lightweight status message under `new_epoch` on a private
/// (non-shared) channel so every remaining device ends the former key's window right away.
pub async fn execute_device_removal(
    relay: &RelayClient,
    engine: &RdioEngine,
    vault: &FileKeyVault,
    removed_device_id: &str,
    request: RemoveDeviceRequest,
    marker_channel: Option<&str>,
) -> Result<KeyChange, SyncError> {
    relay
        .remove_device(engine.workspace_id(), removed_device_id, &request)
        .await?;
    let change = KeyChange {
        removed_device_id: removed_device_id.to_owned(),
        removal: request,
    };
    engine.apply_key_change(&change, vault)?;
    // Rekey all shared channels onto the new epoch automatically so full-member writes stay live.
    relay.rotate_shared_channels(engine).await?;

    if let Some(channel) = marker_channel.filter(|channel| !engine.is_shared_channel(channel)) {
        let mut marker = PlaintextMessagePayload::chat("system", "workspace key rotated");
        marker.kind = MessageKind::Status;
        let _ = relay
            .send_encrypted_payload(engine, channel, marker, Vec::new())
            .await;
    }

    Ok(change)
}

/// Uses ONLY the locally pinned `ed25519_public` from `trusted_peer` together with the relay's
/// `x25519_public_b64` and `keys_signature_b64`. Returns `None` if the peer has no valid signature
/// proving it owns that X25519 key for this workspace.
fn seal_for_paired_device(
    engine: &RdioEngine,
    trusted_peer: &DevicePublicIdentity,
    listed: &DeviceRegistration,
    new_epoch: u32,
    new_key: &WorkspaceRootKey,
) -> Option<SubmitPairingBundle> {
    let signature = listed.keys_signature_b64.as_deref()?;
    let x25519_public: [u8; 32] = B64
        .decode(&listed.x25519_public_b64)
        .ok()?
        .try_into()
        .ok()?;
    let candidate = DevicePublicIdentity {
        device_id: trusted_peer.device_id.clone(),
        ed25519_public: trusted_peer.ed25519_public,
        x25519_public,
    };
    let bundle = create_new_key_bundle(
        engine.identity(),
        &candidate,
        signature,
        engine.workspace_id(),
        new_epoch,
        new_key,
    )
    .ok()?;
    Some(encode_bundle(bundle))
}

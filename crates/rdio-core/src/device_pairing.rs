//! Moves a `WorkspaceRootKey` from a trusted device to a new one through the untrusted relay.
//!
//! The relay supplies the public keys on both sides, so it could substitute its own. Two checks
//! by the user prevent that, both comparing the Safety Number shown on the two devices:
//!   1. The approver compares it before calling [`approve`], which releases the key.
//!   2. The new device compares it before calling [`PairingOffer::accept`], which stores the key.

use std::collections::{BTreeMap, HashSet};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rdio_crypto::{
    compute_safety_number, open_pairing_bundle, unwrap_former_root_key, CryptoError,
    DeviceIdentity, DevicePublicIdentity, FormerRootKeyContext, PairingBundle, PairingRequest,
    WorkspaceRootKey, WrappedRootKey,
};
use rdio_protocol::{
    DeviceKind, DeviceRegistration, KeyChange, PairingState, RelayPairingBundle,
    RelayPairingRequest, SubmitPairingBundle, SubmitPairingRequest,
};
use thiserror::Error;

use crate::{
    engine::{EngineError, RdioEngine},
    sync::{decode_device_public, RelayClient, SyncError},
    vault::{FileKeyVault, KeyVault, VaultError},
    workspace_keys::{FormerKey, WorkspaceKeys},
};

/// The only key epoch that `RdioEngine` sessions currently open with.
pub(crate) const SUPPORTED_KEY_EPOCH: u32 = 0;
const HTTP_NOT_FOUND: u16 = 404;

#[derive(Debug, Error)]
pub enum PairingError {
    #[error("no pairing request from device {0}")]
    RequestNotFound(String),
    #[error("the approving device {0} is not registered in this workspace")]
    UnknownApprover(String),
    #[error("the relay returned a key for a different workspace")]
    WrongWorkspace,
    #[error("unsupported workspace key epoch {0}")]
    UnsupportedKeyEpoch(u32),
    #[error("relay error: {0}")]
    Sync(#[from] SyncError),
    #[error("engine error: {0}")]
    Engine(#[from] EngineError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
}

/// Another device, with the Safety Number that both devices should display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingPeer {
    pub device_id: String,
    pub label: String,
    pub safety_number: String,
}

impl PairingPeer {
    pub(crate) fn new(
        own: &DevicePublicIdentity,
        peer: &DevicePublicIdentity,
        label: &str,
    ) -> Self {
        Self {
            device_id: peer.device_id.clone(),
            label: label.to_owned(),
            safety_number: compute_safety_number(&own.ed25519_public, &peer.ed25519_public),
        }
    }
}

/// The new device's side of pairing.
#[derive(Debug)]
pub struct PairingRequester<'a> {
    relay: &'a RelayClient,
    identity: &'a DeviceIdentity,
    workspace_id: &'a str,
}

impl<'a> PairingRequester<'a> {
    pub fn new(
        relay: &'a RelayClient,
        identity: &'a DeviceIdentity,
        workspace_id: &'a str,
    ) -> Self {
        Self {
            relay,
            identity,
            workspace_id,
        }
    }

    pub fn relay(&self) -> &'a RelayClient {
        self.relay
    }

    /// Asks the workspace's existing devices for its key.
    pub async fn request(&self, label: &str) -> Result<(), PairingError> {
        let request = PairingRequest::create(self.identity, label);
        self.relay
            .submit_pairing_request(self.workspace_id, &encode_request(request))
            .await?;
        Ok(())
    }

    /// Lists the devices that could approve this one. A device that is still asking for the key
    /// has none to give, such as an identity this device retired when its pairing was stopped.
    pub async fn approvers(&self) -> Result<Vec<PairingPeer>, PairingError> {
        self.approvers_matching(|_| true).await
    }

    /// Device kind is self-reported. It only affects the suggestions shown to the user.
    pub(crate) async fn approvers_matching(
        &self,
        include: impl Fn(DeviceKind) -> bool,
    ) -> Result<Vec<PairingPeer>, PairingError> {
        let own = self.identity.public_identity();
        let waiting: HashSet<String> = self
            .relay
            .list_pairing_requests(self.workspace_id)
            .await?
            .into_iter()
            .map(|request| request.device_id)
            .collect();
        self.relay
            .list_devices(self.workspace_id)
            .await?
            .iter()
            .filter(|device| {
                !device.is_removed
                    && device.device_id != own.device_id
                    && !waiting.contains(&device.device_id)
                    && include(device.kind)
            })
            .map(|device| {
                let public = decode_registration(device)?;
                Ok(PairingPeer::new(&own, &public, &device.label))
            })
            .collect()
    }

    /// Withdraws the request, so that no device is asked about this one anymore.
    pub async fn cancel(&self) -> Result<(), PairingError> {
        self.relay
            .cancel_pairing_request(self.workspace_id, &self.identity.device_id())
            .await?;
        Ok(())
    }

    /// Returns the approver's offer, or `None` while the request is still waiting.
    ///
    /// Fails with [`SyncError::PairingDeclined`] or [`SyncError::PairingExpired`] once the request
    /// is over. Then this device has to ask again.
    pub async fn poll_offer(&self) -> Result<Option<PairingOffer>, PairingError> {
        let own = self.identity.public_identity();
        let bundle = match self
            .relay
            .get_pairing_bundle(self.workspace_id, &own.device_id)
            .await
        {
            Ok(bundle) => bundle,
            Err(SyncError::RelayStatus {
                status: HTTP_NOT_FOUND,
                ..
            }) => return Ok(None),
            Err(e) => return Err(e.into()),
        };

        let devices = self.relay.list_devices(self.workspace_id).await?;
        let approver = devices
            .iter()
            .find(|device| device.device_id == bundle.approver_device_id)
            .ok_or_else(|| PairingError::UnknownApprover(bundle.approver_device_id.clone()))?;
        let approver_public = decode_registration(approver)?;
        let (key_epoch, key) =
            open_bundle(self.identity, &approver_public, self.workspace_id, bundle)?;

        Ok(Some(PairingOffer {
            approver: PairingPeer::new(&own, &approver_public, &approver.label),
            approver_public,
            workspace_id: self.workspace_id.to_owned(),
            key_epoch,
            key,
        }))
    }
}

/// A decrypted workspace key that the user has not confirmed yet. Dropping it discards the key.
#[derive(Debug)]
pub struct PairingOffer {
    approver: PairingPeer,
    approver_public: DevicePublicIdentity,
    workspace_id: String,
    key_epoch: u32,
    key: WorkspaceRootKey,
}

impl PairingOffer {
    pub fn approver(&self) -> &PairingPeer {
        &self.approver
    }

    /// Public identity of the device that sealed this workspace key. The Safety Number verifies
    /// `ed25519_public`; `x25519_public` comes from the relay's device list and is not signed here.
    pub fn approver_public(&self) -> &DevicePublicIdentity {
        &self.approver_public
    }

    pub fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    /// Stores the key. Call only after the user confirms that the Safety Numbers match.
    pub fn accept(self, vault: &impl KeyVault) -> Result<(), PairingError> {
        vault.save_workspace_key(&self.workspace_id, &self.key)?;
        Ok(())
    }

    /// Stores the current workspace key and unwraps any wrapped former keys from the relay so this
    /// newly paired device can read history from earlier epochs.
    ///
    /// Call only after the user confirms that the Safety Numbers match.
    pub async fn accept_with_history(
        self,
        relay: &RelayClient,
        vault: &FileKeyVault,
    ) -> Result<WorkspaceKeys, PairingError> {
        let mut keys = WorkspaceKeys::new(self.key_epoch, self.key);
        if self.key_epoch > 0 {
            let changes = relay.list_key_changes(&self.workspace_id, 0).await?;
            let former = unwrap_former_history(&self.workspace_id, &keys, &changes);
            keys = keys.with_former(former);
        }
        vault.save_workspace_keys(&self.workspace_id, &keys)?;
        Ok(keys)
    }
}

/// A new device waiting for approval, whose request signature has been verified.
#[derive(Debug)]
pub struct PendingDevice {
    request: PairingRequest,
    peer: PairingPeer,
}

impl PendingDevice {
    pub fn peer(&self) -> &PairingPeer {
        &self.peer
    }
}

/// The IDs of the devices that ask for this workspace's key. Nothing about them is verified yet.
pub async fn waiting_device_ids(
    relay: &RelayClient,
    engine: &RdioEngine,
) -> Result<Vec<String>, PairingError> {
    let requests = relay.list_pairing_requests(engine.workspace_id()).await?;
    Ok(requests.into_iter().map(|r| r.device_id).collect())
}

/// Finds and verifies the pairing request from `device_id`.
pub async fn find_pending_device(
    relay: &RelayClient,
    engine: &RdioEngine,
    device_id: &str,
) -> Result<PendingDevice, PairingError> {
    let wire = relay
        .list_pairing_requests(engine.workspace_id())
        .await?
        .into_iter()
        .find(|request| request.device_id == device_id)
        .ok_or_else(|| PairingError::RequestNotFound(device_id.to_owned()))?;
    let request = decode_request(wire)?;
    request.verify()?;
    let peer = PairingPeer::new(
        &engine.public_identity(),
        &request.public_identity,
        &request.device_label,
    );
    Ok(PendingDevice { request, peer })
}

/// Sends the workspace key, sealed for `device`. Call only after the user confirms that the
/// Safety Numbers match.
pub async fn approve(
    relay: &RelayClient,
    engine: &RdioEngine,
    device: &PendingDevice,
) -> Result<(), PairingError> {
    let bundle = engine.approve_pairing_request(&device.request)?;
    relay
        .submit_pairing_bundle(engine.workspace_id(), &encode_bundle(bundle))
        .await?;
    Ok(())
}

/// What became of a device that this one declined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeclineOutcome {
    Declined,
    /// Another device was faster, so it already has or can get the workspace key.
    AlreadyApproved,
}

/// Refuses the request from `device_id`, and tells that device. An older relay cannot pass this on,
/// in which case the device keeps waiting.
pub async fn decline(
    relay: &RelayClient,
    workspace_id: &str,
    device_id: &str,
) -> Result<DeclineOutcome, PairingError> {
    let state = relay
        .decline_pairing_request(workspace_id, device_id)
        .await?;
    Ok(match state {
        Some(PairingState::Approved) => DeclineOutcome::AlreadyApproved,
        _ => DeclineOutcome::Declined,
    })
}

fn open_bundle(
    requester: &DeviceIdentity,
    approver: &DevicePublicIdentity,
    expected_workspace_id: &str,
    wire: RelayPairingBundle,
) -> Result<(u32, WorkspaceRootKey), PairingError> {
    let bundle = decode_bundle(
        &wire.workspace_id,
        SubmitPairingBundle {
            key_epoch: wire.key_epoch,
            approver_device_id: wire.approver_device_id,
            requester_device_id: wire.requester_device_id,
            ephemeral_x25519_public_b64: wire.ephemeral_x25519_public_b64,
            nonce_b64: wire.nonce_b64,
            ciphertext_b64: wire.ciphertext_b64,
            signature_b64: wire.signature_b64,
        },
    )?;
    let (workspace_id, key_epoch, key) = open_pairing_bundle(requester, approver, &bundle)?;
    if workspace_id != expected_workspace_id {
        return Err(PairingError::WrongWorkspace);
    }
    Ok((key_epoch, key))
}

/// Walks backwards from `keys.epoch()` down to 1, AEAD-unwrapping each former root key under the
/// next epoch's root key so a newly paired device can decrypt earlier history without trusting the
/// relay. Stops cleanly if a gap or tampered entry is encountered.
fn unwrap_former_history(
    workspace_id: &str,
    keys: &WorkspaceKeys,
    changes: &[KeyChange],
) -> BTreeMap<u32, FormerKey> {
    let mut former = BTreeMap::new();
    let mut current_key = keys.current().clone();
    let mut upper_bound = i64::MAX;

    for epoch in (1..=keys.epoch()).rev() {
        let Some(change) = changes.iter().find(|c| c.removal.new_epoch == epoch) else {
            break;
        };
        let last_seq_id = change.removal.last_seq_id;
        if last_seq_id < 0 || last_seq_id > upper_bound {
            break;
        }
        let context = FormerRootKeyContext {
            workspace_id,
            former_epoch: epoch - 1,
            current_epoch: epoch,
        };
        let wrapped = WrappedRootKey {
            nonce_b64: change.removal.former_key.nonce_b64.clone(),
            ciphertext_b64: change.removal.former_key.ciphertext_b64.clone(),
        };
        let Ok(previous) = unwrap_former_root_key(&current_key, &context, &wrapped) else {
            break;
        };
        upper_bound = last_seq_id;
        current_key = previous.clone();
        former.insert(
            epoch - 1,
            FormerKey {
                key: previous,
                last_seq_id,
            },
        );
    }
    former
}

fn decode_registration(device: &DeviceRegistration) -> Result<DevicePublicIdentity, SyncError> {
    decode_device_public(
        &device.device_id,
        &device.ed25519_public_b64,
        &device.x25519_public_b64,
    )
}

fn encode_request(request: PairingRequest) -> SubmitPairingRequest {
    SubmitPairingRequest {
        device_id: request.public_identity.device_id,
        label: request.device_label,
        ed25519_public_b64: B64.encode(request.public_identity.ed25519_public),
        x25519_public_b64: B64.encode(request.public_identity.x25519_public),
        signature_b64: request.signature_b64,
    }
}

fn decode_request(wire: RelayPairingRequest) -> Result<PairingRequest, SyncError> {
    Ok(PairingRequest {
        public_identity: decode_device_public(
            &wire.device_id,
            &wire.ed25519_public_b64,
            &wire.x25519_public_b64,
        )?,
        device_label: wire.label,
        signature_b64: wire.signature_b64,
    })
}

pub(crate) fn encode_bundle(bundle: PairingBundle) -> SubmitPairingBundle {
    SubmitPairingBundle {
        key_epoch: bundle.key_epoch,
        approver_device_id: bundle.approver_device_id,
        requester_device_id: bundle.requester_device_id,
        ephemeral_x25519_public_b64: B64.encode(bundle.ephemeral_x25519_public),
        nonce_b64: bundle.nonce_b64,
        ciphertext_b64: bundle.ciphertext_b64,
        signature_b64: bundle.signature_b64,
    }
}

pub(crate) fn decode_bundle(
    workspace_id: &str,
    wire: SubmitPairingBundle,
) -> Result<PairingBundle, CryptoError> {
    let ephemeral_x25519_public = B64
        .decode(&wire.ephemeral_x25519_public_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?
        .try_into()
        .map_err(|bytes: Vec<u8>| CryptoError::InvalidKeyLength {
            expected: 32,
            actual: bytes.len(),
        })?;
    Ok(PairingBundle {
        workspace_id: workspace_id.to_owned(),
        key_epoch: wire.key_epoch,
        approver_device_id: wire.approver_device_id,
        requester_device_id: wire.requester_device_id,
        ephemeral_x25519_public,
        nonce_b64: wire.nonce_b64,
        ciphertext_b64: wire.ciphertext_b64,
        signature_b64: wire.signature_b64,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rdio_crypto::create_pairing_bundle;
    use rdio_protocol::Timestamp;

    use super::*;

    fn sealed_bundle(
        approver: &DeviceIdentity,
        requester: &DeviceIdentity,
        workspace_id: &str,
        key_epoch: u32,
    ) -> RelayPairingBundle {
        let bundle = create_pairing_bundle(
            approver,
            &PairingRequest::create(requester, "new"),
            workspace_id,
            key_epoch,
            &WorkspaceRootKey::generate(),
        )
        .unwrap();
        let wire = encode_bundle(bundle);
        RelayPairingBundle {
            workspace_id: workspace_id.to_owned(),
            key_epoch: wire.key_epoch,
            approver_device_id: wire.approver_device_id,
            requester_device_id: wire.requester_device_id,
            ephemeral_x25519_public_b64: wire.ephemeral_x25519_public_b64,
            nonce_b64: wire.nonce_b64,
            ciphertext_b64: wire.ciphertext_b64,
            signature_b64: wire.signature_b64,
            created_at: Timestamp::now(),
        }
    }

    #[test]
    fn rejects_a_key_for_another_workspace() {
        let (approver, requester) = (DeviceIdentity::generate(), DeviceIdentity::generate());
        let wire = sealed_bundle(&approver, &requester, "ws-other", SUPPORTED_KEY_EPOCH);
        let result = open_bundle(&requester, &approver.public_identity(), "ws-mine", wire);
        assert!(matches!(result, Err(PairingError::WrongWorkspace)));
    }

    #[test]
    fn accepts_a_rotated_key_epoch() {
        let (approver, requester) = (DeviceIdentity::generate(), DeviceIdentity::generate());
        let wire = sealed_bundle(&approver, &requester, "ws-mine", 7);
        let (epoch, _key) =
            open_bundle(&requester, &approver.public_identity(), "ws-mine", wire).unwrap();
        assert_eq!(epoch, 7);
    }

    #[test]
    fn rejects_a_malformed_ephemeral_key() {
        let (approver, requester) = (DeviceIdentity::generate(), DeviceIdentity::generate());
        let mut wire = sealed_bundle(&approver, &requester, "ws-mine", SUPPORTED_KEY_EPOCH);
        wire.ephemeral_x25519_public_b64 = B64.encode([0_u8; 31]);
        let result = open_bundle(&requester, &approver.public_identity(), "ws-mine", wire);
        assert!(matches!(
            result,
            Err(PairingError::Crypto(CryptoError::InvalidKeyLength {
                expected: 32,
                actual: 31
            }))
        ));
    }
}

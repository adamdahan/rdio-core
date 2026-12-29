//! Applying the removal of another device, after checking it without trusting the relay.

#[cfg(test)]
mod tests;

use std::sync::PoisonError;

use rdio_crypto::{
    open_pairing_bundle, unwrap_former_root_key, verify_owner_signature, DevicePublicIdentity,
    FormerRootKeyContext, WorkspaceRootKey, WrappedRootKey,
};
use rdio_protocol::{removal_keys_bytes, KeyChange, RemoveDeviceRequest, SubmitPairingBundle};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use super::{EngineError, RdioEngine};
use crate::{device_pairing::decode_bundle, vault::FileKeyVault};

/// Why a device keeps its current key instead of following a removal.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RemovalError {
    #[error("the removal was not signed with an owner key that this device trusts")]
    NotSignedByOwner,
    #[error("the new key was not sent by a device that this one was paired with")]
    UnknownSender,
    #[error("this device was removed from the workspace")]
    ThisDevice,
    #[error("the new key was not sent to this device; pair it again")]
    NoKeyForThisDevice,
    #[error("the new key does not match the removal")]
    WrongKey,
}

impl RdioEngine {
    /// Checks a removal and puts its new key in place, here, in every clone and in `vault`.
    /// Returns `false` if this device has already done so.
    ///
    /// Everything in `change` comes from the relay, so nothing in it counts before the signature
    /// of an owner key that is pinned on this device. An endorsed key may not remove devices.
    pub fn apply_key_change(
        &self,
        change: &KeyChange,
        vault: &FileKeyVault,
    ) -> Result<bool, EngineError> {
        let removal = &change.removal;
        if removal.new_epoch <= self.key_epoch() {
            return Ok(false);
        }
        self.check_owner_signature(change)?;
        if change.removed_device_id == self.device_id() {
            return Err(RemovalError::ThisDevice.into());
        }
        let key = self.open_new_key(change)?;

        let mut keys = self
            .workspace_keys
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if removal.new_epoch <= keys.epoch() {
            return Ok(false);
        }
        let mut changed = keys.clone();
        changed.replace(removal.new_epoch, key, removal.last_seq_id)?;
        self.check_former_key(removal, changed.current(), keys.current())?;
        // The key comes last: without it, this device fetches the change again and repeats the rest.
        self.store.save_device_removal(
            &self.workspace_id,
            &change.removed_device_id,
            removal.new_epoch,
            removal.withdrawn_owner_pubkey_b64.as_deref(),
        )?;
        vault.save_workspace_keys(&self.workspace_id, &changed)?;
        *keys = changed;
        Ok(true)
    }

    fn check_owner_signature(&self, change: &KeyChange) -> Result<(), EngineError> {
        let removal = &change.removal;
        let signer = removal.owner_pubkey_b64.trim();
        let withdrawn = removal.withdrawn_owner_pubkey_b64.as_deref();
        if withdrawn.map(str::trim) == Some(signer)
            || self.store.find_trusted_owner(signer)?.is_none()
        {
            return Err(RemovalError::NotSignedByOwner.into());
        }
        let keys: [u8; 32] = Sha256::digest(removal_keys_bytes(
            &removal.key_bundles,
            &removal.former_key,
        ))
        .into();
        let statement = removal
            .statement(&self.workspace_id, &change.removed_device_id, &keys)
            .signing_payload();
        verify_owner_signature(signer, &removal.signature_b64, &statement)
            .map_err(|_| RemovalError::NotSignedByOwner)?;
        Ok(())
    }

    fn open_new_key(&self, change: &KeyChange) -> Result<WorkspaceRootKey, EngineError> {
        let own_id = self.device_id();
        let bundle = change
            .removal
            .key_bundles
            .iter()
            .find(|bundle| bundle.requester_device_id == own_id)
            .ok_or(RemovalError::NoKeyForThisDevice)?;
        let sender = self.new_key_sender(change, bundle)?;
        let bundle = decode_bundle(&self.workspace_id, bundle.clone())?;
        let (workspace_id, epoch, key) = open_pairing_bundle(&self.identity, &sender, &bundle)?;
        if workspace_id != self.workspace_id || epoch != change.removal.new_epoch {
            return Err(RemovalError::WrongKey.into());
        }
        Ok(key)
    }

    /// This device itself, or one that it was paired with. Never one that only the relay lists.
    fn new_key_sender(
        &self,
        change: &KeyChange,
        bundle: &SubmitPairingBundle,
    ) -> Result<DevicePublicIdentity, EngineError> {
        let id = &bundle.approver_device_id;
        if *id == self.device_id() {
            return Ok(self.public_identity());
        }
        let paired = self.store.list_paired_own_devices(&self.workspace_id)?;
        paired
            .into_iter()
            .map(|(device, _)| device)
            .find(|device| device.device_id == *id && *id != change.removed_device_id)
            .ok_or_else(|| RemovalError::UnknownSender.into())
    }

    /// Devices that are paired later read older messages with the wrapped former key, so it has to
    /// be the right one.
    fn check_former_key(
        &self,
        removal: &RemoveDeviceRequest,
        new: &WorkspaceRootKey,
        former: &WorkspaceRootKey,
    ) -> Result<(), EngineError> {
        let context = FormerRootKeyContext {
            workspace_id: &self.workspace_id,
            former_epoch: removal.new_epoch - 1,
            current_epoch: removal.new_epoch,
        };
        let wrapped = WrappedRootKey {
            nonce_b64: removal.former_key.nonce_b64.clone(),
            ciphertext_b64: removal.former_key.ciphertext_b64.clone(),
        };
        let opened = unwrap_former_root_key(new, &context, &wrapped)?;
        if opened.as_bytes() != former.as_bytes() {
            return Err(RemovalError::WrongKey.into());
        }
        Ok(())
    }

    /// Refuses what a removed device sent after its key stopped counting, whichever key it used.
    pub(super) fn check_not_removed(
        &self,
        device_id: &str,
        seq_id: i64,
    ) -> Result<(), EngineError> {
        let removed = self
            .store
            .removed_with_epoch(&self.workspace_id, device_id)?;
        if let Some(last_epoch) = removed.and_then(|epoch| epoch.checked_sub(1)) {
            self.workspace_keys().check(last_epoch, seq_id)?;
        }
        Ok(())
    }
}

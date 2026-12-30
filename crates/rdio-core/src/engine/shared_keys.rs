//! The keys of shared channels on the devices of a full member.
//!
//! Such a channel has a random key, which guests receive with their invite. The member's other
//! devices get it through the relay, wrapped under the workspace's root key.

use std::{
    collections::{BTreeMap, HashSet},
    sync::PoisonError,
};

use rdio_crypto::{
    decrypt_message, unwrap_channel_key, wrap_channel_key, ChannelKey, ChannelKeyContext,
    CryptoError, DevicePublicIdentity, EncryptedMessageEnvelope, WorkspaceRootKey,
    WrappedChannelKey,
};
use rdio_protocol::{RelayChannelKey, SealedChannelKey, SharedChannel};

use super::{EngineError, RdioEngine};
use crate::{
    store::LockReason,
    vault::FileKeyVault,
    workspace_keys::{FormerKey, WorkspaceKeys},
};

/// See [`RdioEngine::reading_access`].
#[derive(Debug, Default)]
pub struct ReadingAccess {
    /// Channel, epoch and key.
    pub keys: Vec<(String, u32, ChannelKey)>,
    pub senders: Vec<DevicePublicIdentity>,
}

impl RdioEngine {
    /// Installs the channel keys that this device has saved. A device with the workspace's own key
    /// is a full member; a guest has only a random one in its place.
    pub fn with_saved_keys(mut self, vault: &FileKeyVault) -> Result<Self, EngineError> {
        self.key_vault = Some(vault.clone());
        for (channel_id, epoch, key) in vault.load_channel_keys(&self.workspace_id)? {
            self.install_channel_key(&channel_id, epoch, key);
        }
        if let Some(mut keys) = vault.load_workspace_keys(&self.workspace_id)? {
            for (epoch, seq_id) in self.store.first_key_uses(&self.workspace_id)? {
                keys.note_use(epoch, seq_id);
            }
            self.set_workspace_keys(keys);
            return self.as_full_member();
        }
        self.sync_guest_channel_epochs();
        Ok(self)
    }

    /// Loads rotated workspace keys from `vault` if they descend from `(base_epoch, base_key)`.
    ///
    /// Used by hosts like iOS that supply the initial workspace key from OS Keychain while
    /// persisting subsequent rotated epochs alongside the local cache. If the Keychain key was
    /// replaced by a fresh workspace, a stale vault file is ignored.
    pub fn load_rotated_workspace_keys(
        &self,
        vault: &FileKeyVault,
        base_epoch: u32,
        base_key: &WorkspaceRootKey,
    ) -> Result<(), EngineError> {
        let Some(mut saved) = vault.load_workspace_keys(&self.workspace_id)? else {
            return Ok(());
        };
        let matches_base = saved.epoch() >= base_epoch
            && saved
                .root(base_epoch)
                .is_some_and(|key| key.as_bytes() == base_key.as_bytes());
        if !matches_base {
            return Ok(());
        }
        for (epoch, seq_id) in self.store.first_key_uses(&self.workspace_id)? {
            saved.note_use(epoch, seq_id);
        }
        self.set_workspace_keys(saved);
        Ok(())
    }

    /// For a guest engine (which holds no workspace root key), advances its active epoch to match
    /// the highest installed shared channel key epoch and keeps earlier epochs readable up to the
    /// first verified message observed under each newer epoch.
    pub fn sync_guest_channel_epochs(&self) {
        if self.is_full_member {
            return;
        }
        let guest_epochs: Vec<u32> = self
            .channel_keys
            .read()
            .map(|keys| keys.keys().map(|(_, epoch)| *epoch).collect())
            .unwrap_or_default();
        if let Some(&max_epoch) = guest_epochs.iter().max() {
            if max_epoch > self.key_epoch() {
                let dummy = self.workspace_key();
                let former: BTreeMap<u32, FormerKey> = guest_epochs
                    .into_iter()
                    .filter(|&epoch| epoch < max_epoch)
                    .map(|epoch| {
                        (
                            epoch,
                            FormerKey {
                                key: dummy.clone(),
                                last_seq_id: i64::MAX,
                            },
                        )
                    })
                    .collect();
                let mut keys = WorkspaceKeys::new(max_epoch, dummy).with_former(former);
                if let Ok(uses) = self.store.first_key_uses(&self.workspace_id) {
                    for (epoch, seq_id) in uses {
                        keys.note_use(epoch, seq_id);
                    }
                }
                self.set_workspace_keys(keys);
            }
        }
    }

    /// Pins a Safety-Number-verified guest device for `channel_id` on the inviting device so
    /// rotated channel keys are sealed strictly to this local record and never to relay peer data.
    pub fn record_approved_channel_guest(
        &self,
        channel_id: &str,
        guest: &DevicePublicIdentity,
        label: &str,
        delivered_epoch: u32,
    ) -> Result<(), EngineError> {
        let _ = guest.verifying_key()?;
        self.store.record_approved_channel_guest(
            &self.workspace_id,
            channel_id,
            guest,
            label,
            delivered_epoch,
        )?;
        Ok(())
    }

    /// Returns the Safety-Number-verified inviter identity pinned for `channel_id` on a guest.
    pub fn pinned_channel_inviter(
        &self,
        channel_id: &str,
    ) -> Result<Option<(DevicePublicIdentity, String)>, EngineError> {
        let Some(vault) = self.key_vault() else {
            return Ok(None);
        };
        Ok(vault.load_channel_inviter(&self.workspace_id, channel_id)?)
    }

    /// Checks whether `(channel_id, epoch)` already has an installed key and whether it matches.
    pub(crate) fn compare_installed_channel_key(
        &self,
        channel_id: &str,
        epoch: u32,
        candidate: &ChannelKey,
    ) -> Option<bool> {
        self.installed_key(channel_id, epoch)
            .map(|existing| existing.as_bytes() == candidate.as_bytes())
    }

    /// For a device that holds the workspace's own key: from now on it exchanges channel keys with
    /// the member's other devices, and refuses to write to a channel whose key it lacks.
    pub fn as_full_member(mut self) -> Result<Self, EngineError> {
        self.is_full_member = true;
        for saved in self.store.list_channel_keys(&self.workspace_id)? {
            // What the relay confirmed is newer than what the vault has.
            self.use_saved_key(&saved)?;
        }
        Ok(self)
    }

    /// `seq_id` is of a message that was signed by a known device and opened with a key of `epoch`.
    pub(super) fn note_key_use(&self, epoch: u32, seq_id: i64) -> Result<(), EngineError> {
        let ends_earlier = self
            .workspace_keys
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .note_use(epoch, seq_id);
        if ends_earlier {
            self.store
                .save_first_key_use(&self.workspace_id, epoch, seq_id)?;
        }
        Ok(())
    }

    fn set_workspace_keys(&self, keys: WorkspaceKeys) {
        *self
            .workspace_keys
            .write()
            .unwrap_or_else(PoisonError::into_inner) = keys;
    }

    pub fn is_full_member(&self) -> bool {
        self.is_full_member
    }

    /// Whether `channel_id` certainly has its own key, which this device does not have yet.
    pub fn is_channel_locked(&self, channel_id: &str) -> Result<bool, EngineError> {
        Ok(self.is_full_member
            && self
                .store
                .is_channel_locked(&self.workspace_id, channel_id)?)
    }

    pub fn locked_channels(&self) -> Result<Vec<String>, EngineError> {
        if !self.is_full_member {
            return Ok(Vec::new());
        }
        Ok(self.store.list_locked_channels(&self.workspace_id)?)
    }

    /// The key to write to `channel_id` with, and its epoch. Never guesses: a message sealed with
    /// the wrong key would be lost without anybody noticing.
    pub(super) fn sealing_key(&self, channel_id: &str) -> Result<(u32, ChannelKey), EngineError> {
        if let Some(shared) = self.shared_key(channel_id)? {
            return Ok(shared);
        }
        let keys = self.workspace_keys();
        let key =
            keys.current()
                .derive_channel_key(&self.workspace_id, channel_id, keys.epoch())?;
        Ok((keys.epoch(), key))
    }

    /// What it takes to read new messages without this engine: the current key of each channel that
    /// has messages, and the devices that may write. Leaves out locked channels and removed devices.
    pub fn reading_access(&self) -> Result<ReadingAccess, EngineError> {
        let mut access = ReadingAccess::default();
        for (channel_id, _) in self.store.list_channels()? {
            match self.sealing_key(&channel_id) {
                Ok((epoch, key)) => access.keys.push((channel_id, epoch, key)),
                Err(EngineError::ChannelLocked(_)) => {}
                Err(error) => return Err(error),
            }
        }
        for (device, _) in self.store.list_peers()? {
            let removed = self
                .store
                .removed_with_epoch(&self.workspace_id, &device.device_id)?;
            if removed.is_none() {
                access.senders.push(device);
            }
        }
        Ok(access)
    }

    /// The random key of a shared channel, for guests, and its epoch. Never the one derived from
    /// the root key.
    ///
    /// Fails if the workspace's key was replaced and the channel's new one is not here yet. Its
    /// former one is known to the removed device, and guests could not read the derived one.
    pub(crate) fn shared_key(
        &self,
        channel_id: &str,
    ) -> Result<Option<(u32, ChannelKey)>, EngineError> {
        let locked = || EngineError::ChannelLocked(channel_id.to_owned());
        if self.is_channel_locked(channel_id)? {
            return Err(locked());
        }
        let epoch = self.key_epoch();
        if let Some(key) = self.installed_key(channel_id, epoch) {
            return Ok(Some((epoch, key)));
        }
        if self.is_shared_channel(channel_id) {
            return Err(locked());
        }
        Ok(None)
    }

    /// Opens a message whose sender is known.
    ///
    /// Messages from before the channel was shared, and those that older versions sealed with the
    /// wrong key, need the key derived from the root key instead of the channel's own.
    pub(super) fn open_message(
        &self,
        sender: &DevicePublicIdentity,
        message: &EncryptedMessageEnvelope,
        seq_id: i64,
    ) -> Result<Vec<u8>, EngineError> {
        self.workspace_keys().check(message.key_epoch, seq_id)?;
        let sender = sender.verifying_key()?;
        let channel_id = &message.channel_id;
        let derive = || {
            self.root_key(message.key_epoch)?.derive_channel_key(
                &message.workspace_id,
                channel_id,
                message.key_epoch,
            )
        };
        let installed = self.installed_key(channel_id, message.key_epoch);
        let has_key = installed.is_some();
        let key = installed.map_or_else(derive, Ok)?;
        match decrypt_message(&key, &sender, message) {
            Err(CryptoError::DecryptionFailed) if self.is_full_member && has_key => {
                Ok(decrypt_message(&derive()?, &sender, message)?)
            }
            // The signature was right, so the sender used a key that this device does not have.
            Err(error @ CryptoError::DecryptionFailed) if self.is_full_member => {
                self.lock(channel_id, LockReason::UnreadableMessage)?;
                Err(error.into())
            }
            result => Ok(result?),
        }
    }

    /// Wraps a new random key for `channel_id`, which only counts once the relay accepted it.
    pub(crate) fn new_shared_key(&self, channel_id: &str) -> Result<RelayChannelKey, EngineError> {
        let epoch = self.key_epoch();
        let deleted = self
            .store
            .find_channel_key(&self.workspace_id, channel_id, epoch)?;
        let generation = deleted.map_or(1, |key| key.generation.saturating_add(1));
        self.wrap(channel_id, epoch, generation, &ChannelKey::generate())
    }

    /// Wraps the keys that this device has and the relay lacks, such as those from before devices
    /// exchanged them.
    pub(crate) fn keys_missing_from(
        &self,
        relay: &[RelayChannelKey],
    ) -> Result<Vec<RelayChannelKey>, EngineError> {
        let known: HashSet<_> = relay
            .iter()
            .map(|key| (key.channel_id.as_str(), key.key_epoch))
            .collect();
        let installed = self
            .channel_keys
            .read()
            .map(|keys| keys.clone())
            .unwrap_or_default();
        installed
            .iter()
            .filter(|((channel_id, epoch), _)| !known.contains(&(channel_id.as_str(), *epoch)))
            .map(|((channel_id, epoch), key)| {
                let saved = self
                    .store
                    .find_channel_key(&self.workspace_id, channel_id, *epoch)?;
                let generation = saved.map_or(1, |saved| saved.generation);
                self.wrap(channel_id, *epoch, generation, key)
            })
            .collect()
    }

    /// Takes over what the relay says about a channel's key.
    ///
    /// The relay is not trusted. A key that was not wrapped for this very channel is refused and
    /// locks the channel. Nothing older than what this device has seen is accepted, so a deleted
    /// key, which former guests still have, cannot come back.
    pub(crate) fn apply_relay_key(&self, offered: &RelayChannelKey) -> Result<(), EngineError> {
        let saved = self.store.find_channel_key(
            &self.workspace_id,
            &offered.channel_id,
            offered.key_epoch,
        )?;
        if let Some(saved) = saved {
            let was_deleted = saved.sealed.is_some() && offered.sealed.is_none();
            let is_news = offered.generation > saved.generation
                || (offered.generation == saved.generation && was_deleted);
            if !is_news {
                return self.use_saved_key(&saved);
            }
        }
        if offered.sealed.is_some() && self.unwrap(offered).is_err() {
            return self.lock(&offered.channel_id, LockReason::UnusableKey);
        }
        if offered.sealed.is_none() {
            self.store
                .forget_approved_channel_guests(&self.workspace_id, &offered.channel_id)?;
        }
        self.store.save_channel_key(&self.workspace_id, offered)?;
        self.use_saved_key(offered)
    }

    pub(crate) fn lock_invited_channels(
        &self,
        shared: &[SharedChannel],
    ) -> Result<(), EngineError> {
        let without_key: Vec<_> = shared
            .iter()
            .filter(|channel| !self.is_shared_channel(&channel.channel_id))
            .collect();
        Ok(self
            .store
            .lock_invited_channels(&self.workspace_id, &self.device_id(), &without_key)?)
    }

    fn use_saved_key(&self, saved: &RelayChannelKey) -> Result<(), EngineError> {
        if saved.sealed.is_none() {
            if let Ok(mut keys) = self.channel_keys.write() {
                keys.remove(&(saved.channel_id.clone(), saved.key_epoch));
            }
            return Ok(());
        }
        match self.unwrap(saved) {
            Ok(key) => self.install_channel_key(&saved.channel_id, saved.key_epoch, key),
            Err(_) => self.lock(&saved.channel_id, LockReason::UnusableKey)?,
        }
        Ok(())
    }

    fn lock(&self, channel_id: &str, reason: LockReason) -> Result<(), EngineError> {
        Ok(self
            .store
            .lock_channel(&self.workspace_id, channel_id, reason)?)
    }

    /// A channel's key is wrapped with the root key of its own epoch.
    fn root_key(&self, epoch: u32) -> Result<WorkspaceRootKey, CryptoError> {
        let keys = self.workspace_keys();
        keys.root(epoch)
            .cloned()
            .ok_or(CryptoError::DecryptionFailed)
    }

    fn wrap(
        &self,
        channel_id: &str,
        key_epoch: u32,
        generation: u32,
        key: &ChannelKey,
    ) -> Result<RelayChannelKey, EngineError> {
        let context = ChannelKeyContext {
            workspace_id: &self.workspace_id,
            channel_id,
            key_epoch,
            generation,
        };
        let wrapped = wrap_channel_key(&self.root_key(key_epoch)?, &context, key)?;
        Ok(RelayChannelKey {
            channel_id: channel_id.to_owned(),
            key_epoch,
            generation,
            sealed: Some(SealedChannelKey {
                nonce_b64: wrapped.nonce_b64,
                ciphertext_b64: wrapped.ciphertext_b64,
            }),
        })
    }

    fn unwrap(&self, key: &RelayChannelKey) -> Result<ChannelKey, EngineError> {
        let sealed = key.sealed.as_ref().ok_or(CryptoError::DecryptionFailed)?;
        let context = ChannelKeyContext {
            workspace_id: &self.workspace_id,
            channel_id: &key.channel_id,
            key_epoch: key.key_epoch,
            generation: key.generation,
        };
        let wrapped = WrappedChannelKey {
            nonce_b64: sealed.nonce_b64.clone(),
            ciphertext_b64: sealed.ciphertext_b64.clone(),
        };
        Ok(unwrap_channel_key(
            &self.root_key(key.key_epoch)?,
            &context,
            &wrapped,
        )?)
    }
}

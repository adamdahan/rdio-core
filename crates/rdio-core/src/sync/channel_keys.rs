//! Exchanges the keys of shared channels between the devices of a full member.

use rdio_crypto::ChannelKey;
use rdio_protocol::{
    ChannelKeyList, ChannelSummary, DecryptedMessage, RelayChannelKey, RelayChannelKeyGrant,
};
use reqwest::StatusCode;
use serde::Deserialize;

use super::{
    parse_json_response, storage::is_definite_refusal, RelayClient, SyncError, GAP_RETRY_PAGE_LIMIT,
};
use crate::{
    channel_join::open_verified_channel_grant_with_epoch,
    engine::{EngineError, RdioEngine},
    join_request::encode_grant,
};

#[derive(Deserialize)]
struct ChannelsResponse {
    channels: Vec<ChannelSummary>,
}

impl RelayClient {
    /// The channels with messages on the relay, as far as this member may see them.
    pub async fn list_channels(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ChannelSummary>, SyncError> {
        let mut req = self.http.get(format!(
            "{}/v1/workspaces/{workspace_id}/channels",
            self.base_url
        ));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let parsed: ChannelsResponse = parse_json_response(req.send().await?).await?;
        Ok(parsed.channels)
    }

    /// Fetches the keys of shared channels, and uploads those that only this device has.
    ///
    /// Returns whether the relay stores keys; older ones do not. Does nothing for guests.
    pub async fn sync_channel_keys(&self, engine: &RdioEngine) -> Result<bool, SyncError> {
        if !engine.is_full_member() {
            return Ok(false);
        }
        let workspace_id = engine.workspace_id();
        let Some(listed) = self.list_channel_keys(workspace_id).await? else {
            return Ok(false);
        };
        for key in &listed.keys {
            engine.apply_relay_key(key)?;
        }
        for mine in engine.keys_missing_from(&listed.keys)? {
            match self.save_channel_key(workspace_id, &mine).await {
                // Another device may have been faster. Then its key counts.
                Ok(stored) => engine.apply_relay_key(&stored)?,
                // One key that the relay will not take must not keep the others from working.
                Err(error) if is_definite_refusal(&error) => {}
                Err(error) => return Err(error),
            }
        }
        engine.lock_invited_channels(&listed.shared_channels)?;
        self.deliver_guest_channel_keys(engine).await?;
        Ok(true)
    }

    /// Like [`Self::sync_channel_keys`], and then returns the earlier messages that can be read now.
    ///
    /// Call [`Self::catch_up_deletions`] afterwards.
    pub async fn unlock_channels(
        &self,
        engine: &RdioEngine,
    ) -> Result<Vec<DecryptedMessage>, SyncError> {
        if !engine.is_full_member() {
            if self.sync_guest_channel_keys(engine).await? > 0 {
                return self.retry_unpersisted_gaps(engine).await;
            }
            return Ok(Vec::new());
        }
        self.sync_channel_keys(engine).await?;
        let store = engine.store();
        let mut unlocked = Vec::new();
        let workspace_id = engine.workspace_id();
        let pending = store
            .list_channels_to_reread(workspace_id)
            .map_err(EngineError::from)?;
        for key in pending {
            self.reread_channel(engine, &key.channel_id, &mut unlocked)
                .await?;
            store
                .mark_channel_reread(workspace_id, &key)
                .map_err(EngineError::from)?;
        }
        Ok(unlocked)
    }

    /// Returns the random key of `channel_id`, giving it one if it has none.
    ///
    /// Every device of this member ends up with the same key, also if two share the channel at once.
    pub async fn share_channel(
        &self,
        engine: &RdioEngine,
        channel_id: &str,
    ) -> Result<ChannelKey, SyncError> {
        let relay_stores_keys = self.sync_channel_keys(engine).await?;
        if let Some((_, key)) = engine.shared_key(channel_id)? {
            return Ok(key);
        }
        if !relay_stores_keys {
            return Ok(engine.create_shared_channel_key(channel_id));
        }
        let mine = engine.new_shared_key(channel_id)?;
        let stored = self.save_channel_key(engine.workspace_id(), &mine).await?;
        engine.apply_relay_key(&stored)?;
        let locked = || EngineError::ChannelLocked(channel_id.to_owned());
        let (_, key) = engine.shared_key(channel_id)?.ok_or_else(locked)?;
        Ok(key)
    }

    /// Gives an already-shared channel a fresh random key for `engine.key_epoch()` after a
    /// workspace key rotation, so remaining full-member devices can resume writing to it.
    ///
    /// Syncs first so concurrent rotations on two Macs converge on the relay's winning key.
    pub async fn rotate_shared_channel_key(
        &self,
        engine: &RdioEngine,
        channel_id: &str,
    ) -> Result<ChannelKey, SyncError> {
        if !engine.is_full_member() {
            return Err(EngineError::NotAFullMember.into());
        }
        let relay_stores_keys = self.sync_channel_keys(engine).await?;
        if let Ok(Some((_, key))) = engine.shared_key(channel_id) {
            return Ok(key);
        }
        if !relay_stores_keys {
            return Ok(engine.create_shared_channel_key(channel_id));
        }
        let mine = engine.new_shared_key(channel_id)?;
        let stored = self.save_channel_key(engine.workspace_id(), &mine).await?;
        engine.apply_relay_key(&stored)?;
        let locked = || EngineError::ChannelLocked(channel_id.to_owned());
        let (_, key) = engine.shared_key(channel_id)?.ok_or_else(locked)?;
        self.deliver_guest_channel_keys(engine).await?;
        Ok(key)
    }

    /// Rotates every shared channel known to `engine` onto `engine.key_epoch()` and delivers
    /// rotated single-channel grants to any guests originally approved by this device.
    pub async fn rotate_shared_channels(
        &self,
        engine: &RdioEngine,
    ) -> Result<Vec<String>, SyncError> {
        if !engine.is_full_member() {
            return Ok(Vec::new());
        }
        self.sync_channel_keys(engine).await?;
        let mut rotated = Vec::new();
        for channel_id in engine.shared_channels() {
            self.rotate_shared_channel_key(engine, &channel_id).await?;
            rotated.push(channel_id);
        }
        self.deliver_guest_channel_keys(engine).await?;
        Ok(rotated)
    }

    /// Seals and uploads rotated shared-channel keys for existing guests that THIS device
    /// originally approved via Safety Number verification.
    ///
    /// Uses ONLY the locally pinned guest `(ed25519_public, x25519_public)` recorded at approval
    /// time (never relay peer listings). Returns how many grants were delivered.
    pub async fn deliver_guest_channel_keys(
        &self,
        engine: &RdioEngine,
    ) -> Result<usize, SyncError> {
        if !engine.is_full_member() {
            return Ok(0);
        }
        let workspace_id = engine.workspace_id();
        let mut delivered = 0;
        for channel_id in engine.shared_channels() {
            let Ok(Some((epoch, _))) = engine.shared_key(&channel_id) else {
                continue;
            };
            if epoch == 0 {
                continue;
            }
            let guests = engine
                .store()
                .list_approved_channel_guests(workspace_id, &channel_id)
                .map_err(EngineError::from)?;
            for (guest_keys, _label, last_delivered_epoch) in guests {
                if last_delivered_epoch >= epoch {
                    continue;
                }
                let grant = engine.create_channel_grant(&guest_keys, &channel_id)?;
                let wire = encode_grant(grant);
                match self.save_channel_key_grant(workspace_id, &wire).await {
                    Ok(true) => {
                        engine
                            .store()
                            .mark_guest_key_delivered(
                                workspace_id,
                                &channel_id,
                                &guest_keys.device_id,
                                epoch,
                            )
                            .map_err(EngineError::from)?;
                        delivered += 1;
                    }
                    // Older relay without the rotated-grant route: stop quietly.
                    Ok(false) => return Ok(delivered),
                    Err(error) if is_definite_refusal(&error) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(delivered)
    }

    /// Fetches rotated shared-channel key grants addressed to this guest device, accepting ONLY
    /// grants signed by the exact Safety-Number-verified inviter pinned when joining each channel.
    ///
    /// Persists accepted keys into the attached vault (when present), installs them in `engine`,
    /// and advances the guest's active epoch. Returns how many new grants were applied.
    pub async fn sync_guest_channel_keys(&self, engine: &RdioEngine) -> Result<usize, SyncError> {
        if engine.is_full_member() {
            return Ok(0);
        }
        let own_device_id = engine.device_id();
        let Some(grants) = self
            .list_channel_key_grants(
                engine.workspace_id(),
                Some(&own_device_id),
                engine.key_epoch(),
            )
            .await?
        else {
            return Ok(0);
        };
        let mut applied = 0;
        for wire in grants {
            if wire.workspace_id != engine.workspace_id()
                || wire.recipient_device_id != own_device_id
                || wire.key_epoch == 0
            {
                continue;
            }
            let channel_id = wire.channel_id.clone();
            let Some((inviter_keys, inviter_label)) = engine.pinned_channel_inviter(&channel_id)?
            else {
                continue;
            };
            if wire.grantor_device_id != inviter_keys.device_id {
                continue;
            }
            let Ok((epoch, key)) = open_verified_channel_grant_with_epoch(
                engine.identity(),
                &inviter_keys,
                engine.workspace_id(),
                &channel_id,
                wire,
            ) else {
                continue;
            };
            if engine
                .compare_installed_channel_key(&channel_id, epoch, &key)
                .is_some()
            {
                continue;
            }
            if let Some(vault) = engine.key_vault() {
                vault
                    .save_channel_key(engine.workspace_id(), &channel_id, epoch, &key)
                    .map_err(EngineError::from)?;
            }
            engine.install_channel_key(&channel_id, epoch, key);
            let _ = engine.trust_peer(&inviter_keys, &inviter_label);
            applied += 1;
        }
        if applied > 0 {
            engine.sync_guest_channel_epochs();
        }
        Ok(applied)
    }

    /// Reads the whole channel again, and adds the messages that were missing here to `found`.
    async fn reread_channel(
        &self,
        engine: &RdioEngine,
        channel_id: &str,
        found: &mut Vec<DecryptedMessage>,
    ) -> Result<(), SyncError> {
        let store = engine.store();
        let limit = i64::try_from(GAP_RETRY_PAGE_LIMIT).unwrap_or(200);
        let mut after = 0;
        loop {
            let page = self
                .list_envelopes(engine.workspace_id(), Some(channel_id), after, limit)
                .await?;
            for envelope in &page {
                let seq_id = envelope.seq_id;
                if store
                    .has_readable_message(seq_id)
                    .map_err(EngineError::from)?
                {
                    continue;
                }
                if let Ok(message) = engine.ingest_envelope(envelope) {
                    store
                        .remove_unpersisted_gap_by_seq(seq_id)
                        .map_err(EngineError::from)?;
                    found.push(message);
                }
            }
            match page.last() {
                Some(last) if page.len() >= GAP_RETRY_PAGE_LIMIT && last.seq_id > after => {
                    after = last.seq_id;
                }
                _ => return Ok(()),
            }
        }
    }

    /// Older relays do not store keys.
    async fn list_channel_keys(
        &self,
        workspace_id: &str,
    ) -> Result<Option<ChannelKeyList>, SyncError> {
        let mut req = self.http.get(self.channel_keys_url(workspace_id));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        parse_json_response(resp).await.map(Some)
    }

    /// Returns the key that the relay has afterwards, which may be another device's.
    async fn save_channel_key(
        &self,
        workspace_id: &str,
        key: &RelayChannelKey,
    ) -> Result<RelayChannelKey, SyncError> {
        let mut req = self.http.put(self.channel_keys_url(workspace_id)).json(key);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?).await
    }

    fn channel_keys_url(&self, workspace_id: &str) -> String {
        format!(
            "{}/v1/workspaces/{workspace_id}/channel-keys",
            self.base_url
        )
    }

    /// Stores a rotated single-channel grant on the relay. Returns `Ok(false)` on older relays
    /// that return `404`.
    async fn save_channel_key_grant(
        &self,
        workspace_id: &str,
        grant: &RelayChannelKeyGrant,
    ) -> Result<bool, SyncError> {
        let mut req = self
            .http
            .put(self.channel_key_grants_url(workspace_id))
            .json(grant);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if status.is_success() {
            return Ok(true);
        }
        Err(SyncError::RelayStatus {
            status: status.as_u16(),
            body: resp.text().await.unwrap_or_default(),
        })
    }

    /// Lists rotated single-channel grants after `after_epoch`. Returns `Ok(None)` on older relays
    /// that return `404`.
    async fn list_channel_key_grants(
        &self,
        workspace_id: &str,
        device_id: Option<&str>,
        after_epoch: u32,
    ) -> Result<Option<Vec<RelayChannelKeyGrant>>, SyncError> {
        let mut req = self
            .http
            .get(self.channel_key_grants_url(workspace_id))
            .query(&[("after_epoch", after_epoch.to_string())]);
        if let Some(device_id) = device_id {
            req = req.query(&[("device_id", device_id)]);
        }
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        parse_json_response(resp).await.map(Some)
    }

    fn channel_key_grants_url(&self, workspace_id: &str) -> String {
        format!(
            "{}/v1/workspaces/{workspace_id}/channel-key-grants",
            self.base_url
        )
    }
}

//! Fetching, applying and submitting signed device removals over `rdio-relay`.

use rdio_protocol::{
    KeyChange, OwnerKeyEndorsement, OwnerKeyStatus, RegisterOwnerKeyRequest, RemoveDeviceRequest,
    REMOVAL_OUTDATED,
};
use reqwest::StatusCode;
use serde::Deserialize;

use super::{parse_json_response, RelayClient, SyncError};
use crate::{engine::RdioEngine, vault::FileKeyVault};

#[derive(Deserialize)]
struct Refusal {
    code: String,
}

impl RelayClient {
    /// Lists the owner keys registered on this account and how the first key may be registered.
    pub async fn owner_key_status(&self) -> Result<OwnerKeyStatus, SyncError> {
        let mut req = self
            .http
            .get(format!("{}/v1/account/owner-key", self.base_url));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?).await
    }

    /// Registers the account's first Touch ID / Face ID owner key after fresh ownership proof.
    pub async fn register_first_owner_key(
        &self,
        request: &RegisterOwnerKeyRequest,
    ) -> Result<(), SyncError> {
        let mut req = self
            .http
            .post(format!("{}/v1/account/owner-key", self.base_url))
            .json(request);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        Err(SyncError::RelayStatus {
            status: status.as_u16(),
            body: resp.text().await.unwrap_or_default(),
        })
    }

    /// Registers an additional Touch ID / Face ID owner key endorsed by an already-registered key.
    pub async fn endorse_owner_key(
        &self,
        endorsement: &OwnerKeyEndorsement,
    ) -> Result<(), SyncError> {
        let mut req = self
            .http
            .post(format!("{}/v1/account/owner-key/endorse", self.base_url))
            .json(endorsement);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        Err(SyncError::RelayStatus {
            status: status.as_u16(),
            body: resp.text().await.unwrap_or_default(),
        })
    }
    /// Submits an owner-signed removal and new workspace key to the relay.
    ///
    /// Returns [`SyncError::RemovalOutdated`] if another removal or too many messages landed
    /// after the owner signed, so the caller can fetch the newer state and ask again.
    pub async fn remove_device(
        &self,
        workspace_id: &str,
        device_id: &str,
        request: &RemoveDeviceRequest,
    ) -> Result<(), SyncError> {
        let mut req = self
            .http
            .post(format!(
                "{}/v1/workspaces/{workspace_id}/devices/{device_id}/removal",
                self.base_url
            ))
            .json(request);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        if status == StatusCode::CONFLICT
            && serde_json::from_str::<Refusal>(&body)
                .is_ok_and(|refusal| refusal.code == REMOVAL_OUTDATED)
        {
            return Err(SyncError::RemovalOutdated);
        }
        Err(SyncError::RelayStatus {
            status: status.as_u16(),
            body,
        })
    }

    /// Lists workspace key changes after `after_epoch`, oldest first.
    ///
    /// Older relays that do not have this route yet answer `404`, which means no key changes.
    pub async fn list_key_changes(
        &self,
        workspace_id: &str,
        after_epoch: u32,
    ) -> Result<Vec<KeyChange>, SyncError> {
        let mut req = self.http.get(format!(
            "{}/v1/workspaces/{workspace_id}/key-changes?after_epoch={after_epoch}",
            self.base_url
        ));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        parse_json_response(resp).await
    }

    /// Fetches any missed key changes from the relay, verifies each against locally pinned owner
    /// keys and paired devices, and persists the new workspace keys into `vault`.
    ///
    /// Returns how many new key changes were applied.
    pub async fn sync_key_changes(
        &self,
        engine: &RdioEngine,
        vault: &FileKeyVault,
    ) -> Result<usize, SyncError> {
        let changes = self
            .list_key_changes(engine.workspace_id(), engine.key_epoch())
            .await?;
        let mut applied = 0;
        for change in &changes {
            if engine.apply_key_change(change, vault)? {
                applied += 1;
            }
        }
        if applied > 0 {
            // Pull the new epoch's shared channel keys right after advancing the root key.
            self.sync_channel_keys(engine).await?;
        }
        Ok(applied)
    }

    /// Syncs key changes automatically: full members pull workspace key changes + shared channel
    /// keys, while guests pull rotated single-channel grants from their pinned inviter.
    pub(super) async fn sync_saved_key_changes(
        &self,
        engine: &RdioEngine,
    ) -> Result<usize, SyncError> {
        if !engine.is_full_member() {
            return self.sync_guest_channel_keys(engine).await;
        }
        let Some(vault) = engine.key_vault() else {
            return Ok(0);
        };
        self.sync_key_changes(engine, vault).await
    }
}

//! Removing devices in Postgres.

use rdio_protocol::Timestamp;
use sqlx::{Postgres, Transaction};

use super::{account_deletion::lock_account, lock_workspace, PgDb};
use crate::device_removal::{
    is_up_to_date, DeviceRemoval, RemovalError, CREATE_KEY_CHANGES, CREATE_SESSION_DEVICES,
    END_SESSIONS, FORGET_PAIRING, IS_OWNER_KEY, IS_REMOVED, IS_REPEATED, KEY_EPOCH, LAST_SEQ_ID,
    LIST_KEY_CHANGES, MARK_REMOVED, NOTE_SESSION_DEVICE, SAVE_KEY_CHANGE, SET_KEY_EPOCH,
    WITHDRAW_OWNER_KEY,
};

pub(super) const MIGRATIONS: &[&str] = &[
    "ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS key_epoch BIGINT NOT NULL DEFAULT 0",
    "ALTER TABLE devices ADD COLUMN IF NOT EXISTS removed_at TEXT",
    "ALTER TABLE devices ADD COLUMN IF NOT EXISTS keys_signature_b64 TEXT",
    CREATE_SESSION_DEVICES,
    CREATE_KEY_CHANGES,
];

pub(super) async fn is_removed(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
    device_id: &str,
) -> Result<bool, String> {
    sqlx::query_scalar(IS_REMOVED)
        .bind(workspace_id)
        .bind(device_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| format!("look up removed device: {e}"))
}

pub(super) async fn key_epoch(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
) -> Result<i64, String> {
    sqlx::query_scalar(KEY_EPOCH)
        .bind(workspace_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| format!("read key epoch: {e}"))
}

impl PgDb {
    #[cfg(test)]
    pub(crate) async fn set_key_epoch(&self, workspace_id: &str, epoch: u32) -> Result<(), String> {
        sqlx::query("UPDATE workspaces SET key_epoch = $2 WHERE workspace_id = $1")
            .bind(workspace_id)
            .bind(i64::from(epoch))
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| format!("set key epoch: {e}"))
    }

    pub(crate) async fn note_session_device(
        &self,
        token_hash: &str,
        device_id: &str,
    ) -> Result<(), String> {
        sqlx::query(NOTE_SESSION_DEVICE)
            .bind(token_hash)
            .bind(device_id)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| format!("note session device: {e}"))
    }

    pub(crate) async fn remove_device(
        &self,
        removal: &DeviceRemoval<'_>,
    ) -> Result<Vec<String>, RemovalError> {
        let describe = |e: sqlx::Error| format!("remove device: {e}");
        // Undoes everything unless it is committed.
        let mut tx = self.pool.begin().await.map_err(describe)?;
        if !lock_account(&mut tx, removal.account_id).await? {
            return Err(RemovalError::NoSuchDevice);
        }
        // Waits for messages that are being stored, so that none of the device's comes later.
        lock_workspace(&mut tx, removal.workspace_id).await?;
        let ended = remove(&mut tx, removal).await.map_err(describe)??;
        tx.commit().await.map_err(describe)?;
        Ok(ended)
    }

    pub(crate) async fn list_key_changes(
        &self,
        workspace_id: &str,
        after_epoch: u32,
    ) -> Result<Vec<String>, String> {
        sqlx::query_scalar(LIST_KEY_CHANGES)
            .bind(workspace_id)
            .bind(i64::from(after_epoch))
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("list key changes: {e}"))
    }
}

async fn remove(
    tx: &mut Transaction<'_, Postgres>,
    removal: &DeviceRemoval<'_>,
) -> sqlx::Result<Result<Vec<String>, RemovalError>> {
    let DeviceRemoval {
        workspace_id,
        account_id,
        device_id,
        token_hash,
        request,
        change_json,
    } = *removal;
    let epoch = i64::from(request.new_epoch);
    let is_repeated: bool = sqlx::query_scalar(IS_REPEATED)
        .bind(workspace_id)
        .bind(epoch)
        .bind(&request.signature_b64)
        .fetch_one(&mut **tx)
        .await?;
    if is_repeated {
        return Ok(Ok(Vec::new()));
    }
    let is_owner_key: bool = sqlx::query_scalar(IS_OWNER_KEY)
        .bind(account_id)
        .bind(&request.owner_pubkey_b64)
        .fetch_one(&mut **tx)
        .await?;
    if !is_owner_key {
        return Ok(Err(RemovalError::NotTheOwner));
    }
    let current: i64 = sqlx::query_scalar(KEY_EPOCH)
        .bind(workspace_id)
        .fetch_one(&mut **tx)
        .await?;
    let last: i64 = sqlx::query_scalar(LAST_SEQ_ID)
        .bind(workspace_id)
        .fetch_one(&mut **tx)
        .await?;
    if !is_up_to_date(request, current, last) {
        return Ok(Err(RemovalError::Outdated));
    }
    let now = Timestamp::now().to_rfc3339();
    let marked = sqlx::query(MARK_REMOVED)
        .bind(&now)
        .bind(workspace_id)
        .bind(device_id)
        .bind(account_id)
        .execute(&mut **tx)
        .await?;
    if marked.rows_affected() == 0 {
        return Ok(Err(RemovalError::NoSuchDevice));
    }
    for statement in FORGET_PAIRING {
        sqlx::query(statement)
            .bind(workspace_id)
            .bind(device_id)
            .execute(&mut **tx)
            .await?;
    }
    if let Some(key) = &request.withdrawn_owner_pubkey_b64 {
        sqlx::query(WITHDRAW_OWNER_KEY)
            .bind(&now)
            .bind(account_id)
            .bind(key)
            .execute(&mut **tx)
            .await?;
    }
    sqlx::query(SET_KEY_EPOCH)
        .bind(epoch)
        .bind(workspace_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query(SAVE_KEY_CHANGE)
        .bind(workspace_id)
        .bind(epoch)
        .bind(&request.signature_b64)
        .bind(change_json)
        .execute(&mut **tx)
        .await?;
    let ended = sqlx::query_scalar(END_SESSIONS)
        .bind(account_id)
        .bind(token_hash)
        .bind(device_id)
        .fetch_all(&mut **tx)
        .await?;
    Ok(Ok(ended))
}

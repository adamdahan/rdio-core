//! Keys of shared channels in Postgres.

use rdio_protocol::{
    ChannelKeyList, RelayChannelKey, RelayChannelKeyGrant, SealedChannelKey, SharedChannel,
    Timestamp,
};
use sqlx::{postgres::PgRow, Postgres, Row, Transaction};

use super::{parse_ts, PgDb};
use crate::channel_keys::{
    may_store, SaveChannelKeyError, SaveChannelKeyGrantError, MAX_CHANNEL_KEYS,
    MAX_CHANNEL_KEY_GRANTS,
};

pub(super) const MIGRATIONS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS channel_keys (
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        channel_id TEXT NOT NULL,
        key_epoch BIGINT NOT NULL,
        generation BIGINT NOT NULL,
        nonce_b64 TEXT,
        ciphertext_b64 TEXT,
        PRIMARY KEY (workspace_id, channel_id, key_epoch)
    )",
    "CREATE TABLE IF NOT EXISTS channel_key_grants (
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        channel_id TEXT NOT NULL,
        key_epoch BIGINT NOT NULL,
        grantor_device_id TEXT NOT NULL,
        recipient_device_id TEXT NOT NULL,
        grant_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (workspace_id, channel_id, key_epoch, grantor_device_id, recipient_device_id)
    )",
];

impl PgDb {
    pub(crate) async fn list_channel_keys(
        &self,
        workspace_id: &str,
    ) -> Result<ChannelKeyList, String> {
        let keys = sqlx::query(
            "SELECT channel_id, key_epoch, generation, nonce_b64, ciphertext_b64
             FROM channel_keys WHERE workspace_id = $1 ORDER BY channel_id, key_epoch",
        )
        .bind(workspace_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("list channel keys: {e}"))?;
        // The newest invite to each channel that was not cleared or deleted since.
        let shared = sqlx::query(
            "SELECT channel_id, created_at, inviter_device_id FROM (
                 SELECT DISTINCT ON (channel_id) channel_id, created_at, inviter_device_id
                 FROM channel_invites WHERE workspace_id = $1
                 ORDER BY channel_id, created_at::timestamptz DESC
             ) i
             WHERE NOT EXISTS (SELECT 1 FROM deletions d
                 WHERE d.workspace_id = $1 AND d.channel_id = i.channel_id
                   AND d.message_id IS NULL
                   AND d.deleted_at::timestamptz >= i.created_at::timestamptz)
             ORDER BY channel_id",
        )
        .bind(workspace_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("list shared channels: {e}"))?;
        Ok(ChannelKeyList {
            keys: keys.iter().map(read_key).collect::<Result<_, _>>()?,
            shared_channels: shared
                .iter()
                .map(|row| SharedChannel {
                    channel_id: row.get(0),
                    shared_at: parse_ts(row.get(1)),
                    shared_by_device_id: row.get(2),
                })
                .collect(),
        })
    }

    pub(crate) async fn save_channel_key(
        &self,
        workspace_id: &str,
        offered: &RelayChannelKey,
    ) -> Result<RelayChannelKey, SaveChannelKeyError> {
        let describe = |e: sqlx::Error| format!("save channel key: {e}");
        // Holds the workspace's lock, so of two devices offering a key, one sees the other's.
        let mut tx = self.begin_numbered(workspace_id).await?;
        let saved = sqlx::query(
            "SELECT channel_id, key_epoch, generation, nonce_b64, ciphertext_b64
             FROM channel_keys
             WHERE workspace_id = $1 AND channel_id = $2 AND key_epoch = $3",
        )
        .bind(workspace_id)
        .bind(&offered.channel_id)
        .bind(i64::from(offered.key_epoch))
        .fetch_optional(&mut *tx)
        .await
        .map_err(describe)?
        .as_ref()
        .map(read_key)
        .transpose()?;
        if let Some(saved) = saved
            .as_ref()
            .filter(|_| !may_store(saved.as_ref(), offered))
        {
            return Ok(saved.clone());
        }
        if saved.is_none() {
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM channel_keys WHERE workspace_id = $1")
                    .bind(workspace_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(describe)?;
            if count >= MAX_CHANNEL_KEYS {
                return Err(SaveChannelKeyError::TooMany);
            }
        }
        let sealed = offered.sealed.as_ref();
        sqlx::query(
            "INSERT INTO channel_keys (
                workspace_id, channel_id, key_epoch, generation, nonce_b64, ciphertext_b64
             ) VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (workspace_id, channel_id, key_epoch) DO UPDATE SET
                generation = EXCLUDED.generation,
                nonce_b64 = EXCLUDED.nonce_b64,
                ciphertext_b64 = EXCLUDED.ciphertext_b64",
        )
        .bind(workspace_id)
        .bind(&offered.channel_id)
        .bind(i64::from(offered.key_epoch))
        .bind(i64::from(offered.generation))
        .bind(sealed.map(|sealed| &sealed.nonce_b64))
        .bind(sealed.map(|sealed| &sealed.ciphertext_b64))
        .execute(&mut *tx)
        .await
        .map_err(describe)?;
        tx.commit().await.map_err(describe)?;
        Ok(offered.clone())
    }

    pub(crate) async fn save_channel_key_grant(
        &self,
        workspace_id: &str,
        account_id: &str,
        grant: &RelayChannelKeyGrant,
    ) -> Result<(), SaveChannelKeyGrantError> {
        let describe = |e: sqlx::Error| format!("save channel key grant: {e}");
        let grant_json =
            serde_json::to_string(grant).map_err(|e| format!("encode channel key grant: {e}"))?;
        let mut tx = self.begin_numbered(workspace_id).await?;
        let is_own_device: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM devices
                 WHERE workspace_id = $1 AND device_id = $2
                   AND account_id = $3 AND removed_at IS NULL
             )",
        )
        .bind(workspace_id)
        .bind(&grant.grantor_device_id)
        .bind(account_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(describe)?;
        if !is_own_device {
            return Err(SaveChannelKeyGrantError::NotYourDevice);
        }
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM channel_key_grants
                 WHERE workspace_id = $1 AND channel_id = $2 AND key_epoch = $3
                   AND grantor_device_id = $4 AND recipient_device_id = $5
             )",
        )
        .bind(workspace_id)
        .bind(&grant.channel_id)
        .bind(i64::from(grant.key_epoch))
        .bind(&grant.grantor_device_id)
        .bind(&grant.recipient_device_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(describe)?;
        if exists {
            return Ok(());
        }
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM channel_key_grants WHERE workspace_id = $1")
                .bind(workspace_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(describe)?;
        if count >= MAX_CHANNEL_KEY_GRANTS {
            return Err(SaveChannelKeyGrantError::TooMany);
        }
        sqlx::query(
            "INSERT INTO channel_key_grants (
                 workspace_id, channel_id, key_epoch, grantor_device_id,
                 recipient_device_id, grant_json, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT DO NOTHING",
        )
        .bind(workspace_id)
        .bind(&grant.channel_id)
        .bind(i64::from(grant.key_epoch))
        .bind(&grant.grantor_device_id)
        .bind(&grant.recipient_device_id)
        .bind(&grant_json)
        .bind(Timestamp::now().to_rfc3339())
        .execute(&mut *tx)
        .await
        .map_err(describe)?;
        tx.commit().await.map_err(describe)?;
        Ok(())
    }

    pub(crate) async fn list_channel_key_grants(
        &self,
        workspace_id: &str,
        account_id: &str,
        channel_scope: Option<&str>,
        recipient_device_id: Option<&str>,
        after_epoch: u32,
    ) -> Result<Vec<RelayChannelKeyGrant>, String> {
        let describe = |e: sqlx::Error| format!("list channel key grants: {e}");
        let rows: Vec<String> = if let Some(allowed_channel) = channel_scope {
            sqlx::query_scalar(
                "SELECT g.grant_json
                 FROM channel_key_grants g
                 INNER JOIN devices d
                   ON d.workspace_id = g.workspace_id
                  AND d.device_id = g.recipient_device_id
                 WHERE g.workspace_id = $1
                   AND d.account_id = $2
                   AND d.removed_at IS NULL
                   AND g.channel_id = $3
                   AND g.key_epoch > $4
                   AND ($5::text IS NULL OR g.recipient_device_id = $5)
                 ORDER BY g.key_epoch ASC, g.channel_id ASC, g.grantor_device_id ASC",
            )
            .bind(workspace_id)
            .bind(account_id)
            .bind(allowed_channel)
            .bind(i64::from(after_epoch))
            .bind(recipient_device_id)
            .fetch_all(&self.pool)
            .await
            .map_err(describe)?
        } else {
            sqlx::query_scalar(
                "SELECT g.grant_json
                 FROM channel_key_grants g
                 WHERE g.workspace_id = $1
                   AND g.key_epoch > $2
                   AND ($3::text IS NULL OR g.recipient_device_id = $3)
                 ORDER BY g.key_epoch ASC, g.channel_id ASC, g.grantor_device_id ASC",
            )
            .bind(workspace_id)
            .bind(i64::from(after_epoch))
            .bind(recipient_device_id)
            .fetch_all(&self.pool)
            .await
            .map_err(describe)?
        };
        rows.into_iter()
            .map(|raw| {
                serde_json::from_str(&raw).map_err(|e| format!("decode channel key grant: {e}"))
            })
            .collect()
    }
}

/// Removes the keys of a deleted channel but remembers their generation, and withdraws its invites:
/// they were for the key that is gone.
pub(super) async fn forget_channel(
    tx: &mut Transaction<'static, Postgres>,
    workspace_id: &str,
    channel_id: &str,
) -> Result<(), String> {
    for statement in [
        "UPDATE channel_keys SET nonce_b64 = NULL, ciphertext_b64 = NULL
         WHERE workspace_id = $1 AND channel_id = $2",
        "DELETE FROM channel_invites WHERE workspace_id = $1 AND channel_id = $2",
        "DELETE FROM channel_key_grants WHERE workspace_id = $1 AND channel_id = $2",
    ] {
        sqlx::query(statement)
            .bind(workspace_id)
            .bind(channel_id)
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("forget channel: {e}"))?;
    }
    Ok(())
}

fn read_key(row: &PgRow) -> Result<RelayChannelKey, String> {
    let number = |column: usize| {
        u32::try_from(row.get::<i64, _>(column)).map_err(|e| format!("read channel key: {e}"))
    };
    let nonce: Option<String> = row.get(3);
    let ciphertext: Option<String> = row.get(4);
    Ok(RelayChannelKey {
        channel_id: row.get(0),
        key_epoch: number(1)?,
        generation: number(2)?,
        sealed: nonce
            .zip(ciphertext)
            .map(|(nonce_b64, ciphertext_b64)| SealedChannelKey {
                nonce_b64,
                ciphertext_b64,
            }),
    })
}

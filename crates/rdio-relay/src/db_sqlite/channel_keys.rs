//! Keys of shared channels in `SQLite`.

use rdio_protocol::{
    ChannelKeyList, RelayChannelKey, RelayChannelKeyGrant, SealedChannelKey, SharedChannel,
    Timestamp,
};
use rusqlite::{params, Connection, OptionalExtension, Row};

use super::SqliteDb;
use crate::channel_keys::{
    may_store, SaveChannelKeyError, SaveChannelKeyGrantError, MAX_CHANNEL_KEYS,
    MAX_CHANNEL_KEY_GRANTS,
};

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS channel_keys (
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL,
    key_epoch INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    nonce_b64 TEXT,
    ciphertext_b64 TEXT,
    PRIMARY KEY (workspace_id, channel_id, key_epoch)
);
CREATE TABLE IF NOT EXISTS channel_key_grants (
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL,
    key_epoch INTEGER NOT NULL,
    grantor_device_id TEXT NOT NULL,
    recipient_device_id TEXT NOT NULL,
    grant_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, channel_id, key_epoch, grantor_device_id, recipient_device_id)
);
";

impl SqliteDb {
    pub(crate) fn list_channel_keys(&self, workspace_id: &str) -> Result<ChannelKeyList, String> {
        let conn = self.lock()?;
        Ok(ChannelKeyList {
            keys: list_keys(&conn, workspace_id).map_err(|e| format!("list channel keys: {e}"))?,
            shared_channels: list_shared_channels(&conn, workspace_id)
                .map_err(|e| format!("list shared channels: {e}"))?,
        })
    }

    pub(crate) fn save_channel_key(
        &self,
        workspace_id: &str,
        offered: &RelayChannelKey,
    ) -> Result<RelayChannelKey, SaveChannelKeyError> {
        let describe = |e: rusqlite::Error| format!("save channel key: {e}");
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(describe)?;
        let saved = tx
            .query_row(
                "SELECT channel_id, key_epoch, generation, nonce_b64, ciphertext_b64
                 FROM channel_keys
                 WHERE workspace_id = ?1 AND channel_id = ?2 AND key_epoch = ?3",
                params![workspace_id, offered.channel_id, offered.key_epoch],
                read_key,
            )
            .optional()
            .map_err(describe)?;
        if let Some(saved) = saved
            .as_ref()
            .filter(|_| !may_store(saved.as_ref(), offered))
        {
            return Ok(saved.clone());
        }
        if saved.is_none() {
            let count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM channel_keys WHERE workspace_id = ?1",
                    params![workspace_id],
                    |row| row.get(0),
                )
                .map_err(describe)?;
            if count >= MAX_CHANNEL_KEYS {
                return Err(SaveChannelKeyError::TooMany);
            }
        }
        let sealed = offered.sealed.as_ref();
        tx.execute(
            "INSERT OR REPLACE INTO channel_keys (
                workspace_id, channel_id, key_epoch, generation, nonce_b64, ciphertext_b64
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                workspace_id,
                offered.channel_id,
                offered.key_epoch,
                offered.generation,
                sealed.map(|sealed| &sealed.nonce_b64),
                sealed.map(|sealed| &sealed.ciphertext_b64),
            ],
        )
        .map_err(describe)?;
        tx.commit().map_err(describe)?;
        Ok(offered.clone())
    }

    pub(crate) fn save_channel_key_grant(
        &self,
        workspace_id: &str,
        account_id: &str,
        grant: &RelayChannelKeyGrant,
    ) -> Result<(), SaveChannelKeyGrantError> {
        let describe = |e: rusqlite::Error| format!("save channel key grant: {e}");
        let grant_json =
            serde_json::to_string(grant).map_err(|e| format!("encode channel key grant: {e}"))?;
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(describe)?;
        let is_own_device: bool = tx
            .query_row(
                "SELECT EXISTS (
                     SELECT 1 FROM devices
                     WHERE workspace_id = ?1 AND device_id = ?2
                       AND account_id = ?3 AND removed_at IS NULL
                 )",
                params![workspace_id, grant.grantor_device_id, account_id],
                |row| row.get(0),
            )
            .map_err(describe)?;
        if !is_own_device {
            return Err(SaveChannelKeyGrantError::NotYourDevice);
        }
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS (
                     SELECT 1 FROM channel_key_grants
                     WHERE workspace_id = ?1 AND channel_id = ?2 AND key_epoch = ?3
                       AND grantor_device_id = ?4 AND recipient_device_id = ?5
                 )",
                params![
                    workspace_id,
                    grant.channel_id,
                    grant.key_epoch,
                    grant.grantor_device_id,
                    grant.recipient_device_id,
                ],
                |row| row.get(0),
            )
            .map_err(describe)?;
        if exists {
            return Ok(());
        }
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM channel_key_grants WHERE workspace_id = ?1",
                params![workspace_id],
                |row| row.get(0),
            )
            .map_err(describe)?;
        if count >= MAX_CHANNEL_KEY_GRANTS {
            return Err(SaveChannelKeyGrantError::TooMany);
        }
        tx.execute(
            "INSERT INTO channel_key_grants (
                 workspace_id, channel_id, key_epoch, grantor_device_id,
                 recipient_device_id, grant_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT DO NOTHING",
            params![
                workspace_id,
                grant.channel_id,
                grant.key_epoch,
                grant.grantor_device_id,
                grant.recipient_device_id,
                grant_json,
                Timestamp::now().to_rfc3339(),
            ],
        )
        .map_err(describe)?;
        tx.commit().map_err(describe)?;
        Ok(())
    }

    pub(crate) fn list_channel_key_grants(
        &self,
        workspace_id: &str,
        account_id: &str,
        channel_scope: Option<&str>,
        recipient_device_id: Option<&str>,
        after_epoch: u32,
    ) -> Result<Vec<RelayChannelKeyGrant>, String> {
        let describe = |e: rusqlite::Error| format!("list channel key grants: {e}");
        let conn = self.lock()?;
        let rows: Vec<String> = if let Some(allowed_channel) = channel_scope {
            conn.prepare(
                "SELECT g.grant_json
                 FROM channel_key_grants g
                 INNER JOIN devices d
                   ON d.workspace_id = g.workspace_id
                  AND d.device_id = g.recipient_device_id
                 WHERE g.workspace_id = ?1
                   AND d.account_id = ?2
                   AND d.removed_at IS NULL
                   AND g.channel_id = ?3
                   AND g.key_epoch > ?4
                   AND (?5 IS NULL OR g.recipient_device_id = ?5)
                 ORDER BY g.key_epoch ASC, g.channel_id ASC, g.grantor_device_id ASC",
            )
            .map_err(describe)?
            .query_map(
                params![
                    workspace_id,
                    account_id,
                    allowed_channel,
                    after_epoch,
                    recipient_device_id
                ],
                |row| row.get(0),
            )
            .map_err(describe)?
            .collect::<Result<_, _>>()
            .map_err(describe)?
        } else {
            conn.prepare(
                "SELECT g.grant_json
                 FROM channel_key_grants g
                 WHERE g.workspace_id = ?1
                   AND g.key_epoch > ?2
                   AND (?3 IS NULL OR g.recipient_device_id = ?3)
                 ORDER BY g.key_epoch ASC, g.channel_id ASC, g.grantor_device_id ASC",
            )
            .map_err(describe)?
            .query_map(
                params![workspace_id, after_epoch, recipient_device_id],
                |row| row.get(0),
            )
            .map_err(describe)?
            .collect::<Result<_, _>>()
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
pub(super) fn forget_channel(
    conn: &Connection,
    workspace_id: &str,
    channel_id: &str,
) -> Result<(), String> {
    for statement in [
        "UPDATE channel_keys SET nonce_b64 = NULL, ciphertext_b64 = NULL
         WHERE workspace_id = ?1 AND channel_id = ?2",
        "DELETE FROM channel_invites WHERE workspace_id = ?1 AND channel_id = ?2",
        "DELETE FROM channel_key_grants WHERE workspace_id = ?1 AND channel_id = ?2",
    ] {
        conn.execute(statement, params![workspace_id, channel_id])
            .map_err(|e| format!("forget channel: {e}"))?;
    }
    Ok(())
}

fn list_keys(conn: &Connection, workspace_id: &str) -> rusqlite::Result<Vec<RelayChannelKey>> {
    conn.prepare(
        "SELECT channel_id, key_epoch, generation, nonce_b64, ciphertext_b64
         FROM channel_keys WHERE workspace_id = ?1 ORDER BY channel_id, key_epoch",
    )?
    .query_map(params![workspace_id], read_key)?
    .collect()
}

/// The newest invite to each channel that was not cleared or deleted since.
fn list_shared_channels(
    conn: &Connection,
    workspace_id: &str,
) -> rusqlite::Result<Vec<SharedChannel>> {
    conn.prepare(
        "SELECT channel_id, created_at, inviter_device_id FROM channel_invites i
         WHERE workspace_id = ?1
           AND NOT EXISTS (SELECT 1 FROM channel_invites later
               WHERE later.workspace_id = i.workspace_id AND later.channel_id = i.channel_id
                 AND later.created_at > i.created_at)
           AND NOT EXISTS (SELECT 1 FROM deletions d
               WHERE d.workspace_id = i.workspace_id AND d.channel_id = i.channel_id
                 AND d.message_id IS NULL AND d.deleted_at >= i.created_at)
         ORDER BY channel_id",
    )?
    .query_map(params![workspace_id], |row| {
        let shared_at: String = row.get(1)?;
        Ok(SharedChannel {
            channel_id: row.get(0)?,
            shared_at: Timestamp::parse_rfc3339(&shared_at).unwrap_or_else(|_| Timestamp::now()),
            shared_by_device_id: row.get(2)?,
        })
    })?
    .collect()
}

fn read_key(row: &Row<'_>) -> rusqlite::Result<RelayChannelKey> {
    let nonce: Option<String> = row.get(3)?;
    let ciphertext: Option<String> = row.get(4)?;
    Ok(RelayChannelKey {
        channel_id: row.get(0)?,
        key_epoch: row.get(1)?,
        generation: row.get(2)?,
        sealed: nonce
            .zip(ciphertext)
            .map(|(nonce_b64, ciphertext_b64)| SealedChannelKey {
                nonce_b64,
                ciphertext_b64,
            }),
    })
}

//! What this device knows about shared channels: their keys, still wrapped, the channels it cannot
//! read, and which channels the relay has.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rdio_crypto::DevicePublicIdentity;
use rdio_protocol::Timestamp;
use rdio_protocol::{ChannelSummary, RelayChannelKey, SealedChannelKey, SharedChannel};
use rusqlite::{params, Connection, OptionalExtension, Row};

use super::{LocalStore, StoreError, UNREADABLE_NOTICE_SENDER};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS shared_channel_keys (
        workspace_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        key_epoch INTEGER NOT NULL,
        generation INTEGER NOT NULL,
        nonce_b64 TEXT,
        ciphertext_b64 TEXT,
        caught_up INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (workspace_id, channel_id, key_epoch)
    );

    CREATE TABLE IF NOT EXISTS approved_channel_guests (
        workspace_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        guest_device_id TEXT NOT NULL,
        ed25519_public_b64 TEXT NOT NULL,
        x25519_public_b64 TEXT NOT NULL,
        label TEXT NOT NULL,
        last_delivered_epoch INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (workspace_id, channel_id, guest_device_id)
    );

    CREATE TABLE IF NOT EXISTS locked_channels (
        workspace_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        reason TEXT NOT NULL,
        PRIMARY KEY (workspace_id, channel_id, reason)
    );

    CREATE TABLE IF NOT EXISTS relay_channels (
        workspace_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        last_message_at TEXT NOT NULL,
        PRIMARY KEY (workspace_id, channel_id)
    );
";

/// Why this device is sure that a channel has a key which it lacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LockReason {
    /// The relay's key for the channel does not open.
    UnusableKey,
    /// Somebody was invited to the channel.
    Invite,
    /// A known device sent a message that the workspace's key does not open.
    UnreadableMessage,
}

impl LockReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::UnusableKey => "unusable_key",
            Self::Invite => "invite",
            Self::UnreadableMessage => "unreadable_message",
        }
    }
}

impl LocalStore {
    pub(crate) fn list_channel_keys(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<RelayChannelKey>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT channel_id, key_epoch, generation, nonce_b64, ciphertext_b64
             FROM shared_channel_keys WHERE workspace_id = ?1",
        )?;
        let keys = stmt.query_map(params![workspace_id], read_key)?;
        Ok(keys.collect::<Result<_, _>>()?)
    }

    pub(crate) fn find_channel_key(
        &self,
        workspace_id: &str,
        channel_id: &str,
        key_epoch: u32,
    ) -> Result<Option<RelayChannelKey>, StoreError> {
        Ok(self
            .lock()?
            .query_row(
                "SELECT channel_id, key_epoch, generation, nonce_b64, ciphertext_b64
                 FROM shared_channel_keys
                 WHERE workspace_id = ?1 AND channel_id = ?2 AND key_epoch = ?3",
                params![workspace_id, channel_id, key_epoch],
                read_key,
            )
            .optional()?)
    }

    /// Saves the current key of a channel, or that it was deleted. Either way the channel is not
    /// locked any more.
    pub(crate) fn save_channel_key(
        &self,
        workspace_id: &str,
        key: &RelayChannelKey,
    ) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO shared_channel_keys (
                workspace_id, channel_id, key_epoch, generation, nonce_b64, ciphertext_b64
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                workspace_id,
                key.channel_id,
                key.key_epoch,
                key.generation,
                key.sealed.as_ref().map(|sealed| &sealed.nonce_b64),
                key.sealed.as_ref().map(|sealed| &sealed.ciphertext_b64),
            ],
        )?;
        unlock_channel(&tx, workspace_id, &key.channel_id)?;
        tx.commit()?;
        Ok(())
    }

    /// The channels whose earlier messages were not fetched again since their key arrived.
    pub(crate) fn list_channels_to_reread(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<RelayChannelKey>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT channel_id, key_epoch, generation, nonce_b64, ciphertext_b64
             FROM shared_channel_keys
             WHERE workspace_id = ?1 AND ciphertext_b64 IS NOT NULL AND caught_up = 0",
        )?;
        let keys = stmt.query_map(params![workspace_id], read_key)?;
        Ok(keys.collect::<Result<_, _>>()?)
    }

    pub(crate) fn mark_channel_reread(
        &self,
        workspace_id: &str,
        key: &RelayChannelKey,
    ) -> Result<(), StoreError> {
        self.lock()?.execute(
            "UPDATE shared_channel_keys SET caught_up = 1
             WHERE workspace_id = ?1 AND channel_id = ?2 AND key_epoch = ?3 AND generation = ?4",
            params![workspace_id, key.channel_id, key.key_epoch, key.generation],
        )?;
        Ok(())
    }

    /// Whether the message itself is saved, and not just a notice that it could not be read.
    pub(crate) fn has_readable_message(&self, seq_id: i64) -> Result<bool, StoreError> {
        Ok(self.lock()?.query_row(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE seq_id = ?1 AND sender_device_id != ?2)",
            params![seq_id, UNREADABLE_NOTICE_SENDER],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn lock_channel(
        &self,
        workspace_id: &str,
        channel_id: &str,
        reason: LockReason,
    ) -> Result<(), StoreError> {
        self.lock()?.execute(
            "INSERT OR IGNORE INTO locked_channels (workspace_id, channel_id, reason)
             VALUES (?1, ?2, ?3)",
            params![workspace_id, channel_id, reason.as_str()],
        )?;
        Ok(())
    }

    pub(crate) fn is_channel_locked(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<bool, StoreError> {
        Ok(self.lock()?.query_row(
            "SELECT EXISTS(SELECT 1 FROM locked_channels
                           WHERE workspace_id = ?1 AND channel_id = ?2)",
            params![workspace_id, channel_id],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn list_locked_channels(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<String>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT DISTINCT channel_id FROM locked_channels
             WHERE workspace_id = ?1 ORDER BY channel_id",
        )?;
        let channels = stmt.query_map(params![workspace_id], |row| row.get(0))?;
        Ok(channels.collect::<Result<_, _>>()?)
    }

    /// Locks the channels that people were invited to and that this device has no key for.
    ///
    /// An invite can be left over from a deleted channel of the same name. There are two signs of
    /// that: this device sent the invite, so it had the key and dropped it with the channel; or
    /// another device has since written something that this one could read.
    pub(crate) fn lock_invited_channels(
        &self,
        workspace_id: &str,
        device_id: &str,
        without_key: &[&SharedChannel],
    ) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let reason = LockReason::Invite.as_str();
        tx.execute(
            "DELETE FROM locked_channels WHERE workspace_id = ?1 AND reason = ?2",
            params![workspace_id, reason],
        )?;
        for shared in without_key {
            if shared.shared_by_device_id == device_id {
                continue;
            }
            tx.execute(
                "INSERT OR IGNORE INTO locked_channels (workspace_id, channel_id, reason)
                 SELECT ?1, ?2, ?3 WHERE NOT EXISTS (
                     SELECT 1 FROM messages
                     WHERE workspace_id = ?1 AND channel_id = ?2
                       AND sender_device_id NOT IN (?4, ?5)
                       AND julianday(created_at) > julianday(?6))",
                params![
                    workspace_id,
                    shared.channel_id,
                    reason,
                    device_id,
                    UNREADABLE_NOTICE_SENDER,
                    shared.shared_at.to_rfc3339(),
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Replaces the list of channels that the relay has.
    pub fn save_relay_channels(
        &self,
        workspace_id: &str,
        channels: &[ChannelSummary],
    ) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM relay_channels WHERE workspace_id = ?1",
            params![workspace_id],
        )?;
        for channel in channels {
            tx.execute(
                "INSERT OR REPLACE INTO relay_channels (workspace_id, channel_id, last_message_at)
                 VALUES (?1, ?2, ?3)",
                params![
                    workspace_id,
                    channel.channel_id,
                    channel.last_message_at.to_rfc3339()
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The channels that the relay had at the last sync, and when each was last written to.
    pub fn list_relay_channels(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<(String, Timestamp)>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT channel_id, last_message_at FROM relay_channels
             WHERE workspace_id = ?1 ORDER BY last_message_at DESC",
        )?;
        let channels = stmt.query_map(params![workspace_id], |row| {
            let written: String = row.get(1)?;
            let written = Timestamp::parse_rfc3339(&written).unwrap_or_else(|_| Timestamp::now());
            Ok((row.get(0)?, written))
        })?;
        Ok(channels.collect::<Result<_, _>>()?)
    }

    /// Pins a guest device's Safety-Number-verified public keys on the inviting Mac so rotated
    /// shared-channel keys are sealed strictly to this local record and never to relay peer data.
    pub(crate) fn record_approved_channel_guest(
        &self,
        workspace_id: &str,
        channel_id: &str,
        guest: &DevicePublicIdentity,
        label: &str,
        delivered_epoch: u32,
    ) -> Result<(), StoreError> {
        self.lock()?.execute(
            "INSERT INTO approved_channel_guests (
                workspace_id, channel_id, guest_device_id,
                ed25519_public_b64, x25519_public_b64, label, last_delivered_epoch
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (workspace_id, channel_id, guest_device_id) DO UPDATE SET
                ed25519_public_b64 = excluded.ed25519_public_b64,
                x25519_public_b64 = excluded.x25519_public_b64,
                label = excluded.label,
                last_delivered_epoch = MAX(approved_channel_guests.last_delivered_epoch, excluded.last_delivered_epoch)",
            params![
                workspace_id,
                channel_id,
                guest.device_id,
                B64.encode(guest.ed25519_public),
                B64.encode(guest.x25519_public),
                label,
                delivered_epoch,
            ],
        )?;
        Ok(())
    }

    /// Lists all guests that this device approved for `(workspace_id, channel_id)`, with their
    /// locally pinned public keys and the highest epoch already delivered to each.
    pub(crate) fn list_approved_channel_guests(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<Vec<(DevicePublicIdentity, String, u32)>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT guest_device_id, ed25519_public_b64, x25519_public_b64, label, last_delivered_epoch
             FROM approved_channel_guests
             WHERE workspace_id = ?1 AND channel_id = ?2
             ORDER BY guest_device_id ASC",
        )?;
        let rows = stmt.query_map(params![workspace_id, channel_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, u32>(4)?,
            ))
        })?;
        let mut guests = Vec::new();
        for row in rows {
            let (device_id, ed_b64, x_b64, label, last_delivered_epoch) = row?;
            let (Ok(ed_vec), Ok(x_vec)) = (B64.decode(&ed_b64), B64.decode(&x_b64)) else {
                continue;
            };
            let (Ok(ed25519_public), Ok(x25519_public)) = (ed_vec.try_into(), x_vec.try_into())
            else {
                continue;
            };
            guests.push((
                DevicePublicIdentity {
                    device_id,
                    ed25519_public,
                    x25519_public,
                },
                label,
                last_delivered_epoch,
            ));
        }
        Ok(guests)
    }

    pub(crate) fn mark_guest_key_delivered(
        &self,
        workspace_id: &str,
        channel_id: &str,
        guest_device_id: &str,
        epoch: u32,
    ) -> Result<(), StoreError> {
        self.lock()?.execute(
            "UPDATE approved_channel_guests
             SET last_delivered_epoch = MAX(last_delivered_epoch, ?4)
             WHERE workspace_id = ?1 AND channel_id = ?2 AND guest_device_id = ?3",
            params![workspace_id, channel_id, guest_device_id, epoch],
        )?;
        Ok(())
    }

    pub(crate) fn forget_approved_channel_guests(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<(), StoreError> {
        self.lock()?.execute(
            "DELETE FROM approved_channel_guests WHERE workspace_id = ?1 AND channel_id = ?2",
            params![workspace_id, channel_id],
        )?;
        Ok(())
    }
}

/// For a channel that was emptied or got its key: earlier signs of another key no longer count.
pub(super) fn unlock_channel(
    conn: &Connection,
    workspace_id: &str,
    channel_id: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM locked_channels WHERE workspace_id = ?1 AND channel_id = ?2",
        params![workspace_id, channel_id],
    )?;
    Ok(())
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

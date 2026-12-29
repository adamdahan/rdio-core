//! Finding the messages with which an owner's devices show each other their owner keys.

use rdio_protocol::{DecryptedMessage, OwnerKeyEndorsement, OwnerKeyOffer, Timestamp};
use rusqlite::params;

use super::{parse_msg_row, LocalStore, StoreError, TrustedOwnerRecord};

/// Another device's owner key that a key pinned here endorsed and nobody revoked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndorsedOwnerKey {
    pub key: TrustedOwnerRecord,
    pub device_id: String,
}

impl LocalStore {
    /// Offers written since `since`, newest first, each with the message that carried it.
    pub(crate) fn list_owner_key_offers(
        &self,
        workspace_id: &str,
        since: Timestamp,
    ) -> Result<Vec<(DecryptedMessage, OwnerKeyOffer)>, StoreError> {
        let mut found = self.messages_with(workspace_id, "owner_key_offer", Some(since))?;
        found.reverse();
        Ok(found
            .into_iter()
            .filter_map(|mut message| {
                let offer = message.payload.owner_key_offer.take()?;
                Some((message, *offer))
            })
            .collect())
    }

    /// The endorsements and revocations in saved messages, oldest first.
    pub(crate) fn list_endorsement_messages(
        &self,
        workspace_id: &str,
        since: Option<Timestamp>,
    ) -> Result<Vec<OwnerKeyEndorsement>, StoreError> {
        let found = self.messages_with(workspace_id, "owner_endorsement", since)?;
        Ok(found
            .into_iter()
            .filter_map(|message| message.payload.owner_endorsement)
            .collect())
    }

    fn messages_with(
        &self,
        workspace_id: &str,
        field: &str,
        since: Option<Timestamp>,
    ) -> Result<Vec<DecryptedMessage>, StoreError> {
        let since = since.map(Timestamp::to_rfc3339).unwrap_or_default();
        let conn = self.lock()?;
        // Timestamps are all saved in UTC, so they sort as text. JSON is read only if it is recent.
        let mut query = conn.prepare(
            "SELECT seq_id, workspace_id, channel_id, message_id, sender_device_id, key_epoch,
                    created_at, payload_json
             FROM messages
             WHERE CASE WHEN workspace_id = ?1 AND created_at >= ?2
                        THEN json_extract(payload_json, '$.' || ?3) IS NOT NULL
                        ELSE 0 END
             ORDER BY seq_id",
        )?;
        let rows = query.query_map(params![workspace_id, since, field], parse_msg_row)?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// The keys of other devices that may sign for the owner in this workspace.
    pub fn list_endorsed_owner_keys(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<EndorsedOwnerKey>, StoreError> {
        let conn = self.lock()?;
        let mut query = conn.prepare(
            "SELECT e.owner_pubkey_b64, e.label, e.fingerprint, e.signed_at, e.device_id
             FROM owner_endorsements e
             JOIN trusted_owners t ON t.owner_pubkey_b64 = e.endorser_pubkey_b64
             WHERE e.workspace_id = ?1
             GROUP BY e.owner_pubkey_b64
             HAVING MAX(e.revoked) = 0
             ORDER BY e.signed_at DESC",
        )?;
        let rows = query.query_map(params![workspace_id], |row| {
            Ok(EndorsedOwnerKey {
                key: super::parse_trusted_owner_row(row)?,
                device_id: row.get(4)?,
            })
        })?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// Revocations signed since `since` by a key pinned here, each with the name of that owner.
    /// They are kept apart from messages, so clearing a channel does not remove them.
    pub(crate) fn list_revocations(
        &self,
        workspace_id: &str,
        since: Timestamp,
    ) -> Result<Vec<(OwnerKeyEndorsement, String)>, StoreError> {
        let conn = self.lock()?;
        let mut query = conn.prepare(
            "SELECT e.signed_json, t.label
             FROM owner_endorsements e
             JOIN trusted_owners t ON t.owner_pubkey_b64 = e.endorser_pubkey_b64
             WHERE e.workspace_id = ?1 AND e.revoked = 1 AND e.signed_at >= ?2
                   AND e.signed_json <> ''",
        )?;
        let rows = query.query_map(params![workspace_id, since.to_rfc3339()], |row| {
            Ok((row.get::<_, String>(0)?, row.get(1)?))
        })?;
        rows.map(|row| {
            let (json, owner) = row?;
            Ok((serde_json::from_str(&json)?, owner))
        })
        .collect()
    }

    /// Whether a pinned key took back the permission of `owner_pubkey_b64`, which is final.
    pub fn is_owner_key_revoked(
        &self,
        workspace_id: &str,
        owner_pubkey_b64: &str,
    ) -> Result<bool, StoreError> {
        let key = owner_pubkey_b64.trim();
        let conn = self.lock()?;
        conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM owner_endorsements e
                JOIN trusted_owners t ON t.owner_pubkey_b64 = e.endorser_pubkey_b64
                WHERE e.workspace_id = ?1 AND e.owner_pubkey_b64 = ?2 AND e.revoked = 1)
             OR EXISTS(
                SELECT 1 FROM withdrawn_owner_keys
                WHERE workspace_id = ?1 AND owner_pubkey_b64 = ?2)",
            params![workspace_id, key],
            |row| row.get(0),
        )
        .map_err(StoreError::from)
    }
}

//! Requests of new devices for the workspace key, in `SQLite`.

use rdio_protocol::{
    RelayPairingBundle, RelayPairingRequest, SubmitPairingBundle, SubmitPairingRequest, Timestamp,
};
use rusqlite::{params, Connection, OptionalExtension};

use super::{account_deletion::account_exists, device_removal, SqliteDb};
use crate::pairing::{
    ApprovePairingError, PairingCutoffs, PendingRequest, MARK_DEVICES_WITHOUT_KEY,
};

pub(super) fn migrate(conn: &Connection) -> Result<(), String> {
    for column in [
        "pairing_requests ADD COLUMN account_id TEXT NOT NULL DEFAULT ''",
        "pairing_requests ADD COLUMN is_declined BOOLEAN NOT NULL DEFAULT FALSE",
        // Missing in rows that an older relay wrote, which count from when they were made.
        "pairing_requests ADD COLUMN last_seen_at TEXT",
        "devices ADD COLUMN lacks_key BOOLEAN NOT NULL DEFAULT FALSE",
    ] {
        // Fails if the column exists.
        let _ = conn.execute(&format!("ALTER TABLE {column}"), []);
    }
    conn.execute(MARK_DEVICES_WITHOUT_KEY, [])
        .map(|_| ())
        .map_err(|e| format!("mark devices without a key: {e}"))
}

impl SqliteDb {
    pub(crate) fn save_pairing_request(
        &self,
        workspace_id: &str,
        account_id: &str,
        req: &SubmitPairingRequest,
        now: Timestamp,
    ) -> Result<Option<RelayPairingRequest>, String> {
        let describe = |e: rusqlite::Error| format!("save pairing request: {e}");
        let mut conn = self.lock()?;
        if !account_exists(&conn, account_id)? {
            return Err("this account was deleted".to_owned());
        }
        if device_removal::is_removed(&conn, workspace_id, &req.device_id)? {
            return Ok(None);
        }
        let tx = conn.transaction().map_err(describe)?;
        tx.execute(
            "INSERT INTO pairing_requests (
                workspace_id, device_id, label, ed25519_public_b64, x25519_public_b64,
                signature_b64, created_at, account_id, last_seen_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?7)
             ON CONFLICT(workspace_id, device_id) DO UPDATE SET
                label = excluded.label,
                ed25519_public_b64 = excluded.ed25519_public_b64,
                x25519_public_b64 = excluded.x25519_public_b64,
                signature_b64 = excluded.signature_b64,
                created_at = excluded.created_at,
                account_id = excluded.account_id,
                last_seen_at = excluded.last_seen_at,
                is_declined = FALSE",
            params![
                workspace_id,
                req.device_id,
                req.label,
                req.ed25519_public_b64,
                req.x25519_public_b64,
                req.signature_b64,
                now.to_rfc3339(),
                account_id,
            ],
        )
        .map_err(describe)?;
        tx.execute(
            "UPDATE devices SET lacks_key = NOT EXISTS (SELECT 1 FROM pairing_bundles
                 WHERE workspace_id = ?1 AND requester_device_id = ?2)
             WHERE workspace_id = ?1 AND device_id = ?2 AND account_id = ?3",
            params![workspace_id, req.device_id, account_id],
        )
        .map_err(describe)?;
        tx.commit().map_err(describe)?;
        Ok(Some(RelayPairingRequest {
            workspace_id: workspace_id.to_owned(),
            device_id: req.device_id.clone(),
            label: req.label.clone(),
            ed25519_public_b64: req.ed25519_public_b64.clone(),
            x25519_public_b64: req.x25519_public_b64.clone(),
            signature_b64: req.signature_b64.clone(),
            created_at: now,
        }))
    }

    pub(crate) fn list_pairing_requests(
        &self,
        workspace_id: &str,
        cutoffs: &PairingCutoffs,
    ) -> Result<Vec<RelayPairingRequest>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT workspace_id, device_id, label, ed25519_public_b64, x25519_public_b64, signature_b64, created_at
                 FROM pairing_requests
                 WHERE workspace_id = ?1 AND NOT is_declined
                   AND COALESCE(last_seen_at, created_at) > ?2
                 ORDER BY created_at DESC",
            )
            .map_err(|e| format!("prepare list_pairing_requests: {e}"))?;
        let rows = stmt
            .query_map(params![workspace_id, cutoffs.expired], |row| {
                let ts: String = row.get(6)?;
                let created_at = Timestamp::parse_rfc3339(&ts).unwrap_or_else(|_| Timestamp::now());
                Ok(RelayPairingRequest {
                    workspace_id: row.get(0)?,
                    device_id: row.get(1)?,
                    label: row.get(2)?,
                    ed25519_public_b64: row.get(3)?,
                    x25519_public_b64: row.get(4)?,
                    signature_b64: row.get(5)?,
                    created_at,
                })
            })
            .map_err(|e| format!("query pairing requests: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("collect pairing requests: {e}"))
    }

    pub(crate) fn approve_pairing_request(
        &self,
        workspace_id: &str,
        req: &SubmitPairingBundle,
        now: Timestamp,
    ) -> Result<RelayPairingBundle, ApprovePairingError> {
        let describe =
            |e: rusqlite::Error| ApprovePairingError::Database(format!("approve pairing: {e}"));
        let mut conn = self.lock().map_err(ApprovePairingError::Database)?;
        let tx = conn.transaction().map_err(describe)?;
        let closed = tx
            .execute(
                "DELETE FROM pairing_requests
                 WHERE workspace_id = ?1 AND device_id = ?2 AND NOT is_declined
                   AND COALESCE(last_seen_at, created_at) > ?3",
                params![
                    workspace_id,
                    req.requester_device_id,
                    PairingCutoffs::at(now).expired
                ],
            )
            .map_err(describe)?;
        if closed == 0 {
            return Err(ApprovePairingError::NotOpen);
        }
        tx.execute(
            "INSERT INTO pairing_bundles (
                workspace_id, requester_device_id, approver_device_id, key_epoch,
                ephemeral_x25519_public_b64, nonce_b64, ciphertext_b64, signature_b64, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(workspace_id, requester_device_id) DO UPDATE SET
                approver_device_id = excluded.approver_device_id,
                key_epoch = excluded.key_epoch,
                ephemeral_x25519_public_b64 = excluded.ephemeral_x25519_public_b64,
                nonce_b64 = excluded.nonce_b64,
                ciphertext_b64 = excluded.ciphertext_b64,
                signature_b64 = excluded.signature_b64,
                created_at = excluded.created_at",
            params![
                workspace_id,
                req.requester_device_id,
                req.approver_device_id,
                i64::from(req.key_epoch),
                req.ephemeral_x25519_public_b64,
                req.nonce_b64,
                req.ciphertext_b64,
                req.signature_b64,
                now.to_rfc3339()
            ],
        )
        .map_err(describe)?;
        tx.execute(
            "UPDATE devices SET lacks_key = FALSE WHERE workspace_id = ?1 AND device_id = ?2",
            params![workspace_id, req.requester_device_id],
        )
        .map_err(describe)?;
        tx.commit().map_err(describe)?;
        Ok(RelayPairingBundle {
            workspace_id: workspace_id.to_owned(),
            key_epoch: req.key_epoch,
            approver_device_id: req.approver_device_id.clone(),
            requester_device_id: req.requester_device_id.clone(),
            ephemeral_x25519_public_b64: req.ephemeral_x25519_public_b64.clone(),
            nonce_b64: req.nonce_b64.clone(),
            ciphertext_b64: req.ciphertext_b64.clone(),
            signature_b64: req.signature_b64.clone(),
            created_at: now,
        })
    }

    pub(crate) fn decline_pairing_request(
        &self,
        workspace_id: &str,
        device_id: &str,
        cutoffs: &PairingCutoffs,
    ) -> Result<(), String> {
        self.lock()?
            .execute(
                "UPDATE pairing_requests SET is_declined = TRUE
                 WHERE workspace_id = ?1 AND device_id = ?2
                   AND COALESCE(last_seen_at, created_at) > ?3",
                params![workspace_id, device_id, cutoffs.expired],
            )
            .map(|_| ())
            .map_err(|e| format!("decline pairing request: {e}"))
    }

    pub(crate) fn cancel_pairing_request(
        &self,
        workspace_id: &str,
        account_id: &str,
        device_id: &str,
    ) -> Result<bool, String> {
        self.lock()?
            .execute(
                "DELETE FROM pairing_requests
                 WHERE workspace_id = ?1 AND device_id = ?2 AND account_id = ?3",
                params![workspace_id, device_id, account_id],
            )
            .map(|deleted| deleted > 0)
            .map_err(|e| format!("cancel pairing request: {e}"))
    }

    /// Notes that the device is still waiting. A request that is over stays over.
    pub(crate) fn refresh_pairing_request(
        &self,
        workspace_id: &str,
        device_id: &str,
        cutoffs: &PairingCutoffs,
    ) -> Result<Option<PendingRequest>, String> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE pairing_requests SET last_seen_at = ?1
             WHERE workspace_id = ?2 AND device_id = ?3 AND NOT is_declined
               AND COALESCE(last_seen_at, created_at) > ?4
               AND COALESCE(last_seen_at, created_at) <= ?5",
            params![
                cutoffs.now,
                workspace_id,
                device_id,
                cutoffs.expired,
                cutoffs.stale
            ],
        )
        .map_err(|e| format!("refresh pairing request: {e}"))?;
        conn.query_row(
            "SELECT is_declined FROM pairing_requests
             WHERE workspace_id = ?1 AND device_id = ?2
               AND COALESCE(last_seen_at, created_at) > ?3",
            params![workspace_id, device_id, cutoffs.expired],
            |row| row.get(0).map(PendingRequest::from_declined),
        )
        .optional()
        .map_err(|e| format!("read pairing request: {e}"))
    }

    pub(crate) fn purge_expired_pairing_requests(
        &self,
        cutoffs: &PairingCutoffs,
    ) -> Result<u64, String> {
        self.lock()?
            .execute(
                "DELETE FROM pairing_requests WHERE COALESCE(last_seen_at, created_at) <= ?1",
                params![cutoffs.expired],
            )
            .map(|deleted| u64::try_from(deleted).unwrap_or(0))
            .map_err(|e| format!("sweep pairing requests: {e}"))
    }

    #[cfg(test)]
    pub(crate) fn set_pairing_request_seen(
        &self,
        workspace_id: &str,
        device_id: &str,
        at: &str,
    ) -> Result<(), String> {
        self.lock()?
            .execute(
                "UPDATE pairing_requests SET last_seen_at = ?1
                 WHERE workspace_id = ?2 AND device_id = ?3",
                params![at, workspace_id, device_id],
            )
            .map(|_| ())
            .map_err(|e| format!("set pairing request seen: {e}"))
    }

    pub(crate) fn get_pairing_bundle(
        &self,
        workspace_id: &str,
        requester_device_id: &str,
    ) -> Result<Option<RelayPairingBundle>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT workspace_id, key_epoch, approver_device_id, requester_device_id,
                    ephemeral_x25519_public_b64, nonce_b64, ciphertext_b64, signature_b64, created_at
             FROM pairing_bundles
             WHERE workspace_id = ?1 AND requester_device_id = ?2",
            params![workspace_id, requester_device_id],
            |row| {
                let epoch: i64 = row.get(1)?;
                let ts: String = row.get(8)?;
                let created_at =
                    Timestamp::parse_rfc3339(&ts).unwrap_or_else(|_| Timestamp::now());
                Ok(RelayPairingBundle {
                    workspace_id: row.get(0)?,
                    key_epoch: u32::try_from(epoch).unwrap_or(0),
                    approver_device_id: row.get(2)?,
                    requester_device_id: row.get(3)?,
                    ephemeral_x25519_public_b64: row.get(4)?,
                    nonce_b64: row.get(5)?,
                    ciphertext_b64: row.get(6)?,
                    signature_b64: row.get(7)?,
                    created_at,
                })
            },
        )
        .optional()
        .map_err(|e| format!("get pairing bundle: {e}"))
    }
}

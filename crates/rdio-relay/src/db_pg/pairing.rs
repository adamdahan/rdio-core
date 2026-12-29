//! Requests of new devices for the workspace key, in Postgres.

use rdio_protocol::{
    RelayPairingBundle, RelayPairingRequest, SubmitPairingBundle, SubmitPairingRequest, Timestamp,
};
use sqlx::Row;

use super::{account_deletion::lock_account, device_removal, parse_ts, PgDb};
use crate::pairing::{
    ApprovePairingError, PairingCutoffs, PendingRequest, MARK_DEVICES_WITHOUT_KEY,
};

pub(super) const MIGRATIONS: &[&str] = &[
    "ALTER TABLE pairing_requests ADD COLUMN IF NOT EXISTS account_id TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE pairing_requests ADD COLUMN IF NOT EXISTS is_declined BOOLEAN NOT NULL DEFAULT FALSE",
    // Missing in rows that an older relay wrote, which count from when they were made.
    "ALTER TABLE pairing_requests ADD COLUMN IF NOT EXISTS last_seen_at TEXT",
    "ALTER TABLE devices ADD COLUMN IF NOT EXISTS lacks_key BOOLEAN NOT NULL DEFAULT FALSE",
    MARK_DEVICES_WITHOUT_KEY,
];

impl PgDb {
    pub(crate) async fn save_pairing_request(
        &self,
        workspace_id: &str,
        account_id: &str,
        req: &SubmitPairingRequest,
        now: Timestamp,
    ) -> Result<Option<RelayPairingRequest>, String> {
        let describe = |e: sqlx::Error| format!("save pairing request: {e}");
        let mut tx = self.pool.begin().await.map_err(describe)?;
        if !lock_account(&mut tx, account_id).await? {
            return Err("this account was deleted".to_owned());
        }
        if device_removal::is_removed(&mut tx, workspace_id, &req.device_id).await? {
            return Ok(None);
        }
        sqlx::query(
            "INSERT INTO pairing_requests (
                workspace_id, device_id, label, ed25519_public_b64, x25519_public_b64,
                signature_b64, created_at, account_id, last_seen_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $7)
             ON CONFLICT (workspace_id, device_id) DO UPDATE SET
                label = EXCLUDED.label,
                ed25519_public_b64 = EXCLUDED.ed25519_public_b64,
                x25519_public_b64 = EXCLUDED.x25519_public_b64,
                signature_b64 = EXCLUDED.signature_b64,
                created_at = EXCLUDED.created_at,
                account_id = EXCLUDED.account_id,
                last_seen_at = EXCLUDED.last_seen_at,
                is_declined = FALSE",
        )
        .bind(workspace_id)
        .bind(&req.device_id)
        .bind(&req.label)
        .bind(&req.ed25519_public_b64)
        .bind(&req.x25519_public_b64)
        .bind(&req.signature_b64)
        .bind(now.to_rfc3339())
        .bind(account_id)
        .execute(&mut *tx)
        .await
        .map_err(describe)?;
        sqlx::query(
            "UPDATE devices SET lacks_key = NOT EXISTS (SELECT 1 FROM pairing_bundles
                 WHERE workspace_id = $1 AND requester_device_id = $2)
             WHERE workspace_id = $1 AND device_id = $2 AND account_id = $3",
        )
        .bind(workspace_id)
        .bind(&req.device_id)
        .bind(account_id)
        .execute(&mut *tx)
        .await
        .map_err(describe)?;
        tx.commit().await.map_err(describe)?;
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

    pub(crate) async fn list_pairing_requests(
        &self,
        workspace_id: &str,
        cutoffs: &PairingCutoffs,
    ) -> Result<Vec<RelayPairingRequest>, String> {
        let rows = sqlx::query(
            "SELECT workspace_id, device_id, label, ed25519_public_b64, x25519_public_b64, signature_b64, created_at
             FROM pairing_requests
             WHERE workspace_id = $1 AND NOT is_declined
               AND COALESCE(last_seen_at, created_at) > $2
             ORDER BY created_at DESC",
        )
        .bind(workspace_id)
        .bind(&cutoffs.expired)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("query pairing requests: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let ts: String = r.get(6);
                RelayPairingRequest {
                    workspace_id: r.get(0),
                    device_id: r.get(1),
                    label: r.get(2),
                    ed25519_public_b64: r.get(3),
                    x25519_public_b64: r.get(4),
                    signature_b64: r.get(5),
                    created_at: parse_ts(&ts),
                }
            })
            .collect())
    }

    /// Whoever removes the request decides: a decline or cancellation at the same moment waits for
    /// this transaction and then finds nothing, or the other way around.
    pub(crate) async fn approve_pairing_request(
        &self,
        workspace_id: &str,
        req: &SubmitPairingBundle,
        now: Timestamp,
    ) -> Result<RelayPairingBundle, ApprovePairingError> {
        let describe =
            |e: sqlx::Error| ApprovePairingError::Database(format!("approve pairing: {e}"));
        let mut tx = self.pool.begin().await.map_err(describe)?;
        let closed = sqlx::query(
            "DELETE FROM pairing_requests
             WHERE workspace_id = $1 AND device_id = $2 AND NOT is_declined
               AND COALESCE(last_seen_at, created_at) > $3",
        )
        .bind(workspace_id)
        .bind(&req.requester_device_id)
        .bind(PairingCutoffs::at(now).expired)
        .execute(&mut *tx)
        .await
        .map_err(describe)?;
        if closed.rows_affected() == 0 {
            return Err(ApprovePairingError::NotOpen);
        }
        sqlx::query(
            "INSERT INTO pairing_bundles (
                workspace_id, requester_device_id, approver_device_id, key_epoch,
                ephemeral_x25519_public_b64, nonce_b64, ciphertext_b64, signature_b64, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (workspace_id, requester_device_id) DO UPDATE SET
                approver_device_id = EXCLUDED.approver_device_id,
                key_epoch = EXCLUDED.key_epoch,
                ephemeral_x25519_public_b64 = EXCLUDED.ephemeral_x25519_public_b64,
                nonce_b64 = EXCLUDED.nonce_b64,
                ciphertext_b64 = EXCLUDED.ciphertext_b64,
                signature_b64 = EXCLUDED.signature_b64,
                created_at = EXCLUDED.created_at",
        )
        .bind(workspace_id)
        .bind(&req.requester_device_id)
        .bind(&req.approver_device_id)
        .bind(i64::from(req.key_epoch))
        .bind(&req.ephemeral_x25519_public_b64)
        .bind(&req.nonce_b64)
        .bind(&req.ciphertext_b64)
        .bind(&req.signature_b64)
        .bind(now.to_rfc3339())
        .execute(&mut *tx)
        .await
        .map_err(describe)?;
        sqlx::query(
            "UPDATE devices SET lacks_key = FALSE WHERE workspace_id = $1 AND device_id = $2",
        )
        .bind(workspace_id)
        .bind(&req.requester_device_id)
        .execute(&mut *tx)
        .await
        .map_err(describe)?;
        tx.commit().await.map_err(describe)?;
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

    pub(crate) async fn decline_pairing_request(
        &self,
        workspace_id: &str,
        device_id: &str,
        cutoffs: &PairingCutoffs,
    ) -> Result<(), String> {
        sqlx::query(
            "UPDATE pairing_requests SET is_declined = TRUE
             WHERE workspace_id = $1 AND device_id = $2
               AND COALESCE(last_seen_at, created_at) > $3",
        )
        .bind(workspace_id)
        .bind(device_id)
        .bind(&cutoffs.expired)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(|e| format!("decline pairing request: {e}"))
    }

    pub(crate) async fn cancel_pairing_request(
        &self,
        workspace_id: &str,
        account_id: &str,
        device_id: &str,
    ) -> Result<bool, String> {
        sqlx::query(
            "DELETE FROM pairing_requests
             WHERE workspace_id = $1 AND device_id = $2 AND account_id = $3",
        )
        .bind(workspace_id)
        .bind(device_id)
        .bind(account_id)
        .execute(&self.pool)
        .await
        .map(|deleted| deleted.rows_affected() > 0)
        .map_err(|e| format!("cancel pairing request: {e}"))
    }

    /// Notes that the device is still waiting. A request that is over stays over.
    pub(crate) async fn refresh_pairing_request(
        &self,
        workspace_id: &str,
        device_id: &str,
        cutoffs: &PairingCutoffs,
    ) -> Result<Option<PendingRequest>, String> {
        sqlx::query(
            "UPDATE pairing_requests SET last_seen_at = $1
             WHERE workspace_id = $2 AND device_id = $3 AND NOT is_declined
               AND COALESCE(last_seen_at, created_at) > $4
               AND COALESCE(last_seen_at, created_at) <= $5",
        )
        .bind(&cutoffs.now)
        .bind(workspace_id)
        .bind(device_id)
        .bind(&cutoffs.expired)
        .bind(&cutoffs.stale)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("refresh pairing request: {e}"))?;
        sqlx::query_scalar(
            "SELECT is_declined FROM pairing_requests
             WHERE workspace_id = $1 AND device_id = $2
               AND COALESCE(last_seen_at, created_at) > $3",
        )
        .bind(workspace_id)
        .bind(device_id)
        .bind(&cutoffs.expired)
        .fetch_optional(&self.pool)
        .await
        .map(|declined| declined.map(PendingRequest::from_declined))
        .map_err(|e| format!("read pairing request: {e}"))
    }

    pub(crate) async fn purge_expired_pairing_requests(
        &self,
        cutoffs: &PairingCutoffs,
    ) -> Result<u64, String> {
        sqlx::query("DELETE FROM pairing_requests WHERE COALESCE(last_seen_at, created_at) <= $1")
            .bind(&cutoffs.expired)
            .execute(&self.pool)
            .await
            .map(|deleted| deleted.rows_affected())
            .map_err(|e| format!("sweep pairing requests: {e}"))
    }

    #[cfg(test)]
    pub(crate) async fn set_pairing_request_seen(
        &self,
        workspace_id: &str,
        device_id: &str,
        at: &str,
    ) -> Result<(), String> {
        sqlx::query(
            "UPDATE pairing_requests SET last_seen_at = $1
             WHERE workspace_id = $2 AND device_id = $3",
        )
        .bind(at)
        .bind(workspace_id)
        .bind(device_id)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(|e| format!("set pairing request seen: {e}"))
    }

    pub(crate) async fn get_pairing_bundle(
        &self,
        workspace_id: &str,
        requester_device_id: &str,
    ) -> Result<Option<RelayPairingBundle>, String> {
        let row = sqlx::query(
            "SELECT workspace_id, key_epoch, approver_device_id, requester_device_id,
                    ephemeral_x25519_public_b64, nonce_b64, ciphertext_b64, signature_b64, created_at
             FROM pairing_bundles
             WHERE workspace_id = $1 AND requester_device_id = $2",
        )
        .bind(workspace_id)
        .bind(requester_device_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("get pairing bundle: {e}"))?;
        Ok(row.map(|r| {
            let epoch: i64 = r.get(1);
            let ts: String = r.get(8);
            RelayPairingBundle {
                workspace_id: r.get(0),
                key_epoch: u32::try_from(epoch).unwrap_or(0),
                approver_device_id: r.get(2),
                requester_device_id: r.get(3),
                ephemeral_x25519_public_b64: r.get(4),
                nonce_b64: r.get(5),
                ciphertext_b64: r.get(6),
                signature_b64: r.get(7),
                created_at: parse_ts(&ts),
            }
        }))
    }
}

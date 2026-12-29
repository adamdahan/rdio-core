//! Which devices the owner removed, as far as this device has checked.

use rusqlite::{params, OptionalExtension as _};

use super::{LocalStore, StoreError};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS removed_devices (
        workspace_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        PRIMARY KEY (workspace_id, device_id)
    );
    CREATE TABLE IF NOT EXISTS withdrawn_owner_keys (
        workspace_id TEXT NOT NULL,
        owner_pubkey_b64 TEXT NOT NULL,
        PRIMARY KEY (workspace_id, owner_pubkey_b64)
    );";

impl LocalStore {
    /// Records a removal that replaced the workspace's key with that of `epoch`. Forgets that the
    /// device was the owner's, and stops its owner key from counting, for good.
    pub(crate) fn save_device_removal(
        &self,
        workspace_id: &str,
        device_id: &str,
        epoch: u32,
        withdrawn_owner_key: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO removed_devices (workspace_id, device_id, epoch) VALUES (?1, ?2, ?3)
             ON CONFLICT DO NOTHING",
            params![workspace_id, device_id, epoch],
        )?;
        tx.execute(
            "DELETE FROM paired_own_devices WHERE workspace_id = ?1 AND device_id = ?2",
            params![workspace_id, device_id],
        )?;
        if let Some(key) = withdrawn_owner_key.map(str::trim) {
            tx.execute(
                "INSERT INTO withdrawn_owner_keys (workspace_id, owner_pubkey_b64) VALUES (?1, ?2)
                 ON CONFLICT DO NOTHING",
                params![workspace_id, key],
            )?;
            tx.execute(
                "UPDATE owner_endorsements SET revoked = 1
                 WHERE workspace_id = ?1 AND owner_pubkey_b64 = ?2",
                params![workspace_id, key],
            )?;
            tx.execute(
                "DELETE FROM trusted_owners WHERE owner_pubkey_b64 = ?1",
                params![key],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The epoch of the key that replaced the one this device knew, if it was removed.
    pub(crate) fn removed_with_epoch(
        &self,
        workspace_id: &str,
        device_id: &str,
    ) -> Result<Option<u32>, StoreError> {
        self.lock()?
            .query_row(
                "SELECT epoch FROM removed_devices WHERE workspace_id = ?1 AND device_id = ?2",
                params![workspace_id, device_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::from)
    }
}

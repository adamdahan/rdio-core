//! Owner keys in `SQLite`.

use rdio_protocol::Timestamp;
use rusqlite::{params, Connection};

use super::SqliteDb;
use crate::owner_keys::{
    EndorseOwnerKeyOutcome, ADD_ENDORSED, ADD_FIRST, CREATE_OWNER_KEYS, IS_ACTIVE, IS_WITHDRAWN,
    LIST,
};

pub(super) fn migrate(conn: &Connection) -> Result<(), String> {
    conn.execute(CREATE_OWNER_KEYS, [])
        .map(|_| ())
        .map_err(|e| format!("create owner keys: {e}"))
}

impl SqliteDb {
    pub(crate) fn add_first_owner_key(&self, account_id: &str, key: &str) -> Result<bool, String> {
        let now = Timestamp::now().to_rfc3339();
        self.lock()?
            .execute(ADD_FIRST, params![account_id, key, now])
            .map(|added| added > 0)
            .map_err(|e| format!("add owner key: {e}"))
    }

    pub(crate) fn add_endorsed_owner_key(
        &self,
        account_id: &str,
        endorser_key: &str,
        new_key: &str,
    ) -> Result<EndorseOwnerKeyOutcome, String> {
        let describe = |e: rusqlite::Error| format!("endorse owner key: {e}");
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(describe)?;
        let endorser_active: bool = tx
            .query_row(IS_ACTIVE, params![account_id, endorser_key], |row| {
                row.get(0)
            })
            .map_err(describe)?;
        if !endorser_active {
            return Ok(EndorseOwnerKeyOutcome::EndorserNotRegistered);
        }
        let withdrawn: bool = tx
            .query_row(IS_WITHDRAWN, params![account_id, new_key], |row| row.get(0))
            .map_err(describe)?;
        if withdrawn {
            return Ok(EndorseOwnerKeyOutcome::KeyWithdrawn);
        }
        let now = Timestamp::now().to_rfc3339();
        let added = tx
            .execute(ADD_ENDORSED, params![account_id, new_key, now])
            .map_err(describe)?;
        tx.commit().map_err(describe)?;
        Ok(if added > 0 {
            EndorseOwnerKeyOutcome::Added
        } else {
            EndorseOwnerKeyOutcome::AlreadyActive
        })
    }

    #[cfg(test)]
    pub(crate) fn add_owner_key(&self, account_id: &str, key: &str) -> Result<(), String> {
        let added = self.lock()?.execute(
            "INSERT INTO owner_keys (account_id, owner_pubkey_b64, registered_at)
             VALUES ($1, $2, 'now')",
            params![account_id, key],
        );
        added.map(|_| ()).map_err(|e| format!("add owner key: {e}"))
    }

    pub(crate) fn owner_keys(&self, account_id: &str) -> Result<Vec<String>, String> {
        let conn = self.lock()?;
        let list = || {
            conn.prepare(LIST)?
                .query_map(params![account_id], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()
        };
        list().map_err(|e| format!("list owner keys: {e}"))
    }
}

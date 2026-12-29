//! Deleting accounts in `SQLite`. The connection's lock keeps every other request out meanwhile.

use rusqlite::{params, Connection, OptionalExtension};

use super::SqliteDb;
use crate::account_deletion::{AccountOwner, DeletedAccount, DELETE_ACCOUNT, PURGE_FORMER_DEVICES};

impl SqliteDb {
    pub(crate) fn account_owner(&self, account_id: &str) -> Result<Option<AccountOwner>, String> {
        let conn = self.lock()?;
        read_owner(&conn, account_id).map_err(|e| format!("query account owner: {e}"))
    }

    pub(crate) fn delete_account(
        &self,
        account_id: &str,
    ) -> Result<Option<DeletedAccount>, String> {
        delete(&mut *self.lock()?, account_id).map_err(|e| format!("delete account: {e}"))
    }

    pub(crate) fn purge_former_devices(&self) -> Result<u64, String> {
        let purged = self
            .lock()?
            .execute(PURGE_FORMER_DEVICES, [])
            .map_err(|e| format!("purge former devices: {e}"))?;
        Ok(u64::try_from(purged).unwrap_or(0))
    }

    #[cfg(test)]
    pub(crate) fn columns_with(&self, value: &str) -> Result<Vec<String>, String> {
        list_columns_with(&*self.lock()?, value).map_err(|e| format!("search tables: {e}"))
    }
}

/// For rows that name an account without a foreign key. Keep `conn` locked until they are stored.
pub(super) fn account_exists(conn: &Connection, account_id: &str) -> Result<bool, String> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM accounts WHERE account_id = ?1)",
        params![account_id],
        |row| row.get(0),
    )
    .map_err(|e| format!("look up account: {e}"))
}

fn read_owner(conn: &Connection, account_id: &str) -> rusqlite::Result<Option<AccountOwner>> {
    let Some((email, password_hash)) = conn
        .query_row(
            "SELECT email, password_hash FROM accounts WHERE account_id = ?1",
            params![account_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
    else {
        return Ok(None);
    };
    let identities = conn
        .prepare("SELECT provider, subject FROM account_identities WHERE account_id = ?1")?
        .query_map(params![account_id], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    Ok(Some(AccountOwner {
        email,
        password_hash,
        identities,
    }))
}

fn delete(conn: &mut Connection, account_id: &str) -> rusqlite::Result<Option<DeletedAccount>> {
    let tx = conn.transaction()?;
    let list = |sql: &str| -> rusqlite::Result<Vec<String>> {
        tx.prepare(sql)?
            .query_map(params![account_id], |row| row.get(0))?
            .collect()
    };
    if list("SELECT account_id FROM accounts WHERE account_id = ?1")?.is_empty() {
        return Ok(None);
    }
    let deleted = DeletedAccount {
        session_hashes: list("SELECT token_hash FROM sessions WHERE account_id = ?1")?,
        workspace_ids: list("SELECT workspace_id FROM workspaces WHERE owner_account_id = ?1")?,
    };
    for statement in DELETE_ACCOUNT {
        tx.execute(statement, params![account_id])?;
    }
    tx.commit()?;
    Ok(Some(deleted))
}

#[cfg(test)]
fn list_columns_with(conn: &Connection, value: &str) -> rusqlite::Result<Vec<String>> {
    let columns = conn
        .prepare(
            "SELECT m.name, c.name FROM sqlite_master m, pragma_table_info(m.name) c
             WHERE m.type = 'table'",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<Vec<(String, String)>, _>>()?;
    let mut found = Vec::new();
    for (table, column) in columns {
        let sql = format!("SELECT EXISTS (SELECT 1 FROM {table} WHERE {column} = ?1)");
        if conn.query_row(&sql, params![value], |row| row.get(0))? {
            found.push(format!("{table}.{column}"));
        }
    }
    Ok(found)
}

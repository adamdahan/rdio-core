//! Removing devices in `SQLite`. The connection's lock keeps every other request out meanwhile.

use rdio_protocol::Timestamp;
use rusqlite::{params, Connection};

use super::SqliteDb;
use crate::device_removal::{
    is_up_to_date, DeviceRemoval, RemovalError, CREATE_KEY_CHANGES, CREATE_SESSION_DEVICES,
    END_SESSIONS, FORGET_PAIRING, IS_OWNER_KEY, IS_REMOVED, IS_REPEATED, KEY_EPOCH, LAST_SEQ_ID,
    LIST_KEY_CHANGES, MARK_REMOVED, NOTE_SESSION_DEVICE, SAVE_KEY_CHANGE, SET_KEY_EPOCH,
    WITHDRAW_OWNER_KEY,
};

pub(super) fn migrate(conn: &Connection) -> Result<(), String> {
    // These fail if the column exists.
    let _ = conn.execute(
        "ALTER TABLE workspaces ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 0",
        [],
    );
    let _ = conn.execute("ALTER TABLE devices ADD COLUMN removed_at TEXT", []);
    let _ = conn.execute("ALTER TABLE devices ADD COLUMN keys_signature_b64 TEXT", []);
    conn.execute(CREATE_KEY_CHANGES, [])
        .map_err(|e| format!("create key changes: {e}"))?;
    conn.execute(CREATE_SESSION_DEVICES, [])
        .map(|_| ())
        .map_err(|e| format!("create session devices: {e}"))
}

pub(super) fn is_removed(
    conn: &Connection,
    workspace_id: &str,
    device_id: &str,
) -> Result<bool, String> {
    conn.query_row(IS_REMOVED, params![workspace_id, device_id], |row| {
        row.get(0)
    })
    .map_err(|e| format!("look up removed device: {e}"))
}

pub(super) fn key_epoch(conn: &Connection, workspace_id: &str) -> Result<i64, String> {
    conn.query_row(KEY_EPOCH, params![workspace_id], |row| row.get(0))
        .map_err(|e| format!("read key epoch: {e}"))
}

impl SqliteDb {
    #[cfg(test)]
    pub(crate) fn set_key_epoch(&self, workspace_id: &str, epoch: u32) -> Result<(), String> {
        self.lock()?
            .execute(
                "UPDATE workspaces SET key_epoch = ?2 WHERE workspace_id = ?1",
                params![workspace_id, epoch],
            )
            .map(|_| ())
            .map_err(|e| format!("set key epoch: {e}"))
    }

    pub(crate) fn note_session_device(
        &self,
        token_hash: &str,
        device_id: &str,
    ) -> Result<(), String> {
        let conn = self.lock()?;
        conn.prepare(NOTE_SESSION_DEVICE)
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::named_params! { "$1": token_hash, "$2": device_id })
            })
            .map(|_| ())
            .map_err(|e| format!("note session device: {e}"))
    }

    pub(crate) fn remove_device(
        &self,
        removal: &DeviceRemoval<'_>,
    ) -> Result<Vec<String>, RemovalError> {
        let mut conn = self.lock()?;
        let describe = |e: rusqlite::Error| format!("remove device: {e}");
        // Undoes everything unless it is committed.
        let tx = conn.transaction().map_err(describe)?;
        let ended = remove(&tx, removal).map_err(describe)??;
        tx.commit().map_err(describe)?;
        Ok(ended)
    }

    pub(crate) fn list_key_changes(
        &self,
        workspace_id: &str,
        after_epoch: u32,
    ) -> Result<Vec<String>, String> {
        let conn = self.lock()?;
        let list = || {
            conn.prepare(LIST_KEY_CHANGES)?
                .query_map(params![workspace_id, after_epoch], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()
        };
        list().map_err(|e| format!("list key changes: {e}"))
    }
}

fn remove(
    conn: &Connection,
    removal: &DeviceRemoval<'_>,
) -> rusqlite::Result<Result<Vec<String>, RemovalError>> {
    let DeviceRemoval {
        workspace_id,
        account_id,
        device_id,
        token_hash,
        request,
        change_json,
    } = *removal;
    let (epoch, signature) = (request.new_epoch, &request.signature_b64);
    if conn.query_row(
        IS_REPEATED,
        params![workspace_id, epoch, signature],
        |row| row.get(0),
    )? {
        return Ok(Ok(Vec::new()));
    }
    let owner_key = params![account_id, request.owner_pubkey_b64];
    if !conn.query_row(IS_OWNER_KEY, owner_key, |row| row.get::<_, bool>(0))? {
        return Ok(Err(RemovalError::NotTheOwner));
    }
    let current = conn.query_row(KEY_EPOCH, params![workspace_id], |row| row.get(0))?;
    let last = conn.query_row(LAST_SEQ_ID, params![workspace_id], |row| row.get(0))?;
    if !is_up_to_date(request, current, last) {
        return Ok(Err(RemovalError::Outdated));
    }
    let now = Timestamp::now().to_rfc3339();
    let device = params![now, workspace_id, device_id, account_id];
    if conn.execute(MARK_REMOVED, device)? == 0 {
        return Ok(Err(RemovalError::NoSuchDevice));
    }
    for statement in FORGET_PAIRING {
        conn.execute(statement, params![workspace_id, device_id])?;
    }
    if let Some(key) = &request.withdrawn_owner_pubkey_b64 {
        conn.execute(WITHDRAW_OWNER_KEY, params![now, account_id, key])?;
    }
    conn.execute(SET_KEY_EPOCH, params![epoch, workspace_id])?;
    conn.execute(
        SAVE_KEY_CHANGE,
        params![workspace_id, epoch, signature, change_json],
    )?;
    let ended = conn
        .prepare(END_SESSIONS)?
        .query_map(params![account_id, token_hash, device_id], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Ok(ended))
}

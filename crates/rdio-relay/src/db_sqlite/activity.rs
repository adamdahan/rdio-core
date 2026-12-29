//! Daily totals in `SQLite`.

use rusqlite::{params, Connection};

use super::SqliteDb;
use crate::activity::{Row, ADD_UP, COUNT_ACCOUNT, COUNT_MESSAGE, FIRST_DAY, LIST, SCHEMA, START};

impl SqliteDb {
    pub(crate) fn count_message(
        &self,
        day: &str,
        account_id: &str,
        workspace_id: &str,
    ) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(COUNT_ACCOUNT, params![day, account_id])
            .and_then(|_| conn.execute(COUNT_MESSAGE, params![day, workspace_id]))
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub(crate) fn add_up_activity(&self, last_day: &str) -> Result<(), String> {
        add_up(&mut *self.lock()?, last_day).map_err(|e| format!("add up activity: {e}"))
    }

    pub(crate) fn list_activity(
        &self,
        from: &str,
        through: &str,
    ) -> Result<(Option<String>, Vec<Row>), String> {
        list(&*self.lock()?, from, through).map_err(|e| format!("list activity: {e}"))
    }

    #[cfg(test)]
    #[allow(clippy::unwrap_used)]
    pub(crate) fn execute(&self, sql: &str) {
        self.lock().unwrap().execute_batch(sql).unwrap();
    }
}

pub(super) fn prepare(conn: &Connection, today: &str) -> Result<(), String> {
    SCHEMA
        .iter()
        .try_for_each(|statement| conn.execute_batch(statement))
        .and_then(|()| conn.execute(START, params![today]))
        .map(|_| ())
        .map_err(|e| format!("start counting activity: {e}"))
}

fn add_up(conn: &mut Connection, last_day: &str) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    for statement in ADD_UP {
        tx.execute(statement, params![last_day])?;
    }
    tx.commit()
}

fn list(
    conn: &Connection,
    from: &str,
    through: &str,
) -> rusqlite::Result<(Option<String>, Vec<Row>)> {
    let first_day = conn.query_row(FIRST_DAY, [], |row| row.get(0))?;
    let rows = conn
        .prepare(LIST)?
        .query_map(params![from, through], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?
        .collect::<Result<_, _>>()?;
    Ok((first_day, rows))
}

//! Storage plans of workspaces in `SQLite`.

use rusqlite::{params, Connection, OptionalExtension};

use super::SqliteDb;
use crate::billing::{
    Subscription, ABANDONED_CUSTOMERS, ADD_CUSTOMER, FIND_CUSTOMER, FIND_SUBSCRIPTION,
    FORGET_CUSTOMER, IS_CUSTOMER, OWNER, SAVE_SUBSCRIPTION, SCHEMA,
};

impl SqliteDb {
    pub(crate) fn workspace_owner(&self, workspace: &str) -> Result<Option<String>, String> {
        self.find_text(OWNER, workspace)
    }

    pub(crate) fn stripe_customer(&self, workspace: &str) -> Result<Option<String>, String> {
        self.find_text(FIND_CUSTOMER, workspace)
    }

    fn find_text(&self, statement: &str, id: &str) -> Result<Option<String>, String> {
        self.lock()?
            .query_row(statement, params![id], |row| row.get(0))
            .optional()
            .map_err(|e| format!("query billing: {e}"))
    }

    pub(crate) fn add_stripe_customer(
        &self,
        workspace: &str,
        customer: &str,
    ) -> Result<(), String> {
        self.lock()?
            .execute(ADD_CUSTOMER, params![workspace, customer])
            .map(|_| ())
            .map_err(|e| format!("add customer: {e}"))
    }

    pub(crate) fn is_stripe_customer(&self, customer: &str) -> Result<bool, String> {
        self.lock()?
            .query_row(IS_CUSTOMER, params![customer], |row| row.get::<_, i64>(0))
            .map(|count| count > 0)
            .map_err(|e| format!("query customer: {e}"))
    }

    pub(crate) fn subscription(&self, workspace: &str) -> Result<Option<Subscription>, String> {
        self.lock()?
            .query_row(FIND_SUBSCRIPTION, params![workspace], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .optional()
            .map(|row| row.map(Subscription::from_row))
            .map_err(|e| format!("query subscription: {e}"))
    }

    pub(crate) fn save_subscription(
        &self,
        customer: &str,
        found: Option<&Subscription>,
        files_kept_until: i64,
    ) -> Result<(), String> {
        self.lock()?
            .execute(
                SAVE_SUBSCRIPTION,
                params![
                    found.map(|s| s.status.as_str()),
                    found.and_then(|s| s.storage_bytes),
                    files_kept_until,
                    found.and_then(|s| s.renews_at),
                    found.and_then(|s| s.cancels_at),
                    customer,
                ],
            )
            .map(|_| ())
            .map_err(|e| format!("save subscription: {e}"))
    }

    pub(crate) fn abandoned_customers(&self) -> Result<Vec<String>, String> {
        let conn = self.lock()?;
        let list = || {
            conn.prepare(ABANDONED_CUSTOMERS)?
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()
        };
        list().map_err(|e| format!("list abandoned customers: {e}"))
    }

    pub(crate) fn forget_customer(&self, customer: &str) -> Result<(), String> {
        self.lock()?
            .execute(FORGET_CUSTOMER, params![customer])
            .map(|_| ())
            .map_err(|e| format!("forget customer: {e}"))
    }
}

pub(super) fn migrate(conn: &Connection) -> Result<(), String> {
    SCHEMA
        .iter()
        .try_for_each(|statement| conn.execute_batch(statement))
        .map_err(|e| format!("prepare billing: {e}"))
}

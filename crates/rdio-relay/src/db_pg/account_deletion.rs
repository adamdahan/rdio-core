//! Deleting accounts in Postgres.
//!
//! A deletion locks the account first. Requests that store anything in its name hold a shared lock
//! on it, through a foreign key or [`lock_account`], so each one is either finished before the
//! deletion looks for its rows, or finds the account gone.
//!
//! Shared locks on a row are given out even while a deletion waits for that row, so a busy account
//! could keep its deletion waiting. An advisory lock is therefore taken first. Postgres hands those
//! out in order: requests that arrive after the deletion wait until it is done.

use sqlx::{Postgres, Transaction};

use super::PgDb;
use crate::account_deletion::{AccountOwner, DeletedAccount, DELETE_ACCOUNT, PURGE_FORMER_DEVICES};

const QUEUE_REQUEST: &str = "SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))";
const QUEUE_DELETION: &str = "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))";
const DEADLOCK_DETECTED: &str = "40P01";
/// A deletion touches many rows, so now and then it can end up in a deadlock with other requests.
/// Postgres then undoes one of the two, and trying again succeeds.
const MAX_ATTEMPTS: u32 = 5;

impl PgDb {
    pub(crate) async fn account_owner(
        &self,
        account_id: &str,
    ) -> Result<Option<AccountOwner>, String> {
        self.read_owner(account_id)
            .await
            .map_err(|e| format!("query account owner: {e}"))
    }

    async fn read_owner(&self, account_id: &str) -> sqlx::Result<Option<AccountOwner>> {
        let account: Option<(String, String)> =
            sqlx::query_as("SELECT email, password_hash FROM accounts WHERE account_id = $1")
                .bind(account_id)
                .fetch_optional(&self.pool)
                .await?;
        let Some((email, password_hash)) = account else {
            return Ok(None);
        };
        let identities = sqlx::query_as(
            "SELECT provider, subject FROM account_identities WHERE account_id = $1",
        )
        .bind(account_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(Some(AccountOwner {
            email,
            password_hash,
            identities,
        }))
    }

    pub(crate) async fn delete_account(
        &self,
        account_id: &str,
    ) -> Result<Option<DeletedAccount>, String> {
        let mut attempt = 1;
        loop {
            match self.try_delete_account(account_id).await {
                Err(e) if is_deadlock(&e) && attempt < MAX_ATTEMPTS => attempt += 1,
                result => return result.map_err(|e| format!("delete account: {e}")),
            }
        }
    }

    async fn try_delete_account(&self, account_id: &str) -> sqlx::Result<Option<DeletedAccount>> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(QUEUE_DELETION)
            .bind(account_id)
            .execute(&mut *tx)
            .await?;
        let account = sqlx::query("SELECT 1 FROM accounts WHERE account_id = $1 FOR UPDATE")
            .bind(account_id)
            .fetch_optional(&mut *tx)
            .await?;
        if account.is_none() {
            return Ok(None);
        }
        let session_hashes =
            sqlx::query_scalar("SELECT token_hash FROM sessions WHERE account_id = $1")
                .bind(account_id)
                .fetch_all(&mut *tx)
                .await?;
        let workspace_ids =
            sqlx::query_scalar("SELECT workspace_id FROM workspaces WHERE owner_account_id = $1")
                .bind(account_id)
                .fetch_all(&mut *tx)
                .await?;
        for statement in DELETE_ACCOUNT {
            sqlx::query(statement)
                .bind(account_id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(Some(DeletedAccount {
            session_hashes,
            workspace_ids,
        }))
    }

    pub(crate) async fn purge_former_devices(&self) -> Result<u64, String> {
        sqlx::query(PURGE_FORMER_DEVICES)
            .execute(&self.pool)
            .await
            .map(|purged| purged.rows_affected())
            .map_err(|e| format!("purge former devices: {e}"))
    }

    #[cfg(test)]
    pub(crate) async fn columns_with(&self, value: &str) -> Result<Vec<String>, String> {
        self.list_columns_with(value)
            .await
            .map_err(|e| format!("search tables: {e}"))
    }

    #[cfg(test)]
    async fn list_columns_with(&self, value: &str) -> sqlx::Result<Vec<String>> {
        let columns: Vec<(String, String)> = sqlx::query_as(
            "SELECT table_name::text, column_name::text FROM information_schema.columns
             WHERE table_schema = 'public' AND data_type = 'text'",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut found = Vec::new();
        for (table, column) in columns {
            let sql = format!("SELECT EXISTS (SELECT 1 FROM {table} WHERE {column} = $1)");
            if sqlx::query_scalar(&sql)
                .bind(value)
                .fetch_one(&self.pool)
                .await?
            {
                found.push(format!("{table}.{column}"));
            }
        }
        Ok(found)
    }
}

/// Keeps the account from being deleted until `tx` ends. Returns `false` if it is gone already.
///
/// For everything that stores a row in the name of an account. Call it before locking anything
/// else: a deletion locks the account first too, and two orders could block each other.
pub(super) async fn lock_account(
    tx: &mut Transaction<'static, Postgres>,
    account_id: &str,
) -> Result<bool, String> {
    sqlx::query(QUEUE_REQUEST)
        .bind(account_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| format!("queue for account: {e}"))?;
    sqlx::query("SELECT 1 FROM accounts WHERE account_id = $1 FOR KEY SHARE")
        .bind(account_id)
        .fetch_optional(&mut **tx)
        .await
        .map(|account| account.is_some())
        .map_err(|e| format!("lock account: {e}"))
}

fn is_deadlock(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .is_some_and(|code| code == DEADLOCK_DETECTED)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use uuid::Uuid;

    use super::*;
    use crate::routes::ACCOUNT_DELETED;

    const WAITING: &str = "SELECT COUNT(*) FROM pg_locks
         WHERE locktype = 'advisory' AND NOT granted AND mode = $2
           AND ((classid::bigint << 32) | objid::bigint) = hashtextextended($1, 0)";

    async fn wait_until_queued(db: &PgDb, account: &str, mode: &str) {
        let queued = async {
            loop {
                let waiting: i64 = sqlx::query_scalar(WAITING)
                    .bind(account)
                    .bind(mode)
                    .fetch_one(&db.pool)
                    .await
                    .unwrap();
                if waiting > 0 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), queued)
            .await
            .unwrap();
    }

    /// Needs the Postgres server in `RDIO_TEST_POSTGRES_URL`, because `SQLite` has no such locks.
    #[tokio::test]
    async fn requests_do_not_get_in_ahead_of_a_waiting_deletion() {
        let Ok(url) = std::env::var("RDIO_TEST_POSTGRES_URL") else {
            return;
        };
        let db = PgDb::connect(&url).await.unwrap();
        let name = Uuid::now_v7().to_string();
        let account = db.create_account(&name, "hash", &name).await.unwrap();

        let mut earlier = db.pool.begin().await.unwrap();
        assert!(lock_account(&mut earlier, &account).await.unwrap());
        let deletion = {
            let (db, account) = (db.clone(), account.clone());
            tokio::spawn(async move { db.delete_account(&account).await })
        };
        wait_until_queued(&db, &account, "ExclusiveLock").await;
        let later = {
            let (db, account) = (db.clone(), account.clone());
            tokio::spawn(async move { db.create_workspace(&account, "Late").await })
        };
        wait_until_queued(&db, &account, "ShareLock").await;

        earlier.commit().await.unwrap();
        assert!(deletion.await.unwrap().unwrap().is_some());
        assert_eq!(
            later.await.unwrap().unwrap_err(),
            ACCOUNT_DELETED.to_owned().into()
        );
    }
}

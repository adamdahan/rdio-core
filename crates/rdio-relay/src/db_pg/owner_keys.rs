//! Owner keys in Postgres.

use rdio_protocol::Timestamp;

use super::{account_deletion::lock_account, PgDb};
use crate::owner_keys::{
    EndorseOwnerKeyOutcome, ADD_ENDORSED, ADD_FIRST, CREATE_OWNER_KEYS, IS_ACTIVE, IS_WITHDRAWN,
    LIST,
};

pub(super) const MIGRATIONS: &[&str] = &[CREATE_OWNER_KEYS];

impl PgDb {
    pub(crate) async fn add_first_owner_key(
        &self,
        account_id: &str,
        key: &str,
    ) -> Result<bool, String> {
        let describe = |e: sqlx::Error| format!("add owner key: {e}");
        let mut tx = self.pool.begin().await.map_err(describe)?;
        if !lock_account(&mut tx, account_id).await? {
            return Err("add owner key: the account is gone".to_string());
        }
        // Two devices could otherwise both find no key, and both add theirs.
        sqlx::query("SELECT 1 FROM accounts WHERE account_id = $1 FOR NO KEY UPDATE")
            .bind(account_id)
            .execute(&mut *tx)
            .await
            .map_err(describe)?;
        let added = sqlx::query(ADD_FIRST)
            .bind(account_id)
            .bind(key)
            .bind(Timestamp::now().to_rfc3339())
            .execute(&mut *tx)
            .await
            .map_err(describe)?;
        tx.commit().await.map_err(describe)?;
        Ok(added.rows_affected() > 0)
    }

    pub(crate) async fn add_endorsed_owner_key(
        &self,
        account_id: &str,
        endorser_key: &str,
        new_key: &str,
    ) -> Result<EndorseOwnerKeyOutcome, String> {
        let describe = |e: sqlx::Error| format!("endorse owner key: {e}");
        let mut tx = self.pool.begin().await.map_err(describe)?;
        if !lock_account(&mut tx, account_id).await? {
            return Err("endorse owner key: the account is gone".to_string());
        }
        sqlx::query("SELECT 1 FROM accounts WHERE account_id = $1 FOR NO KEY UPDATE")
            .bind(account_id)
            .execute(&mut *tx)
            .await
            .map_err(describe)?;
        let endorser_active: bool = sqlx::query_scalar(IS_ACTIVE)
            .bind(account_id)
            .bind(endorser_key)
            .fetch_one(&mut *tx)
            .await
            .map_err(describe)?;
        if !endorser_active {
            return Ok(EndorseOwnerKeyOutcome::EndorserNotRegistered);
        }
        let withdrawn: bool = sqlx::query_scalar(IS_WITHDRAWN)
            .bind(account_id)
            .bind(new_key)
            .fetch_one(&mut *tx)
            .await
            .map_err(describe)?;
        if withdrawn {
            return Ok(EndorseOwnerKeyOutcome::KeyWithdrawn);
        }
        let added = sqlx::query(ADD_ENDORSED)
            .bind(account_id)
            .bind(new_key)
            .bind(Timestamp::now().to_rfc3339())
            .execute(&mut *tx)
            .await
            .map_err(describe)?;
        tx.commit().await.map_err(describe)?;
        Ok(if added.rows_affected() > 0 {
            EndorseOwnerKeyOutcome::Added
        } else {
            EndorseOwnerKeyOutcome::AlreadyActive
        })
    }

    #[cfg(test)]
    pub(crate) async fn add_owner_key(&self, account_id: &str, key: &str) -> Result<(), String> {
        let added = sqlx::query(
            "INSERT INTO owner_keys (account_id, owner_pubkey_b64, registered_at)
             VALUES ($1, $2, 'now')",
        )
        .bind(account_id)
        .bind(key)
        .execute(&self.pool)
        .await;
        added.map(|_| ()).map_err(|e| format!("add owner key: {e}"))
    }

    pub(crate) async fn owner_keys(&self, account_id: &str) -> Result<Vec<String>, String> {
        sqlx::query_scalar(LIST)
            .bind(account_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("list owner keys: {e}"))
    }
}

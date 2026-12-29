//! Daily totals in Postgres.

use super::PgDb;
use crate::activity::{Row, ADD_UP, COUNT_ACCOUNT, COUNT_MESSAGE, FIRST_DAY, LIST, START};

impl PgDb {
    pub(super) async fn start_counting(&self, day: &str) -> Result<(), String> {
        sqlx::query(START)
            .bind(day)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| format!("start counting activity: {e}"))
    }

    /// Two statements of their own, so that neither can end up in a deadlock with a deletion.
    pub(crate) async fn count_message(
        &self,
        day: &str,
        account_id: &str,
        workspace_id: &str,
    ) -> Result<(), String> {
        for (statement, id) in [(COUNT_ACCOUNT, account_id), (COUNT_MESSAGE, workspace_id)] {
            sqlx::query(statement)
                .bind(day)
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub(crate) async fn add_up_activity(&self, last_day: &str) -> Result<(), String> {
        self.try_add_up(last_day)
            .await
            .map_err(|e| format!("add up activity: {e}"))
    }

    async fn try_add_up(&self, last_day: &str) -> sqlx::Result<()> {
        let mut tx = self.pool.begin().await?;
        for statement in ADD_UP {
            sqlx::query(statement)
                .bind(last_day)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await
    }

    pub(crate) async fn list_activity(
        &self,
        from: &str,
        through: &str,
    ) -> Result<(Option<String>, Vec<Row>), String> {
        self.try_list(from, through)
            .await
            .map_err(|e| format!("list activity: {e}"))
    }

    async fn try_list(
        &self,
        from: &str,
        through: &str,
    ) -> sqlx::Result<(Option<String>, Vec<Row>)> {
        let first_day = sqlx::query_scalar(FIRST_DAY).fetch_one(&self.pool).await?;
        let rows = sqlx::query_as(LIST)
            .bind(from)
            .bind(through)
            .fetch_all(&self.pool)
            .await?;
        Ok((first_day, rows))
    }

    #[cfg(test)]
    #[allow(clippy::unwrap_used)]
    pub(crate) async fn execute(&self, sql: &str) {
        sqlx::raw_sql(sql).execute(&self.pool).await.unwrap();
    }
}

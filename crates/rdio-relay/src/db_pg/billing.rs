//! Storage plans of workspaces in Postgres.

use super::PgDb;
use crate::billing::{
    Row, Subscription, ABANDONED_CUSTOMERS, ADD_CUSTOMER, FIND_CUSTOMER, FIND_SUBSCRIPTION,
    FORGET_CUSTOMER, IS_CUSTOMER, OWNER, SAVE_SUBSCRIPTION,
};

impl PgDb {
    pub(crate) async fn workspace_owner(&self, workspace: &str) -> Result<Option<String>, String> {
        self.find_text(OWNER, workspace).await
    }

    pub(crate) async fn stripe_customer(&self, workspace: &str) -> Result<Option<String>, String> {
        self.find_text(FIND_CUSTOMER, workspace).await
    }

    async fn find_text(&self, statement: &'static str, id: &str) -> Result<Option<String>, String> {
        sqlx::query_scalar(statement)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("query billing: {e}"))
    }

    pub(crate) async fn add_stripe_customer(
        &self,
        workspace: &str,
        customer: &str,
    ) -> Result<(), String> {
        sqlx::query(ADD_CUSTOMER)
            .bind(workspace)
            .bind(customer)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| format!("add customer: {e}"))
    }

    pub(crate) async fn is_stripe_customer(&self, customer: &str) -> Result<bool, String> {
        sqlx::query_scalar::<_, i64>(IS_CUSTOMER)
            .bind(customer)
            .fetch_one(&self.pool)
            .await
            .map(|count| count > 0)
            .map_err(|e| format!("query customer: {e}"))
    }

    pub(crate) async fn subscription(
        &self,
        workspace: &str,
    ) -> Result<Option<Subscription>, String> {
        sqlx::query_as::<_, Row>(FIND_SUBSCRIPTION)
            .bind(workspace)
            .fetch_optional(&self.pool)
            .await
            .map(|row| row.map(Subscription::from_row))
            .map_err(|e| format!("query subscription: {e}"))
    }

    pub(crate) async fn save_subscription(
        &self,
        customer: &str,
        found: Option<&Subscription>,
        files_kept_until: i64,
    ) -> Result<(), String> {
        sqlx::query(SAVE_SUBSCRIPTION)
            .bind(found.map(|s| s.status.as_str()))
            .bind(found.and_then(|s| s.storage_bytes))
            .bind(files_kept_until)
            .bind(found.and_then(|s| s.renews_at))
            .bind(found.and_then(|s| s.cancels_at))
            .bind(customer)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| format!("save subscription: {e}"))
    }

    pub(crate) async fn abandoned_customers(&self) -> Result<Vec<String>, String> {
        sqlx::query_scalar(ABANDONED_CUSTOMERS)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("list abandoned customers: {e}"))
    }

    pub(crate) async fn forget_customer(&self, customer: &str) -> Result<(), String> {
        sqlx::query(FORGET_CUSTOMER)
            .bind(customer)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| format!("forget customer: {e}"))
    }
}

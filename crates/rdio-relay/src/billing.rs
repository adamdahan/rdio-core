//! The storage plan of a workspace, as Stripe last described it.
//!
//! Stripe has the last word. The relay keeps a copy, so that it need not ask each time, and replaces
//! all of it whenever Stripe says that something changed.

use serde::Serialize;

/// Files stay for this long after a plan has ended, so that nobody loses them at once because a card
/// expired. Then they are treated like those of a workspace that never had a plan.
pub(crate) const KEEP_FILES_SECS: i64 = 30 * 24 * 60 * 60;

/// Both databases understand all of these statements. `SQLite` numbers parameters in the order in
/// which they first appear, whatever they are called, so `$1` has to come first, then `$2`.
///
/// A row outlives its workspace on purpose: it says whose payments still have to be stopped.
pub(crate) const SCHEMA: &[&str] = &["CREATE TABLE IF NOT EXISTS workspace_billing (
        workspace_id TEXT PRIMARY KEY,
        customer_id TEXT NOT NULL UNIQUE,
        status TEXT,
        storage_bytes BIGINT,
        renews_at BIGINT,
        cancels_at BIGINT,
        files_kept_until BIGINT
    )"];

pub(crate) const OWNER: &str = "SELECT owner_account_id FROM workspaces WHERE workspace_id = $1";

pub(crate) const FIND_CUSTOMER: &str =
    "SELECT customer_id FROM workspace_billing WHERE workspace_id = $1";

pub(crate) const ADD_CUSTOMER: &str = "INSERT INTO workspace_billing (workspace_id, customer_id)
     VALUES ($1, $2) ON CONFLICT (workspace_id) DO NOTHING";

pub(crate) const FIND_SUBSCRIPTION: &str =
    "SELECT status, storage_bytes, renews_at, cancels_at, files_kept_until FROM workspace_billing
     WHERE workspace_id = $1 AND status IS NOT NULL";

/// `$2` is the size that is paid for now, and `$3` until when files stay if nothing is.
pub(crate) const SAVE_SUBSCRIPTION: &str = "UPDATE workspace_billing
     SET status = $1,
         files_kept_until = CASE WHEN CAST($2 AS BIGINT) IS NOT NULL THEN NULL
                                 WHEN storage_bytes IS NOT NULL THEN CAST($3 AS BIGINT)
                                 ELSE files_kept_until END,
         storage_bytes = $2, renews_at = $4, cancels_at = $5
     WHERE customer_id = $6";

/// Deletes files older than `$2`, unless a plan keeps them at the time `$3`.
pub(crate) const DELETE_EXPIRED_FILES: &str = "DELETE FROM blobs
     WHERE workspace_id = $1 AND created_at < $2
       AND NOT EXISTS (
           SELECT 1 FROM workspace_billing b
           WHERE b.workspace_id = blobs.workspace_id
             AND (b.storage_bytes IS NOT NULL OR b.files_kept_until > $3))";

pub(crate) const IS_CUSTOMER: &str =
    "SELECT COUNT(*) FROM workspace_billing WHERE customer_id = $1";

pub(crate) const ABANDONED_CUSTOMERS: &str = "SELECT customer_id FROM workspace_billing b
     WHERE NOT EXISTS (SELECT 1 FROM workspaces w WHERE w.workspace_id = b.workspace_id)";

pub(crate) const FORGET_CUSTOMER: &str = "DELETE FROM workspace_billing WHERE customer_id = $1";

/// Status, storage, renewal, end, and until when files stay.
pub(crate) type Row = (String, Option<i64>, Option<i64>, Option<i64>, Option<i64>);

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Subscription {
    /// In Stripe's words, such as `active` or `past_due`.
    pub(crate) status: String,
    /// How much the workspace may store, or `None` if it is not paid for now.
    pub(crate) storage_bytes: Option<i64>,
    /// Seconds since 1970, like the next two.
    pub(crate) renews_at: Option<i64>,
    /// Only if it was cancelled. It works until then.
    pub(crate) cancels_at: Option<i64>,
    /// Only after it ended.
    pub(crate) files_kept_until: Option<i64>,
}

impl Subscription {
    pub(crate) fn from_row(row: Row) -> Self {
        let (status, storage_bytes, renews_at, cancels_at, files_kept_until) = row;
        Self {
            status,
            storage_bytes,
            renews_at,
            cancels_at,
            files_kept_until,
        }
    }

    /// Whether the workspace gets what it subscribed to. After a failed payment it does for as long
    /// as Stripe tries again, which is set in Stripe.
    pub(crate) fn is_paid(status: &str) -> bool {
        matches!(status, "active" | "trialing" | "past_due")
    }

    /// Whether it is over for good, so that a new one can be bought.
    pub(crate) fn has_ended(&self) -> bool {
        matches!(self.status.as_str(), "canceled" | "incomplete_expired")
    }

    /// Which one counts, if a workspace has several.
    pub(crate) fn importance(&self) -> (u8, Option<i64>) {
        let rank = match self.status.as_str() {
            "active" | "trialing" => 3,
            "past_due" => 2,
            _ => u8::from(!self.has_ended()),
        };
        (rank, self.storage_bytes)
    }
}

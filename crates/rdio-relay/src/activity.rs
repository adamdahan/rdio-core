//! How much the relay is used per UTC day: active accounts, active workspaces and messages.
//!
//! Messages leave the relay soon after delivery, so they are counted when they are stored. Which
//! accounts and workspaces were active is only known until their day has been added up. After that,
//! three totals are left. Deleting an account or workspace before then takes it out of the count.
//!
//! The relay cannot read messages, so it also counts the ones that carry a task or a status.

use rdio_protocol::Timestamp;
use serde::Serialize;
use time::Duration;

/// Longer than storing a message takes, so that none is still on its way to a day that is added up.
const SETTLING_TIME: Duration = Duration::hours(1);
/// The most days one request may ask for.
const MAX_DAYS: i64 = 366;

/// Both databases understand all of these statements.
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS activity_start (day TEXT PRIMARY KEY)",
    "CREATE TABLE IF NOT EXISTS active_accounts (
        day TEXT NOT NULL,
        account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
        PRIMARY KEY (day, account_id)
    )",
    "CREATE INDEX IF NOT EXISTS idx_active_accounts ON active_accounts(account_id)",
    "CREATE TABLE IF NOT EXISTS active_workspaces (
        day TEXT NOT NULL,
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        messages BIGINT NOT NULL,
        PRIMARY KEY (day, workspace_id)
    )",
    "CREATE INDEX IF NOT EXISTS idx_active_workspaces ON active_workspaces(workspace_id)",
    "CREATE TABLE IF NOT EXISTS activity_days (
        day TEXT PRIMARY KEY,
        accounts BIGINT NOT NULL,
        workspaces BIGINT NOT NULL,
        messages BIGINT NOT NULL
    )",
];

/// Remembers the first day, `$1`, which is incomplete.
pub(crate) const START: &str =
    "INSERT INTO activity_start (day) SELECT $1 WHERE NOT EXISTS (SELECT 1 FROM activity_start)";

/// `$1` is the day and `$2` the account.
pub(crate) const COUNT_ACCOUNT: &str = "INSERT INTO active_accounts (day, account_id)
     VALUES ($1, $2) ON CONFLICT (day, account_id) DO NOTHING";

/// `$1` is the day and `$2` the workspace. Senders in different workspaces do not wait for each
/// other, as they would with one counter for all.
pub(crate) const COUNT_MESSAGE: &str = "INSERT INTO active_workspaces (day, workspace_id, messages)
     VALUES ($1, $2, 1)
     ON CONFLICT (day, workspace_id) DO UPDATE SET messages = active_workspaces.messages + 1";

/// Run in this order, in one transaction. `$1` is the last day to add up.
pub(crate) const ADD_UP: &[&str] = &[
    "INSERT INTO activity_days (day, accounts, workspaces, messages)
     SELECT w.day, (SELECT COUNT(*) FROM active_accounts a WHERE a.day = w.day),
            COUNT(*), CAST(SUM(w.messages) AS BIGINT)
     FROM active_workspaces w WHERE w.day <= $1 GROUP BY w.day
     ON CONFLICT (day) DO NOTHING",
    "DELETE FROM active_accounts WHERE day <= $1",
    "DELETE FROM active_workspaces WHERE day <= $1",
];

pub(crate) const FIRST_DAY: &str = "SELECT MIN(day) FROM activity_start";

/// The days from `$1` through `$2` with any messages, whether they are added up yet or not.
pub(crate) const LIST: &str = "SELECT day, accounts, workspaces, messages FROM activity_days
     WHERE day BETWEEN $1 AND $2
     UNION ALL
     SELECT w.day, (SELECT COUNT(*) FROM active_accounts a WHERE a.day = w.day),
            COUNT(*), CAST(SUM(w.messages) AS BIGINT)
     FROM active_workspaces w
     WHERE w.day BETWEEN $1 AND $2 AND w.day NOT IN (SELECT day FROM activity_days)
     GROUP BY w.day";

/// Day, accounts, workspaces and messages.
pub(crate) type Row = (String, i64, i64, i64);

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Day {
    pub(crate) date: String,
    pub(crate) accounts: i64,
    pub(crate) workspaces: i64,
    pub(crate) messages: i64,
}

/// Whole UTC days, both ends included.
#[derive(Debug)]
pub(crate) struct Period {
    from: Timestamp,
    through: Timestamp,
}

impl Period {
    pub(crate) fn parse(from: &str, through: &str) -> Option<Self> {
        let (from, through) = (midnight(from)?, midnight(through)?);
        let nights = (through - from).whole_days();
        (0..MAX_DAYS)
            .contains(&nights)
            .then_some(Self { from, through })
    }

    pub(crate) fn bounds(&self) -> (String, String) {
        (self.from.format_ymd(), self.through.format_ymd())
    }

    /// The complete days of the period. A day after `first_day` without a row had no messages.
    pub(crate) fn complete_days(
        &self,
        first_day: Option<&str>,
        rows: Vec<Row>,
        now: Timestamp,
    ) -> Vec<Day> {
        let Some(first_day) = first_day else {
            return Vec::new();
        };
        let today = now.format_ymd();
        let mut counts: std::collections::HashMap<_, _> = rows
            .into_iter()
            .map(|(date, accounts, workspaces, messages)| (date, (accounts, workspaces, messages)))
            .collect();
        (0..=(self.through - self.from).whole_days())
            .map(|offset| (self.from + Duration::days(offset)).format_ymd())
            .filter(|date| date.as_str() > first_day && *date < today)
            .map(|date| {
                let (accounts, workspaces, messages) = counts.remove(&date).unwrap_or_default();
                Day {
                    date,
                    accounts,
                    workspaces,
                    messages,
                }
            })
            .collect()
    }
}

/// The last day that can be added up at `now`.
pub(crate) fn last_settled_day(now: Timestamp) -> String {
    (now - SETTLING_TIME - Duration::days(1)).format_ymd()
}

fn midnight(date: &str) -> Option<Timestamp> {
    let time = Timestamp::parse_rfc3339(&format!("{date}T00:00:00Z")).ok()?;
    (time.format_ymd() == date).then_some(time)
}

#[cfg(test)]
mod tests;

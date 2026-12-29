//! Session lifetime rules shared by both storage backends.

use rdio_protocol::Timestamp;
use time::Duration;

/// A session ends after this long without a request.
const IDLE_DAYS: i64 = 30;
/// How stale the stored last use may get, which avoids a write on every request.
const TOUCH_INTERVAL_MINUTES: i64 = 60;

/// Cutoff timestamps for one authentication check, in the format the databases store.
#[derive(Debug)]
pub(crate) struct SessionCutoffs {
    pub(crate) now: String,
    /// Sessions last used at or before this have expired.
    pub(crate) expired: String,
    /// Sessions last used at or before this need their last use updated.
    pub(crate) stale: String,
}

impl SessionCutoffs {
    pub(crate) fn at(now: Timestamp) -> Self {
        Self {
            now: now.to_rfc3339(),
            expired: (now - Duration::days(IDLE_DAYS)).to_rfc3339(),
            stale: (now - Duration::minutes(TOUCH_INTERVAL_MINUTES)).to_rfc3339(),
        }
    }
}

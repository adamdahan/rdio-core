//! Rules for the keys of shared channels, which the relay stores but cannot read.

use rdio_protocol::RelayChannelKey;

/// How many channels of one workspace can have a key. Deleted ones count too.
pub(crate) const MAX_CHANNEL_KEYS: i64 = 1_000;

/// How many rotated channel key grants one workspace can store for existing guests.
pub(crate) const MAX_CHANNEL_KEY_GRANTS: i64 = 5_000;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SaveChannelKeyError {
    TooMany,
    Database(String),
}

impl From<String> for SaveChannelKeyError {
    fn from(error: String) -> Self {
        Self::Database(error)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SaveChannelKeyGrantError {
    /// The grantor device is not an active device belonging to the caller's account.
    NotYourDevice,
    TooMany,
    Database(String),
}

impl From<String> for SaveChannelKeyGrantError {
    fn from(error: String) -> Self {
        Self::Database(error)
    }
}

/// Whether `offered` may be stored. A key is never replaced while its channel exists, so the first
/// device to offer one wins. After a deletion, only a key made later is accepted.
pub(crate) fn may_store(saved: Option<&RelayChannelKey>, offered: &RelayChannelKey) -> bool {
    saved.is_none_or(|saved| saved.sealed.is_none() && offered.generation > saved.generation)
}

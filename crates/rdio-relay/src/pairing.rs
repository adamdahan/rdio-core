//! How long a new device's request for the workspace key stays open, and how it can end.

use rdio_protocol::{PairingState, RelayPairingBundle, Timestamp};
use time::Duration;

/// Leaves time to go to another Mac, wake it and compare 24 digits, while nobody is asked about a
/// device that gave up long ago. A device that keeps waiting is not cut off: asking for the answer
/// counts as being there.
const EXPIRES_AFTER_MINUTES: i64 = 15;
/// How stale the stored last contact may get, which avoids a write each time a device asks.
const TOUCH_INTERVAL_MINUTES: i64 = 1;

/// Marks devices that asked before the relay recorded who has no key.
pub(crate) const MARK_DEVICES_WITHOUT_KEY: &str = "
UPDATE devices SET lacks_key = TRUE
WHERE EXISTS (SELECT 1 FROM pairing_requests r
        WHERE r.workspace_id = devices.workspace_id AND r.device_id = devices.device_id)
  AND NOT EXISTS (SELECT 1 FROM pairing_bundles b
        WHERE b.workspace_id = devices.workspace_id AND b.requester_device_id = devices.device_id)";

/// Cutoff timestamps for one look at the requests, in the format the databases store.
#[derive(Debug)]
pub(crate) struct PairingCutoffs {
    pub(crate) now: String,
    /// Requests last heard from at or before this have expired.
    pub(crate) expired: String,
    /// Requests last heard from at or before this need their last contact updated.
    pub(crate) stale: String,
}

impl PairingCutoffs {
    pub(crate) fn at(now: Timestamp) -> Self {
        Self {
            now: now.to_rfc3339(),
            expired: (now - Duration::minutes(EXPIRES_AFTER_MINUTES)).to_rfc3339(),
            stale: (now - Duration::minutes(TOUCH_INTERVAL_MINUTES)).to_rfc3339(),
        }
    }
}

/// A request that is neither expired nor approved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingRequest {
    Open,
    Declined,
}

impl PendingRequest {
    pub(crate) fn from_declined(is_declined: bool) -> Self {
        if is_declined {
            Self::Declined
        } else {
            Self::Open
        }
    }
}

/// What a device that asked for the workspace key is told.
#[derive(Debug)]
pub(crate) enum PairingAnswer {
    Approved(Box<RelayPairingBundle>),
    Waiting,
    Declined,
    /// Also for a request that was cancelled or never made: the device has to ask again.
    Expired,
}

impl PairingAnswer {
    /// A bundle always counts, so nothing takes back an approval.
    pub(crate) fn new(request: Option<PendingRequest>, bundle: Option<RelayPairingBundle>) -> Self {
        match (bundle, request) {
            (Some(bundle), _) => Self::Approved(Box::new(bundle)),
            (None, Some(PendingRequest::Open)) => Self::Waiting,
            (None, Some(PendingRequest::Declined)) => Self::Declined,
            (None, None) => Self::Expired,
        }
    }

    pub(crate) fn state(&self) -> PairingState {
        match self {
            Self::Approved(_) => PairingState::Approved,
            Self::Waiting => PairingState::Waiting,
            Self::Declined => PairingState::Declined,
            Self::Expired => PairingState::Expired,
        }
    }
}

/// Why a device was not approved.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ApprovePairingError {
    /// The request was declined, cancelled or approved already, or it expired.
    NotOpen,
    Database(String),
}

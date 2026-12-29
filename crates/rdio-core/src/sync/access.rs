//! When the relay no longer lets this device in, as opposed to not being reachable.

use serde::Serialize;

use super::SyncError;
use crate::ws::WsError;

const HTTP_UNAUTHORIZED: u16 = 401;
const HTTP_FORBIDDEN: u16 = 403;

/// Why the relay refuses this device. What is saved on it stays readable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LostAccess {
    /// The session was ended or expired, or its account was deleted. Trying again never helps;
    /// only signing in does.
    SessionEnded,
    /// The account is not in this workspace any more, such as when its owner deleted theirs.
    NotAMember,
}

impl LostAccess {
    fn from_status(status: u16) -> Option<Self> {
        match status {
            HTTP_UNAUTHORIZED => Some(Self::SessionEnded),
            HTTP_FORBIDDEN => Some(Self::NotAMember),
            _ => None,
        }
    }
}

impl SyncError {
    /// Only for requests that every member of a workspace may make, such as fetching messages.
    pub fn lost_access(&self) -> Option<LostAccess> {
        match self {
            Self::RelayStatus { status, .. } => LostAccess::from_status(*status),
            _ => None,
        }
    }
}

impl WsError {
    /// Why the relay refused to connect, unless it could not be reached.
    pub fn lost_access(&self) -> Option<LostAccess> {
        match self {
            Self::Tungstenite(tokio_tungstenite::tungstenite::Error::Http(answer)) => {
                LostAccess::from_status(answer.status().as_u16())
            }
            _ => None,
        }
    }
}

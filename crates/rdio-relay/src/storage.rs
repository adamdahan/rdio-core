//! How much storage each workspace may use.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

/// What a new workspace gets. All files share the relay's database with the messages, so a few
/// workspaces must not be able to fill it.
pub(crate) const NEW_WORKSPACE_LIMIT_BYTES: i64 = 100_000_000;

/// How many workspaces an account may own. Each has its own room for files, so without this anybody
/// could get as much as they like.
pub(crate) const MAX_OWNED_WORKSPACES: i64 = 3;

/// Why a workspace was not created.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CreateWorkspaceError {
    TooMany,
    Database(String),
}

impl From<String> for CreateWorkspaceError {
    fn from(error: String) -> Self {
        Self::Database(error)
    }
}

/// Used by workspaces whose `storage_limit_bytes` is not set, which are older than the limit above.
pub(crate) const DEFAULT_LIMIT_BYTES: i64 = 1_000_000_000;

/// The files a workspace has on the relay now, and the most it may have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Storage {
    pub(crate) used_bytes: i64,
    pub(crate) limit_bytes: i64,
}

impl Storage {
    pub(crate) fn has_room_for(self, size: usize) -> bool {
        !Self {
            used_bytes: self.used_bytes.saturating_add(to_i64(size)),
            ..self
        }
        .is_over_limit()
    }

    pub(crate) fn is_over_limit(self) -> bool {
        self.used_bytes > self.limit_bytes
    }

    /// Whether at least 80% is used.
    pub(crate) fn is_near_limit(self) -> bool {
        self.used_bytes.saturating_mul(5) >= self.limit_bytes.saturating_mul(4)
    }

    pub(crate) fn without(self, size: usize) -> Self {
        Self {
            used_bytes: self.used_bytes.saturating_sub(to_i64(size)),
            ..self
        }
    }
}

/// A file to add to the database.
#[derive(Clone, Copy)]
pub(crate) enum NewFile<'a> {
    Here(&'a [u8]),
    /// Only its size is kept here. The file goes to the bucket.
    InStore(usize),
}

impl<'a> NewFile<'a> {
    pub(crate) fn size(self) -> usize {
        match self {
            Self::Here(ciphertext) => ciphertext.len(),
            Self::InStore(size) => size,
        }
    }

    /// What goes into the columns `ciphertext` and `stored_bytes`.
    pub(crate) fn columns(self) -> (&'a [u8], Option<i64>) {
        match self {
            Self::Here(ciphertext) => (ciphertext, None),
            Self::InStore(size) => (&[], Some(to_i64(size))),
        }
    }
}

/// A file that the database knows.
pub(crate) enum SavedFile {
    Here(Vec<u8>),
    InStore,
}

impl SavedFile {
    pub(crate) fn from_columns(ciphertext: Vec<u8>, stored_bytes: Option<i64>) -> Self {
        if stored_bytes.is_some() {
            Self::InStore
        } else {
            Self::Here(ciphertext)
        }
    }
}

/// What a stored message takes up besides its encrypted text.
pub(crate) const MESSAGE_OVERHEAD_BYTES: i64 = 500;
/// Counting along is exact except for messages that were deleted meanwhile, so measure again soon.
const MEASURE_EVERY: Duration = Duration::from_secs(60);
/// The same for a workspace that seems full, whose owner may just have made room.
const MEASURE_FULL_EVERY: Duration = Duration::from_secs(5);

/// How much room the messages of each workspace take up.
///
/// They have their own limit, so that full file storage never stops a conversation. Measuring them
/// takes a while, so in between their sizes are added up here.
#[derive(Clone, Debug, Default)]
pub(crate) struct MessageRoom(Arc<Mutex<HashMap<String, MeasuredMessages>>>);

#[derive(Debug)]
struct MeasuredMessages {
    used: Storage,
    at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Room {
    Enough,
    Full,
    /// Nobody measured lately.
    Unknown,
}

impl MessageRoom {
    /// Takes up room for a message if there is enough.
    pub(crate) fn take(&self, workspace_id: &str, ciphertext_size: usize) -> Room {
        let mut workspaces = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(messages) = workspaces.get_mut(workspace_id) else {
            return Room::Unknown;
        };
        let size = to_i64(ciphertext_size).saturating_add(MESSAGE_OVERHEAD_BYTES);
        let used_bytes = messages.used.used_bytes.saturating_add(size);
        let is_full = used_bytes > messages.used.limit_bytes;
        let lifetime = if is_full {
            MEASURE_FULL_EVERY
        } else {
            MEASURE_EVERY
        };
        if messages.at.elapsed() >= lifetime {
            return Room::Unknown;
        }
        if is_full {
            return Room::Full;
        }
        messages.used.used_bytes = used_bytes;
        Room::Enough
    }

    /// `files` is the workspace's file storage, whose limit decides about the messages too.
    pub(crate) fn measured(&self, workspace_id: &str, used_bytes: i64, files: Storage) {
        let used = Storage {
            used_bytes,
            limit_bytes: message_limit(files.limit_bytes),
        };
        let at = Instant::now();
        let mut workspaces = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        workspaces.retain(|_, messages| messages.at.elapsed() < MEASURE_EVERY);
        workspaces.insert(workspace_id.to_owned(), MeasuredMessages { used, at });
    }

    #[cfg(test)]
    pub(crate) fn forget(&self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

/// A quarter of the room for files, but always enough for a busy week, and never so much that a few
/// workspaces could fill the database.
fn message_limit(file_limit_bytes: i64) -> i64 {
    (file_limit_bytes / 4).clamp(25_000_000, 250_000_000)
}

/// Why a file was not stored.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SaveBlobError {
    Full(Storage),
    AccountDeleted,
    Database(String),
}

impl From<String> for SaveBlobError {
    fn from(error: String) -> Self {
        Self::Database(error)
    }
}

/// File bytes that a workspace sent and received.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Transfer {
    pub(crate) uploaded_bytes: i64,
    pub(crate) downloaded_bytes: i64,
}

impl Transfer {
    pub(crate) fn upload(size: usize) -> Self {
        Self {
            uploaded_bytes: to_i64(size),
            ..Self::default()
        }
    }

    pub(crate) fn download(size: usize) -> Self {
        Self {
            downloaded_bytes: to_i64(size),
            ..Self::default()
        }
    }
}

fn to_i64(size: usize) -> i64 {
    i64::try_from(size).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn used(used_bytes: i64) -> Storage {
        Storage {
            used_bytes,
            limit_bytes: 1_000,
        }
    }

    #[test]
    fn a_file_may_fill_the_storage_exactly() {
        assert!(used(900).has_room_for(100));
        assert!(!used(900).has_room_for(101));
        assert!(!used(1_000).has_room_for(1));
        assert!(!used(0).has_room_for(usize::MAX));
    }

    #[test]
    fn messages_get_a_quarter_within_bounds() {
        for (files, messages) in [
            (0, 25_000_000),
            (NEW_WORKSPACE_LIMIT_BYTES, 25_000_000),
            (400_000_000, 100_000_000),
            (DEFAULT_LIMIT_BYTES, 250_000_000),
            (i64::MAX, 250_000_000),
        ] {
            assert_eq!(message_limit(files), messages);
        }
    }

    #[test]
    fn the_limit_is_near_from_80_percent() {
        assert!(!used(799).is_near_limit());
        assert!(used(800).is_near_limit());
    }
}

//! How much file storage each workspace may use.

/// Used by workspaces whose `storage_limit_bytes` is not set.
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
    fn the_limit_is_near_from_80_percent() {
        assert!(!used(799).is_near_limit());
        assert!(used(800).is_near_limit());
    }
}

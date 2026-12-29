//! The root keys of one workspace: the current one, and those that it replaced.
//!
//! A removed device still has the former keys. So each of them only counts for messages up to the
//! one that the owner named when signing the removal, and never for writing.

use std::collections::BTreeMap;

use rdio_crypto::WorkspaceRootKey;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum WorkspaceKeysError {
    #[error("this message needs workspace key {0}, which this device does not have yet")]
    NotHereYet(u32),
    #[error("workspace key {0} was replaced before this message was sent")]
    Replaced(u32),
    #[error("workspace key {offered} cannot follow key {current}")]
    OutOfOrder { current: u32, offered: u32 },
    #[error("a replacement cannot end before the one before it")]
    EndsTooEarly,
}

#[derive(Clone, Debug)]
pub(crate) struct FormerKey {
    pub(crate) key: WorkspaceRootKey,
    /// The last message that it may open.
    pub(crate) last_seq_id: i64,
}

#[derive(Clone, Debug)]
pub struct WorkspaceKeys {
    epoch: u32,
    current: WorkspaceRootKey,
    former: BTreeMap<u32, FormerKey>,
}

impl WorkspaceKeys {
    #[must_use]
    pub fn new(epoch: u32, current: WorkspaceRootKey) -> Self {
        Self {
            epoch,
            current,
            former: BTreeMap::new(),
        }
    }

    pub(crate) fn with_former(mut self, former: BTreeMap<u32, FormerKey>) -> Self {
        self.former = former;
        self
    }

    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    #[must_use]
    pub fn current(&self) -> &WorkspaceRootKey {
        &self.current
    }

    pub(crate) fn former(&self) -> &BTreeMap<u32, FormerKey> {
        &self.former
    }

    /// The root key of `epoch`, whatever it may still be used for.
    #[must_use]
    pub fn root(&self, epoch: u32) -> Option<&WorkspaceRootKey> {
        if epoch == self.epoch {
            return Some(&self.current);
        }
        self.former.get(&epoch).map(|former| &former.key)
    }

    /// Whether a message with this number may be opened with a key of `epoch`.
    pub fn check(&self, epoch: u32, seq_id: i64) -> Result<(), WorkspaceKeysError> {
        if epoch == self.epoch {
            return Ok(());
        }
        match self.former.get(&epoch) {
            Some(former) if seq_id <= former.last_seq_id => Ok(()),
            Some(_) => Err(WorkspaceKeysError::Replaced(epoch)),
            None => Err(WorkspaceKeysError::NotHereYet(epoch)),
        }
    }

    /// Call with every message that a key of `epoch` opened. The key before it ends just below, which
    /// may be earlier than the owner allowed for. Returns whether it does now.
    pub(crate) fn note_use(&mut self, epoch: u32, seq_id: i64) -> bool {
        let before = epoch.checked_sub(1).and_then(|e| self.former.get_mut(&e));
        match before {
            Some(former) if seq_id <= former.last_seq_id => {
                former.last_seq_id = seq_id.saturating_sub(1);
                true
            }
            _ => false,
        }
    }

    /// Puts `key` in place of the current one, which from now on only opens messages up to
    /// `last_seq_id`.
    pub fn replace(
        &mut self,
        epoch: u32,
        key: WorkspaceRootKey,
        last_seq_id: i64,
    ) -> Result<(), WorkspaceKeysError> {
        if self.epoch.checked_add(1) != Some(epoch) {
            return Err(WorkspaceKeysError::OutOfOrder {
                current: self.epoch,
                offered: epoch,
            });
        }
        let earlier = self.former.values().map(|former| former.last_seq_id).max();
        if last_seq_id < earlier.unwrap_or(0) {
            return Err(WorkspaceKeysError::EndsTooEarly);
        }
        let former = FormerKey {
            key: std::mem::replace(&mut self.current, key),
            last_seq_id,
        };
        self.former.insert(self.epoch, former);
        self.epoch = epoch;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_former_key_opens_messages_up_to_its_last_one() {
        let first = WorkspaceRootKey::generate();
        let mut keys = WorkspaceKeys::new(0, first.clone());
        keys.replace(1, WorkspaceRootKey::generate(), 10).unwrap();
        keys.replace(2, WorkspaceRootKey::generate(), 20).unwrap();

        assert_eq!(keys.epoch(), 2);
        assert_eq!(keys.root(0).unwrap().as_bytes(), first.as_bytes());
        assert_eq!(keys.check(0, 10), Ok(()));
        assert_eq!(keys.check(0, 11), Err(WorkspaceKeysError::Replaced(0)));
        assert_eq!(keys.check(1, 20), Ok(()));
        assert_eq!(keys.check(1, 21), Err(WorkspaceKeysError::Replaced(1)));
        assert_eq!(keys.check(2, 21), Ok(()));
        assert_eq!(keys.check(3, 22), Err(WorkspaceKeysError::NotHereYet(3)));
        assert!(keys.root(3).is_none());
    }

    #[test]
    fn the_first_message_with_a_new_key_ends_the_former_one() {
        let mut keys = WorkspaceKeys::new(0, WorkspaceRootKey::generate());
        keys.replace(1, WorkspaceRootKey::generate(), 200).unwrap();
        assert!(keys.check(0, 101).is_ok());
        assert!(keys.note_use(1, 101));
        assert!(keys.check(0, 100).is_ok());
        assert_eq!(keys.check(0, 101), Err(WorkspaceKeysError::Replaced(0)));

        // Later ones, and messages with the former key itself, change nothing.
        assert!(!keys.note_use(1, 150));
        assert!(!keys.note_use(0, 50));
        assert!(keys.check(0, 100).is_ok());
    }

    #[test]
    fn a_refused_replacement_changes_nothing() {
        let mut keys = WorkspaceKeys::new(0, WorkspaceRootKey::generate());
        keys.replace(1, WorkspaceRootKey::generate(), 10).unwrap();
        let current = *keys.current().as_bytes();
        for (epoch, last_seq_id, error) in [
            (
                1,
                20,
                WorkspaceKeysError::OutOfOrder {
                    current: 1,
                    offered: 1,
                },
            ),
            (
                3,
                20,
                WorkspaceKeysError::OutOfOrder {
                    current: 1,
                    offered: 3,
                },
            ),
            (2, 9, WorkspaceKeysError::EndsTooEarly),
        ] {
            let refused = keys.replace(epoch, WorkspaceRootKey::generate(), last_seq_id);
            assert_eq!(refused, Err(error));
            assert_eq!(keys.epoch(), 1);
            assert_eq!(keys.current().as_bytes(), &current);
        }
    }
}

//! Removing everything this device saved of a workspace.

use std::{ffi::OsString, fs, io, path::Path};

use rusqlite::{params, OptionalExtension};

use super::{store_file_name, LocalStore, StoreError, FIRST_STORE_FILE, STORE_OWNER_KEY};
use crate::kept_files::KeptFiles;

/// `SQLite` keeps recent changes in files next to the database. The database itself goes first: a
/// new one that is made in its place ignores leftovers.
const FILE_SUFFIXES: [&str; 3] = ["", "-wal", "-shm"];

impl LocalStore {
    /// Deletes a workspace's database and its copies of shared files.
    ///
    /// The oldest database also has what was done before signing in for the first time. That became
    /// part of the workspace then, and goes with it.
    pub(crate) fn delete_workspace(
        data_dir: &Path,
        files: Option<&KeptFiles>,
        workspace_id: &str,
    ) -> Result<(), StoreError> {
        let first = data_dir.join(FIRST_STORE_FILE);
        if first.exists() {
            let store = Self::open(&first)?;
            if store.owner()?.as_deref() == Some(workspace_id) {
                store.delete(&first, files, workspace_id)?;
            }
        }
        let own = data_dir.join(store_file_name(workspace_id));
        if own.exists() {
            let mut store = Self::open(&own)?;
            store.knows_old_files = false;
            store.delete(&own, files, workspace_id)?;
        }
        Ok(())
    }

    fn owner(&self) -> Result<Option<String>, StoreError> {
        Ok(self
            .lock()?
            .query_row(
                "SELECT value FROM sync_state WHERE key = ?1",
                params![STORE_OWNER_KEY],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Other parts of the app may still have the database open. The messages go first, so that none
    /// of them keeps a copy of a file for a message that is about to disappear.
    fn delete(
        self,
        path: &Path,
        files: Option<&KeptFiles>,
        workspace_id: &str,
    ) -> Result<(), StoreError> {
        self.lock()?.execute("DELETE FROM messages", [])?;
        let files_removed =
            files.map_or(Ok(()), |files| files.remove_workspace(&self, workspace_id));
        drop(self);
        for suffix in FILE_SUFFIXES {
            let mut name = OsString::from(path);
            name.push(suffix);
            match fs::remove_file(name) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        files_removed
    }
}

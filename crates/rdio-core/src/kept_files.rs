//! Keeps a copy of every shared file on this device, because the relay deletes files after a while.
//!
//! Copies stay encrypted; the key is only in the message. Each is named after its own checksum,
//! never after anything a sender chose, and a new one appears only once it is complete.

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use futures_util::stream::{FuturesUnordered, StreamExt as _};
use rdio_crypto::CryptoError;
use rdio_protocol::PlaintextAttachmentRef;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tokio::sync::{watch, Notify};

use crate::{
    store::{DeletedFile, LocalStore, SharedFile, StoreError},
    sync::{open_attachment_for_device, RelayClient, SyncError, ENCRYPTION_OVERHEAD},
    RdioEngine,
};

/// The most disk space that kept files use, for all workspaces together.
pub const MAX_KEPT_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Files are not kept when that would leave less than this free on the disk.
pub const MIN_FREE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

const FIRST_RETRY: Duration = Duration::from_secs(60);
const MAX_WAIT: Duration = Duration::from_secs(15 * 60);
/// Where a copy is written before it is complete. One is enough, as copies are saved in turn.
const PARTIAL_NAME: &str = "partial";

#[derive(Debug, Error)]
pub enum OpenFileError {
    #[error(
        "This file has expired. The relay deletes files after a few days, and this device has no copy."
    )]
    Expired,
    #[error("Sign in to download this file. This device has no copy.")]
    SignedOut,
    #[error("Could not reach the relay to download this file. This device has no copy.")]
    Offline,
    #[error(transparent)]
    Sync(#[from] SyncError),
}

/// How much space kept files may use.
#[derive(Clone, Copy, Debug)]
pub struct KeptFilesLimits {
    pub max_kept_bytes: u64,
    pub min_free_bytes: u64,
}

impl Default for KeptFilesLimits {
    fn default() -> Self {
        Self {
            max_kept_bytes: MAX_KEPT_BYTES,
            min_free_bytes: MIN_FREE_BYTES,
        }
    }
}

/// The folder with the copies. Clones share it.
#[derive(Clone, Debug)]
pub struct KeptFiles(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    root: PathBuf,
    limits: KeptFilesLimits,
    /// Held while files are added or removed. A file is added only while a message has it, and
    /// removed only after its messages are, so holding this for both leaves no gap in between.
    changing: Mutex<()>,
    wake: Notify,
}

/// What a round of downloads ran into.
#[derive(Default)]
struct Round {
    failed: bool,
    out_of_room: bool,
}

impl KeptFiles {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::with_limits(root, KeptFilesLimits::default())
    }

    pub fn with_limits(root: impl Into<PathBuf>, limits: KeptFilesLimits) -> Self {
        Self(Arc::new(Inner {
            root: root.into(),
            limits,
            changing: Mutex::new(()),
            wake: Notify::new(),
        }))
    }

    /// Tries again now, such as after reconnecting or switching workspace.
    pub fn wake(&self) {
        self.0.wake.notify_one();
    }

    /// Keeps the files of the workspaces that `open` returns, one download at a time. Never
    /// returns, so run it in the background.
    pub async fn run<F, I>(self, open: F)
    where
        F: Fn() -> I + Send + Sync,
        I: IntoIterator<Item = (RdioEngine, Option<RelayClient>)>,
    {
        let mut failures = 0;
        let mut was_out_of_room = false;
        loop {
            let workspaces: Vec<_> = open().into_iter().collect();
            // Watch before looking, so that nothing is missed in between.
            let mut changes: Vec<_> = workspaces
                .iter()
                .map(|(engine, _)| engine.store().file_changes())
                .collect();
            let mut round = Round::default();
            for (engine, relay) in &workspaces {
                let is_open = || {
                    let mut now = open().into_iter();
                    now.any(|(now, _)| now.workspace_id() == engine.workspace_id())
                };
                let kept = self.keep_missing(engine, relay.as_ref(), is_open).await;
                let kept = kept.unwrap_or_else(|e| {
                    eprintln!("[rdio-files] could not keep files: {e}");
                    Round {
                        failed: true,
                        out_of_room: was_out_of_room,
                    }
                });
                round.failed |= kept.failed;
                round.out_of_room |= kept.out_of_room;
            }
            if round.out_of_room && !was_out_of_room {
                eprintln!("[rdio-files] no room to keep more files on this device");
            }
            was_out_of_room = round.out_of_room;
            failures = if round.failed { failures + 1 } else { 0 };
            tokio::select! {
                () = any_change(&mut changes) => {}
                () = self.0.wake.notified() => {}
                () = tokio::time::sleep(wait_after(failures)) => {}
            }
        }
    }

    /// Removes copies of deleted files, then downloads the files that have no copy yet.
    async fn keep_missing(
        &self,
        engine: &RdioEngine,
        relay: Option<&RelayClient>,
        is_open: impl Fn() -> bool,
    ) -> Result<Round, StoreError> {
        let mut round = Round::default();
        let (missing, not_removed) = self
            .blocking(engine, |files, store, workspace_id| {
                let not_removed = files.remove_deleted(store)?;
                let mut missing = store.list_available_files(workspace_id)?;
                missing.retain(|file| !files.has_copy(store, workspace_id, &file.attachment));
                Ok((missing, not_removed))
            })
            .await?;
        if let Some(e) = not_removed {
            eprintln!("[rdio-files] could not remove a deleted file yet: {e}");
            round.failed = true;
        }
        let Some(relay) = relay else {
            return Ok(round);
        };
        for file in missing {
            if !is_open() {
                break;
            }
            let attachment = file.attachment.clone();
            let is_wanted = self
                .blocking(engine, move |files, store, workspace_id| {
                    files.remove_deleted(store)?;
                    Ok(!files.has_copy(store, workspace_id, &attachment)
                        && store.is_file_shared(workspace_id, &attachment.ciphertext_sha256_hex)?)
                })
                .await?;
            if !is_wanted {
                continue;
            }
            if !self.has_room_for(
                engine.workspace_id(),
                &file.attachment,
                encrypted_size(&file.attachment),
            )? {
                round.out_of_room = true;
                continue;
            }
            match relay
                .download_attachment(engine.workspace_id(), &file.attachment)
                .await
            {
                Ok(bytes) => {
                    round.out_of_room |= !self
                        .blocking(engine, move |files, store, workspace_id| {
                            files.save_download(store, workspace_id, &file, &bytes)
                        })
                        .await?;
                }
                Err(SyncError::FileNotOnRelay | SyncError::Crypto(_)) => {
                    self.blocking(engine, move |_, store, _| {
                        store.mark_file_unavailable(&file)
                    })
                    .await?;
                }
                Err(e) => {
                    round.failed = true;
                    if concerns_every_file(&e) {
                        break;
                    }
                }
            }
        }
        Ok(round)
    }

    /// Saves what the relay sent, unless it is not the file that the message describes. Returns
    /// `false` when there is no room.
    fn save_download(
        &self,
        store: &LocalStore,
        workspace_id: &str,
        file: &SharedFile,
        bytes: &[u8],
    ) -> Result<bool, StoreError> {
        let attachment = &file.attachment;
        if byte_count(bytes) != encrypted_size(attachment)
            || !hex_sha256(bytes).eq_ignore_ascii_case(&attachment.ciphertext_sha256_hex)
        {
            store.mark_file_unavailable(file)?;
            return Ok(true);
        }
        self.save(store, workspace_id, attachment, bytes)
    }

    /// Saves checked bytes if a message still has the file. Returns `false` when there is no room.
    fn save(
        &self,
        store: &LocalStore,
        workspace_id: &str,
        attachment: &PlaintextAttachmentRef,
        bytes: &[u8],
    ) -> Result<bool, StoreError> {
        let Some(path) = self.path(workspace_id, &attachment.ciphertext_sha256_hex) else {
            return Ok(true);
        };
        let _changing = self.lock();
        // One of another size is incomplete or damaged, and is replaced.
        let has_copy = fs::metadata(&path).is_ok_and(|found| found.len() == byte_count(bytes));
        if has_copy || !store.is_file_shared(workspace_id, &attachment.ciphertext_sha256_hex)? {
            return Ok(true);
        }
        if !self.has_room_for(workspace_id, attachment, byte_count(bytes))? {
            return Ok(false);
        }
        let folder = self.folder(workspace_id);
        create_private_dir(&folder)?;
        let partial = folder.join(PARTIAL_NAME);
        let saved = write_private_file(&partial, bytes).and_then(|()| fs::rename(&partial, &path));
        if saved.is_err() {
            let _ = fs::remove_file(&partial);
        }
        saved?;
        Ok(true)
    }

    /// Decrypts the copy. A damaged one is removed, so that it is downloaded again, unless another
    /// workspace may need it.
    fn open(
        &self,
        store: &LocalStore,
        workspace_id: &str,
        attachment: &PlaintextAttachmentRef,
        local_identity: Option<&rdio_crypto::DeviceIdentity>,
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        let Some(path) = self.find(store, workspace_id, &attachment.ciphertext_sha256_hex) else {
            return Ok(None);
        };
        let Ok(bytes) = fs::read(&path) else {
            return Ok(None);
        };
        match open_attachment_for_device(workspace_id, attachment, &bytes, local_identity) {
            Err(CryptoError::IntegrityMismatch) => {
                eprintln!("[rdio-files] found a damaged copy");
                let _changing = self.lock();
                let sha256 = &attachment.ciphertext_sha256_hex;
                let is_own = path != self.old_path(sha256)
                    || store
                        .is_file_shared_elsewhere(workspace_id, sha256)
                        .is_ok_and(|is_shared| !is_shared);
                // It may have been replaced since it was read.
                if is_own && fs::read(&path).is_ok_and(|now| now == bytes) {
                    let _ = fs::remove_file(&path);
                }
                Ok(None)
            }
            opened => opened.map(Some),
        }
    }

    /// Removes the copies of deleted files. Returns why one could not be removed, if any; it is
    /// tried again next time.
    fn remove_deleted(&self, store: &LocalStore) -> Result<Option<io::Error>, StoreError> {
        let _changing = self.lock();
        store.drain_deleted_files(|file| self.remove_copy(file))
    }

    /// Removes every copy that belongs to a workspace whose messages were just deleted.
    pub(crate) fn remove_workspace(
        &self,
        store: &LocalStore,
        workspace_id: &str,
    ) -> Result<(), StoreError> {
        let not_removed = self.remove_deleted(store)?;
        let _changing = self.lock();
        match fs::remove_dir_all(self.folder(workspace_id)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        not_removed.map_or(Ok(()), |e| Err(e.into()))
    }

    fn remove_copy(&self, file: &DeletedFile) -> io::Result<()> {
        let Some(path) = self.path(&file.workspace_id, &file.sha256) else {
            return Ok(());
        };
        remove_if_present(&path)?;
        // Left by a crash, it could hold this file.
        remove_if_present(&self.folder(&file.workspace_id).join(PARTIAL_NAME))?;
        if !file.is_shared_elsewhere {
            remove_if_present(&self.old_path(&file.sha256))?;
        }
        Ok(())
    }

    fn has_copy(
        &self,
        store: &LocalStore,
        workspace_id: &str,
        attachment: &PlaintextAttachmentRef,
    ) -> bool {
        self.find(store, workspace_id, &attachment.ciphertext_sha256_hex)
            .and_then(|path| fs::metadata(path).ok())
            .is_some_and(|found| found.len() == encrypted_size(attachment))
    }

    /// Finds a copy. One that an older version of the app saved is moved to the workspace's folder,
    /// unless another workspace may need it too.
    fn find(&self, store: &LocalStore, workspace_id: &str, sha256: &str) -> Option<PathBuf> {
        let path = self.path(workspace_id, sha256)?;
        if path.exists() {
            return Some(path);
        }
        let old_path = self.old_path(sha256);
        if !old_path.exists() {
            return None;
        }
        let _changing = self.lock();
        if store.is_file_shared_elsewhere(workspace_id, sha256).ok()? {
            return Some(old_path);
        }
        let moved = create_private_dir(&self.folder(workspace_id))
            .and_then(|()| make_private(&old_path))
            .and_then(|()| fs::rename(old_path, &path));
        // It fails when another search has just moved the copy.
        (moved.is_ok() || path.exists()).then_some(path)
    }

    /// Whether a copy of this size fits, in place of any incomplete copy of the same file.
    fn has_room_for(
        &self,
        workspace_id: &str,
        attachment: &PlaintextAttachmentRef,
        size: u64,
    ) -> io::Result<bool> {
        let KeptFilesLimits {
            max_kept_bytes,
            min_free_bytes,
        } = self.0.limits;
        create_private_dir(&self.0.root)?;
        let replaced = self
            .path(workspace_id, &attachment.ciphertext_sha256_hex)
            .into_iter()
            .chain([self.folder(workspace_id).join(PARTIAL_NAME)])
            .filter_map(|path| fs::metadata(path).ok())
            .fold(0, |total: u64, found| total.saturating_add(found.len()));
        let used = folder_size(&self.0.root)?.saturating_sub(replaced);
        Ok(used.saturating_add(size) <= max_kept_bytes
            && fs4::available_space(&self.0.root)? >= min_free_bytes.saturating_add(size))
    }

    /// Each workspace has its own folder. The relay chooses workspace ids, so they are hashed.
    fn folder(&self, workspace_id: &str) -> PathBuf {
        self.0.root.join(hex_sha256(workspace_id.as_bytes()))
    }

    /// Returns `None` for a checksum that is not one, as another person sent it.
    fn path(&self, workspace_id: &str, sha256: &str) -> Option<PathBuf> {
        let is_checksum = sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit());
        is_checksum.then(|| self.folder(workspace_id).join(file_name(sha256)))
    }

    /// Older versions of the app kept opened files of all workspaces together.
    fn old_path(&self, sha256: &str) -> PathBuf {
        self.0.root.join(file_name(sha256))
    }

    fn lock(&self) -> MutexGuard<'_, ()> {
        self.0
            .changing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs disk and database work where it cannot hold up anything else.
    async fn blocking<T: Send + 'static>(
        &self,
        engine: &RdioEngine,
        work: impl FnOnce(&Self, &LocalStore, &str) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let (files, engine) = (self.clone(), engine.clone());
        tokio::task::spawn_blocking(move || work(&files, engine.store(), engine.workspace_id()))
            .await
            .map_err(io::Error::other)?
    }
}

/// Decrypts a file from its copy on this device, or else from the relay.
pub async fn open_file(
    files: Option<&KeptFiles>,
    engine: &RdioEngine,
    relay: Option<&RelayClient>,
    attachment: &PlaintextAttachmentRef,
) -> Result<Vec<u8>, OpenFileError> {
    if let Some(files) = files {
        let wanted = attachment.clone();
        let files_c = files.clone();
        let engine_c = engine.clone();
        let opened = tokio::task::spawn_blocking(move || {
            files_c.open(
                engine_c.store(),
                engine_c.workspace_id(),
                &wanted,
                Some(engine_c.identity()),
            )
        })
        .await;
        match opened {
            Ok(Ok(Some(plain))) => return Ok(plain),
            Ok(Ok(None)) => {}
            Ok(Err(e)) => return Err(SyncError::from(e).into()),
            Err(e) => eprintln!("[rdio-files] could not read a copy: {e}"),
        }
    }
    let relay = relay.ok_or(OpenFileError::SignedOut)?;
    let bytes = match relay
        .download_attachment(engine.workspace_id(), attachment)
        .await
    {
        Err(SyncError::FileNotOnRelay) => return Err(OpenFileError::Expired),
        Err(SyncError::Http(_)) => return Err(OpenFileError::Offline),
        downloaded => downloaded?,
    };
    let plain = open_attachment_for_device(
        engine.workspace_id(),
        attachment,
        &bytes,
        Some(engine.identity()),
    )
    .map_err(SyncError::from)?;
    if let Some(files) = files {
        let attachment = attachment.clone();
        let saved = files
            .blocking(engine, move |files, store, workspace_id| {
                files.save(store, workspace_id, &attachment, &bytes)
            })
            .await;
        if let Err(e) = saved {
            eprintln!("[rdio-files] could not keep an opened file: {e}");
        }
    }
    Ok(plain)
}

/// Waits for a change in any of the databases, or forever if there are none.
async fn any_change(databases: &mut [watch::Receiver<()>]) {
    let changes = databases
        .iter_mut()
        .map(|database| Box::pin(database.changed()));
    let mut changes: FuturesUnordered<_> = changes.collect();
    if changes.next().await.is_none() {
        std::future::pending::<()>().await;
    }
}

/// Whether the relay cannot be used at all for now, so that trying other files is pointless.
fn concerns_every_file(error: &SyncError) -> bool {
    match error {
        SyncError::Http(e) => e.is_connect(),
        SyncError::RelayStatus { status, .. } => *status < 500,
        _ => false,
    }
}

fn wait_after(failures: u32) -> Duration {
    match failures {
        0 => MAX_WAIT,
        n => FIRST_RETRY
            .saturating_mul(2_u32.saturating_pow(n - 1))
            .min(MAX_WAIT),
    }
}

fn encrypted_size(attachment: &PlaintextAttachmentRef) -> u64 {
    u64::try_from(attachment.size_bytes.saturating_add(ENCRYPTION_OVERHEAD)).unwrap_or(u64::MAX)
}

fn byte_count(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

fn hex_sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn file_name(sha256: &str) -> String {
    format!("{}.bin", sha256.to_ascii_lowercase())
}

fn folder_size(folder: &Path) -> io::Result<u64> {
    let mut total = 0_u64;
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let size = match entry.metadata() {
            Ok(found) if found.is_dir() => folder_size(&entry.path())?,
            Ok(found) => found.len(),
            // Removed since the folder was listed.
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        total = total.saturating_add(size);
    }
    Ok(total)
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file: File = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Older versions of the app let other users of this computer read the encrypted file.
#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
fn make_private(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_longer_after_each_failure() {
        assert_eq!(wait_after(1), FIRST_RETRY);
        assert_eq!(wait_after(2), FIRST_RETRY * 2);
        assert_eq!(wait_after(u32::MAX), MAX_WAIT);
    }
}

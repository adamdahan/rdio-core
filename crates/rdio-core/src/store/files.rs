//! Which files the saved messages refer to, for [`KeptFiles`](crate::KeptFiles).

use std::{collections::HashSet, io};

use rdio_protocol::PlaintextAttachmentRef;
use rusqlite::{params, Connection, TransactionBehavior};
use serde::Deserialize;
use tokio::sync::watch;

use super::{LocalStore, StoreError};
use crate::sync::split_blob_id;

/// Only a real attachment contains this: quotes inside a message's text are escaped.
///
/// The trigger notes the files of every deleted message, however it was deleted and in the same
/// transaction, so that a crash cannot leave a copy behind.
pub(super) const SCHEMA: &str = r#"
    CREATE INDEX IF NOT EXISTS idx_messages_with_files ON messages(workspace_id, seq_id)
        WHERE instr(payload_json, '"ciphertext_sha256_hex"') > 0;

    CREATE TABLE IF NOT EXISTS deleted_files (
        workspace_id TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        PRIMARY KEY (workspace_id, sha256)
    );

    CREATE TABLE IF NOT EXISTS unavailable_files (
        message_id TEXT NOT NULL,
        position INTEGER NOT NULL,
        PRIMARY KEY (message_id, position)
    );

    CREATE TRIGGER IF NOT EXISTS note_deleted_files AFTER DELETE ON messages
    WHEN instr(OLD.payload_json, '"ciphertext_sha256_hex"') > 0 AND json_valid(OLD.payload_json)
    BEGIN
        INSERT OR IGNORE INTO deleted_files (workspace_id, sha256)
            SELECT OLD.workspace_id, lower(json_extract(value, '$.ciphertext_sha256_hex'))
            FROM json_each(OLD.payload_json, '$.attachments')
            WHERE json_type(value, '$.ciphertext_sha256_hex') = 'text'
              AND length(json_extract(value, '$.ciphertext_sha256_hex')) = 64;
        DELETE FROM unavailable_files WHERE message_id = OLD.message_id;
    END;
"#;

/// A file attached to a saved message.
#[derive(Clone, Debug)]
pub struct SharedFile {
    pub message_id: String,
    /// Where the file is in the message's list of attachments.
    pub position: i64,
    pub attachment: PlaintextAttachmentRef,
}

/// A file that no message in its workspace has any more.
pub(crate) struct DeletedFile {
    pub(crate) workspace_id: String,
    pub(crate) sha256: String,
    /// Whether a message in another workspace may have a file with the same checksum.
    pub(crate) is_shared_elsewhere: bool,
}

#[derive(Deserialize)]
struct Attachments {
    #[serde(default)]
    attachments: Vec<PlaintextAttachmentRef>,
}

impl LocalStore {
    /// Signals when messages with files are saved, and when messages are deleted.
    pub fn file_changes(&self) -> watch::Receiver<()> {
        self.file_changes.subscribe()
    }

    /// Lists the files in a workspace that may still be downloaded, oldest first.
    pub fn list_available_files(&self, workspace_id: &str) -> Result<Vec<SharedFile>, StoreError> {
        let conn = self.lock()?;
        let unavailable = conn
            .prepare("SELECT message_id, position FROM unavailable_files")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<HashSet<(String, i64)>, _>>()?;
        let mut stmt = conn.prepare(
            r#"SELECT message_id, payload_json FROM messages
               WHERE workspace_id = ?1 AND instr(payload_json, '"ciphertext_sha256_hex"') > 0
               ORDER BY seq_id"#,
        )?;
        let rows = stmt.query_map(params![workspace_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut files = Vec::new();
        for row in rows {
            let (message_id, payload) = row?;
            // An unreadable message is shown as corrupt, so its files cannot be opened either.
            let Ok(Attachments { attachments }) = serde_json::from_str(&payload) else {
                continue;
            };
            for (position, attachment) in (0..).zip(attachments) {
                let id = (message_id.clone(), position);
                if !unavailable.contains(&id) {
                    files.push(SharedFile {
                        message_id: id.0,
                        position,
                        attachment,
                    });
                }
            }
        }
        Ok(files)
    }

    /// Lists the relay's ids of the files in one message, or in a whole channel. Leaves out files
    /// that a message elsewhere names too, so that a forged message cannot get them deleted.
    pub(crate) fn list_blobs_only_in(
        &self,
        workspace_id: &str,
        channel_id: &str,
        message_id: Option<&str>,
    ) -> Result<HashSet<String>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            r#"SELECT channel_id = ?2 AND (?3 IS NULL OR message_id = ?3), payload_json
               FROM messages
               WHERE workspace_id = ?1 AND instr(payload_json, '"ciphertext_sha256_hex"') > 0"#,
        )?;
        let rows = stmt.query_map(params![workspace_id, channel_id, message_id], |row| {
            Ok((row.get::<_, bool>(0)?, row.get::<_, String>(1)?))
        })?;
        let (mut inside, mut elsewhere) = (HashSet::new(), HashSet::new());
        for row in rows {
            let (is_inside, payload) = row?;
            // The files of an unreadable message are not known. They expire on their own.
            let Ok(Attachments { attachments }) = serde_json::from_str(&payload) else {
                continue;
            };
            let blobs = if is_inside {
                &mut inside
            } else {
                &mut elsewhere
            };
            blobs.extend(attachments.iter().map(|a| split_blob_id(a).0.to_owned()));
        }
        Ok(&inside - &elsewhere)
    }

    /// Whether a saved message still has the file with this checksum.
    pub fn is_file_shared(&self, workspace_id: &str, sha256: &str) -> Result<bool, StoreError> {
        let sharing = workspaces_sharing(&*self.lock()?, sha256)?;
        Ok(sharing.iter().any(|id| id == workspace_id))
    }

    /// Whether a message in another workspace may have a file with this checksum.
    pub(crate) fn is_file_shared_elsewhere(
        &self,
        workspace_id: &str,
        sha256: &str,
    ) -> Result<bool, StoreError> {
        let sharing = workspaces_sharing(&*self.lock()?, sha256)?;
        Ok(!self.knows_old_files || sharing.iter().any(|id| id != workspace_id))
    }

    /// Remembers that a file can never be downloaded, so that nothing keeps trying.
    pub fn mark_file_unavailable(&self, file: &SharedFile) -> Result<(), StoreError> {
        self.lock()?.execute(
            "INSERT OR IGNORE INTO unavailable_files (message_id, position)
             SELECT message_id, ?2 FROM messages WHERE message_id = ?1",
            params![file.message_id, file.position],
        )?;
        Ok(())
    }

    /// Calls `remove` for each file whose last message in a workspace was deleted, and forgets the
    /// file once that succeeds. Returns the first failure, after trying the others too.
    ///
    /// No message can be saved during a call, so a file cannot be shared again as it is removed.
    /// For the same reason, `remove` must not use the store.
    pub(crate) fn drain_deleted_files(
        &self,
        remove: impl Fn(&DeletedFile) -> io::Result<()>,
    ) -> Result<Option<io::Error>, StoreError> {
        let noted = self
            .lock()?
            .prepare("SELECT workspace_id, sha256 FROM deleted_files")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<Vec<(String, String)>, _>>()?;
        let mut failure = None;
        for (workspace_id, sha256) in noted {
            // One transaction for each file lets messages in between.
            let mut conn = self.lock()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let sharing = workspaces_sharing(&tx, &sha256)?;
            let file = DeletedFile {
                workspace_id,
                sha256,
                is_shared_elsewhere: !self.knows_old_files || !sharing.is_empty(),
            };
            if !sharing.contains(&file.workspace_id) {
                if let Err(e) = remove(&file) {
                    failure.get_or_insert(e);
                    continue;
                }
            }
            tx.execute(
                "DELETE FROM deleted_files WHERE workspace_id = ?1 AND sha256 = ?2",
                params![file.workspace_id, file.sha256],
            )?;
            tx.commit()?;
        }
        Ok(failure)
    }
}

/// Lists the workspaces with a message that has this file.
fn workspaces_sharing(conn: &Connection, sha256: &str) -> rusqlite::Result<Vec<String>> {
    let field = format!(
        r#""ciphertext_sha256_hex":"{}""#,
        sha256.to_ascii_lowercase()
    );
    conn.prepare(
        r#"SELECT DISTINCT workspace_id FROM messages
           WHERE instr(payload_json, '"ciphertext_sha256_hex"') > 0
             AND instr(lower(payload_json), ?1) > 0"#,
    )?
    .query_map(params![field], |row| row.get(0))?
    .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::{path::PathBuf, sync::mpsc, time::Duration};

    use rdio_protocol::Timestamp;
    use rdio_protocol::{DecryptedMessage, PlaintextMessagePayload};
    use uuid::Uuid;

    use super::*;

    struct TempStore {
        path: PathBuf,
        store: LocalStore,
    }

    impl TempStore {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("rdio-files-{}.db", Uuid::now_v7()));
            let store = LocalStore::open(&path).unwrap();
            Self { path, store }
        }

        fn share_and_delete(&self, seq_id: i64, sha256: &str) {
            let message = message(seq_id, sha256);
            self.store.save_message(&message).unwrap();
            self.store
                .delete_message("general", &message.message_id)
                .unwrap();
        }

        fn noted(&self) -> Vec<String> {
            let conn = self.store.lock().unwrap();
            let mut stmt = conn
                .prepare("SELECT sha256 FROM deleted_files ORDER BY sha256")
                .unwrap();
            let rows = stmt.query_map([], |row| row.get(0)).unwrap();
            rows.collect::<Result<_, _>>().unwrap()
        }
    }

    impl Drop for TempStore {
        fn drop(&mut self) {
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.path.display()));
            }
        }
    }

    fn message(seq_id: i64, sha256: &str) -> DecryptedMessage {
        let mut payload = PlaintextMessagePayload::chat("adam", "see attached");
        payload.attachments.push(PlaintextAttachmentRef {
            blob_id: "blob".into(),
            filename: "notes.txt".into(),
            content_type: "text/plain".into(),
            size_bytes: 1,
            key_b64: String::new(),
            nonce_b64: String::new(),
            ciphertext_sha256_hex: sha256.into(),
            recipient_wrap: None,
        });
        DecryptedMessage {
            seq_id,
            workspace_id: "ws".into(),
            channel_id: "general".into(),
            message_id: format!("message-{seq_id}"),
            sender_device_id: "device".into(),
            key_epoch: 0,
            created_at: Timestamp::now(),
            payload,
        }
    }

    #[test]
    fn a_file_cannot_be_shared_again_while_it_is_removed() {
        let temp = TempStore::new();
        let sha256 = "a".repeat(64);
        let another_process = LocalStore::open(&temp.path).unwrap();
        for (seq_id, store) in [(1, temp.store.clone()), (3, another_process)] {
            temp.share_and_delete(seq_id, &sha256);
            let again = message(seq_id + 1, &sha256);
            let (saved, wait_until_saved) = mpsc::channel();
            let failure = temp
                .store
                .drain_deleted_files(|_| {
                    let (store, again, saved) = (store.clone(), again.clone(), saved.clone());
                    std::thread::spawn(move || {
                        store.save_message(&again).unwrap();
                        saved.send(()).unwrap();
                    });
                    let early = wait_until_saved.recv_timeout(Duration::from_millis(200));
                    assert!(early.is_err(), "saved while the file was being removed");
                    Ok(())
                })
                .unwrap();
            assert!(failure.is_none());
            wait_until_saved
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
            assert!(temp.store.is_file_shared("ws", &sha256).unwrap());
            temp.store
                .delete_message("general", &again.message_id)
                .unwrap();
            temp.store.drain_deleted_files(|_| Ok(())).unwrap();
        }
    }

    #[test]
    fn a_file_that_cannot_be_removed_is_tried_again_without_holding_up_others() {
        let temp = TempStore::new();
        let (stuck, removable) = ("a".repeat(64), "b".repeat(64));
        temp.share_and_delete(1, &stuck);
        temp.share_and_delete(2, &removable);
        let failure = temp
            .store
            .drain_deleted_files(|file| {
                if file.sha256 == stuck {
                    return Err(io::Error::other("in use"));
                }
                Ok(())
            })
            .unwrap();
        assert!(failure.is_some());
        assert_eq!(temp.noted(), [stuck]);

        let failure = temp.store.drain_deleted_files(|_| Ok(())).unwrap();
        assert!(failure.is_none());
        assert_eq!(temp.noted().len(), 0);
    }

    #[test]
    fn a_checksum_of_the_wrong_length_is_not_noted() {
        let temp = TempStore::new();
        temp.share_and_delete(1, "../../evil");
        assert_eq!(temp.noted().len(), 0);
    }
}

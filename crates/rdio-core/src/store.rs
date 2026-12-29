mod channel_keys;
mod device_removal;
mod files;
mod owner_keys;
mod removal;

use std::{
    collections::HashMap,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use rdio_crypto::{sha256_bytes_hex, DevicePublicIdentity};
use rdio_protocol::Timestamp;
use rdio_protocol::{
    DecryptedMessage, DelegationGrant, DeletionRecord, MessageKind, OwnerKeyEndorsement,
    PageRecord, PlaintextMessagePayload, TaskPriority, TaskRecord, TaskStatus,
};
use rusqlite::{params, Connection, ErrorCode, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::watch;

pub(crate) use channel_keys::LockReason;
pub(crate) use files::DeletedFile;
pub use files::SharedFile;
pub use owner_keys::EndorsedOwnerKey;

/// Delivery lifecycle state for a deduplicated outbound wakeup event persisted in SQLite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeEventStatus {
    Pending,
    Sent,
    Failed,
    AwaitingApproval,
}

impl WakeEventStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Sent => "sent",
            Self::Failed => "failed",
            Self::AwaitingApproval => "awaiting_approval",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "sent" => Self::Sent,
            "failed" => Self::Failed,
            "awaiting_approval" => Self::AwaitingApproval,
            _ => Self::Pending,
        }
    }
}

/// A human owner's Ed25519 public key pinned out-of-band on an agent host (`rdio trust-owner`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedOwnerRecord {
    pub owner_pubkey_b64: String,
    pub label: String,
    pub fingerprint: String,
    pub trusted_at: Timestamp,
}

/// Persisted wakeup journal entry used for deduplication and restart recovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeEventRecord {
    pub event_id: String,
    pub message_id: String,
    pub channel_id: String,
    pub target_nick: String,
    pub status: WakeEventStatus,
    pub attempts: u32,
    pub last_error: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// A persisted WebSocket envelope that failed decryption and holds back ephemeral ACKs
/// until it is resolved, deleted, or expires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpersistedGapRecord {
    pub seq_id: i64,
    pub channel_id: String,
    pub message_id: String,
    pub recorded_at: Timestamp,
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("store lock poisoned")]
    LockPoisoned,
    #[error("local store has been closed")]
    Closed,
}

/// The workspace that the app works in before anyone has signed in.
pub const LOCAL_WORKSPACE: &str = "ws-local";

const FIRST_STORE_FILE: &str = "local.db";
const STORE_OWNER_KEY: &str = "store_workspace_id";
const WS_STORAGE_FAULT_KEY: &str = "ws_ack_storage_fault";
const LEGACY_WS_LAST_RECEIVED_SEQ_KEY: &str = "ws_last_received_seq";
const WS_LAST_RECEIVED_SEQ_PREFIX: &str = "ws_last_received_seq:";
const UNREADABLE_NOTICE_SENDER: &str = "rdio-system";

/// Hashed, because the relay chooses workspace ids and they must not decide where a file goes.
fn store_file_name(workspace_id: &str) -> String {
    format!("workspace-{}.db", sha256_bytes_hex(workspace_id.as_bytes()))
}

fn ws_last_received_seq_key(workspace_id: &str) -> String {
    format!("{WS_LAST_RECEIVED_SEQ_PREFIX}{workspace_id}")
}

#[derive(Clone)]
pub struct LocalStore {
    conn: Arc<Mutex<Connection>>,
    closed: Arc<AtomicBool>,
    ws_storage_fault: Arc<AtomicBool>,
    file_changes: Arc<watch::Sender<()>>,
    /// Whether this database is as old as the folder where the app first kept all opened files.
    /// Only this one can tell whether a message still needs a file there.
    knows_old_files: bool,
}

impl std::fmt::Debug for LocalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalStore(..)")
    }
}

/// How long to wait while another process or thread is using the database.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Lets the database be read while it is written to.
///
/// `SQLite` does not wait for others while it makes this change to a new file, whatever the busy
/// timeout is, so when several open the file at once this has to try again by itself.
fn use_write_ahead_log(conn: &Connection) -> Result<(), rusqlite::Error> {
    let deadline = Instant::now() + BUSY_TIMEOUT;
    loop {
        match conn.execute_batch("PRAGMA journal_mode = WAL;") {
            Err(error)
                if error.sqlite_error_code() == Some(ErrorCode::DatabaseBusy)
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            result => return result,
        }
    }
}

impl LocalStore {
    /// Opens the database of one workspace.
    ///
    /// Messages, tasks and permission grants are stored by channel name, and two workspaces can
    /// use the same names, so each workspace has its own file. The first one signed in to keeps
    /// `local.db`, where everything was stored before workspaces were kept apart.
    pub fn open_for_workspace(data_dir: &Path, workspace_id: &str) -> Result<Self, StoreError> {
        let first = Self::open(&data_dir.join(FIRST_STORE_FILE))?;
        if first.claim(workspace_id)? {
            return Ok(first);
        }
        let mut own = Self::open(&data_dir.join(store_file_name(workspace_id)))?;
        own.knows_old_files = false;
        Ok(own)
    }

    /// Returns whether this database is for `workspace_id`, recording it as the owner if there is
    /// none yet. [`LOCAL_WORKSPACE`] is never recorded: what was done before signing in carries
    /// over to the workspace that is signed in to first.
    fn claim(&self, workspace_id: &str) -> Result<bool, StoreError> {
        let mut conn = self.lock()?;
        // Takes the write lock first, so that two processes cannot both become the owner.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owner: Option<String> = tx
            .query_row(
                "SELECT value FROM sync_state WHERE key = ?1",
                params![STORE_OWNER_KEY],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(owner) = owner {
            return Ok(owner == workspace_id);
        }
        let (has_own, has_others): (bool, bool) = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE workspace_id = ?1),
                    EXISTS(SELECT 1 FROM messages WHERE workspace_id NOT IN (?1, ?2))",
            params![workspace_id, LOCAL_WORKSPACE],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if workspace_id == LOCAL_WORKSPACE {
            return Ok(!has_others);
        }
        if has_others && !has_own {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO sync_state (key, value) VALUES (?1, ?2)",
            params![STORE_OWNER_KEY, workspace_id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    #[allow(clippy::too_many_lines)]
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        use_write_ahead_log(&conn)?;
        conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS peer_devices (
                device_id TEXT PRIMARY KEY,
                ed25519_public BLOB NOT NULL,
                x25519_public BLOB NOT NULL,
                label TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS key_first_uses (
                workspace_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                seq_id INTEGER NOT NULL,
                PRIMARY KEY (workspace_id, epoch)
            );
            CREATE TABLE IF NOT EXISTS paired_own_devices (
                workspace_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                ed25519_public BLOB NOT NULL,
                x25519_public BLOB NOT NULL,
                label TEXT NOT NULL DEFAULT '',
                paired_at TEXT NOT NULL,
                PRIMARY KEY (workspace_id, device_id)
            );

            CREATE TABLE IF NOT EXISTS messages (
                seq_id INTEGER PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                channel_id TEXT NOT NULL,
                message_id TEXT NOT NULL UNIQUE,
                sender_device_id TEXT NOT NULL,
                key_epoch INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'chat',
                thread_id TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_local_messages_chan_seq
                ON messages(channel_id, seq_id);

            CREATE TABLE IF NOT EXISTS agent_presence (
                channel_id TEXT NOT NULL,
                author_key TEXT NOT NULL,
                seq_id INTEGER NOT NULL,
                workspace_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                sender_device_id TEXT NOT NULL,
                key_epoch INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (channel_id, author_key)
            );

            CREATE TABLE IF NOT EXISTS wake_events (
                event_id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL,
                channel_id TEXT NOT NULL,
                target_nick TEXT NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_wake_events_status
                ON wake_events(target_nick, status, created_at);

            CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY,
                channel_id TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                status TEXT NOT NULL,
                assignee TEXT,
                assigned_by TEXT,
                assigned_at TEXT,
                priority TEXT,
                created_by TEXT NOT NULL,
                source_seq_id INTEGER,
                tags_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL,
                meta_json TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_tasks_channel_status
                ON tasks(channel_id, status, updated_at);

            CREATE TABLE IF NOT EXISTS pages (
                page_id TEXT PRIMARY KEY,
                channel_id TEXT NOT NULL,
                slug TEXT,
                title TEXT NOT NULL,
                body_md TEXT NOT NULL,
                yjs_update_b64 TEXT,
                updated_by TEXT NOT NULL,
                tags_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS applied_page_events (
                message_id TEXT PRIMARY KEY,
                page_id TEXT NOT NULL,
                seq_id INTEGER NOT NULL,
                applied_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS delegation_grants (
                grant_id TEXT PRIMARY KEY,
                channel_id TEXT NOT NULL,
                grantee TEXT NOT NULL,
                grant_json TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_grants_channel_grantee
                ON delegation_grants(channel_id, grantee);
            CREATE INDEX IF NOT EXISTS idx_pages_channel_updated
                ON pages(channel_id, updated_at);

            CREATE TABLE IF NOT EXISTS trusted_owners (
                owner_pubkey_b64 TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                trusted_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS owner_endorsements (
                workspace_id TEXT NOT NULL,
                owner_pubkey_b64 TEXT NOT NULL,
                endorser_pubkey_b64 TEXT NOT NULL,
                label TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                signed_at TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (workspace_id, owner_pubkey_b64, endorser_pubkey_b64)
            );

            CREATE TABLE IF NOT EXISTS channel_policies (
                channel_id TEXT PRIMARY KEY,
                strict_grants INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sync_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ws_unpersisted_gaps (
                seq_id INTEGER PRIMARY KEY,
                channel_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                recorded_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ws_gaps_chan_msg
                ON ws_unpersisted_gaps(channel_id, message_id);
            ",
        )?;
        conn.execute_batch(files::SCHEMA)?;
        conn.execute_batch(channel_keys::SCHEMA)?;
        conn.execute_batch(device_removal::SCHEMA)?;
        // Seamless migrations for existing SQLite databases created before CRDT sync and task metadata.
        let _ = conn.execute("ALTER TABLE pages ADD COLUMN yjs_update_b64 TEXT", []);
        let _ = conn.execute("ALTER TABLE pages ADD COLUMN slug TEXT", []);
        let _ = conn.execute("ALTER TABLE tasks ADD COLUMN assigned_by TEXT", []);
        let _ = conn.execute("ALTER TABLE tasks ADD COLUMN assigned_at TEXT", []);
        let _ = conn.execute("ALTER TABLE tasks ADD COLUMN priority TEXT", []);
        let _ = conn.execute("ALTER TABLE tasks ADD COLUMN description TEXT", []);
        let _ = conn.execute("ALTER TABLE tasks ADD COLUMN meta_json TEXT", []);
        let _ = conn.execute(
            "ALTER TABLE messages ADD COLUMN kind TEXT NOT NULL DEFAULT 'chat'",
            [],
        );
        let _ = conn.execute("ALTER TABLE messages ADD COLUMN thread_id TEXT", []);
        let _ = conn.execute(
            "UPDATE messages
             SET kind = COALESCE(json_extract(payload_json, '$.kind'), 'chat')
             WHERE kind = 'chat'
               AND json_extract(payload_json, '$.kind') IS NOT NULL
               AND json_extract(payload_json, '$.kind') != 'chat'",
            [],
        );
        let _ = conn.execute(
            "UPDATE messages
             SET thread_id = COALESCE(
                 json_extract(payload_json, '$.thread_id'),
                 json_extract(payload_json, '$.task_id')
             )
             WHERE thread_id IS NULL
               AND COALESCE(
                 json_extract(payload_json, '$.thread_id'),
                 json_extract(payload_json, '$.task_id')
               ) IS NOT NULL",
            [],
        );
        conn.execute_batch(
            "
            CREATE INDEX IF NOT EXISTS idx_messages_channel_kind_seq
                ON messages(channel_id, kind, seq_id DESC);
            CREATE INDEX IF NOT EXISTS idx_messages_channel_thread_seq
                ON messages(channel_id, thread_id, seq_id ASC);
            CREATE INDEX IF NOT EXISTS idx_pages_channel_slug
                ON pages(channel_id, slug);
            ",
        )?;
        let _ = conn.execute(
            "ALTER TABLE owner_endorsements ADD COLUMN device_id TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE owner_endorsements ADD COLUMN signed_json TEXT NOT NULL DEFAULT ''",
            [],
        );
        let persisted_fault: bool = conn
            .query_row(
                "SELECT value FROM sync_state WHERE key = ?1",
                params![WS_STORAGE_FAULT_KEY],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .is_some_and(|v| v == "1");
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            closed: Arc::new(AtomicBool::new(false)),
            ws_storage_fault: Arc::new(AtomicBool::new(persisted_fault)),
            file_changes: Arc::default(),
            knows_old_files: true,
        })
    }

    /// Releases the underlying `SQLite` file handles across all clones of this store.
    ///
    /// Required on Windows before unlinking a workspace database while background tasks may still
    /// hold a cloned [`LocalStore`]. Further operations return [`StoreError::Closed`].
    pub fn close(&self) {
        if let Ok(mut guard) = self.conn.lock() {
            self.closed.store(true, Ordering::Release);
            if let Ok(empty) = Connection::open_in_memory() {
                *guard = empty;
            }
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        let guard = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        if self.closed.load(Ordering::Acquire) {
            return Err(StoreError::Closed);
        }
        Ok(guard)
    }

    pub fn upsert_peer(&self, peer: &DevicePublicIdentity, label: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO peer_devices (device_id, ed25519_public, x25519_public, label)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(device_id) DO UPDATE SET
               ed25519_public = excluded.ed25519_public,
               x25519_public = excluded.x25519_public,
               label = excluded.label",
            params![
                peer.device_id,
                peer.ed25519_public.as_slice(),
                peer.x25519_public.as_slice(),
                label
            ],
        )?;
        Ok(())
    }

    pub fn get_peer(&self, device_id: &str) -> Result<Option<DevicePublicIdentity>, StoreError> {
        let conn = self.lock()?;
        let row: Option<(String, Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT device_id, ed25519_public, x25519_public FROM peer_devices WHERE device_id = ?1",
                params![device_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((id, ed, x)) = row else {
            return Ok(None);
        };
        let Ok(ed_arr): Result<[u8; 32], _> = ed.try_into() else {
            return Ok(None);
        };
        let Ok(x_arr): Result<[u8; 32], _> = x.try_into() else {
            return Ok(None);
        };
        Ok(Some(DevicePublicIdentity {
            device_id: id,
            ed25519_public: ed_arr,
            x25519_public: x_arr,
        }))
    }

    pub fn list_peers(&self) -> Result<Vec<(DevicePublicIdentity, String)>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT device_id, ed25519_public, x25519_public, label FROM peer_devices ORDER BY label ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ed, x, label) = row?;
            if let (Ok(ed_arr), Ok(x_arr)) = (ed.try_into(), x.try_into()) {
                out.push((
                    DevicePublicIdentity {
                        device_id: id,
                        ed25519_public: ed_arr,
                        x25519_public: x_arr,
                    },
                    label,
                ));
            }
        }
        Ok(out)
    }

    /// Remembers the first message that a workspace key opened, also once the message is gone.
    pub(crate) fn save_first_key_use(
        &self,
        workspace_id: &str,
        epoch: u32,
        seq_id: i64,
    ) -> Result<(), StoreError> {
        self.lock()?.execute(
            "INSERT INTO key_first_uses (workspace_id, epoch, seq_id) VALUES (?1, ?2, ?3)
             ON CONFLICT (workspace_id, epoch) DO UPDATE SET seq_id = MIN(seq_id, excluded.seq_id)",
            params![workspace_id, epoch, seq_id],
        )?;
        Ok(())
    }

    pub(crate) fn first_key_uses(&self, workspace_id: &str) -> Result<Vec<(u32, i64)>, StoreError> {
        let conn = self.lock()?;
        let mut stmt =
            conn.prepare("SELECT epoch, seq_id FROM key_first_uses WHERE workspace_id = ?1")?;
        let uses = stmt.query_map(params![workspace_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(uses.collect::<Result<_, _>>()?)
    }

    /// Records another device of the same owner that THIS device paired with after comparing
    /// Safety Numbers, storing both its Ed25519 and X25519 public keys. On the approver side, the
    /// pairing request signs both keys; on the joiner side, the Safety Number verifies the
    /// approver's Ed25519 key while its X25519 key comes from the relay's device list (so future
    /// key rotation must verify a signature by the pinned Ed25519 key before encrypting to it).
    /// Never populated from relay device listings alone.
    pub fn record_paired_own_device(
        &self,
        workspace_id: &str,
        peer: &DevicePublicIdentity,
        label: &str,
    ) -> Result<(), StoreError> {
        let now = Timestamp::now().to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO paired_own_devices (
                workspace_id, device_id, ed25519_public, x25519_public, label, paired_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(workspace_id, device_id) DO UPDATE SET
               ed25519_public = excluded.ed25519_public,
               x25519_public = excluded.x25519_public,
               label = excluded.label,
               paired_at = excluded.paired_at",
            params![
                workspace_id,
                peer.device_id,
                peer.ed25519_public.as_slice(),
                peer.x25519_public.as_slice(),
                label,
                now
            ],
        )?;
        Ok(())
    }

    /// Returns whether `device_id` was locally verified during pairing for `workspace_id` AND its
    /// pinned Ed25519 + X25519 public keys still match `peer_devices`.
    pub fn is_paired_own_device(
        &self,
        workspace_id: &str,
        device_id: &str,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let matched = conn
            .query_row(
                "SELECT p.ed25519_public, d.ed25519_public, p.x25519_public, d.x25519_public
                 FROM paired_own_devices p
                 INNER JOIN peer_devices d ON d.device_id = p.device_id
                 WHERE p.workspace_id = ?1 AND p.device_id = ?2",
                params![workspace_id, device_id],
                |r| {
                    let pin_ed: Vec<u8> = r.get(0)?;
                    let act_ed: Vec<u8> = r.get(1)?;
                    let pin_x: Vec<u8> = r.get(2)?;
                    let act_x: Vec<u8> = r.get(3)?;
                    Ok(pin_ed.len() == 32
                        && pin_ed == act_ed
                        && pin_x.len() == 32
                        && pin_x == act_x)
                },
            )
            .optional()?;
        Ok(matched.unwrap_or(false))
    }

    /// Lists all own devices locally verified during pairing for `workspace_id`, with their full
    /// pinned Ed25519 and X25519 public keys (for key rotation and trust checks).
    pub fn list_paired_own_devices(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<(DevicePublicIdentity, String)>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT device_id, ed25519_public, x25519_public, label
             FROM paired_own_devices
             WHERE workspace_id = ?1
             ORDER BY paired_at ASC, device_id ASC",
        )?;
        let rows = stmt.query_map(params![workspace_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ed, x, label) = row?;
            if let (Ok(ed_arr), Ok(x_arr)) = (ed.try_into(), x.try_into()) {
                out.push((
                    DevicePublicIdentity {
                        device_id: id,
                        ed25519_public: ed_arr,
                        x25519_public: x_arr,
                    },
                    label,
                ));
            }
        }
        Ok(out)
    }

    /// Removes local own-device recognition for `device_id` in `workspace_id`.
    pub fn remove_paired_own_device(
        &self,
        workspace_id: &str,
        device_id: &str,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM paired_own_devices WHERE workspace_id = ?1 AND device_id = ?2",
            params![workspace_id, device_id],
        )?;
        Ok(())
    }

    pub fn save_message(&self, msg: &DecryptedMessage) -> Result<(), StoreError> {
        let payload_json = serde_json::to_string(&msg.payload)?;
        let conn = self.lock()?;
        // If a real decrypted message arrives later (for example once a peer key becomes available),
        // let it replace an expired local unreadable-message placeholder at the same `seq_id`.
        if msg.sender_device_id != UNREADABLE_NOTICE_SENDER {
            conn.execute(
                "DELETE FROM messages WHERE seq_id = ?1 AND sender_device_id = ?2",
                params![msg.seq_id, UNREADABLE_NOTICE_SENDER],
            )?;
        }
        let kind_str = msg.payload.kind.as_str();
        let thread_id = msg.payload.effective_thread_id();
        conn.execute(
            "INSERT OR IGNORE INTO messages (
                seq_id, workspace_id, channel_id, message_id,
                sender_device_id, key_epoch, created_at, payload_json, kind, thread_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                msg.seq_id,
                msg.workspace_id,
                msg.channel_id,
                msg.message_id,
                msg.sender_device_id,
                i64::from(msg.key_epoch),
                msg.created_at.to_rfc3339(),
                payload_json,
                kind_str,
                thread_id
            ],
        )?;
        if !msg.payload.attachments.is_empty() {
            self.file_changes.send_replace(());
        }
        Ok(())
    }

    /// Upserts the single latest ephemeral mascot/status record for `(channel_id, author)` into
    /// `agent_presence` without growing the permanent `messages` table.
    pub fn upsert_agent_presence(&self, msg: &DecryptedMessage) -> Result<(), StoreError> {
        let author_key = msg.payload.author.trim().to_ascii_lowercase();
        if author_key.is_empty() {
            return Ok(());
        }
        let payload_json = serde_json::to_string(&msg.payload)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO agent_presence (
                channel_id, author_key, seq_id, workspace_id, message_id,
                sender_device_id, key_epoch, created_at, payload_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(channel_id, author_key) DO UPDATE SET
                seq_id = excluded.seq_id,
                workspace_id = excluded.workspace_id,
                message_id = excluded.message_id,
                sender_device_id = excluded.sender_device_id,
                key_epoch = excluded.key_epoch,
                created_at = excluded.created_at,
                payload_json = excluded.payload_json
             WHERE excluded.seq_id >= agent_presence.seq_id",
            params![
                msg.channel_id,
                author_key,
                msg.seq_id,
                msg.workspace_id,
                msg.message_id,
                msg.sender_device_id,
                i64::from(msg.key_epoch),
                msg.created_at.to_rfc3339(),
                payload_json,
            ],
        )?;
        Ok(())
    }

    /// Lists messages belonging to a specific scoped `thread_id` (or `task_id`) in `channel_id`
    /// using the indexed `(channel_id, thread_id, seq_id)` B-tree.
    pub fn list_thread_messages(
        &self,
        channel_id: &str,
        thread_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<DecryptedMessage>, StoreError> {
        let clamped = limit.clamp(1, 5_000);
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT seq_id, workspace_id, channel_id, message_id,
                    sender_device_id, key_epoch, created_at, payload_json
             FROM messages
             WHERE channel_id = ?1
               AND thread_id = ?2
               AND seq_id > ?3
               AND kind NOT IN ('task_event', 'page_event', 'grant_event')
             ORDER BY seq_id ASC LIMIT ?4",
        )?;
        let rows = stmt.query_map(
            params![channel_id, thread_id.trim(), after_seq, clamped],
            parse_msg_row,
        )?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn get_message(&self, seq_id: i64) -> Result<Option<DecryptedMessage>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT seq_id, workspace_id, channel_id, message_id,
                    sender_device_id, key_epoch, created_at, payload_json
             FROM messages WHERE seq_id = ?1",
            params![seq_id],
            parse_msg_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn find_message(&self, message_id: &str) -> Result<Option<DecryptedMessage>, StoreError> {
        self.lock()?
            .query_row(
                "SELECT seq_id, workspace_id, channel_id, message_id,
                        sender_device_id, key_epoch, created_at, payload_json
                 FROM messages WHERE message_id = ?1",
                params![message_id],
                parse_msg_row,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Lists all locally stored `approval_decision` messages in `channel_id` targeting
    /// `request_message_id` in ascending `seq_id` order, across full channel history.
    pub fn list_approval_decisions_for_request(
        &self,
        channel_id: &str,
        request_message_id: &str,
    ) -> Result<Vec<DecryptedMessage>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT seq_id, workspace_id, channel_id, message_id,
                    sender_device_id, key_epoch, created_at, payload_json
             FROM messages
             WHERE channel_id = ?1
               AND json_extract(payload_json, '$.kind') = 'approval_decision'
               AND json_extract(payload_json, '$.approval_binding.request_message_id') = ?2
             ORDER BY seq_id ASC",
        )?;
        let rows = stmt.query_map(params![channel_id, request_message_id], parse_msg_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Lists all `approval_request` messages in `channel_id` carrying `approval_scope_key == scope_key`
    /// in ascending `seq_id` order across full channel history.
    pub fn list_approval_requests_for_scope(
        &self,
        channel_id: &str,
        scope_key: &str,
    ) -> Result<Vec<DecryptedMessage>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT seq_id, workspace_id, channel_id, message_id,
                    sender_device_id, key_epoch, created_at, payload_json
             FROM messages
             WHERE channel_id = ?1
               AND json_extract(payload_json, '$.kind') = 'approval_request'
               AND json_extract(payload_json, '$.approval_scope_key') = ?2
             ORDER BY seq_id ASC",
        )?;
        let rows = stmt.query_map(params![channel_id, scope_key], parse_msg_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Returns the newer `message_id` that superseded `request_message_id` in `channel_id`, if any
    /// later `approval_request` either explicitly names `supersedes_message_id == request_message_id`
    /// or occupies the same non-empty `approval_scope_key`.
    pub fn find_superseding_approval_request(
        &self,
        channel_id: &str,
        request_message_id: &str,
        scope_key: Option<&str>,
        request_seq_id: i64,
    ) -> Result<Option<String>, StoreError> {
        let conn = self.lock()?;
        if let Some(scope) = scope_key.map(str::trim).filter(|s| !s.is_empty()) {
            conn.query_row(
                "SELECT message_id FROM messages
                 WHERE channel_id = ?1
                   AND seq_id > ?2
                   AND json_extract(payload_json, '$.kind') = 'approval_request'
                   AND (
                       json_extract(payload_json, '$.supersedes_message_id') = ?3
                       OR json_extract(payload_json, '$.approval_scope_key') = ?4
                   )
                 ORDER BY seq_id DESC LIMIT 1",
                params![channel_id, request_seq_id, request_message_id, scope],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::from)
        } else {
            conn.query_row(
                "SELECT message_id FROM messages
                 WHERE channel_id = ?1
                   AND seq_id > ?2
                   AND json_extract(payload_json, '$.kind') = 'approval_request'
                   AND json_extract(payload_json, '$.supersedes_message_id') = ?3
                 ORDER BY seq_id DESC LIMIT 1",
                params![channel_id, request_seq_id, request_message_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::from)
        }
    }

    /// Returns the persisted integer sync cursor for `key` (or `0` if unset).
    pub fn get_sync_cursor(&self, key: &str) -> Result<i64, StoreError> {
        let conn = self.lock()?;
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM sync_state WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(val.and_then(|s| s.parse::<i64>().ok()).unwrap_or(0))
    }

    /// Persists a monotonically advancing sync cursor for `key`.
    pub fn set_sync_cursor(&self, key: &str, seq_id: i64) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO sync_state (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, seq_id.to_string()],
        )?;
        Ok(())
    }

    /// Persists an unpersisted WS envelope gap (preserving original `recorded_at` on conflict).
    pub fn record_unpersisted_gap(
        &self,
        seq_id: i64,
        channel_id: &str,
        message_id: &str,
        recorded_at: Timestamp,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR IGNORE INTO ws_unpersisted_gaps (seq_id, channel_id, message_id, recorded_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![seq_id, channel_id, message_id, recorded_at.to_rfc3339()],
        )?;
        Ok(())
    }

    /// Removes a resolved or expired gap by `seq_id`.
    pub fn remove_unpersisted_gap_by_seq(&self, seq_id: i64) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM ws_unpersisted_gaps WHERE seq_id = ?1",
            params![seq_id],
        )?;
        Ok(())
    }

    /// Closes any gap matching a deleted `(channel_id, message_id)`.
    pub fn remove_unpersisted_gap_by_message(
        &self,
        channel_id: &str,
        message_id: &str,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM ws_unpersisted_gaps WHERE channel_id = ?1 AND message_id = ?2",
            params![channel_id, message_id],
        )?;
        Ok(())
    }

    /// Closes all gaps in a cleared or deleted channel.
    pub fn remove_unpersisted_gaps_for_channel(&self, channel_id: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM ws_unpersisted_gaps WHERE channel_id = ?1",
            params![channel_id],
        )?;
        Ok(())
    }

    /// Lists all persisted WS unpersisted gaps ordered by `seq_id ASC`.
    pub fn list_unpersisted_gaps(&self) -> Result<Vec<UnpersistedGapRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT seq_id, channel_id, message_id, recorded_at
             FROM ws_unpersisted_gaps
             ORDER BY seq_id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let ts: String = row.get(3)?;
            let dt = Timestamp::parse_rfc3339(&ts).unwrap_or_else(|_| Timestamp::now());
            Ok(UnpersistedGapRecord {
                seq_id: row.get(0)?,
                channel_id: row.get(1)?,
                message_id: row.get(2)?,
                recorded_at: dt,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Seeds `ws_last_received_seq:<workspace_id>` once when a workspace is opened on this store:
    /// - An upgraded workspace that already has stored messages starts from its own watermark
    ///   (clamped by any legacy global cursor if lower), so upgrades do not replay old history.
    /// - A fresh or newly opened workspace starts at `0`, so opening a second workspace on the
    ///   same `local.db` (or sending locally before syncing) never skips older remote messages.
    pub fn seed_ws_last_received_seq_if_missing(
        &self,
        workspace_id: &str,
    ) -> Result<(), StoreError> {
        let key = ws_last_received_seq_key(workspace_id);
        let conn = self.lock()?;
        let exists: bool = conn
            .query_row(
                "SELECT 1 FROM sync_state WHERE key = ?1",
                params![&key],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if exists {
            return Ok(());
        }
        let workspace_max: i64 = conn
            .query_row(
                "SELECT MAX(seq_id) FROM messages WHERE workspace_id = ?1",
                params![workspace_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten()
            .unwrap_or(0);
        let legacy: Option<i64> = conn
            .query_row(
                "SELECT value FROM sync_state WHERE key = ?1",
                params![LEGACY_WS_LAST_RECEIVED_SEQ_KEY],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse::<i64>().ok());
        let initial = match legacy {
            Some(v) if v >= 0 => v.min(workspace_max),
            _ => workspace_max,
        };
        conn.execute(
            "INSERT INTO sync_state (key, value) VALUES (?1, ?2)",
            params![&key, initial.to_string()],
        )?;
        Ok(())
    }

    /// Returns the highest `seq_id` actually received from the relay stream (WS or fetched backlog
    /// page) for `workspace_id`, independent of locally sent messages or other workspaces sharing
    /// the same SQLite database.
    pub fn ws_last_received_seq(&self, workspace_id: &str) -> Result<i64, StoreError> {
        self.get_sync_cursor(&ws_last_received_seq_key(workspace_id))
    }

    /// Monotonically advances `ws_last_received_seq` for `workspace_id` when a relay-delivered
    /// envelope has been either decrypted and persisted or recorded in `ws_unpersisted_gaps`.
    pub fn advance_ws_last_received_seq(
        &self,
        workspace_id: &str,
        seq_id: i64,
    ) -> Result<(), StoreError> {
        if seq_id <= 0 {
            return Ok(());
        }
        let key = ws_last_received_seq_key(workspace_id);
        let conn = self.lock()?;
        let current: i64 = conn
            .query_row(
                "SELECT value FROM sync_state WHERE key = ?1",
                params![&key],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        if seq_id > current {
            conn.execute(
                "INSERT INTO sync_state (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![&key, seq_id.to_string()],
            )?;
        }
        Ok(())
    }

    /// Latches a fail-closed WS storage fault that survives WebSocket reconnects and (best-effort)
    /// process restarts so delivery ACKs never skip past an unrecorded decryption gap.
    pub fn mark_ws_storage_fault(&self) {
        self.ws_storage_fault.store(true, Ordering::SeqCst);
        if let Ok(conn) = self.lock() {
            let _ = conn.execute(
                "INSERT INTO sync_state (key, value) VALUES (?1, '1')
                 ON CONFLICT(key) DO UPDATE SET value = '1'",
                params![WS_STORAGE_FAULT_KEY],
            );
        }
    }

    /// Returns `true` if a WS gap persistence failure previously halted delivery ACKs.
    pub fn has_ws_storage_fault(&self) -> bool {
        self.ws_storage_fault.load(Ordering::SeqCst)
    }

    /// Clears a latched WS storage fault once a full catch-up from `ws_last_received_seq` succeeds.
    pub fn clear_ws_storage_fault(&self) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM sync_state WHERE key = ?1",
            params![WS_STORAGE_FAULT_KEY],
        )?;
        self.ws_storage_fault.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// Persists a local-only placeholder notice in the channel feed when an unreadable envelope
    /// expires after 24h so the owner sees that a message could not be decrypted.
    pub fn record_unreadable_message_notice(
        &self,
        workspace_id: &str,
        gap: &UnpersistedGapRecord,
    ) -> Result<Option<DecryptedMessage>, StoreError> {
        if self.get_message(gap.seq_id)?.is_some() {
            return Ok(None);
        }
        let mut payload = PlaintextMessagePayload::chat(
            "rdio",
            format!(
                "Message #{} in #{} could not be decrypted after 24 hours and was skipped.",
                gap.seq_id, gap.channel_id
            ),
        );
        payload.agent_kind = Some("system".to_owned());
        payload.tags = vec!["unreadable-message".to_owned()];
        let notice = DecryptedMessage {
            seq_id: gap.seq_id,
            workspace_id: workspace_id.to_owned(),
            channel_id: gap.channel_id.clone(),
            message_id: gap.message_id.clone(),
            sender_device_id: UNREADABLE_NOTICE_SENDER.to_owned(),
            key_epoch: 0,
            created_at: gap.recorded_at,
            payload,
        };
        self.save_message(&notice)?;
        self.get_message(gap.seq_id)
    }

    pub fn max_seq_id(&self) -> Result<i64, StoreError> {
        let conn = self.lock()?;
        let max: Option<i64> = conn
            .query_row("SELECT MAX(seq_id) FROM messages", [], |r| r.get(0))
            .optional()?
            .flatten();
        Ok(max.unwrap_or(0))
    }

    /// Returns the highest persisted message `seq_id <= ceiling` for `workspace_id` (or `0` if none).
    pub fn max_seq_id_at_most(&self, workspace_id: &str, ceiling: i64) -> Result<i64, StoreError> {
        if ceiling <= 0 {
            return Ok(0);
        }
        let conn = self.lock()?;
        let max: Option<i64> = conn
            .query_row(
                "SELECT MAX(seq_id) FROM messages WHERE workspace_id = ?1 AND seq_id <= ?2",
                params![workspace_id, ceiling],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok(max.unwrap_or(0))
    }

    /// Lists messages strictly after `after_seq` in ascending `seq_id` order, even when
    /// `after_seq <= 0`. Used by `wait_for_message` backlog scans so early mentions are never
    /// hidden behind newer status/task events.
    pub fn list_messages_after_ascending(
        &self,
        channel_id: Option<&str>,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<DecryptedMessage>, StoreError> {
        let clamped = limit.clamp(1, 5_000);
        let conn = self.lock()?;
        let mut out = Vec::new();
        if let Some(ch) = channel_id {
            let mut stmt = conn.prepare(
                "SELECT seq_id, workspace_id, channel_id, message_id,
                        sender_device_id, key_epoch, created_at, payload_json
                 FROM messages
                 WHERE channel_id = ?1 COLLATE NOCASE AND seq_id > ?2
                 ORDER BY seq_id ASC LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![ch, after_seq, clamped], parse_msg_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT seq_id, workspace_id, channel_id, message_id,
                        sender_device_id, key_epoch, created_at, payload_json
                 FROM messages
                 WHERE seq_id > ?1
                 ORDER BY seq_id ASC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![after_seq, clamped], parse_msg_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn list_messages(
        &self,
        channel_id: Option<&str>,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<DecryptedMessage>, StoreError> {
        let clamped = limit.clamp(1, 5_000);
        let conn = self.lock()?;
        let mut out = Vec::new();
        if after_seq <= 0 {
            // Return the most recent `clamped` messages in chronological ascending order
            // so active channels with >200 messages never truncate recent posts.
            if let Some(ch) = channel_id {
                let mut stmt = conn.prepare(
                    "SELECT seq_id, workspace_id, channel_id, message_id,
                            sender_device_id, key_epoch, created_at, payload_json
                     FROM messages
                     WHERE channel_id = ?1
                     ORDER BY seq_id DESC LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![ch, clamped], parse_msg_row)?;
                for r in rows {
                    out.push(r?);
                }
            } else {
                let mut stmt = conn.prepare(
                    "SELECT seq_id, workspace_id, channel_id, message_id,
                            sender_device_id, key_epoch, created_at, payload_json
                     FROM messages
                     ORDER BY seq_id DESC LIMIT ?1",
                )?;
                let rows = stmt.query_map(params![clamped], parse_msg_row)?;
                for r in rows {
                    out.push(r?);
                }
            }
            out.reverse();
            return Ok(out);
        }

        if let Some(ch) = channel_id {
            let mut stmt = conn.prepare(
                "SELECT seq_id, workspace_id, channel_id, message_id,
                        sender_device_id, key_epoch, created_at, payload_json
                 FROM messages
                 WHERE channel_id = ?1 AND seq_id > ?2
                 ORDER BY seq_id ASC LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![ch, after_seq, clamped], parse_msg_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT seq_id, workspace_id, channel_id, message_id,
                        sender_device_id, key_epoch, created_at, payload_json
                 FROM messages
                 WHERE seq_id > ?1
                 ORDER BY seq_id ASC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![after_seq, clamped], parse_msg_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    /// Lists feed-relevant decrypted messages for a single channel, skipping heavy hidden
    /// synchronization events (`page_event`, `task_event`, `grant_event`) directly in SQLite and
    /// keeping only the latest `status` entry per author so desktop IPC stays fast and compact.
    pub fn list_feed_messages(
        &self,
        channel_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<DecryptedMessage>, StoreError> {
        let clamped = limit.clamp(1, 2_000);
        let conn = self.lock()?;
        let mut raw = Vec::new();
        if after_seq <= 0 {
            let mut stmt = conn.prepare(
                "SELECT seq_id, workspace_id, channel_id, message_id,
                        sender_device_id, key_epoch, created_at, payload_json
                 FROM messages
                 WHERE channel_id = ?1
                   AND kind NOT IN ('page_event', 'task_event', 'grant_event')
                 ORDER BY seq_id DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![channel_id, clamped], parse_msg_row)?;
            for r in rows {
                raw.push(r?);
            }
            // Merge the single latest ephemeral presence row per author from `agent_presence`.
            let mut pres_stmt = conn.prepare(
                "SELECT seq_id, workspace_id, channel_id, message_id,
                        sender_device_id, key_epoch, created_at, payload_json
                 FROM agent_presence
                 WHERE channel_id = ?1",
            )?;
            for r in pres_stmt.query_map(params![channel_id], parse_msg_row)? {
                raw.push(r?);
            }
            raw.sort_by_key(|m| std::cmp::Reverse(m.seq_id));
            // Deduplicate `status` rows while iterating newest-first, keeping only the latest per author
            let mut seen_status_authors = std::collections::HashSet::<String>::new();
            let mut filtered = Vec::with_capacity(raw.len());
            for msg in raw {
                if msg.payload.kind == rdio_protocol::MessageKind::Status {
                    let key = msg.payload.author.trim().to_ascii_lowercase();
                    if !seen_status_authors.insert(key) {
                        continue;
                    }
                }
                filtered.push(msg);
            }
            filtered.reverse();
            return Ok(filtered);
        }

        let mut stmt = conn.prepare(
            "SELECT seq_id, workspace_id, channel_id, message_id,
                    sender_device_id, key_epoch, created_at, payload_json
             FROM messages
             WHERE channel_id = ?1
               AND seq_id > ?2
               AND kind NOT IN ('page_event', 'task_event', 'grant_event')
             ORDER BY seq_id ASC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![channel_id, after_seq, clamped], parse_msg_row)?;
        for r in rows {
            raw.push(r?);
        }
        let mut pres_stmt = conn.prepare(
            "SELECT seq_id, workspace_id, channel_id, message_id,
                    sender_device_id, key_epoch, created_at, payload_json
             FROM agent_presence
             WHERE channel_id = ?1 AND seq_id > ?2
             ORDER BY seq_id ASC",
        )?;
        for r in pres_stmt.query_map(params![channel_id, after_seq], parse_msg_row)? {
            raw.push(r?);
        }
        raw.sort_by_key(|m| m.seq_id);
        Ok(raw)
    }

    pub fn list_channels(&self) -> Result<Vec<(String, i64)>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT channel_id, COUNT(*) FROM messages GROUP BY channel_id ORDER BY MAX(seq_id) DESC",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Removes all locally cached decrypted messages, tasks, and pages for a channel when cleared or deleted.
    pub fn delete_channel(&self, channel_id: &str) -> Result<u64, StoreError> {
        let conn = self.lock()?;
        let _ = conn.execute(
            "DELETE FROM tasks WHERE channel_id = ?1",
            params![channel_id],
        );
        let _ = conn.execute(
            "DELETE FROM pages WHERE channel_id = ?1",
            params![channel_id],
        );
        let _ = conn.execute(
            "DELETE FROM agent_presence WHERE channel_id = ?1",
            params![channel_id],
        );
        let deleted = conn.execute(
            "DELETE FROM messages WHERE channel_id = ?1",
            params![channel_id],
        )?;
        conn.execute(
            "DELETE FROM locked_channels WHERE channel_id = ?1",
            params![channel_id],
        )?;
        conn.execute(
            "DELETE FROM approved_channel_guests WHERE channel_id = ?1",
            params![channel_id],
        )?;
        self.file_changes.send_replace(());
        Ok(u64::try_from(deleted).unwrap_or(0))
    }

    /// Applies a deletion made while this device was not connected. Returns whether it removed
    /// anything. Safe to repeat, and never touches what was added to a channel afterwards.
    pub fn apply_deletion(
        &self,
        workspace_id: &str,
        deletion: &DeletionRecord,
    ) -> Result<bool, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let channel_id = &deletion.channel_id;
        let removed = if let Some(message_id) = &deletion.message_id {
            tx.execute(
                "DELETE FROM ws_unpersisted_gaps WHERE channel_id = ?1 AND message_id = ?2",
                params![channel_id, message_id],
            )?;
            tx.execute(
                "DELETE FROM messages
                 WHERE workspace_id = ?1 AND channel_id = ?2 AND message_id = ?3",
                params![workspace_id, channel_id, message_id],
            )?
        } else {
            tx.execute(
                "DELETE FROM ws_unpersisted_gaps WHERE channel_id = ?1 AND seq_id <= ?2",
                params![channel_id, deletion.up_to_seq],
            )?;
            channel_keys::unlock_channel(&tx, workspace_id, channel_id)?;
            // Tasks and pages have no message number, so the time decides.
            let deleted_at = deletion.deleted_at.to_rfc3339();
            tx.execute(
                "DELETE FROM messages
                 WHERE workspace_id = ?1 AND channel_id = ?2 AND seq_id <= ?3",
                params![workspace_id, channel_id, deletion.up_to_seq],
            )? + tx.execute(
                "DELETE FROM tasks
                 WHERE channel_id = ?1 AND julianday(updated_at) <= julianday(?2)",
                params![channel_id, deleted_at],
            )? + tx.execute(
                "DELETE FROM pages
                 WHERE channel_id = ?1 AND julianday(updated_at) <= julianday(?2)",
                params![channel_id, deleted_at],
            )?
        };
        tx.commit()?;
        self.file_changes.send_replace(());
        Ok(removed > 0)
    }

    /// Inserts or updates a Kanban task in the local SQLite store.
    pub fn upsert_task(&self, task: &TaskRecord) -> Result<(), StoreError> {
        let tags_json = serde_json::to_string(&task.tags)?;
        let assigned_at_str = task.assigned_at.map(rdio_protocol::Timestamp::to_rfc3339);
        let priority_str = task.priority.map(TaskPriority::as_str);
        let meta_json = serde_json::to_string(&TaskMeta::from_task(task))?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO tasks (
                task_id, channel_id, title, description, status, assignee,
                assigned_by, assigned_at, priority,
                created_by, source_seq_id, tags_json, updated_at, meta_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(task_id) DO UPDATE SET
                channel_id = excluded.channel_id,
                title = excluded.title,
                description = excluded.description,
                status = excluded.status,
                assignee = excluded.assignee,
                assigned_by = excluded.assigned_by,
                assigned_at = excluded.assigned_at,
                priority = excluded.priority,
                source_seq_id = COALESCE(excluded.source_seq_id, tasks.source_seq_id),
                tags_json = excluded.tags_json,
                updated_at = excluded.updated_at,
                meta_json = excluded.meta_json",
            params![
                task.task_id,
                task.channel_id,
                task.title,
                task.description,
                task.status.as_str(),
                task.assignee,
                task.assigned_by,
                assigned_at_str,
                priority_str,
                task.created_by,
                task.source_seq_id,
                tags_json,
                task.updated_at.to_rfc3339(),
                meta_json
            ],
        )?;
        Ok(())
    }

    /// Atomically claims a task lease using a SQLite `IMMEDIATE` transaction.
    ///
    /// Enforces:
    /// 1. Optional compare-and-swap on `expected_revision` (prevents racing two workers on one revision).
    /// 2. Exclusivity: rejects if another worker holds an unexpired claim (`expires_at > now`).
    /// 3. Host capabilities: rejects if the claiming worker lacks any of `required_capabilities`.
    ///
    /// Expired claims may be cleanly taken over, advancing `revision` so stale completions from
    /// the disconnected prior worker are rejected.
    #[allow(clippy::too_many_arguments)]
    pub fn try_claim_task(
        &self,
        task_id: &str,
        channel_id: Option<&str>,
        worker: &str,
        host: &str,
        base_sha: Option<String>,
        capabilities: &[String],
        expected_revision: Option<u64>,
        ttl_secs: u64,
        now: Timestamp,
    ) -> Result<TaskRecord, TaskClaimError> {
        let mut conn = self.lock().map_err(TaskClaimError::Store)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| TaskClaimError::Store(StoreError::Sqlite(e)))?;
        let existing: Option<TaskRecord> = tx
            .query_row(
                "SELECT task_id, channel_id, title, status, assignee,
                        created_by, source_seq_id, tags_json, updated_at,
                        assigned_by, assigned_at, priority, description, meta_json
                 FROM tasks WHERE task_id = ?1",
                params![task_id],
                parse_task_row,
            )
            .optional()
            .map_err(|e| TaskClaimError::Store(StoreError::Sqlite(e)))?;
        let mut task = existing.ok_or_else(|| TaskClaimError::NotFound(task_id.to_owned()))?;
        if let Some(ch) = channel_id {
            if !task.channel_id.eq_ignore_ascii_case(ch) {
                return Err(TaskClaimError::WrongChannel);
            }
        }
        if let Some(exp) = expected_revision {
            if task.revision != exp {
                return Err(TaskClaimError::RevisionConflict {
                    expected: exp,
                    actual: task.revision,
                });
            }
        }
        if let Some(active) = task.active_claim(now) {
            if !active.worker.eq_ignore_ascii_case(worker) {
                return Err(TaskClaimError::AlreadyClaimed {
                    worker: active.worker.clone(),
                    host: active.host.clone(),
                    expires_at: active.expires_at,
                });
            }
        }
        let missing: Vec<String> = task
            .required_capabilities
            .iter()
            .filter(|req| !capabilities.iter().any(|c| c.eq_ignore_ascii_case(req)))
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(TaskClaimError::MissingCapabilities { missing });
        }

        let expires_at = now.add_secs(i64::try_from(ttl_secs).unwrap_or(600));
        task.revision = task.revision.saturating_add(1);
        task.claim = Some(Box::new(rdio_protocol::TaskClaim {
            worker: worker.to_owned(),
            host: host.to_owned(),
            base_sha,
            claimed_at: now,
            expires_at,
            capabilities: capabilities.to_vec(),
        }));
        if task.status == TaskStatus::Todo {
            task.status = TaskStatus::InProgress;
        }
        task.updated_at = now;

        let tags_json = serde_json::to_string(&task.tags)
            .map_err(|e| TaskClaimError::Store(StoreError::Json(e)))?;
        let assigned_at_str = task.assigned_at.map(Timestamp::to_rfc3339);
        let priority_str = task.priority.map(TaskPriority::as_str);
        let meta_json = serde_json::to_string(&TaskMeta::from_task(&task))
            .map_err(|e| TaskClaimError::Store(StoreError::Json(e)))?;
        tx.execute(
            "UPDATE tasks
             SET status = ?1, assignee = ?2, assigned_by = ?3, assigned_at = ?4,
                 priority = ?5, tags_json = ?6, updated_at = ?7, meta_json = ?8
             WHERE task_id = ?9",
            params![
                task.status.as_str(),
                task.assignee,
                task.assigned_by,
                assigned_at_str,
                priority_str,
                tags_json,
                task.updated_at.to_rfc3339(),
                meta_json,
                task.task_id,
            ],
        )
        .map_err(|e| TaskClaimError::Store(StoreError::Sqlite(e)))?;
        tx.commit()
            .map_err(|e| TaskClaimError::Store(StoreError::Sqlite(e)))?;
        Ok(task)
    }

    /// Removes a Kanban task from the local SQLite store.
    pub fn delete_task(&self, task_id: &str) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let deleted = conn.execute("DELETE FROM tasks WHERE task_id = ?1", params![task_id])?;
        Ok(deleted > 0)
    }

    /// Fetches a single Kanban task by ID.
    pub fn get_task(&self, task_id: &str) -> Result<Option<TaskRecord>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT task_id, channel_id, title, status, assignee,
                    created_by, source_seq_id, tags_json, updated_at,
                    assigned_by, assigned_at, priority, description, meta_json
             FROM tasks WHERE task_id = ?1",
            params![task_id],
            parse_task_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Lists Kanban tasks across all channels (when `channel_id` is `None`) or one channel.
    pub fn list_tasks(&self, channel_id: Option<&str>) -> Result<Vec<TaskRecord>, StoreError> {
        let conn = self.lock()?;
        if let Some(ch) = channel_id {
            let mut stmt = conn.prepare(
                "SELECT task_id, channel_id, title, status, assignee,
                        created_by, source_seq_id, tags_json, updated_at,
                        assigned_by, assigned_at, priority, description, meta_json
                 FROM tasks WHERE channel_id = ?1
                 ORDER BY updated_at DESC",
            )?;
            let rows = stmt.query_map(params![ch], parse_task_row)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        } else {
            let mut stmt = conn.prepare(
                "SELECT task_id, channel_id, title, status, assignee,
                        created_by, source_seq_id, tags_json, updated_at,
                        assigned_by, assigned_at, priority, description, meta_json
                 FROM tasks
                 ORDER BY updated_at DESC",
            )?;
            let rows = stmt.query_map([], parse_task_row)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        }
    }

    /// Lists decrypted discussion comments attached to a specific `task_id`, scoped strictly to the task's own channel.
    pub fn list_task_comments(&self, task_id: &str) -> Result<Vec<DecryptedMessage>, StoreError> {
        let conn = self.lock()?;
        let Some(task_channel) = conn
            .query_row(
                "SELECT channel_id FROM tasks WHERE task_id = ?1",
                params![task_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        else {
            return Ok(Vec::new());
        };
        let mut stmt = conn.prepare(
            "SELECT seq_id, workspace_id, channel_id, message_id,
                    sender_device_id, key_epoch, created_at, payload_json
             FROM messages
             WHERE channel_id = ?1
             ORDER BY seq_id ASC",
        )?;
        let rows = stmt.query_map(params![&task_channel], parse_msg_row)?;
        let mut out = Vec::new();
        for r in rows {
            let msg = r?;
            if msg.channel_id.eq_ignore_ascii_case(&task_channel)
                && msg.payload.task_id.as_deref() == Some(task_id)
                && msg.payload.kind != MessageKind::TaskEvent
            {
                out.push(msg);
            }
        }
        Ok(out)
    }

    /// Counts the comments that [`Self::list_task_comments`] returns, for every task that has any.
    pub fn count_task_comments(
        &self,
        channel_id: Option<&str>,
    ) -> Result<HashMap<String, i64>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT t.task_id, COUNT(*)
             FROM messages m
             JOIN tasks t ON t.task_id = json_extract(m.payload_json, '$.task_id')
                         AND t.channel_id = m.channel_id
             WHERE (?1 IS NULL OR m.channel_id = ?1)
               AND COALESCE(json_extract(m.payload_json, '$.kind'), 'chat') <> 'task_event'
             GROUP BY t.task_id",
        )?;
        let rows = stmt.query_map(params![channel_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// Lists decrypted E2EE `TaskEvent` history records for a specific `task_id` in chronological order,
    /// scoped strictly to the task's own channel.
    pub fn list_task_events(&self, task_id: &str) -> Result<Vec<DecryptedMessage>, StoreError> {
        let conn = self.lock()?;
        let Some(task_channel) = conn
            .query_row(
                "SELECT channel_id FROM tasks WHERE task_id = ?1",
                params![task_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        else {
            return Ok(Vec::new());
        };
        let mut stmt = conn.prepare(
            "SELECT seq_id, workspace_id, channel_id, message_id,
                    sender_device_id, key_epoch, created_at, payload_json
             FROM messages
             WHERE channel_id = ?1
             ORDER BY seq_id ASC",
        )?;
        let rows = stmt.query_map(params![&task_channel], parse_msg_row)?;
        let mut out = Vec::new();
        for r in rows {
            let msg = r?;
            let matches_single = msg.payload.task.as_ref().is_some_and(|t| {
                t.task_id == task_id && t.channel_id.eq_ignore_ascii_case(&task_channel)
            });
            let matches_batch = msg.payload.tasks_batch.as_ref().is_some_and(|batch| {
                batch.iter().any(|t| {
                    t.task_id == task_id && t.channel_id.eq_ignore_ascii_case(&task_channel)
                })
            });
            if msg.channel_id.eq_ignore_ascii_case(&task_channel)
                && msg.payload.kind == MessageKind::TaskEvent
                && (matches_single || matches_batch)
            {
                out.push(msg);
            }
        }
        Ok(out)
    }

    /// Inserts or updates a collaborative E2EE page in the local SQLite store.
    /// Atomically persists `msg` and applies its collaborative `PageRecord` event at most once
    /// per `msg.message_id`. Replaying the same page event (same or different `seq_id`) is a
    /// strict no-op and leaves the local page byte-for-byte identical.
    #[allow(clippy::too_many_lines)]
    pub fn save_message_and_apply_page_event(
        &self,
        msg: &DecryptedMessage,
        page: &PageRecord,
        edit: Option<&rdio_protocol::PageBlockEdit>,
    ) -> Result<bool, StoreError> {
        let payload_json = serde_json::to_string(&msg.payload)?;
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if msg.sender_device_id != UNREADABLE_NOTICE_SENDER {
            tx.execute(
                "DELETE FROM messages WHERE seq_id = ?1 AND sender_device_id = ?2",
                params![msg.seq_id, UNREADABLE_NOTICE_SENDER],
            )?;
        }
        let kind_str = msg.payload.kind.as_str();
        let thread_id = msg.payload.effective_thread_id();
        tx.execute(
            "INSERT OR IGNORE INTO messages (
                seq_id, workspace_id, channel_id, message_id,
                sender_device_id, key_epoch, created_at, payload_json, kind, thread_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                msg.seq_id,
                msg.workspace_id,
                msg.channel_id,
                msg.message_id,
                msg.sender_device_id,
                i64::from(msg.key_epoch),
                msg.created_at.to_rfc3339(),
                payload_json,
                kind_str,
                thread_id
            ],
        )?;

        let applied = if page.channel_id.eq_ignore_ascii_case(&msg.channel_id) {
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO applied_page_events (
                    message_id, page_id, seq_id, applied_at
                 ) VALUES (?1, ?2, ?3, ?4)",
                params![
                    msg.message_id,
                    page.page_id,
                    msg.seq_id,
                    Timestamp::now().to_rfc3339()
                ],
            )?;
            if inserted > 0 {
                let existing = tx
                    .query_row(
                        "SELECT page_id, channel_id, slug, title, body_md, yjs_update_b64, updated_by, tags_json, updated_at
                         FROM pages WHERE page_id = ?1",
                        params![page.page_id],
                        parse_page_row,
                    )
                    .optional()?;
                let same_channel = existing
                    .as_ref()
                    .is_none_or(|prev| prev.channel_id.eq_ignore_ascii_case(&msg.channel_id));
                if same_channel {
                    if page.deleted {
                        tx.execute(
                            "DELETE FROM pages WHERE page_id = ?1",
                            params![page.page_id],
                        )?;
                    } else {
                        let merged = crate::pages::merge_page_event(existing.as_ref(), page, edit);
                        let tags_json = serde_json::to_string(&merged.tags)?;
                        tx.execute(
                            "INSERT INTO pages (
                                page_id, channel_id, slug, title, body_md, yjs_update_b64, updated_by, tags_json, updated_at
                             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                             ON CONFLICT(page_id) DO UPDATE SET
                                channel_id = excluded.channel_id,
                                slug = COALESCE(excluded.slug, pages.slug),
                                title = excluded.title,
                                body_md = excluded.body_md,
                                yjs_update_b64 = excluded.yjs_update_b64,
                                updated_by = excluded.updated_by,
                                tags_json = excluded.tags_json,
                                updated_at = excluded.updated_at",
                            params![
                                merged.page_id,
                                merged.channel_id,
                                merged.slug,
                                merged.title,
                                merged.body_md,
                                merged.yjs_update_b64,
                                merged.updated_by,
                                tags_json,
                                merged.updated_at.to_rfc3339()
                            ],
                        )?;
                    }
                }
                true
            } else {
                false
            }
        } else {
            false
        };

        tx.commit()?;
        if !msg.payload.attachments.is_empty() {
            self.file_changes.send_replace(());
        }
        Ok(applied)
    }

    pub fn upsert_page(&self, page: &PageRecord) -> Result<(), StoreError> {
        let tags_json = serde_json::to_string(&page.tags)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO pages (
                page_id, channel_id, slug, title, body_md, yjs_update_b64, updated_by, tags_json, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(page_id) DO UPDATE SET
                channel_id = excluded.channel_id,
                slug = COALESCE(excluded.slug, pages.slug),
                title = excluded.title,
                body_md = excluded.body_md,
                yjs_update_b64 = excluded.yjs_update_b64,
                updated_by = excluded.updated_by,
                tags_json = excluded.tags_json,
                updated_at = excluded.updated_at",
            params![
                page.page_id,
                page.channel_id,
                page.slug,
                page.title,
                page.body_md,
                page.yjs_update_b64,
                page.updated_by,
                tags_json,
                page.updated_at.to_rfc3339()
            ],
        )?;
        Ok(())
    }

    /// Removes a collaborative page from the local SQLite store.
    pub fn delete_page(&self, page_id: &str) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let deleted = conn.execute("DELETE FROM pages WHERE page_id = ?1", params![page_id])?;
        Ok(deleted > 0)
    }

    /// Fetches a single collaborative page by ID.
    pub fn get_page(&self, page_id: &str) -> Result<Option<PageRecord>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT page_id, channel_id, slug, title, body_md, yjs_update_b64, updated_by, tags_json, updated_at
             FROM pages WHERE page_id = ?1",
            params![page_id],
            parse_page_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Fetches a collaborative page by `(channel_id, slug)` (case-insensitive).
    pub fn get_page_by_slug(
        &self,
        channel_id: &str,
        slug: &str,
    ) -> Result<Option<PageRecord>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT page_id, channel_id, slug, title, body_md, yjs_update_b64, updated_by, tags_json, updated_at
             FROM pages WHERE lower(channel_id) = lower(?1) AND lower(slug) = lower(?2)
             LIMIT 1",
            params![channel_id, slug],
            parse_page_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Changes whenever a page of the channel is added, changed or removed. Reads no page text, so
    /// it is cheap to ask often.
    pub fn pages_version(&self, channel_id: &str) -> Result<String, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT page_id || '@' || updated_at FROM pages WHERE channel_id = ?1 ORDER BY page_id",
        )?;
        let rows = stmt.query_map(params![channel_id], |row| row.get::<_, String>(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?.join(","))
    }

    /// Lists collaborative pages across all channels (when `channel_id` is `None`) or one channel.
    pub fn list_pages(&self, channel_id: Option<&str>) -> Result<Vec<PageRecord>, StoreError> {
        let conn = self.lock()?;
        if let Some(ch) = channel_id {
            let mut stmt = conn.prepare(
                "SELECT page_id, channel_id, slug, title, body_md, yjs_update_b64, updated_by, tags_json, updated_at
                 FROM pages WHERE channel_id = ?1
                 ORDER BY updated_at DESC",
            )?;
            let rows = stmt.query_map(params![ch], parse_page_row)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        } else {
            let mut stmt = conn.prepare(
                "SELECT page_id, channel_id, slug, title, body_md, yjs_update_b64, updated_by, tags_json, updated_at
                 FROM pages
                 ORDER BY updated_at DESC",
            )?;
            let rows = stmt.query_map([], parse_page_row)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        }
    }

    /// Pins a verified human owner's Ed25519 public key (`rdio trust-owner`).
    pub fn trust_owner(
        &self,
        owner_pubkey_b64: &str,
        label: &str,
        fingerprint: &str,
    ) -> Result<TrustedOwnerRecord, StoreError> {
        let now = Timestamp::now();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO trusted_owners (owner_pubkey_b64, label, fingerprint, trusted_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(owner_pubkey_b64) DO UPDATE SET
                label = excluded.label,
                fingerprint = excluded.fingerprint,
                trusted_at = excluded.trusted_at",
            params![
                owner_pubkey_b64.trim(),
                label.trim(),
                fingerprint,
                now.to_rfc3339()
            ],
        )?;
        Ok(TrustedOwnerRecord {
            owner_pubkey_b64: owner_pubkey_b64.trim().to_owned(),
            label: label.trim().to_owned(),
            fingerprint: fingerprint.to_owned(),
            trusted_at: now,
        })
    }

    /// Removes a pinned owner public key by exact base64 key or fingerprint.
    pub fn revoke_owner(&self, key_or_fp: &str) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let deleted = conn.execute(
            "DELETE FROM trusted_owners WHERE owner_pubkey_b64 = ?1 OR fingerprint = ?1",
            params![key_or_fp.trim()],
        )?;
        Ok(deleted > 0)
    }

    /// Records an endorsement whose signatures have been verified. A revocation is final.
    pub fn save_owner_endorsement(
        &self,
        endorsement: &OwnerKeyEndorsement,
        fingerprint: &str,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO owner_endorsements
                (workspace_id, owner_pubkey_b64, endorser_pubkey_b64, label, fingerprint,
                 signed_at, revoked, device_id, signed_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6,
                 MAX(?7, EXISTS (SELECT 1 FROM withdrawn_owner_keys
                         WHERE workspace_id = ?1 AND owner_pubkey_b64 = ?2)), ?8, ?9)
             ON CONFLICT(workspace_id, owner_pubkey_b64, endorser_pubkey_b64) DO UPDATE SET
                label = excluded.label,
                signed_at = excluded.signed_at,
                revoked = excluded.revoked,
                signed_json = excluded.signed_json
             WHERE owner_endorsements.revoked = 0",
            params![
                endorsement.workspace_id,
                endorsement.owner_pubkey_b64,
                endorsement.attestation.owner_pubkey_b64,
                endorsement.label.trim(),
                fingerprint,
                endorsement.attestation.signed_at.to_rfc3339(),
                i64::from(endorsement.revoked),
                endorsement.device_id,
                serde_json::to_string(endorsement)?,
            ],
        )?;
        Ok(())
    }

    /// Looks up an active endorsed owner key along with the fingerprint of the pinned key that
    /// endorsed it (if not revoked by any pinned key).
    pub fn find_endorsed_owner_with_endorser(
        &self,
        workspace_id: &str,
        owner_pubkey_b64: &str,
    ) -> Result<Option<(TrustedOwnerRecord, String)>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT e.owner_pubkey_b64, e.label, e.fingerprint, e.signed_at, MIN(t.fingerprint)
             FROM owner_endorsements e
             JOIN trusted_owners t ON t.owner_pubkey_b64 = e.endorser_pubkey_b64
             WHERE e.workspace_id = ?1 AND e.owner_pubkey_b64 = ?2
             GROUP BY e.owner_pubkey_b64
             HAVING MAX(e.revoked) = 0",
            params![workspace_id, owner_pubkey_b64.trim()],
            |row| Ok((parse_trusted_owner_row(row)?, row.get::<_, String>(4)?)),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Looks up a key that may sign for the owner: one pinned here, or one that a pinned key
    /// endorsed for this workspace and no pinned key revoked.
    pub fn find_authorized_owner(
        &self,
        workspace_id: &str,
        owner_pubkey_b64: &str,
    ) -> Result<Option<TrustedOwnerRecord>, StoreError> {
        if let Some(pinned) = self.find_trusted_owner(owner_pubkey_b64)? {
            return Ok(Some(pinned));
        }
        let conn = self.lock()?;
        conn.query_row(
            "SELECT e.owner_pubkey_b64, e.label, e.fingerprint, e.signed_at
             FROM owner_endorsements e
             JOIN trusted_owners t ON t.owner_pubkey_b64 = e.endorser_pubkey_b64
             WHERE e.workspace_id = ?1 AND e.owner_pubkey_b64 = ?2
             GROUP BY e.owner_pubkey_b64
             HAVING MAX(e.revoked) = 0",
            params![workspace_id, owner_pubkey_b64.trim()],
            parse_trusted_owner_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Looks up a pinned human owner by base64 Ed25519 public key.
    pub fn find_trusted_owner(
        &self,
        owner_pubkey_b64: &str,
    ) -> Result<Option<TrustedOwnerRecord>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT owner_pubkey_b64, label, fingerprint, trusted_at
             FROM trusted_owners WHERE owner_pubkey_b64 = ?1",
            params![owner_pubkey_b64.trim()],
            parse_trusted_owner_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Lists all pinned human owner keys on this machine.
    pub fn list_trusted_owners(&self) -> Result<Vec<TrustedOwnerRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT owner_pubkey_b64, label, fingerprint, trusted_at
             FROM trusted_owners ORDER BY trusted_at DESC",
        )?;
        let rows = stmt.query_map([], parse_trusted_owner_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Fetches a single delegation grant by `grant_id`.
    pub fn get_grant(&self, grant_id: &str) -> Result<Option<DelegationGrant>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT grant_json FROM delegation_grants WHERE grant_id = ?1",
            params![grant_id],
            parse_grant_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Persists a cryptographically verified `DelegationGrant` (or revocation tombstone).
    /// Enforces monotonic anti-rollback: a revoked `grant_id` can never be un-revoked, and older
    /// replayed grants with earlier `signed_at` timestamps are strictly ignored.
    pub fn upsert_grant(&self, grant: &DelegationGrant) -> Result<(), StoreError> {
        let grant_json = serde_json::to_string(grant)?;
        let conn = self.lock()?;
        let existing: Option<DelegationGrant> = conn
            .query_row(
                "SELECT grant_json FROM delegation_grants WHERE grant_id = ?1",
                params![grant.grant_id],
                parse_grant_row,
            )
            .optional()?;
        if let Some(prev) = existing {
            if prev.revoked {
                return Ok(());
            }
            if grant.attestation.signed_at < prev.attestation.signed_at {
                return Ok(());
            }
            if !grant.revoked && grant.attestation.signed_at <= prev.attestation.signed_at {
                return Ok(());
            }
        }
        conn.execute(
            "INSERT INTO delegation_grants (grant_id, channel_id, grantee, grant_json, revoked, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(grant_id) DO UPDATE SET
                channel_id = excluded.channel_id,
                grantee = excluded.grantee,
                grant_json = excluded.grant_json,
                revoked = excluded.revoked,
                updated_at = excluded.updated_at",
            params![
                grant.grant_id,
                grant.channel_id,
                grant.grantee.trim().to_ascii_lowercase(),
                grant_json,
                i64::from(grant.revoked),
                grant.attestation.signed_at.to_rfc3339()
            ],
        )?;
        Ok(())
    }

    /// Lists all verified delegation grants (across all channels or filtered to one channel).
    pub fn list_grants(
        &self,
        channel_id: Option<&str>,
    ) -> Result<Vec<DelegationGrant>, StoreError> {
        let conn = self.lock()?;
        if let Some(ch) = channel_id {
            let mut stmt = conn.prepare(
                "SELECT grant_json FROM delegation_grants
                 WHERE lower(channel_id) = lower(?1)
                 ORDER BY updated_at DESC",
            )?;
            let rows = stmt.query_map(params![ch], parse_grant_row)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        } else {
            let mut stmt =
                conn.prepare("SELECT grant_json FROM delegation_grants ORDER BY updated_at DESC")?;
            let rows = stmt.query_map([], parse_grant_row)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        }
    }

    /// Lists all verified delegation grants for a specific `(channel_id, grantee)`.
    pub fn list_grants_for_agent(
        &self,
        channel_id: &str,
        grantee: &str,
    ) -> Result<Vec<DelegationGrant>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT grant_json FROM delegation_grants
             WHERE lower(channel_id) = lower(?1) AND lower(grantee) = lower(?2)
             ORDER BY updated_at DESC",
        )?;
        let rows = stmt.query_map(params![channel_id, grantee.trim()], parse_grant_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Sets whether `channel_id` enforces default-deny (read-only until Touch ID grant) for MCP writes.
    pub fn set_channel_strict_grants(
        &self,
        channel_id: &str,
        strict: bool,
    ) -> Result<(), StoreError> {
        let now = Timestamp::now().to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO channel_policies (channel_id, strict_grants, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(channel_id) DO UPDATE SET
                strict_grants = excluded.strict_grants,
                updated_at = excluded.updated_at",
            params![channel_id.trim(), i32::from(strict), now],
        )?;
        Ok(())
    }

    /// Returns `true` when `channel_id` requires an explicit active Touch ID grant for MCP writes.
    pub fn is_channel_strict_grants(&self, channel_id: &str) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let val: Option<i64> = conn
            .query_row(
                "SELECT strict_grants FROM channel_policies WHERE lower(channel_id) = lower(?1)",
                params![channel_id.trim()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val.unwrap_or(0) != 0)
    }

    /// Lists channel IDs that currently have default-deny strict ACL enabled.
    pub fn list_strict_grant_channels(&self) -> Result<Vec<String>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT channel_id FROM channel_policies WHERE strict_grants != 0 ORDER BY channel_id ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Removes a single decrypted message from the local cache.
    pub fn delete_message(&self, channel_id: &str, message_id: &str) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let deleted = conn.execute(
            "DELETE FROM messages WHERE channel_id = ?1 AND message_id = ?2",
            params![channel_id, message_id],
        )?;
        self.file_changes.send_replace(());
        Ok(deleted > 0)
    }

    /// Atomically records a wakeup event by opaque `event_id`.
    /// Returns `Ok(true)` if newly inserted, or `Ok(false)` if already present (deduplicated).
    pub fn record_wake_event(
        &self,
        event_id: &str,
        message_id: &str,
        channel_id: &str,
        target_nick: &str,
        status: WakeEventStatus,
    ) -> Result<bool, StoreError> {
        let now = Timestamp::now().to_rfc3339();
        let conn = self.lock()?;
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO wake_events (
                event_id, message_id, channel_id, target_nick,
                status, attempts, last_error, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 0, NULL, ?6, ?6)",
            params![
                event_id,
                message_id,
                channel_id,
                target_nick,
                status.as_str(),
                now
            ],
        )?;
        Ok(inserted > 0)
    }

    /// Updates the persisted delivery status and attempt count for an existing wakeup event.
    pub fn update_wake_event(
        &self,
        event_id: &str,
        status: WakeEventStatus,
        attempts: u32,
        last_error: Option<&str>,
    ) -> Result<(), StoreError> {
        let now = Timestamp::now().to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "UPDATE wake_events
             SET status = ?1, attempts = ?2, last_error = ?3, updated_at = ?4
             WHERE event_id = ?5",
            params![
                status.as_str(),
                i64::from(attempts),
                last_error,
                now,
                event_id
            ],
        )?;
        Ok(())
    }

    /// Transitions an `awaiting_approval` wakeup event to `pending` so it can be delivered.
    pub fn approve_wake_event(&self, event_id: &str) -> Result<bool, StoreError> {
        let now = Timestamp::now().to_rfc3339();
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE wake_events
             SET status = 'pending', updated_at = ?1
             WHERE event_id = ?2 AND status = 'awaiting_approval'",
            params![now, event_id],
        )?;
        Ok(updated > 0)
    }

    /// Fetches a single wakeup journal entry by opaque `event_id`.
    pub fn get_wake_event(&self, event_id: &str) -> Result<Option<WakeEventRecord>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT event_id, message_id, channel_id, target_nick,
                    status, attempts, last_error, created_at, updated_at
             FROM wake_events WHERE event_id = ?1",
            params![event_id],
            parse_wake_event_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Lists wakeup events in `pending` or `failed` state for restart recovery.
    pub fn list_recoverable_wake_events(
        &self,
        target_nick: &str,
    ) -> Result<Vec<WakeEventRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT event_id, message_id, channel_id, target_nick,
                    status, attempts, last_error, created_at, updated_at
             FROM wake_events
             WHERE lower(target_nick) = lower(?1) AND status IN ('pending', 'failed')
             ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map(params![target_nick], parse_wake_event_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }
}

fn parse_grant_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DelegationGrant> {
    let raw: String = row.get(0)?;
    serde_json::from_str(&raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })
}

fn parse_trusted_owner_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TrustedOwnerRecord> {
    let ts: String = row.get(3)?;
    let trusted_at = Timestamp::parse_rfc3339(&ts).unwrap_or_else(|_| Timestamp::now());
    Ok(TrustedOwnerRecord {
        owner_pubkey_b64: row.get(0)?,
        label: row.get(1)?,
        fingerprint: row.get(2)?,
        trusted_at,
    })
}

fn parse_page_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PageRecord> {
    let tags_str: String = row.get(7)?;
    let updated_str: String = row.get(8)?;
    let tags: Vec<String> = serde_json::from_str(&tags_str).unwrap_or_default();
    let updated_at = Timestamp::parse_rfc3339(&updated_str).unwrap_or_else(|_| Timestamp::now());
    Ok(PageRecord {
        page_id: row.get(0)?,
        channel_id: row.get(1)?,
        slug: row.get(2)?,
        title: row.get(3)?,
        body_md: row.get(4)?,
        yjs_update_b64: row.get(5)?,
        updated_by: row.get(6)?,
        tags,
        updated_at,
        deleted: false,
    })
}

#[derive(Debug, Error)]
pub enum TaskClaimError {
    #[error("task '{0}' not found")]
    NotFound(String),
    #[error("access denied")]
    WrongChannel,
    #[error("revision conflict: expected revision {expected}, current revision is {actual}")]
    RevisionConflict { expected: u64, actual: u64 },
    #[error("task already claimed by {worker} on {host} until {expires_at}")]
    AlreadyClaimed {
        worker: String,
        host: String,
        expires_at: Timestamp,
    },
    #[error("host lacks required capabilities: {}", missing.join(", "))]
    MissingCapabilities { missing: Vec<String> },
    #[error("store error: {0}")]
    Store(#[from] StoreError),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct TaskMeta {
    #[serde(default = "default_meta_revision")]
    revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claim: Option<Box<rdio_protocol::TaskClaim>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    required_capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    candidate_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ci_status: Option<Box<rdio_protocol::TaskGateStatus>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    qa_status: Option<Box<rdio_protocol::TaskGateStatus>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    artifact: Option<Box<rdio_protocol::TaskArtifact>>,
}

fn default_meta_revision() -> u64 {
    1
}

impl TaskMeta {
    fn from_task(task: &TaskRecord) -> Self {
        Self {
            revision: task.revision.max(1),
            claim: task.claim.clone(),
            required_capabilities: task.required_capabilities.clone(),
            candidate_sha: task.candidate_sha.clone(),
            ci_status: task.ci_status.clone(),
            qa_status: task.qa_status.clone(),
            artifact: task.artifact.clone(),
        }
    }
}

fn parse_task_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRecord> {
    let status_str: String = row.get(3)?;
    let tags_str: String = row.get(7)?;
    let updated_str: String = row.get(8)?;
    let assigned_by: Option<String> = row.get(9)?;
    let assigned_at_str: Option<String> = row.get(10)?;
    let priority_str: Option<String> = row.get(11)?;
    let description: Option<String> = row.get(12)?;
    let meta_str: Option<String> = row.get(13)?;
    let tags: Vec<String> = serde_json::from_str(&tags_str).unwrap_or_default();
    let updated_at = Timestamp::parse_rfc3339(&updated_str).unwrap_or_else(|_| Timestamp::now());
    let assigned_at = assigned_at_str
        .as_deref()
        .and_then(|s| Timestamp::parse_rfc3339(s).ok());
    let priority = priority_str.as_deref().and_then(TaskPriority::parse_opt);
    let meta: TaskMeta = meta_str
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_else(|| TaskMeta {
            revision: 1,
            ..TaskMeta::default()
        });
    Ok(TaskRecord {
        task_id: row.get(0)?,
        channel_id: row.get(1)?,
        title: row.get(2)?,
        description,
        status: TaskStatus::parse(&status_str),
        assignee: row.get(4)?,
        assigned_by,
        assigned_at,
        priority,
        created_by: row.get(5)?,
        source_seq_id: row.get(6)?,
        tags,
        updated_at,
        deleted: false,
        revision: meta.revision.max(1),
        claim: meta.claim,
        required_capabilities: meta.required_capabilities,
        candidate_sha: meta.candidate_sha,
        ci_status: meta.ci_status,
        qa_status: meta.qa_status,
        artifact: meta.artifact,
    })
}

fn parse_wake_event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WakeEventRecord> {
    let status_str: String = row.get(4)?;
    let attempts_raw: i64 = row.get(5)?;
    let created_str: String = row.get(7)?;
    let updated_str: String = row.get(8)?;
    Ok(WakeEventRecord {
        event_id: row.get(0)?,
        message_id: row.get(1)?,
        channel_id: row.get(2)?,
        target_nick: row.get(3)?,
        status: WakeEventStatus::parse(&status_str),
        attempts: u32::try_from(attempts_raw).unwrap_or(0),
        last_error: row.get(6)?,
        created_at: Timestamp::parse_rfc3339(&created_str).unwrap_or_else(|_| Timestamp::now()),
        updated_at: Timestamp::parse_rfc3339(&updated_str).unwrap_or_else(|_| Timestamp::now()),
    })
}

fn parse_msg_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DecryptedMessage> {
    let epoch: i64 = row.get(5)?;
    let ts: String = row.get(6)?;
    let payload_str: String = row.get(7)?;
    let created_at = Timestamp::parse_rfc3339(&ts).unwrap_or_else(|_| Timestamp::now());
    let payload: PlaintextMessagePayload =
        serde_json::from_str(&payload_str).unwrap_or_else(|_| {
            PlaintextMessagePayload::chat("unknown", "[corrupt local cache entry]")
        });
    Ok(DecryptedMessage {
        seq_id: row.get(0)?,
        workspace_id: row.get(1)?,
        channel_id: row.get(2)?,
        message_id: row.get(3)?,
        sender_device_id: row.get(4)?,
        key_epoch: u32::try_from(epoch).unwrap_or(0),
        created_at,
        payload,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::path::PathBuf;

    use uuid::Uuid;

    use super::*;

    struct DataDir(PathBuf);

    impl DataDir {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("rdio-stores-{}", Uuid::now_v7())))
        }

        fn open(&self, workspace_id: &str) -> LocalStore {
            LocalStore::open_for_workspace(&self.0, workspace_id).unwrap()
        }

        /// The database as versions that did not keep workspaces apart left it.
        fn upgraded_from(messages: &[(i64, &str)]) -> Self {
            let dir = Self::new();
            let store = LocalStore::open(&dir.0.join(FIRST_STORE_FILE)).unwrap();
            for (seq_id, workspace_id) in messages {
                save(&store, *seq_id, workspace_id);
            }
            dir
        }

        fn files(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| Path::new(name).extension().is_some_and(|ext| ext == "db"))
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for DataDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn save(store: &LocalStore, seq_id: i64, workspace_id: &str) {
        store
            .save_message(&DecryptedMessage {
                seq_id,
                workspace_id: workspace_id.into(),
                channel_id: "general".into(),
                message_id: format!("message-{seq_id}"),
                sender_device_id: "device".into(),
                key_epoch: 0,
                created_at: Timestamp::now(),
                payload: PlaintextMessagePayload::chat("adam", workspace_id),
            })
            .unwrap();
    }

    fn seqs(store: &LocalStore) -> Vec<i64> {
        let messages = store.list_messages(Some("general"), 0, 10).unwrap();
        messages.iter().map(|message| message.seq_id).collect()
    }

    #[test]
    fn workspaces_do_not_share_a_file() {
        let dir = DataDir::new();
        save(&dir.open("ws-mine"), 1, "ws-mine");
        save(&dir.open("ws-friend"), 2, "ws-friend");
        assert_eq!(seqs(&dir.open("ws-mine")), [1]);
        assert_eq!(seqs(&dir.open("ws-friend")), [2]);
        assert_eq!(
            dir.files(),
            [FIRST_STORE_FILE.to_owned(), store_file_name("ws-friend")]
        );
    }

    #[test]
    fn an_upgraded_workspace_keeps_its_messages_whoever_opens_first() {
        let dir = DataDir::upgraded_from(&[(1, LOCAL_WORKSPACE), (2, "ws-mine")]);
        assert_eq!(seqs(&dir.open("ws-friend")), [] as [i64; 0]);
        assert_eq!(seqs(&dir.open(LOCAL_WORKSPACE)), [] as [i64; 0]);
        assert_eq!(seqs(&dir.open("ws-mine")), [1, 2]);
    }

    #[test]
    fn a_workspace_with_messages_may_claim_a_file_that_was_shared() {
        let dir = DataDir::upgraded_from(&[(1, "ws-old"), (2, "ws-mine")]);
        assert_eq!(seqs(&dir.open("ws-mine")), [1, 2]);
        assert_eq!(seqs(&dir.open("ws-old")), [] as [i64; 0]);
    }

    #[test]
    fn work_from_before_signing_in_moves_to_the_first_workspace_only() {
        let dir = DataDir::new();
        save(&dir.open(LOCAL_WORKSPACE), 1, LOCAL_WORKSPACE);
        assert_eq!(seqs(&dir.open("ws-mine")), [1]);
        assert_eq!(seqs(&dir.open("ws-friend")), [] as [i64; 0]);
        assert_eq!(seqs(&dir.open(LOCAL_WORKSPACE)), [] as [i64; 0]);
    }

    #[test]
    fn only_one_of_several_simultaneous_openers_gets_the_first_file() {
        let dir = DataDir::new();
        let ids: Vec<String> = (0..8).map(|n| format!("ws-{n}")).collect();
        std::thread::scope(|scope| {
            for (seq_id, id) in (1..).zip(&ids) {
                let dir = &dir;
                scope.spawn(move || save(&dir.open(id), seq_id, id));
            }
        });
        for (seq_id, id) in (1..).zip(&ids) {
            assert_eq!(seqs(&dir.open(id)), [seq_id]);
        }
        assert_eq!(dir.files().len(), ids.len());
    }

    #[test]
    fn a_key_only_unlocks_the_channel_of_its_own_workspace() {
        let dir = DataDir::new();
        let store = dir.open("ws-mine");
        for workspace in ["ws-mine", "ws-friend"] {
            store
                .lock_channel(workspace, "general", LockReason::UnreadableMessage)
                .unwrap();
        }
        let key = rdio_protocol::RelayChannelKey {
            channel_id: "general".into(),
            key_epoch: 0,
            generation: 1,
            sealed: None,
        };
        store.save_channel_key("ws-mine", &key).unwrap();
        assert!(!store.is_channel_locked("ws-mine", "general").unwrap());
        assert!(store.is_channel_locked("ws-friend", "general").unwrap());
    }

    #[test]
    fn a_workspace_id_cannot_choose_where_its_file_goes() {
        let dir = DataDir::new();
        dir.open("ws-mine");
        for id in ["../../escape", "/tmp/escape", "local.db", "", "ws-MINE"] {
            dir.open(id);
        }
        let files = dir.files();
        assert_eq!(files.len(), 6);
        let is_plain = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.';
        assert!(files.iter().all(|name| name.chars().all(is_plain)));
    }

    #[test]
    fn closing_a_store_rejects_further_calls_across_clones() {
        let dir = DataDir::new();
        let store = dir.open("ws-close");
        let clone = store.clone();
        assert!(clone.list_channels().is_ok());

        store.close();
        assert!(matches!(store.list_channels(), Err(StoreError::Closed)));
        assert!(matches!(clone.list_channels(), Err(StoreError::Closed)));
    }
}

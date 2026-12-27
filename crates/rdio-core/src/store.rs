use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use chrono::{DateTime, Utc};
use rdio_crypto::DevicePublicIdentity;
use rdio_protocol::{
    DecryptedMessage, DelegationGrant, PageRecord, PlaintextMessagePayload, TaskRecord, TaskStatus,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use thiserror::Error;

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
    pub trusted_at: DateTime<Utc>,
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
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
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
}

#[derive(Clone)]
pub struct LocalStore {
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for LocalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalStore(..)")
    }
}

impl LocalStore {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS peer_devices (
                device_id TEXT PRIMARY KEY,
                ed25519_public BLOB NOT NULL,
                x25519_public BLOB NOT NULL,
                label TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS messages (
                seq_id INTEGER PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                channel_id TEXT NOT NULL,
                message_id TEXT NOT NULL UNIQUE,
                sender_device_id TEXT NOT NULL,
                key_epoch INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_local_messages_chan_seq
                ON messages(channel_id, seq_id);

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
                status TEXT NOT NULL,
                assignee TEXT,
                created_by TEXT NOT NULL,
                source_seq_id INTEGER,
                tags_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_tasks_channel_status
                ON tasks(channel_id, status, updated_at);

            CREATE TABLE IF NOT EXISTS pages (
                page_id TEXT PRIMARY KEY,
                channel_id TEXT NOT NULL,
                title TEXT NOT NULL,
                body_md TEXT NOT NULL,
                yjs_update_b64 TEXT,
                updated_by TEXT NOT NULL,
                tags_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL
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

            CREATE TABLE IF NOT EXISTS channel_policies (
                channel_id TEXT PRIMARY KEY,
                strict_grants INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            ",
        )?;
        // Seamless migration for existing SQLite databases created before CRDT sync.
        let _ = conn.execute("ALTER TABLE pages ADD COLUMN yjs_update_b64 TEXT", []);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        self.conn.lock().map_err(|_| StoreError::LockPoisoned)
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

    pub fn save_message(&self, msg: &DecryptedMessage) -> Result<(), StoreError> {
        let payload_json = serde_json::to_string(&msg.payload)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR IGNORE INTO messages (
                seq_id, workspace_id, channel_id, message_id,
                sender_device_id, key_epoch, created_at, payload_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                msg.seq_id,
                msg.workspace_id,
                msg.channel_id,
                msg.message_id,
                msg.sender_device_id,
                i64::from(msg.key_epoch),
                msg.created_at.to_rfc3339(),
                payload_json
            ],
        )?;
        Ok(())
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

    pub fn max_seq_id(&self) -> Result<i64, StoreError> {
        let conn = self.lock()?;
        let max: Option<i64> = conn
            .query_row("SELECT MAX(seq_id) FROM messages", [], |r| r.get(0))
            .optional()?
            .flatten();
        Ok(max.unwrap_or(0))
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
        let deleted = conn.execute(
            "DELETE FROM messages WHERE channel_id = ?1",
            params![channel_id],
        )?;
        Ok(u64::try_from(deleted).unwrap_or(0))
    }

    /// Inserts or updates a Kanban task in the local SQLite store.
    pub fn upsert_task(&self, task: &TaskRecord) -> Result<(), StoreError> {
        let tags_json = serde_json::to_string(&task.tags)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO tasks (
                task_id, channel_id, title, status, assignee,
                created_by, source_seq_id, tags_json, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(task_id) DO UPDATE SET
                channel_id = excluded.channel_id,
                title = excluded.title,
                status = excluded.status,
                assignee = excluded.assignee,
                source_seq_id = COALESCE(excluded.source_seq_id, tasks.source_seq_id),
                tags_json = excluded.tags_json,
                updated_at = excluded.updated_at",
            params![
                task.task_id,
                task.channel_id,
                task.title,
                task.status.as_str(),
                task.assignee,
                task.created_by,
                task.source_seq_id,
                tags_json,
                task.updated_at.to_rfc3339()
            ],
        )?;
        Ok(())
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
                    created_by, source_seq_id, tags_json, updated_at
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
                        created_by, source_seq_id, tags_json, updated_at
                 FROM tasks WHERE channel_id = ?1
                 ORDER BY updated_at DESC",
            )?;
            let rows = stmt.query_map(params![ch], parse_task_row)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        } else {
            let mut stmt = conn.prepare(
                "SELECT task_id, channel_id, title, status, assignee,
                        created_by, source_seq_id, tags_json, updated_at
                 FROM tasks
                 ORDER BY updated_at DESC",
            )?;
            let rows = stmt.query_map([], parse_task_row)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        }
    }

    /// Lists decrypted discussion comments attached to a specific `task_id`.
    pub fn list_task_comments(&self, task_id: &str) -> Result<Vec<DecryptedMessage>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT seq_id, workspace_id, channel_id, message_id,
                    sender_device_id, key_epoch, created_at, payload_json
             FROM messages
             ORDER BY seq_id ASC",
        )?;
        let rows = stmt.query_map([], parse_msg_row)?;
        let mut out = Vec::new();
        for r in rows {
            let msg = r?;
            if msg.payload.task_id.as_deref() == Some(task_id) {
                out.push(msg);
            }
        }
        Ok(out)
    }

    /// Inserts or updates a collaborative E2EE page in the local SQLite store.
    pub fn upsert_page(&self, page: &PageRecord) -> Result<(), StoreError> {
        let tags_json = serde_json::to_string(&page.tags)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO pages (
                page_id, channel_id, title, body_md, yjs_update_b64, updated_by, tags_json, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(page_id) DO UPDATE SET
                channel_id = excluded.channel_id,
                title = excluded.title,
                body_md = excluded.body_md,
                yjs_update_b64 = excluded.yjs_update_b64,
                updated_by = excluded.updated_by,
                tags_json = excluded.tags_json,
                updated_at = excluded.updated_at",
            params![
                page.page_id,
                page.channel_id,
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
            "SELECT page_id, channel_id, title, body_md, yjs_update_b64, updated_by, tags_json, updated_at
             FROM pages WHERE page_id = ?1",
            params![page_id],
            parse_page_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Lists collaborative pages across all channels (when `channel_id` is `None`) or one channel.
    pub fn list_pages(&self, channel_id: Option<&str>) -> Result<Vec<PageRecord>, StoreError> {
        let conn = self.lock()?;
        if let Some(ch) = channel_id {
            let mut stmt = conn.prepare(
                "SELECT page_id, channel_id, title, body_md, yjs_update_b64, updated_by, tags_json, updated_at
                 FROM pages WHERE channel_id = ?1
                 ORDER BY updated_at DESC",
            )?;
            let rows = stmt.query_map(params![ch], parse_page_row)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        } else {
            let mut stmt = conn.prepare(
                "SELECT page_id, channel_id, title, body_md, yjs_update_b64, updated_by, tags_json, updated_at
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
        let now = Utc::now();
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

    /// Persists a cryptographically verified `DelegationGrant` (or revocation tombstone).
    pub fn upsert_grant(&self, grant: &DelegationGrant) -> Result<(), StoreError> {
        let grant_json = serde_json::to_string(grant)?;
        let conn = self.lock()?;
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
        let now = Utc::now().to_rfc3339();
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
        let now = Utc::now().to_rfc3339();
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
        let now = Utc::now().to_rfc3339();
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
        let now = Utc::now().to_rfc3339();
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
    let trusted_at =
        DateTime::parse_from_rfc3339(&ts).map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
    Ok(TrustedOwnerRecord {
        owner_pubkey_b64: row.get(0)?,
        label: row.get(1)?,
        fingerprint: row.get(2)?,
        trusted_at,
    })
}

fn parse_page_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PageRecord> {
    let tags_str: String = row.get(6)?;
    let updated_str: String = row.get(7)?;
    let tags: Vec<String> = serde_json::from_str(&tags_str).unwrap_or_default();
    let updated_at = DateTime::parse_from_rfc3339(&updated_str)
        .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
    Ok(PageRecord {
        page_id: row.get(0)?,
        channel_id: row.get(1)?,
        title: row.get(2)?,
        body_md: row.get(3)?,
        yjs_update_b64: row.get(4)?,
        updated_by: row.get(5)?,
        tags,
        updated_at,
        deleted: false,
    })
}

fn parse_task_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRecord> {
    let status_str: String = row.get(3)?;
    let tags_str: String = row.get(7)?;
    let updated_str: String = row.get(8)?;
    let tags: Vec<String> = serde_json::from_str(&tags_str).unwrap_or_default();
    let updated_at = DateTime::parse_from_rfc3339(&updated_str)
        .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
    Ok(TaskRecord {
        task_id: row.get(0)?,
        channel_id: row.get(1)?,
        title: row.get(2)?,
        status: TaskStatus::parse(&status_str),
        assignee: row.get(4)?,
        created_by: row.get(5)?,
        source_seq_id: row.get(6)?,
        tags,
        updated_at,
        deleted: false,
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
        created_at: DateTime::parse_from_rfc3339(&created_str)
            .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc)),
        updated_at: DateTime::parse_from_rfc3339(&updated_str)
            .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc)),
    })
}

fn parse_msg_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DecryptedMessage> {
    let epoch: i64 = row.get(5)?;
    let ts: String = row.get(6)?;
    let payload_str: String = row.get(7)?;
    let created_at =
        DateTime::parse_from_rfc3339(&ts).map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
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

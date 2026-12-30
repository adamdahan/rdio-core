mod account_deletion;
mod activity;
mod billing;
mod channel_keys;
mod device_removal;
mod owner_keys;
mod pairing;

use std::{
    collections::HashSet,
    path::Path,
    sync::{Arc, Mutex},
};

use rdio_protocol::Timestamp;
use rdio_protocol::{
    AcceptChannelInviteRequest, ChannelInvite, ChannelSummary, CreateChannelInviteRequest,
    DeletionRecord, DeviceKind, DeviceRegistration, PublishEnvelopeRequest, RegisterDeviceRequest,
    RelayChannelKeyGrant, RetentionPolicy, WireEnvelope, WorkspaceSummary,
};
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use account_deletion::account_exists;

use crate::{
    auth::generate_invite_code,
    auth::NO_PASSWORD,
    db::{IssuedPushTicket, MemberScope},
    device_ownership::{ReceiptError, RegisterDeviceError, ASSIGN_UNOWNED_DEVICES},
    publish::PublishError,
    push::{NewMessage, PushTarget, MAX_TICKET_ENVELOPES},
    routes::ACCOUNT_DELETED,
    session::SessionCutoffs,
    storage::{
        CreateWorkspaceError, NewFile, SaveBlobError, SavedFile, Storage, Transfer,
        DEFAULT_LIMIT_BYTES, MAX_OWNED_WORKSPACES, MESSAGE_OVERHEAD_BYTES,
        NEW_WORKSPACE_LIMIT_BYTES,
    },
};

#[derive(Clone)]
pub(crate) struct SqliteDb {
    conn: Arc<Mutex<Connection>>,
}

const INIT_SCHEMA_SQL: &str = "
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS account_identities (
    provider TEXT NOT NULL,
    subject TEXT NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (provider, subject)
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
    session_token_hash TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
    push_token TEXT NOT NULL UNIQUE,
    environment TEXT NOT NULL,
    device_id TEXT NOT NULL,
    last_alert_seq_id INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS push_tickets (
    ticket_hash TEXT PRIMARY KEY,
    session_token_hash TEXT NOT NULL REFERENCES push_subscriptions(session_token_hash) ON DELETE CASCADE,
    after_seq_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_push_tickets_session ON push_tickets(session_token_hash);
CREATE INDEX IF NOT EXISTS idx_push_tickets_expires ON push_tickets(expires_at);

CREATE TABLE IF NOT EXISTS workspaces (
    workspace_id TEXT PRIMARY KEY,
    owner_account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    retention_mode TEXT NOT NULL DEFAULT 'ephemeral',
    retention_ttl_hours INTEGER NOT NULL DEFAULT 168,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_members (
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    channel_scope TEXT,
    PRIMARY KEY (workspace_id, account_id)
);

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    account_id TEXT NOT NULL DEFAULT '',
    label TEXT NOT NULL,
    ed25519_public_b64 TEXT NOT NULL,
    x25519_public_b64 TEXT NOT NULL,
    acked_seq_id INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, device_id)
);

CREATE TABLE IF NOT EXISTS envelopes (
    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
    protocol_version INTEGER NOT NULL,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    key_epoch INTEGER NOT NULL,
    nonce_b64 TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    signature_b64 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (workspace_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_envelopes_ws_seq ON envelopes(workspace_id, seq_id);
CREATE INDEX IF NOT EXISTS idx_envelopes_ws_chan_seq ON envelopes(workspace_id, channel_id, seq_id);

CREATE TABLE IF NOT EXISTS deletions (
    deletion_id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL,
    message_id TEXT,
    up_to_seq INTEGER NOT NULL,
    deleted_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deletions_ws ON deletions(workspace_id, deletion_id);
CREATE INDEX IF NOT EXISTS idx_deletions_message ON deletions(workspace_id, message_id);

CREATE TABLE IF NOT EXISTS blobs (
    blob_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    ciphertext BLOB NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_blobs_ws ON blobs(workspace_id);

CREATE TABLE IF NOT EXISTS workspace_transfer (
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    month TEXT NOT NULL,
    uploaded_bytes INTEGER NOT NULL,
    downloaded_bytes INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, month)
);

CREATE TABLE IF NOT EXISTS pairing_requests (
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    label TEXT NOT NULL,
    ed25519_public_b64 TEXT NOT NULL,
    x25519_public_b64 TEXT NOT NULL,
    signature_b64 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, device_id)
);

CREATE TABLE IF NOT EXISTS pairing_bundles (
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    requester_device_id TEXT NOT NULL,
    approver_device_id TEXT NOT NULL,
    key_epoch INTEGER NOT NULL,
    ephemeral_x25519_public_b64 TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    signature_b64 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, requester_device_id)
);

CREATE TABLE IF NOT EXISTS channel_invites (
    invite_code TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL,
    inviter_device_id TEXT NOT NULL,
    inviter_label TEXT NOT NULL,
    inviter_ed25519_public_b64 TEXT NOT NULL,
    inviter_x25519_public_b64 TEXT NOT NULL,
    wakeup_policy TEXT NOT NULL,
    max_turns INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    joiner_account_id TEXT,
    joiner_device_id TEXT,
    joiner_label TEXT,
    joiner_ed25519_public_b64 TEXT,
    joiner_x25519_public_b64 TEXT,
    joiner_enrollment_nonce TEXT,
    joiner_enrollment_expires_at TEXT,
    joiner_enrollment_signature_b64 TEXT,
    grant_json TEXT,
    created_at TEXT NOT NULL
);
";

impl SqliteDb {
    pub(crate) fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create db dir: {e}"))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("open db: {e}"))?;
        conn.execute_batch(INIT_SCHEMA_SQL)
            .and_then(|()| conn.execute_batch(channel_keys::SCHEMA))
            .map_err(|e| format!("init schema: {e}"))?;
        let _ = conn.execute(
            "ALTER TABLE workspace_members ADD COLUMN channel_scope TEXT",
            [],
        );
        let _ = conn.execute("ALTER TABLE sessions ADD COLUMN last_used_at TEXT", []);
        let _ = conn.execute(
            "ALTER TABLE channel_invites ADD COLUMN joiner_enrollment_nonce TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE channel_invites ADD COLUMN joiner_enrollment_expires_at TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE channel_invites ADD COLUMN joiner_enrollment_signature_b64 TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE devices ADD COLUMN account_id TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE workspaces ADD COLUMN storage_limit_bytes INTEGER",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE blobs ADD COLUMN account_id TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE devices ADD COLUMN kind TEXT NOT NULL DEFAULT 'unknown'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE push_subscriptions ADD COLUMN last_alert_seq_id INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute("ALTER TABLE blobs ADD COLUMN stored_bytes INTEGER", []);
        pairing::migrate(&conn)?;
        device_removal::migrate(&conn)?;
        owner_keys::migrate(&conn)?;
        billing::migrate(&conn)?;
        activity::prepare(&conn, &Timestamp::now().format_ymd())?;
        conn.execute(ASSIGN_UNOWNED_DEVICES, [])
            .map_err(|e| format!("assign unowned devices: {e}"))?;
        conn.execute(
            "UPDATE sessions SET last_used_at = ?1 WHERE last_used_at IS NULL",
            params![Timestamp::now().to_rfc3339()],
        )
        .map_err(|e| format!("backfill session last use: {e}"))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        self.conn
            .lock()
            .map_err(|_| "database mutex poisoned".to_owned())
    }

    pub(crate) fn create_account(
        &self,
        email: &str,
        password_hash: &str,
        token_hash: &str,
    ) -> Result<String, String> {
        let account_id = Uuid::now_v7().to_string();
        let now = Timestamp::now().to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO accounts (account_id, email, password_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![account_id, email, password_hash, now],
        )
        .map_err(|e| format!("account creation failed: {e}"))?;
        conn.execute(
            "INSERT INTO sessions (token_hash, account_id, created_at, last_used_at)
             VALUES (?1, ?2, ?3, ?3)",
            params![token_hash, account_id, now],
        )
        .map_err(|e| format!("session creation failed: {e}"))?;
        Ok(account_id)
    }

    pub(crate) fn find_account_by_email(
        &self,
        email: &str,
    ) -> Result<Option<(String, String)>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT account_id, password_hash FROM accounts WHERE email = ?1",
            params![email],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|e| format!("query account: {e}"))
    }

    pub(crate) fn find_account_by_identity(
        &self,
        provider: &str,
        subject: &str,
    ) -> Result<Option<(String, String)>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT a.account_id, a.email FROM account_identities i
             JOIN accounts a ON a.account_id = i.account_id
             WHERE i.provider = ?1 AND i.subject = ?2",
            params![provider, subject],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|e| format!("query identity: {e}"))
    }

    pub(crate) fn create_account_with_identity(
        &self,
        provider: &str,
        subject: &str,
        email: &str,
    ) -> Result<Option<String>, String> {
        let account_id = Uuid::now_v7().to_string();
        let now = Timestamp::now().to_rfc3339();
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|e| format!("begin tx: {e}"))?;
        let created = tx
            .execute(
                "INSERT INTO accounts (account_id, email, password_hash, created_at)
                 VALUES (?1, ?2, ?3, ?4) ON CONFLICT (email) DO NOTHING",
                params![account_id, email, NO_PASSWORD, now],
            )
            .map_err(|e| format!("account creation failed: {e}"))?;
        if created == 0 {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO account_identities (provider, subject, account_id, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![provider, subject, account_id, now],
        )
        .map_err(|e| format!("identity creation failed: {e}"))?;
        tx.commit().map_err(|e| format!("commit tx: {e}"))?;
        Ok(Some(account_id))
    }

    pub(crate) fn link_identity(
        &self,
        provider: &str,
        subject: &str,
        account_id: &str,
    ) -> Result<(), String> {
        self.lock()?
            .execute(
                "INSERT INTO account_identities (provider, subject, account_id, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![provider, subject, account_id, Timestamp::now().to_rfc3339()],
            )
            .map_err(|e| format!("identity creation failed: {e}"))?;
        Ok(())
    }

    pub(crate) fn create_session(&self, account_id: &str, token_hash: &str) -> Result<(), String> {
        let now = Timestamp::now().to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO sessions (token_hash, account_id, created_at, last_used_at)
             VALUES (?1, ?2, ?3, ?3)",
            params![token_hash, account_id, now],
        )
        .map_err(|e| format!("insert session: {e}"))?;
        Ok(())
    }

    pub(crate) fn session_account(
        &self,
        token_hash: &str,
        cutoffs: &SessionCutoffs,
    ) -> Result<Option<String>, String> {
        self.lock()?
            .query_row(
                "SELECT account_id FROM sessions WHERE token_hash = ?1 AND last_used_at > ?2",
                params![token_hash, cutoffs.expired],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("auth token lookup: {e}"))
    }

    pub(crate) fn authenticate_token(
        &self,
        token_hash: &str,
        cutoffs: &SessionCutoffs,
    ) -> Result<Option<String>, String> {
        let account_id = self.session_account(token_hash, cutoffs)?;
        if account_id.is_some() {
            self.lock()?
                .execute(
                    "UPDATE sessions SET last_used_at = ?1 WHERE token_hash = ?2 AND last_used_at <= ?3",
                    params![cutoffs.now, token_hash, cutoffs.stale],
                )
                .map_err(|e| format!("update session last use: {e}"))?;
        }
        Ok(account_id)
    }

    #[cfg(test)]
    pub(crate) fn set_session_last_use(&self, token_hash: &str, at: &str) -> Result<(), String> {
        self.lock()?
            .execute(
                "UPDATE sessions SET last_used_at = ?1 WHERE token_hash = ?2",
                params![at, token_hash],
            )
            .map(|_| ())
            .map_err(|e| format!("set session last use: {e}"))
    }

    pub(crate) fn delete_session(&self, token_hash: &str) -> Result<(), String> {
        self.lock()?
            .execute(
                "DELETE FROM sessions WHERE token_hash = ?1",
                params![token_hash],
            )
            .map_err(|e| format!("delete session: {e}"))?;
        Ok(())
    }

    pub(crate) fn save_push_subscription(
        &self,
        token_hash: &str,
        device_id: &str,
        target: &PushTarget,
    ) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("begin push subscription: {e}"))?;
        tx.execute(
            "DELETE FROM push_subscriptions WHERE push_token = ?1 OR session_token_hash = ?2",
            params![target.token, token_hash],
        )
        .map_err(|e| format!("replace push subscription: {e}"))?;
        tx.execute(
            "INSERT INTO push_subscriptions
                 (session_token_hash, push_token, environment, device_id, last_alert_seq_id, created_at)
             VALUES (?1, ?2, ?3, ?4, COALESCE((SELECT MAX(seq_id) FROM envelopes), 0), ?5)",
            params![
                token_hash,
                target.token,
                target.environment.as_str(),
                device_id,
                Timestamp::now().to_rfc3339()
            ],
        )
        .map_err(|e| format!("insert push subscription: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit push subscription: {e}"))
    }

    pub(crate) fn delete_push_subscription(&self, token_hash: &str) -> Result<(), String> {
        self.lock()?
            .execute(
                "DELETE FROM push_subscriptions WHERE session_token_hash = ?1",
                params![token_hash],
            )
            .map(|_| ())
            .map_err(|e| format!("delete push subscription: {e}"))
    }

    pub(crate) fn delete_push_token(&self, push_token: &str) -> Result<(), String> {
        self.lock()?
            .execute(
                "DELETE FROM push_subscriptions WHERE push_token = ?1",
                params![push_token],
            )
            .map(|_| ())
            .map_err(|e| format!("delete push token: {e}"))
    }

    pub(crate) fn push_targets(
        &self,
        message: &NewMessage,
        cutoffs: &SessionCutoffs,
    ) -> Result<Vec<PushTarget>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT p.push_token, p.environment FROM push_subscriptions p
                 JOIN sessions s ON s.token_hash = p.session_token_hash
                 JOIN workspace_members m ON m.account_id = s.account_id
                 WHERE m.workspace_id = ?1 AND COALESCE(m.channel_scope, '') IN ('', ?2)
                   AND p.device_id <> ?3 AND s.last_used_at > ?4
                   AND NOT EXISTS (
                       SELECT 1 FROM devices d
                       WHERE d.workspace_id = m.workspace_id
                         AND d.device_id = p.device_id
                         AND d.removed_at IS NOT NULL
                   )",
            )
            .map_err(|e| format!("prepare push targets: {e}"))?;
        let rows = stmt
            .query_map(
                params![
                    message.workspace_id,
                    message.channel_id,
                    message.from_device,
                    cutoffs.expired
                ],
                |row| Ok(PushTarget::from_row(row.get(0)?, &row.get::<_, String>(1)?)),
            )
            .map_err(|e| format!("query push targets: {e}"))?;
        rows.collect::<Result<_, _>>()
            .map_err(|e| format!("read push targets: {e}"))
    }

    pub(crate) fn issue_push_ticket(
        &self,
        push_token: &str,
        ticket_hash: &str,
        now: Timestamp,
        expires_at: i64,
        cutoffs: &SessionCutoffs,
    ) -> Result<Option<IssuedPushTicket>, String> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("begin push ticket: {e}"))?;
        let _ = tx.execute(
            "DELETE FROM push_tickets WHERE expires_at <= ?1",
            params![now.timestamp()],
        );
        let sub: Option<(String, i64, String, String)> = tx
            .query_row(
                "SELECT p.session_token_hash, p.last_alert_seq_id, p.device_id, s.account_id
                 FROM push_subscriptions p
                 JOIN sessions s ON s.token_hash = p.session_token_hash
                 WHERE p.push_token = ?1 AND s.last_used_at > ?2",
                params![push_token, cutoffs.expired],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|e| format!("lookup push subscription: {e}"))?;
        let Some((session_token_hash, after_seq_id, device_id, account_id)) = sub else {
            return Ok(None);
        };
        let up_to_seq_id: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(e.seq_id), ?3)
                 FROM envelopes e
                 JOIN workspace_members m
                   ON m.workspace_id = e.workspace_id
                  AND m.account_id = ?1
                 WHERE e.seq_id > ?3
                   AND COALESCE(m.channel_scope, '') IN ('', e.channel_id)
                   AND e.sender_device_id <> ?2
                   AND NOT EXISTS (
                       SELECT 1 FROM devices d
                       WHERE d.workspace_id = e.workspace_id
                         AND d.device_id = ?2
                         AND d.removed_at IS NOT NULL
                   )",
                params![account_id, device_id, after_seq_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("compute push cursor: {e}"))?;
        tx.execute(
            "INSERT INTO push_tickets
                 (ticket_hash, session_token_hash, after_seq_id, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                ticket_hash,
                session_token_hash,
                after_seq_id,
                now.to_rfc3339(),
                expires_at
            ],
        )
        .map_err(|e| format!("insert push ticket: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit push ticket: {e}"))?;
        Ok(Some(IssuedPushTicket {
            session_token_hash,
            up_to_seq_id,
        }))
    }

    pub(crate) fn advance_push_alert_cursor(
        &self,
        session_token_hash: &str,
        up_to_seq_id: i64,
    ) -> Result<(), String> {
        self.lock()?
            .execute(
                "UPDATE push_subscriptions
                 SET last_alert_seq_id = MAX(last_alert_seq_id, ?2)
                 WHERE session_token_hash = ?1",
                params![session_token_hash, up_to_seq_id],
            )
            .map(|_| ())
            .map_err(|e| format!("advance push alert cursor: {e}"))
    }

    pub(crate) fn delete_push_ticket(&self, ticket_hash: &str) -> Result<(), String> {
        self.lock()?
            .execute(
                "DELETE FROM push_tickets WHERE ticket_hash = ?1",
                params![ticket_hash],
            )
            .map(|_| ())
            .map_err(|e| format!("delete push ticket: {e}"))
    }

    pub(crate) fn push_ticket_envelopes(
        &self,
        ticket_hash: &str,
        now_secs: i64,
        cutoffs: &SessionCutoffs,
    ) -> Result<Option<Vec<WireEnvelope>>, String> {
        let conn = self.lock()?;
        let row: Option<(i64, String, String)> = conn
            .query_row(
                "SELECT t.after_seq_id, p.device_id, s.account_id
                 FROM push_tickets t
                 JOIN push_subscriptions p ON p.session_token_hash = t.session_token_hash
                 JOIN sessions s ON s.token_hash = p.session_token_hash
                 WHERE t.ticket_hash = ?1
                   AND t.expires_at > ?2
                   AND s.last_used_at > ?3",
                params![ticket_hash, now_secs, cutoffs.expired],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|e| format!("lookup push ticket: {e}"))?;
        let Some((after_seq_id, device_id, account_id)) = row else {
            return Ok(None);
        };
        let device_fully_removed: bool = conn
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM devices
                     WHERE device_id = ?1 AND account_id = ?2 AND removed_at IS NOT NULL
                 ) AND NOT EXISTS(
                     SELECT 1 FROM devices
                     WHERE device_id = ?1 AND account_id = ?2 AND removed_at IS NULL
                 )",
                params![device_id, account_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("check removed push device: {e}"))?;
        if device_fully_removed {
            return Ok(None);
        }
        let mut stmt = conn
            .prepare(
                "SELECT e.seq_id, e.protocol_version, e.workspace_id, e.channel_id, e.message_id,
                        e.sender_device_id, e.key_epoch, e.nonce_b64, e.ciphertext_b64,
                        e.signature_b64, e.created_at
                 FROM envelopes e
                 JOIN workspace_members m
                   ON m.workspace_id = e.workspace_id
                  AND m.account_id = ?1
                 WHERE e.seq_id > ?2
                   AND COALESCE(m.channel_scope, '') IN ('', e.channel_id)
                   AND e.sender_device_id <> ?3
                   AND NOT EXISTS (
                       SELECT 1 FROM devices d
                       WHERE d.workspace_id = e.workspace_id
                         AND d.device_id = ?3
                         AND d.removed_at IS NOT NULL
                   )
                 ORDER BY e.seq_id DESC
                 LIMIT ?4",
            )
            .map_err(|e| format!("prepare push ticket envelopes: {e}"))?;
        let rows = stmt
            .query_map(
                params![account_id, after_seq_id, device_id, MAX_TICKET_ENVELOPES],
                row_to_envelope,
            )
            .map_err(|e| format!("query push ticket envelopes: {e}"))?;
        let mut envelopes: Vec<WireEnvelope> = rows
            .collect::<Result<_, _>>()
            .map_err(|e| format!("read push ticket envelopes: {e}"))?;
        envelopes.reverse();
        Ok(Some(envelopes))
    }

    pub(crate) fn purge_expired_push_tickets(&self, now_secs: i64) -> Result<u64, String> {
        let deleted = self
            .lock()?
            .execute(
                "DELETE FROM push_tickets WHERE expires_at <= ?1",
                params![now_secs],
            )
            .map_err(|e| format!("sweep push tickets: {e}"))?;
        Ok(u64::try_from(deleted).unwrap_or(0))
    }

    pub(crate) fn purge_expired_sessions(&self, cutoffs: &SessionCutoffs) -> Result<u64, String> {
        let deleted = self
            .lock()?
            .execute(
                "DELETE FROM sessions WHERE last_used_at <= ?1",
                params![cutoffs.expired],
            )
            .map_err(|e| format!("sweep sessions: {e}"))?;
        Ok(u64::try_from(deleted).unwrap_or(0))
    }

    pub(crate) fn create_workspace(
        &self,
        account_id: &str,
        name: &str,
    ) -> Result<WorkspaceSummary, CreateWorkspaceError> {
        let workspace_id = Uuid::now_v7().to_string();
        let now = Timestamp::now();
        let now_str = now.to_rfc3339();
        let conn = self.lock()?;
        let owned: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM workspaces WHERE owner_account_id = ?1",
                params![account_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("count workspaces: {e}"))?;
        if owned >= MAX_OWNED_WORKSPACES {
            return Err(CreateWorkspaceError::TooMany);
        }
        conn.execute(
            "INSERT INTO workspaces (workspace_id, owner_account_id, name, created_at, storage_limit_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![workspace_id, account_id, name, now_str, NEW_WORKSPACE_LIMIT_BYTES],
        )
        .map_err(|e| format!("insert workspace: {e}"))?;
        conn.execute(
            "INSERT INTO workspace_members (workspace_id, account_id, channel_scope) VALUES (?1, ?2, NULL)",
            params![workspace_id, account_id],
        )
        .map_err(|e| format!("insert workspace member: {e}"))?;
        Ok(WorkspaceSummary {
            workspace_id,
            name: name.to_owned(),
            retention: RetentionPolicy::Ephemeral,
            channel_scope: None,
            created_at: now,
        })
    }

    pub(crate) fn list_workspaces(
        &self,
        account_id: &str,
    ) -> Result<Vec<WorkspaceSummary>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT w.workspace_id, w.name, w.retention_mode, w.retention_ttl_hours, m.channel_scope, w.created_at
                 FROM workspaces w
                 INNER JOIN workspace_members m ON m.workspace_id = w.workspace_id
                 WHERE m.account_id = ?1
                 ORDER BY w.created_at DESC",
            )
            .map_err(|e| format!("prepare list_workspaces: {e}"))?;
        let rows = stmt
            .query_map(params![account_id], |row| {
                let mode: String = row.get(2)?;
                let ttl: i64 = row.get(3)?;
                let ts: String = row.get(5)?;
                let created_at = Timestamp::parse_rfc3339(&ts).unwrap_or_else(|_| Timestamp::now());
                let retention = match mode.as_str() {
                    "ttl_hours" => RetentionPolicy::TtlHours {
                        hours: u32::try_from(ttl).unwrap_or(168),
                    },
                    "retain_until_cleared" => RetentionPolicy::RetainUntilCleared,
                    _ => RetentionPolicy::Ephemeral,
                };
                Ok(WorkspaceSummary {
                    workspace_id: row.get(0)?,
                    name: row.get(1)?,
                    retention,
                    channel_scope: row.get(4)?,
                    created_at,
                })
            })
            .map_err(|e| format!("query workspaces: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("collect workspaces: {e}"))
    }

    pub(crate) fn set_retention_policy(
        &self,
        workspace_id: &str,
        policy: RetentionPolicy,
    ) -> Result<(), String> {
        let (mode, ttl_hours): (&str, i64) = match policy {
            RetentionPolicy::Ephemeral => ("ephemeral", 168),
            RetentionPolicy::TtlHours { hours } => ("ttl_hours", i64::from(hours.max(1))),
            RetentionPolicy::RetainUntilCleared => ("retain_until_cleared", 0),
        };
        let conn = self.lock()?;
        conn.execute(
            "UPDATE workspaces SET retention_mode = ?1, retention_ttl_hours = ?2 WHERE workspace_id = ?3",
            params![mode, ttl_hours, workspace_id],
        )
        .map_err(|e| format!("update retention: {e}"))?;
        Ok(())
    }

    pub(crate) fn ack_device_delivery(
        &self,
        workspace_id: &str,
        account_id: &str,
        device_id: &str,
        seq_id: i64,
    ) -> Result<u64, ReceiptError> {
        if seq_id <= 0 {
            return Err(ReceiptError::InvalidNumber);
        }
        let conn = self.lock().map_err(ReceiptError::Database)?;
        // Clamp acked_seq_id to the workspace's highest persisted envelope seq_id so a client
        // cannot poison future ephemeral deliveries with an artificially huge seq_id.
        let max_seq: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(seq_id), 0) FROM envelopes WHERE workspace_id = ?1",
                params![workspace_id],
                |r| r.get(0),
            )
            .map_err(|e| ReceiptError::Database(format!("query max seq_id: {e}")))?;
        let effective_seq = seq_id.min(max_seq);

        let updated = conn
            .execute(
                "UPDATE devices
                 SET acked_seq_id = MAX(acked_seq_id, ?1)
                 WHERE workspace_id = ?2 AND device_id = ?3
                   AND account_id = ?4",
                params![effective_seq, workspace_id, device_id, account_id],
            )
            .map_err(|e| ReceiptError::Database(format!("update acked_seq_id: {e}")))?;
        if updated == 0 {
            return Err(ReceiptError::NotYourDevice);
        }

        let mode: Option<String> = conn
            .query_row(
                "SELECT retention_mode FROM workspaces WHERE workspace_id = ?1",
                params![workspace_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ReceiptError::Database(format!("query retention_mode: {e}")))?;

        if mode.as_deref() != Some("ephemeral") {
            return Ok(0);
        }

        let min_acked: Option<i64> = conn
            .query_row(
                "SELECT MIN(acked_seq_id) FROM devices WHERE workspace_id = ?1",
                params![workspace_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ReceiptError::Database(format!("query min_acked: {e}")))?
            .flatten();

        let Some(floor_seq) = min_acked else {
            return Ok(0);
        };
        if floor_seq <= 0 {
            return Ok(0);
        }

        let purged = conn
            .execute(
                "DELETE FROM envelopes WHERE workspace_id = ?1 AND seq_id <= ?2",
                params![workspace_id, floor_seq],
            )
            .map_err(|e| ReceiptError::Database(format!("purge acked envelopes: {e}")))?;
        Ok(u64::try_from(purged).unwrap_or(0))
    }

    pub(crate) fn purge_expired(&self) -> Result<(u64, u64), String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT workspace_id, retention_ttl_hours FROM workspaces
                 WHERE retention_mode IN ('ephemeral', 'ttl_hours') AND retention_ttl_hours > 0",
            )
            .map_err(|e| format!("prepare purge_expired: {e}"))?;
        let targets: Vec<(String, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| format!("query ttl workspaces: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("collect ttl workspaces: {e}"))?;

        let mut purged_envs = 0u64;
        let mut purged_blobs = 0u64;
        for (ws_id, ttl_hours) in targets {
            let cutoff = (Timestamp::now() - time::Duration::hours(ttl_hours)).to_rfc3339();
            let e_del = conn
                .execute(
                    "DELETE FROM envelopes WHERE workspace_id = ?1 AND created_at < ?2",
                    params![ws_id, cutoff],
                )
                .map_err(|e| format!("sweep envelopes: {e}"))?;
            let b_del = conn
                .execute(
                    crate::billing::DELETE_EXPIRED_FILES,
                    params![ws_id, cutoff, Timestamp::now().timestamp()],
                )
                .map_err(|e| format!("sweep blobs: {e}"))?;
            purged_envs += u64::try_from(e_del).unwrap_or(0);
            purged_blobs += u64::try_from(b_del).unwrap_or(0);
        }
        Ok((purged_envs, purged_blobs))
    }

    pub(crate) fn member_scope(
        &self,
        workspace_id: &str,
        account_id: &str,
    ) -> Result<Option<MemberScope>, String> {
        let conn = self.lock()?;
        let row: Option<Option<String>> = conn
            .query_row(
                "SELECT channel_scope FROM workspace_members WHERE workspace_id = ?1 AND account_id = ?2",
                params![workspace_id, account_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("membership check: {e}"))?;
        Ok(row.map(|scope| match scope {
            Some(ch) if !ch.is_empty() => MemberScope::ChannelOnly(ch),
            _ => MemberScope::Full,
        }))
    }

    pub(crate) fn register_device(
        &self,
        workspace_id: &str,
        account_id: &str,
        req: &RegisterDeviceRequest,
    ) -> Result<DeviceRegistration, RegisterDeviceError> {
        let now = Timestamp::now();
        let now_str = now.to_rfc3339();
        let conn = self.lock().map_err(RegisterDeviceError::Database)?;
        if !account_exists(&conn, account_id).map_err(RegisterDeviceError::Database)? {
            return Err(RegisterDeviceError::AccountDeleted);
        }
        // One statement, so two accounts registering the same device cannot both succeed.
        let stored: Option<(String, Option<String>)> = conn
            .query_row(
                "INSERT INTO devices (
                     device_id, workspace_id, account_id, label, ed25519_public_b64,
                     x25519_public_b64, created_at, kind, keys_signature_b64
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(workspace_id, device_id) DO UPDATE SET label = excluded.label,
                     kind = CASE excluded.kind WHEN 'unknown' THEN devices.kind ELSE excluded.kind END,
                     keys_signature_b64 = CASE
                         WHEN devices.ed25519_public_b64 = excluded.ed25519_public_b64
                          AND devices.x25519_public_b64 = excluded.x25519_public_b64
                         THEN COALESCE(excluded.keys_signature_b64, devices.keys_signature_b64)
                         ELSE devices.keys_signature_b64
                     END
                 WHERE devices.account_id = excluded.account_id AND devices.removed_at IS NULL
                 RETURNING kind, keys_signature_b64",
                params![
                    req.device_id,
                    workspace_id,
                    account_id,
                    req.label,
                    req.ed25519_public_b64,
                    req.x25519_public_b64,
                    now_str,
                    req.kind.as_str(),
                    req.keys_signature_b64,
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| RegisterDeviceError::Database(format!("register device: {e}")))?;
        let Some((kind, keys_signature_b64)) = stored else {
            if device_removal::is_removed(&conn, workspace_id, &req.device_id)
                .map_err(RegisterDeviceError::Database)?
            {
                return Err(RegisterDeviceError::Removed);
            }
            return Err(RegisterDeviceError::OwnedByAnotherAccount);
        };
        Ok(DeviceRegistration {
            device_id: req.device_id.clone(),
            workspace_id: workspace_id.to_owned(),
            label: req.label.clone(),
            ed25519_public_b64: req.ed25519_public_b64.clone(),
            x25519_public_b64: req.x25519_public_b64.clone(),
            created_at: now,
            kind: DeviceKind::from_stored(&kind),
            is_removed: false,
            keys_signature_b64,
        })
    }

    pub(crate) fn list_devices(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<DeviceRegistration>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT device_id, workspace_id, label, ed25519_public_b64, x25519_public_b64, created_at, kind,
                        removed_at IS NOT NULL, keys_signature_b64
                 FROM devices WHERE workspace_id = ?1 AND NOT lacks_key ORDER BY created_at ASC",
            )
            .map_err(|e| format!("prepare list_devices: {e}"))?;
        let rows = stmt
            .query_map(params![workspace_id], |row| {
                let ts: String = row.get(5)?;
                let created_at = Timestamp::parse_rfc3339(&ts).unwrap_or_else(|_| Timestamp::now());
                Ok(DeviceRegistration {
                    device_id: row.get(0)?,
                    workspace_id: row.get(1)?,
                    label: row.get(2)?,
                    ed25519_public_b64: row.get(3)?,
                    x25519_public_b64: row.get(4)?,
                    created_at,
                    kind: DeviceKind::from_stored(&row.get::<_, String>(6)?),
                    is_removed: row.get(7)?,
                    keys_signature_b64: row.get(8)?,
                })
            })
            .map_err(|e| format!("query devices: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("collect devices: {e}"))
    }

    pub(crate) fn create_channel_invite(
        &self,
        workspace_id: &str,
        channel_id: &str,
        req: &CreateChannelInviteRequest,
    ) -> Result<ChannelInvite, String> {
        let invite_code = generate_invite_code();
        let now = Timestamp::now();
        let now_str = now.to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO channel_invites (
                invite_code, workspace_id, channel_id, inviter_device_id, inviter_label,
                inviter_ed25519_public_b64, inviter_x25519_public_b64,
                wakeup_policy, max_turns, status, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'pending', ?10)",
            params![
                invite_code,
                workspace_id,
                channel_id,
                req.inviter_device_id,
                req.inviter_label,
                req.inviter_ed25519_public_b64,
                req.inviter_x25519_public_b64,
                req.wakeup_policy,
                i64::from(req.max_turns),
                now_str
            ],
        )
        .map_err(|e| format!("create channel invite: {e}"))?;
        Ok(ChannelInvite {
            invite_code,
            workspace_id: workspace_id.to_owned(),
            channel_id: channel_id.to_owned(),
            inviter_device_id: req.inviter_device_id.clone(),
            inviter_label: req.inviter_label.clone(),
            inviter_ed25519_public_b64: req.inviter_ed25519_public_b64.clone(),
            inviter_x25519_public_b64: req.inviter_x25519_public_b64.clone(),
            wakeup_policy: req.wakeup_policy.clone(),
            max_turns: req.max_turns,
            status: "pending".to_owned(),
            joiner_account_id: None,
            joiner_device_id: None,
            joiner_label: None,
            joiner_ed25519_public_b64: None,
            joiner_x25519_public_b64: None,
            joiner_enrollment_nonce: None,
            joiner_enrollment_expires_at: None,
            joiner_enrollment_signature_b64: None,
            grant: None,
            created_at: now,
        })
    }

    pub(crate) fn get_channel_invite(
        &self,
        invite_code: &str,
    ) -> Result<Option<ChannelInvite>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT invite_code, workspace_id, channel_id, inviter_device_id, inviter_label,
                    inviter_ed25519_public_b64, inviter_x25519_public_b64,
                    wakeup_policy, max_turns, status,
                    joiner_account_id, joiner_device_id, joiner_label,
                    joiner_ed25519_public_b64, joiner_x25519_public_b64,
                    grant_json, created_at,
                    joiner_enrollment_nonce, joiner_enrollment_expires_at,
                    joiner_enrollment_signature_b64
             FROM channel_invites WHERE invite_code = ?1",
            params![invite_code],
            row_to_invite,
        )
        .optional()
        .map_err(|e| format!("get channel invite: {e}"))
    }

    pub(crate) fn list_channel_invites(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ChannelInvite>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT invite_code, workspace_id, channel_id, inviter_device_id, inviter_label,
                        inviter_ed25519_public_b64, inviter_x25519_public_b64,
                        wakeup_policy, max_turns, status,
                        joiner_account_id, joiner_device_id, joiner_label,
                        joiner_ed25519_public_b64, joiner_x25519_public_b64,
                        grant_json, created_at,
                        joiner_enrollment_nonce, joiner_enrollment_expires_at,
                        joiner_enrollment_signature_b64
                 FROM channel_invites WHERE workspace_id = ?1 ORDER BY created_at DESC",
            )
            .map_err(|e| format!("prepare list_channel_invites: {e}"))?;
        let rows = stmt
            .query_map(params![workspace_id], row_to_invite)
            .map_err(|e| format!("query channel invites: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("collect channel invites: {e}"))
    }

    pub(crate) fn accept_channel_invite(
        &self,
        invite_code: &str,
        joiner_account_id: &str,
        req: &AcceptChannelInviteRequest,
    ) -> Result<ChannelInvite, String> {
        {
            let conn = self.lock()?;
            if !account_exists(&conn, joiner_account_id)? {
                return Err(ACCOUNT_DELETED.into());
            }
            let updated = conn
                .execute(
                    "UPDATE channel_invites
                     SET status = 'accepted',
                         joiner_account_id = ?1,
                         joiner_device_id = ?2,
                         joiner_label = ?3,
                         joiner_ed25519_public_b64 = ?4,
                         joiner_x25519_public_b64 = ?5,
                         joiner_enrollment_nonce = ?6,
                         joiner_enrollment_expires_at = ?7,
                         joiner_enrollment_signature_b64 = ?8
                     WHERE invite_code = ?9 AND status = 'pending'",
                    params![
                        joiner_account_id,
                        req.device_id,
                        req.label,
                        req.ed25519_public_b64,
                        req.x25519_public_b64,
                        req.enrollment_nonce,
                        req.enrollment_expires_at,
                        req.enrollment_signature_b64,
                        invite_code
                    ],
                )
                .map_err(|e| format!("accept channel invite: {e}"))?;
            if updated == 0 {
                return Err("invite not found or already accepted/granted".into());
            }
        }
        self.get_channel_invite(invite_code)?
            .ok_or_else(|| "invite disappeared".into())
    }

    pub(crate) fn grant_channel_invite(
        &self,
        invite_code: &str,
        grant: &RelayChannelKeyGrant,
    ) -> Result<ChannelInvite, String> {
        let existing = self
            .get_channel_invite(invite_code)?
            .ok_or_else(|| "invite not found".to_owned())?;
        if existing.status != "accepted" {
            return Err("invite is not in accepted state".to_owned());
        }
        if grant.workspace_id != existing.workspace_id
            || grant.channel_id != existing.channel_id
            || existing.joiner_device_id.as_deref() != Some(grant.recipient_device_id.as_str())
        {
            return Err("channel grant does not match enrolled invite recipient".to_owned());
        }
        let joiner_account_id = existing
            .joiner_account_id
            .clone()
            .ok_or_else(|| "invite has not been accepted by a joiner yet".to_owned())?;
        let grant_json = serde_json::to_string(grant).map_err(|e| format!("encode grant: {e}"))?;
        let now_str = Timestamp::now().to_rfc3339();

        {
            let conn = self.lock()?;
            let updated = conn
                .execute(
                    "UPDATE channel_invites SET status = 'granted', grant_json = ?1
                     WHERE invite_code = ?2 AND status = 'accepted'",
                    params![grant_json, invite_code],
                )
                .map_err(|e| format!("save channel grant: {e}"))?;
            if updated == 0 {
                return Err("invite already granted".to_owned());
            }

            conn.execute(
                "INSERT INTO workspace_members (workspace_id, account_id, channel_scope)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(workspace_id, account_id) DO NOTHING",
                params![
                    existing.workspace_id,
                    joiner_account_id,
                    existing.channel_id
                ],
            )
            .map_err(|e| format!("add scoped member: {e}"))?;

            if let (Some(dev_id), Some(label), Some(ed_b64), Some(x_b64)) = (
                &existing.joiner_device_id,
                &existing.joiner_label,
                &existing.joiner_ed25519_public_b64,
                &existing.joiner_x25519_public_b64,
            ) {
                let _ = conn.execute(
                    "INSERT INTO devices (device_id, workspace_id, account_id, label, ed25519_public_b64, x25519_public_b64, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(workspace_id, device_id) DO UPDATE SET label = excluded.label
                     WHERE devices.account_id = excluded.account_id",
                    params![dev_id, existing.workspace_id, joiner_account_id, label, ed_b64, x_b64, now_str],
                );
            }
        }

        self.get_channel_invite(invite_code)?
            .ok_or_else(|| "invite disappeared".into())
    }

    pub(crate) fn message_bytes(&self, workspace_id: &str) -> Result<i64, String> {
        self.lock()?
            .query_row(
                "SELECT COALESCE(SUM(OCTET_LENGTH(ciphertext_b64) + ?2), 0)
                 FROM envelopes WHERE workspace_id = ?1",
                params![workspace_id, MESSAGE_OVERHEAD_BYTES],
                |row| row.get(0),
            )
            .map_err(|e| format!("measure messages: {e}"))
    }

    pub(crate) fn has_message(&self, workspace_id: &str, message_id: &str) -> Result<bool, String> {
        self.lock()?
            .query_row(
                "SELECT EXISTS (
                     SELECT 1 FROM envelopes WHERE workspace_id = ?1 AND message_id = ?2)",
                params![workspace_id, message_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("query message: {e}"))
    }

    pub(crate) fn insert_envelope(
        &self,
        req: &PublishEnvelopeRequest,
        account_id: &str,
    ) -> Result<WireEnvelope, PublishError> {
        let now = Timestamp::now();
        let now_str = now.to_rfc3339();
        let conn = self.lock()?;
        if !account_exists(&conn, account_id)? {
            return Err(PublishError::AccountDeleted);
        }
        if device_removal::is_removed(&conn, &req.workspace_id, &req.sender_device_id)? {
            return Err(PublishError::DeviceRemoved);
        }
        let stored = conn
            .execute(
                "INSERT INTO envelopes (
                    protocol_version, workspace_id, channel_id, message_id,
                    sender_device_id, key_epoch, nonce_b64, ciphertext_b64, signature_b64, created_at
                 )
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10
                 WHERE NOT EXISTS (
                     SELECT 1 FROM deletions
                     WHERE workspace_id = ?2 AND channel_id = ?3 AND message_id = ?4)
                   AND EXISTS (
                     SELECT 1 FROM workspaces WHERE workspace_id = ?2 AND key_epoch = ?6)
                 ON CONFLICT (workspace_id, message_id) DO NOTHING",
                params![
                    i64::from(req.protocol_version),
                    req.workspace_id,
                    req.channel_id,
                    req.message_id,
                    req.sender_device_id,
                    i64::from(req.key_epoch),
                    req.nonce_b64,
                    req.ciphertext_b64,
                    req.signature_b64,
                    now_str,
                ],
            )
            .map_err(|e| format!("insert envelope: {e}"))?;
        if stored == 0 {
            return Err(why_not_stored(&conn, req, account_id)?);
        }
        let seq_id = conn.last_insert_rowid();
        Ok(WireEnvelope {
            seq_id,
            protocol_version: req.protocol_version,
            workspace_id: req.workspace_id.clone(),
            channel_id: req.channel_id.clone(),
            message_id: req.message_id.clone(),
            sender_device_id: req.sender_device_id.clone(),
            key_epoch: req.key_epoch,
            nonce_b64: req.nonce_b64.clone(),
            ciphertext_b64: req.ciphertext_b64.clone(),
            signature_b64: req.signature_b64.clone(),
            created_at: now,
        })
    }

    pub(crate) fn list_envelopes(
        &self,
        workspace_id: &str,
        channel_id: Option<&str>,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<WireEnvelope>, String> {
        let clamped_limit = limit.clamp(1, 200);
        let conn = self.lock()?;
        let mut out = Vec::new();
        if let Some(ch) = channel_id {
            let mut stmt = conn
                .prepare(
                    "SELECT seq_id, protocol_version, workspace_id, channel_id, message_id,
                            sender_device_id, key_epoch, nonce_b64, ciphertext_b64, signature_b64, created_at
                     FROM envelopes
                     WHERE workspace_id = ?1 AND channel_id = ?2 AND seq_id > ?3
                     ORDER BY seq_id ASC LIMIT ?4",
                )
                .map_err(|e| format!("prepare list_envelopes: {e}"))?;
            let rows = stmt
                .query_map(
                    params![workspace_id, ch, after_seq, clamped_limit],
                    row_to_envelope,
                )
                .map_err(|e| format!("query envelopes: {e}"))?;
            for r in rows {
                out.push(r.map_err(|e| format!("row: {e}"))?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT seq_id, protocol_version, workspace_id, channel_id, message_id,
                            sender_device_id, key_epoch, nonce_b64, ciphertext_b64, signature_b64, created_at
                     FROM envelopes
                     WHERE workspace_id = ?1 AND seq_id > ?2
                     ORDER BY seq_id ASC LIMIT ?3",
                )
                .map_err(|e| format!("prepare list_envelopes: {e}"))?;
            let rows = stmt
                .query_map(
                    params![workspace_id, after_seq, clamped_limit],
                    row_to_envelope,
                )
                .map_err(|e| format!("query envelopes: {e}"))?;
            for r in rows {
                out.push(r.map_err(|e| format!("row: {e}"))?);
            }
        }
        Ok(out)
    }

    pub(crate) fn save_blob(
        &self,
        workspace_id: &str,
        account_id: &str,
        file: NewFile<'_>,
    ) -> Result<String, SaveBlobError> {
        let (ciphertext, stored_bytes) = file.columns();
        let blob_id = Uuid::now_v7().to_string();
        // Held until the file is stored, so no other upload can take the same space.
        let conn = self.lock()?;
        if !account_exists(&conn, account_id)? {
            return Err(SaveBlobError::AccountDeleted);
        }
        let storage = read_storage(&conn, workspace_id)?;
        if !storage.has_room_for(file.size()) {
            return Err(SaveBlobError::Full(storage));
        }
        conn.execute(
            "INSERT INTO blobs (blob_id, workspace_id, account_id, ciphertext, created_at, stored_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                blob_id,
                workspace_id,
                account_id,
                ciphertext,
                Timestamp::now().to_rfc3339(),
                stored_bytes,
            ],
        )
        .map_err(|e| format!("insert blob: {e}"))?;
        Ok(blob_id)
    }

    pub(crate) fn delete_blobs(
        &self,
        workspace_id: &str,
        blob_ids: &[String],
        uploaded_by: Option<&str>,
    ) -> Result<u64, String> {
        let blob_ids =
            serde_json::to_string(blob_ids).map_err(|e| format!("encode blob ids: {e}"))?;
        let deleted = self
            .lock()?
            .execute(
                "DELETE FROM blobs
                 WHERE workspace_id = ?1 AND blob_id IN (SELECT value FROM json_each(?2))
                   AND (?3 IS NULL OR account_id = ?3)",
                params![workspace_id, blob_ids, uploaded_by],
            )
            .map_err(|e| format!("delete blobs: {e}"))?;
        Ok(u64::try_from(deleted).unwrap_or(0))
    }

    pub(crate) fn storage(&self, workspace_id: &str) -> Result<Storage, String> {
        read_storage(&*self.lock()?, workspace_id)
    }

    pub(crate) fn add_transfer(
        &self,
        workspace_id: &str,
        month: &str,
        transfer: Transfer,
    ) -> Result<(), String> {
        self.lock()?
            .execute(
                "INSERT INTO workspace_transfer
                     (workspace_id, month, uploaded_bytes, downloaded_bytes)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (workspace_id, month) DO UPDATE SET
                     uploaded_bytes = uploaded_bytes + excluded.uploaded_bytes,
                     downloaded_bytes = downloaded_bytes + excluded.downloaded_bytes",
                params![
                    workspace_id,
                    month,
                    transfer.uploaded_bytes,
                    transfer.downloaded_bytes
                ],
            )
            .map(|_| ())
            .map_err(|e| format!("add transfer: {e}"))
    }

    pub(crate) fn transfer(&self, workspace_id: &str, month: &str) -> Result<Transfer, String> {
        self.lock()?
            .query_row(
                "SELECT uploaded_bytes, downloaded_bytes FROM workspace_transfer
                 WHERE workspace_id = ?1 AND month = ?2",
                params![workspace_id, month],
                |row| {
                    Ok(Transfer {
                        uploaded_bytes: row.get(0)?,
                        downloaded_bytes: row.get(1)?,
                    })
                },
            )
            .optional()
            .map(Option::unwrap_or_default)
            .map_err(|e| format!("query transfer: {e}"))
    }

    #[cfg(test)]
    pub(crate) fn set_storage_limit(
        &self,
        workspace_id: &str,
        limit_bytes: i64,
    ) -> Result<(), String> {
        self.lock()?
            .execute(
                "UPDATE workspaces SET storage_limit_bytes = ?1 WHERE workspace_id = ?2",
                params![limit_bytes, workspace_id],
            )
            .map(|_| ())
            .map_err(|e| format!("set storage limit: {e}"))
    }

    #[cfg(test)]
    pub(crate) fn set_blobs_created_at(
        &self,
        workspace_id: &str,
        at: Timestamp,
    ) -> Result<(), String> {
        self.lock()?
            .execute(
                "UPDATE blobs SET created_at = ?1 WHERE workspace_id = ?2",
                params![at.to_rfc3339(), workspace_id],
            )
            .map(|_| ())
            .map_err(|e| format!("set blob age: {e}"))
    }

    pub(crate) fn get_blob(
        &self,
        workspace_id: &str,
        blob_id: &str,
    ) -> Result<Option<SavedFile>, String> {
        self.lock()?
            .query_row(
                "SELECT ciphertext, stored_bytes FROM blobs
                 WHERE workspace_id = ?1 AND blob_id = ?2",
                params![workspace_id, blob_id],
                |row| Ok(SavedFile::from_columns(row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("get blob: {e}"))
    }

    /// Those of `blob_ids` that are in the database.
    pub(crate) fn known_blobs(&self, blob_ids: &[String]) -> Result<HashSet<String>, String> {
        let blob_ids =
            serde_json::to_string(blob_ids).map_err(|e| format!("encode blob ids: {e}"))?;
        let conn = self.lock()?;
        let list = || {
            conn.prepare(
                "SELECT blob_id FROM blobs WHERE blob_id IN (SELECT value FROM json_each(?1))",
            )?
            .query_map(params![blob_ids], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()
        };
        list().map_err(|e| format!("query blobs: {e}"))
    }

    pub(crate) fn list_channels(
        &self,
        workspace_id: &str,
        scope: &MemberScope,
    ) -> Result<Vec<ChannelSummary>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT channel_id, COUNT(*), MAX(seq_id), MAX(created_at)
                 FROM envelopes
                 WHERE workspace_id = ?1
                 GROUP BY channel_id
                 ORDER BY MAX(seq_id) DESC",
            )
            .map_err(|e| format!("prepare list_channels: {e}"))?;
        let rows = stmt
            .query_map(params![workspace_id], |row| {
                let ts: String = row.get(3)?;
                let last_message_at =
                    Timestamp::parse_rfc3339(&ts).unwrap_or_else(|_| Timestamp::now());
                Ok(ChannelSummary {
                    channel_id: row.get(0)?,
                    message_count: row.get(1)?,
                    last_seq_id: row.get(2)?,
                    last_message_at,
                })
            })
            .map_err(|e| format!("query channels: {e}"))?;
        let all = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("collect channels: {e}"))?;
        Ok(all
            .into_iter()
            .filter(|c| scope.allows_channel(&c.channel_id))
            .collect())
    }

    /// Deletes a channel's messages, and records it for devices that are not connected.
    pub(crate) fn delete_channel_envelopes(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<u64, String> {
        self.empty_channel(workspace_id, channel_id, |_| Ok(()))
    }

    pub(crate) fn delete_channel(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<u64, String> {
        self.empty_channel(workspace_id, channel_id, |tx| {
            channel_keys::forget_channel(tx, workspace_id, channel_id)
        })
    }

    /// Runs `also` in the same transaction.
    fn empty_channel(
        &self,
        workspace_id: &str,
        channel_id: &str,
        also: impl FnOnce(&Connection) -> Result<(), String>,
    ) -> Result<u64, String> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("begin channel deletion: {e}"))?;
        let deleted = tx
            .execute(
                "DELETE FROM envelopes WHERE workspace_id = ?1 AND channel_id = ?2",
                params![workspace_id, channel_id],
            )
            .map_err(|e| format!("delete channel envelopes: {e}"))?;
        record_deletion(&tx, workspace_id, channel_id, None)?;
        also(&tx)?;
        tx.commit()
            .map_err(|e| format!("commit channel deletion: {e}"))?;
        Ok(u64::try_from(deleted).unwrap_or(0))
    }

    /// Deletes a message, and records it for devices that are not connected.
    ///
    /// The message may already have left the relay while devices still hold a copy. A sender who
    /// may delete any message is believed then; others only if the message was theirs.
    pub(crate) fn delete_envelope(
        &self,
        workspace_id: &str,
        channel_id: &str,
        message_id: &str,
        account_id: &str,
        allow_any_sender: bool,
    ) -> Result<bool, String> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("begin message deletion: {e}"))?;
        let deleted = tx
            .execute(
                "DELETE FROM envelopes
                 WHERE workspace_id = ?1 AND channel_id = ?2 AND message_id = ?3
                   AND (?5 OR EXISTS (
                       SELECT 1 FROM devices d
                       WHERE d.workspace_id = envelopes.workspace_id
                         AND d.device_id = envelopes.sender_device_id
                         AND d.account_id = ?4
                   ))",
                params![
                    workspace_id,
                    channel_id,
                    message_id,
                    account_id,
                    allow_any_sender
                ],
            )
            .map_err(|e| format!("delete envelope: {e}"))?;
        if deleted > 0 || allow_any_sender {
            record_deletion(&tx, workspace_id, channel_id, Some(message_id))?;
        }
        tx.commit()
            .map_err(|e| format!("commit message deletion: {e}"))?;
        Ok(deleted > 0)
    }

    pub(crate) fn list_deletions(
        &self,
        workspace_id: &str,
        channel_id: Option<&str>,
        after_id: i64,
        limit: i64,
    ) -> Result<Vec<DeletionRecord>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT deletion_id, channel_id, message_id, up_to_seq, deleted_at FROM deletions
                 WHERE workspace_id = ?1 AND deletion_id > ?2 AND (?3 IS NULL OR channel_id = ?3)
                 ORDER BY deletion_id LIMIT ?4",
            )
            .map_err(|e| format!("prepare list deletions: {e}"))?;
        let rows = stmt
            .query_map(params![workspace_id, after_id, channel_id, limit], |r| {
                let deleted_at: String = r.get(4)?;
                Ok(DeletionRecord {
                    deletion_id: r.get(0)?,
                    channel_id: r.get(1)?,
                    message_id: r.get(2)?,
                    up_to_seq: r.get(3)?,
                    deleted_at: Timestamp::parse_rfc3339(&deleted_at)
                        .unwrap_or_else(|_| Timestamp::now()),
                })
            })
            .map_err(|e| format!("query deletions: {e}"))?;
        rows.collect::<Result<_, _>>()
            .map_err(|e| format!("read deletions: {e}"))
    }

    pub(crate) fn purge_deletions(&self, before: Timestamp) -> Result<u64, String> {
        let purged = self
            .lock()?
            .execute(
                "DELETE FROM deletions WHERE deleted_at < ?1",
                params![before.to_rfc3339()],
            )
            .map_err(|e| format!("purge deletions: {e}"))?;
        Ok(u64::try_from(purged).unwrap_or(0))
    }
}

/// Only the sender of a message learns that the relay has it.
fn why_not_stored(
    conn: &Connection,
    req: &PublishEnvelopeRequest,
    account_id: &str,
) -> Result<PublishError, String> {
    let own = conn
        .query_row(
            "SELECT seq_id, protocol_version, workspace_id, channel_id, message_id,
                    sender_device_id, key_epoch, nonce_b64, ciphertext_b64, signature_b64, created_at
             FROM envelopes
             WHERE workspace_id = ?1 AND message_id = ?2 AND channel_id = ?3
               AND sender_device_id = ?4
               AND EXISTS (
                   SELECT 1 FROM devices
                   WHERE workspace_id = ?1 AND device_id = ?4 AND account_id = ?5)",
            params![
                req.workspace_id,
                req.message_id,
                req.channel_id,
                req.sender_device_id,
                account_id
            ],
            row_to_envelope,
        )
        .optional()
        .map_err(|e| format!("query own envelope: {e}"))?;
    if let Some(envelope) = own {
        return Ok(PublishError::AlreadySent(Box::new(envelope)));
    }
    let deleted: bool = conn
        .query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM deletions
                 WHERE workspace_id = ?1 AND channel_id = ?2 AND message_id = ?3)",
            params![req.workspace_id, req.channel_id, req.message_id],
            |row| row.get(0),
        )
        .map_err(|e| format!("query deletion: {e}"))?;
    Ok(if deleted {
        PublishError::Deleted
    } else if device_removal::key_epoch(conn, &req.workspace_id)? != i64::from(req.key_epoch) {
        PublishError::KeyReplaced
    } else {
        PublishError::IdTaken
    })
}

fn read_storage(conn: &Connection, workspace_id: &str) -> Result<Storage, String> {
    conn.query_row(
        "SELECT MAX(
                    COALESCE(storage_limit_bytes, ?2),
                    COALESCE((SELECT storage_bytes FROM workspace_billing
                              WHERE workspace_id = ?1), 0)),
                (SELECT COALESCE(SUM(COALESCE(stored_bytes, LENGTH(ciphertext))), 0) FROM blobs
                 WHERE workspace_id = ?1)
         FROM workspaces WHERE workspace_id = ?1",
        params![workspace_id, DEFAULT_LIMIT_BYTES],
        |row| {
            Ok(Storage {
                limit_bytes: row.get(0)?,
                used_bytes: row.get(1)?,
            })
        },
    )
    .map_err(|e| format!("query storage: {e}"))
}

/// Uses the message counter, because the newest messages may already have left the relay.
fn record_deletion(
    conn: &Connection,
    workspace_id: &str,
    channel_id: &str,
    message_id: Option<&str>,
) -> Result<(), String> {
    conn.execute(
        "INSERT INTO deletions (workspace_id, channel_id, message_id, up_to_seq, deleted_at)
         SELECT ?1, ?2, ?3,
                COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'envelopes'), 0), ?4
         WHERE ?3 IS NULL OR NOT EXISTS (
             SELECT 1 FROM deletions
             WHERE workspace_id = ?1 AND channel_id = ?2 AND message_id = ?3)",
        params![
            workspace_id,
            channel_id,
            message_id,
            Timestamp::now().to_rfc3339()
        ],
    )
    .map_err(|e| format!("record deletion: {e}"))?;
    Ok(())
}

fn row_to_envelope(row: &rusqlite::Row<'_>) -> rusqlite::Result<WireEnvelope> {
    let pv: i64 = row.get(1)?;
    let epoch: i64 = row.get(6)?;
    let ts: String = row.get(10)?;
    let created_at = Timestamp::parse_rfc3339(&ts).unwrap_or_else(|_| Timestamp::now());
    Ok(WireEnvelope {
        seq_id: row.get(0)?,
        protocol_version: u8::try_from(pv).unwrap_or(1),
        workspace_id: row.get(2)?,
        channel_id: row.get(3)?,
        message_id: row.get(4)?,
        sender_device_id: row.get(5)?,
        key_epoch: u32::try_from(epoch).unwrap_or(0),
        nonce_b64: row.get(7)?,
        ciphertext_b64: row.get(8)?,
        signature_b64: row.get(9)?,
        created_at,
    })
}

fn row_to_invite(row: &rusqlite::Row<'_>) -> rusqlite::Result<ChannelInvite> {
    let max_turns: i64 = row.get(8)?;
    let grant_json: Option<String> = row.get(15)?;
    let ts: String = row.get(16)?;
    let created_at = Timestamp::parse_rfc3339(&ts).unwrap_or_else(|_| Timestamp::now());
    let grant = grant_json.and_then(|s| serde_json::from_str::<RelayChannelKeyGrant>(&s).ok());
    Ok(ChannelInvite {
        invite_code: row.get(0)?,
        workspace_id: row.get(1)?,
        channel_id: row.get(2)?,
        inviter_device_id: row.get(3)?,
        inviter_label: row.get(4)?,
        inviter_ed25519_public_b64: row.get(5)?,
        inviter_x25519_public_b64: row.get(6)?,
        wakeup_policy: row.get(7)?,
        max_turns: u32::try_from(max_turns).unwrap_or(10),
        status: row.get(9)?,
        joiner_account_id: row.get(10)?,
        joiner_device_id: row.get(11)?,
        joiner_label: row.get(12)?,
        joiner_ed25519_public_b64: row.get(13)?,
        joiner_x25519_public_b64: row.get(14)?,
        joiner_enrollment_nonce: row.get(17)?,
        joiner_enrollment_expires_at: row.get(18)?,
        joiner_enrollment_signature_b64: row.get(19)?,
        grant,
        created_at,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use time::Duration;

    use super::*;

    const TOKEN: &str = "token-hash";

    fn temp_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("rdio-relay-{}.db", Uuid::now_v7()))
    }

    fn db_with_session() -> (SqliteDb, String) {
        let db = SqliteDb::open(&temp_path()).unwrap();
        let account_id = db.create_account("a@example.com", "hash", TOKEN).unwrap();
        (db, account_id)
    }

    fn authenticate_after(db: &SqliteDb, elapsed: Duration) -> Option<String> {
        db.authenticate_token(TOKEN, &SessionCutoffs::at(Timestamp::now() + elapsed))
            .unwrap()
    }

    #[test]
    fn idle_session_expires_and_is_swept() {
        let (db, account_id) = db_with_session();
        assert_eq!(
            db.purge_expired_sessions(&SessionCutoffs::at(Timestamp::now())),
            Ok(0)
        );
        assert_eq!(authenticate_after(&db, Duration::ZERO), Some(account_id));

        let month_later = Duration::days(31);
        assert_eq!(authenticate_after(&db, month_later), None);
        let cutoffs = SessionCutoffs::at(Timestamp::now() + month_later);
        assert_eq!(db.purge_expired_sessions(&cutoffs), Ok(1));
    }

    #[test]
    fn regular_use_keeps_a_session_alive() {
        let (db, account_id) = db_with_session();
        for days in [20, 40, 60] {
            assert_eq!(
                authenticate_after(&db, Duration::days(days)),
                Some(account_id.clone())
            );
        }
    }

    #[test]
    fn deleted_session_stops_working() {
        let (db, _) = db_with_session();
        db.delete_session(TOKEN).unwrap();
        assert_eq!(authenticate_after(&db, Duration::ZERO), None);
    }

    #[test]
    fn sessions_from_before_expiry_existed_get_a_full_idle_period() {
        let path = temp_path();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE accounts (account_id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE,
                 password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
             CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, account_id TEXT NOT NULL,
                 created_at TEXT NOT NULL);
             INSERT INTO accounts VALUES ('acct', 'a@example.com', 'hash', '2020-01-01T00:00:00+00:00');
             INSERT INTO sessions VALUES ('token-hash', 'acct', '2020-01-01T00:00:00+00:00');",
        )
        .unwrap();
        drop(conn);

        let db = SqliteDb::open(&path).unwrap();
        assert_eq!(
            authenticate_after(&db, Duration::days(29)),
            Some("acct".to_owned())
        );
    }

    #[test]
    fn channel_invite_acceptance_is_immutable_and_grant_checks_recipient() {
        let (db, owner_id) = db_with_session();
        let joiner_a = db
            .create_account("a2@example.com", "hash", "tok-a")
            .unwrap();
        let joiner_b = db
            .create_account("b2@example.com", "hash", "tok-b")
            .unwrap();
        let ws = db.create_workspace(&owner_id, "Test WS").unwrap();

        let invite = db
            .create_channel_invite(
                &ws.workspace_id,
                "shared",
                &CreateChannelInviteRequest {
                    inviter_device_id: "inv-dev".into(),
                    inviter_label: "owner-mac".into(),
                    inviter_ed25519_public_b64: "ed-inv".into(),
                    inviter_x25519_public_b64: "x-inv".into(),
                    wakeup_policy: "approve_first".into(),
                    max_turns: 10,
                },
            )
            .unwrap();

        let accepted = db
            .accept_channel_invite(
                &invite.invite_code,
                &joiner_a,
                &AcceptChannelInviteRequest {
                    device_id: "dev-a".into(),
                    label: "alex".into(),
                    ed25519_public_b64: "ed-a".into(),
                    x25519_public_b64: "x-a".into(),
                    enrollment_nonce: "0123456789abcdef0123456789abcdef".into(),
                    enrollment_expires_at: (Timestamp::now() + Duration::hours(1)).to_rfc3339(),
                    enrollment_signature_b64: "sig-a".into(),
                },
            )
            .unwrap();
        assert_eq!(accepted.joiner_device_id.as_deref(), Some("dev-a"));

        // Concurrent/second acceptance MUST fail and keep joiner_a's keys immutable
        let second = db.accept_channel_invite(
            &invite.invite_code,
            &joiner_b,
            &AcceptChannelInviteRequest {
                device_id: "dev-b".into(),
                label: "mallory".into(),
                ed25519_public_b64: "ed-b".into(),
                x25519_public_b64: "x-b".into(),
                enrollment_nonce: "fedcba9876543210fedcba9876543210".into(),
                enrollment_expires_at: (Timestamp::now() + Duration::hours(1)).to_rfc3339(),
                enrollment_signature_b64: "sig-b".into(),
            },
        );
        assert!(second.is_err());
        let persisted = db.get_channel_invite(&invite.invite_code).unwrap().unwrap();
        assert_eq!(persisted.joiner_device_id.as_deref(), Some("dev-a"));

        // Grant with mismatched recipient_device_id MUST fail
        let bad_grant = RelayChannelKeyGrant {
            workspace_id: ws.workspace_id.clone(),
            channel_id: "shared".into(),
            key_epoch: 0,
            grantor_device_id: "inv-dev".into(),
            recipient_device_id: "dev-b".into(),
            ephemeral_x25519_public_b64: "eph".into(),
            nonce_b64: "n".into(),
            ciphertext_b64: "ct".into(),
            signature_b64: "sig".into(),
        };
        assert!(db
            .grant_channel_invite(&invite.invite_code, &bad_grant)
            .is_err());

        // Matching grant succeeds once, and a second grant attempt fails
        let good_grant = RelayChannelKeyGrant {
            recipient_device_id: "dev-a".into(),
            ..bad_grant
        };
        assert!(db
            .grant_channel_invite(&invite.invite_code, &good_grant)
            .is_ok());
        assert!(db
            .grant_channel_invite(&invite.invite_code, &good_grant)
            .is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn device_ack_and_delete_enforce_account_ownership_and_clamp_future_seq() {
        let db = SqliteDb::open(&temp_path()).unwrap();
        let owner = db
            .create_account("owner@example.com", "h", "tok-owner")
            .unwrap();
        let guest = db
            .create_account("guest@example.com", "h", "tok-guest")
            .unwrap();
        let ws = db.create_workspace(&owner, "Team").unwrap();

        // Owner registers dev-owner; guest cannot hijack dev-owner
        db.register_device(
            &ws.workspace_id,
            &owner,
            &RegisterDeviceRequest {
                device_id: "dev-owner".into(),
                label: "Mac".into(),
                ed25519_public_b64: "ed-o".into(),
                x25519_public_b64: "x-o".into(),
                kind: DeviceKind::Unknown,
                keys_signature_b64: None,
            },
        )
        .unwrap();
        assert!(db
            .register_device(
                &ws.workspace_id,
                &guest,
                &RegisterDeviceRequest {
                    device_id: "dev-owner".into(),
                    label: "Hijack".into(),
                    ed25519_public_b64: "ed-g".into(),
                    x25519_public_b64: "x-g".into(),
                    kind: DeviceKind::Unknown,
                    keys_signature_b64: None,
                },
            )
            .is_err());

        // Guest registers dev-guest
        db.register_device(
            &ws.workspace_id,
            &guest,
            &RegisterDeviceRequest {
                device_id: "dev-guest".into(),
                label: "Guest".into(),
                ed25519_public_b64: "ed-g".into(),
                x25519_public_b64: "x-g".into(),
                kind: DeviceKind::Unknown,
                keys_signature_b64: None,
            },
        )
        .unwrap();

        // Insert one envelope from owner and one from guest in #shared
        let owner_env = db
            .insert_envelope(
                &PublishEnvelopeRequest {
                    protocol_version: 1,
                    workspace_id: ws.workspace_id.clone(),
                    channel_id: "shared".into(),
                    message_id: "msg-owner-1".into(),
                    sender_device_id: "dev-owner".into(),
                    key_epoch: 0,
                    nonce_b64: "n".into(),
                    ciphertext_b64: "c".into(),
                    signature_b64: "s".into(),
                },
                &owner,
            )
            .unwrap();
        let guest_env = db
            .insert_envelope(
                &PublishEnvelopeRequest {
                    protocol_version: 1,
                    workspace_id: ws.workspace_id.clone(),
                    channel_id: "shared".into(),
                    message_id: "msg-guest-1".into(),
                    sender_device_id: "dev-guest".into(),
                    key_epoch: 0,
                    nonce_b64: "n".into(),
                    ciphertext_b64: "c".into(),
                    signature_b64: "s".into(),
                },
                &guest,
            )
            .unwrap();

        // Guest CANNOT ack owner's device
        assert!(db
            .ack_device_delivery(&ws.workspace_id, &guest, "dev-owner", guest_env.seq_id)
            .is_err());
        // Zero / negative seq_id rejected
        assert!(db
            .ack_device_delivery(&ws.workspace_id, &owner, "dev-owner", 0)
            .is_err());
        // Huge future seq_id is clamped to current max_seq_id (never poisons future envelopes)
        assert!(db
            .ack_device_delivery(&ws.workspace_id, &owner, "dev-owner", i64::MAX)
            .is_ok());
        let clamped_ack: i64 = db
            .lock()
            .unwrap()
            .query_row(
                "SELECT acked_seq_id FROM devices WHERE workspace_id = ?1 AND device_id = 'dev-owner'",
                params![ws.workspace_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(clamped_ack, guest_env.seq_id);

        // External guest (allow_any_sender=false) CANNOT delete owner's message
        assert!(!db
            .delete_envelope(
                &ws.workspace_id,
                "shared",
                &owner_env.message_id,
                &guest,
                false
            )
            .unwrap());
        // Guest CAN delete its own message
        assert!(db
            .delete_envelope(
                &ws.workspace_id,
                "shared",
                &guest_env.message_id,
                &guest,
                false
            )
            .unwrap());
        // Full member (allow_any_sender=true) CAN delete owner's message
        assert!(db
            .delete_envelope(
                &ws.workspace_id,
                "shared",
                &owner_env.message_id,
                &owner,
                true
            )
            .unwrap());
    }
}

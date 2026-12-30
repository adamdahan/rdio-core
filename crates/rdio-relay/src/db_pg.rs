mod account_deletion;
mod activity;
mod billing;
mod channel_keys;
mod device_removal;
mod owner_keys;
mod pairing;

use std::{collections::HashSet, str::FromStr};

use rdio_protocol::Timestamp;
use rdio_protocol::{
    AcceptChannelInviteRequest, ChannelInvite, ChannelSummary, CreateChannelInviteRequest,
    DeletionRecord, DeviceKind, DeviceRegistration, PublishEnvelopeRequest, RegisterDeviceRequest,
    RelayChannelKeyGrant, RetentionPolicy, WireEnvelope, WorkspaceSummary,
};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgRow, PgSslMode},
    PgPool, Row,
};
use uuid::Uuid;

use account_deletion::lock_account;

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
pub(crate) struct PgDb {
    pool: PgPool,
}

const PG_MIGRATIONS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS accounts (
        account_id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS account_identities (
        provider TEXT NOT NULL,
        subject TEXT NOT NULL,
        account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
        created_at TEXT NOT NULL,
        PRIMARY KEY (provider, subject)
    )",
    "CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS push_subscriptions (
        session_token_hash TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
        push_token TEXT NOT NULL UNIQUE,
        environment TEXT NOT NULL,
        device_id TEXT NOT NULL,
        last_alert_seq_id BIGINT NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS push_tickets (
        ticket_hash TEXT PRIMARY KEY,
        session_token_hash TEXT NOT NULL REFERENCES push_subscriptions(session_token_hash) ON DELETE CASCADE,
        after_seq_id BIGINT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at BIGINT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_push_tickets_session ON push_tickets(session_token_hash)",
    "CREATE INDEX IF NOT EXISTS idx_push_tickets_expires ON push_tickets(expires_at)",
    "CREATE TABLE IF NOT EXISTS workspaces (
        workspace_id TEXT PRIMARY KEY,
        owner_account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        retention_mode TEXT NOT NULL DEFAULT 'ephemeral',
        retention_ttl_hours BIGINT NOT NULL DEFAULT 168,
        created_at TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS workspace_members (
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
        channel_scope TEXT,
        PRIMARY KEY (workspace_id, account_id)
    )",
    "CREATE TABLE IF NOT EXISTS devices (
        device_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        account_id TEXT NOT NULL DEFAULT '',
        label TEXT NOT NULL,
        ed25519_public_b64 TEXT NOT NULL,
        x25519_public_b64 TEXT NOT NULL,
        acked_seq_id BIGINT NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        PRIMARY KEY (workspace_id, device_id)
    )",
    "CREATE TABLE IF NOT EXISTS envelopes (
        seq_id BIGSERIAL PRIMARY KEY,
        protocol_version BIGINT NOT NULL,
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        channel_id TEXT NOT NULL,
        message_id TEXT NOT NULL,
        sender_device_id TEXT NOT NULL,
        key_epoch BIGINT NOT NULL,
        nonce_b64 TEXT NOT NULL,
        ciphertext_b64 TEXT NOT NULL,
        signature_b64 TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE (workspace_id, message_id)
    )",
    "CREATE INDEX IF NOT EXISTS idx_envelopes_ws_seq ON envelopes(workspace_id, seq_id)",
    "CREATE INDEX IF NOT EXISTS idx_envelopes_ws_chan_seq ON envelopes(workspace_id, channel_id, seq_id)",
    "CREATE TABLE IF NOT EXISTS deletions (
        deletion_id BIGSERIAL PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        channel_id TEXT NOT NULL,
        message_id TEXT,
        up_to_seq BIGINT NOT NULL,
        deleted_at TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_deletions_ws ON deletions(workspace_id, deletion_id)",
    "CREATE INDEX IF NOT EXISTS idx_deletions_message ON deletions(workspace_id, message_id)",
    "CREATE TABLE IF NOT EXISTS blobs (
        blob_id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        ciphertext BYTEA NOT NULL,
        created_at TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_blobs_ws ON blobs(workspace_id)",
    "CREATE TABLE IF NOT EXISTS workspace_transfer (
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        month TEXT NOT NULL,
        uploaded_bytes BIGINT NOT NULL,
        downloaded_bytes BIGINT NOT NULL,
        PRIMARY KEY (workspace_id, month)
    )",
    "CREATE TABLE IF NOT EXISTS pairing_requests (
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        device_id TEXT NOT NULL,
        label TEXT NOT NULL,
        ed25519_public_b64 TEXT NOT NULL,
        x25519_public_b64 TEXT NOT NULL,
        signature_b64 TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (workspace_id, device_id)
    )",
    "CREATE TABLE IF NOT EXISTS pairing_bundles (
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        requester_device_id TEXT NOT NULL,
        approver_device_id TEXT NOT NULL,
        key_epoch BIGINT NOT NULL,
        ephemeral_x25519_public_b64 TEXT NOT NULL,
        nonce_b64 TEXT NOT NULL,
        ciphertext_b64 TEXT NOT NULL,
        signature_b64 TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (workspace_id, requester_device_id)
    )",
    "CREATE TABLE IF NOT EXISTS channel_invites (
        invite_code TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        channel_id TEXT NOT NULL,
        inviter_device_id TEXT NOT NULL,
        inviter_label TEXT NOT NULL,
        inviter_ed25519_public_b64 TEXT NOT NULL,
        inviter_x25519_public_b64 TEXT NOT NULL,
        wakeup_policy TEXT NOT NULL,
        max_turns BIGINT NOT NULL,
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
    )",
    "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS last_used_at TEXT",
    "ALTER TABLE channel_invites ADD COLUMN IF NOT EXISTS joiner_enrollment_nonce TEXT",
    "ALTER TABLE channel_invites ADD COLUMN IF NOT EXISTS joiner_enrollment_expires_at TEXT",
    "ALTER TABLE channel_invites ADD COLUMN IF NOT EXISTS joiner_enrollment_signature_b64 TEXT",
    "ALTER TABLE devices ADD COLUMN IF NOT EXISTS account_id TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE devices ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'unknown'",
    "ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS storage_limit_bytes BIGINT",
    "ALTER TABLE blobs ADD COLUMN IF NOT EXISTS account_id TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE blobs ADD COLUMN IF NOT EXISTS stored_bytes BIGINT",
    "ALTER TABLE push_subscriptions ADD COLUMN IF NOT EXISTS last_alert_seq_id BIGINT NOT NULL DEFAULT 0",
];

impl PgDb {
    pub(crate) async fn connect(database_url: &str) -> Result<Self, String> {
        let mut opts = PgConnectOptions::from_str(database_url)
            .map_err(|e| format!("invalid DATABASE_URL: {e}"))?;
        let host = opts.get_host().to_owned();
        if host != "localhost" && host != "127.0.0.1" {
            opts = opts.ssl_mode(PgSslMode::Require);
        }
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect_with(opts)
            .await
            .map_err(|e| format!("connect postgres: {e}"))?;

        let migrations = PG_MIGRATIONS
            .iter()
            .chain(channel_keys::MIGRATIONS)
            .chain(pairing::MIGRATIONS)
            .chain(device_removal::MIGRATIONS)
            .chain(owner_keys::MIGRATIONS)
            .chain(crate::activity::SCHEMA)
            .chain(crate::billing::SCHEMA);
        for stmt in migrations {
            sqlx::query(stmt)
                .execute(&pool)
                .await
                .map_err(|e| format!("pg migration failed: {e}"))?;
        }
        sqlx::query(ASSIGN_UNOWNED_DEVICES)
            .execute(&pool)
            .await
            .map_err(|e| format!("assign unowned devices: {e}"))?;
        sqlx::query("UPDATE sessions SET last_used_at = $1 WHERE last_used_at IS NULL")
            .bind(Timestamp::now().to_rfc3339())
            .execute(&pool)
            .await
            .map_err(|e| format!("backfill session last use: {e}"))?;
        let db = Self { pool };
        db.start_counting(&Timestamp::now().format_ymd()).await?;
        Ok(db)
    }

    pub(crate) async fn create_account(
        &self,
        email: &str,
        password_hash: &str,
        token_hash: &str,
    ) -> Result<String, String> {
        let account_id = Uuid::now_v7().to_string();
        let now = Timestamp::now().to_rfc3339();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("begin tx: {e}"))?;
        sqlx::query(
            "INSERT INTO accounts (account_id, email, password_hash, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(&account_id)
        .bind(email)
        .bind(password_hash)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("account creation failed: {e}"))?;
        sqlx::query(
            "INSERT INTO sessions (token_hash, account_id, created_at, last_used_at)
             VALUES ($1, $2, $3, $3)",
        )
        .bind(token_hash)
        .bind(&account_id)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("session creation failed: {e}"))?;
        tx.commit().await.map_err(|e| format!("commit tx: {e}"))?;
        Ok(account_id)
    }

    pub(crate) async fn find_account_by_email(
        &self,
        email: &str,
    ) -> Result<Option<(String, String)>, String> {
        let row = sqlx::query("SELECT account_id, password_hash FROM accounts WHERE email = $1")
            .bind(email)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("query account: {e}"))?;
        Ok(row.map(|r| (r.get(0), r.get(1))))
    }

    pub(crate) async fn find_account_by_identity(
        &self,
        provider: &str,
        subject: &str,
    ) -> Result<Option<(String, String)>, String> {
        let row = sqlx::query(
            "SELECT a.account_id, a.email FROM account_identities i
             JOIN accounts a ON a.account_id = i.account_id
             WHERE i.provider = $1 AND i.subject = $2",
        )
        .bind(provider)
        .bind(subject)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("query identity: {e}"))?;
        Ok(row.map(|r| (r.get(0), r.get(1))))
    }

    pub(crate) async fn create_account_with_identity(
        &self,
        provider: &str,
        subject: &str,
        email: &str,
    ) -> Result<Option<String>, String> {
        let account_id = Uuid::now_v7().to_string();
        let now = Timestamp::now().to_rfc3339();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("begin tx: {e}"))?;
        let created = sqlx::query(
            "INSERT INTO accounts (account_id, email, password_hash, created_at)
             VALUES ($1, $2, $3, $4) ON CONFLICT (email) DO NOTHING",
        )
        .bind(&account_id)
        .bind(email)
        .bind(NO_PASSWORD)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("account creation failed: {e}"))?;
        if created.rows_affected() == 0 {
            return Ok(None);
        }
        sqlx::query(
            "INSERT INTO account_identities (provider, subject, account_id, created_at)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(provider)
        .bind(subject)
        .bind(&account_id)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("identity creation failed: {e}"))?;
        tx.commit().await.map_err(|e| format!("commit tx: {e}"))?;
        Ok(Some(account_id))
    }

    pub(crate) async fn link_identity(
        &self,
        provider: &str,
        subject: &str,
        account_id: &str,
    ) -> Result<(), String> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("begin tx: {e}"))?;
        if !lock_account(&mut tx, account_id).await? {
            return Err(ACCOUNT_DELETED.into());
        }
        sqlx::query(
            "INSERT INTO account_identities (provider, subject, account_id, created_at)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(provider)
        .bind(subject)
        .bind(account_id)
        .bind(Timestamp::now().to_rfc3339())
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("identity creation failed: {e}"))?;
        tx.commit().await.map_err(|e| format!("commit tx: {e}"))
    }

    pub(crate) async fn create_session(
        &self,
        account_id: &str,
        token_hash: &str,
    ) -> Result<(), String> {
        let now = Timestamp::now().to_rfc3339();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("begin tx: {e}"))?;
        if !lock_account(&mut tx, account_id).await? {
            return Err(ACCOUNT_DELETED.into());
        }
        sqlx::query(
            "INSERT INTO sessions (token_hash, account_id, created_at, last_used_at)
             VALUES ($1, $2, $3, $3)",
        )
        .bind(token_hash)
        .bind(account_id)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert session: {e}"))?;
        tx.commit().await.map_err(|e| format!("commit tx: {e}"))
    }

    pub(crate) async fn session_account(
        &self,
        token_hash: &str,
        cutoffs: &SessionCutoffs,
    ) -> Result<Option<String>, String> {
        sqlx::query("SELECT account_id FROM sessions WHERE token_hash = $1 AND last_used_at > $2")
            .bind(token_hash)
            .bind(&cutoffs.expired)
            .fetch_optional(&self.pool)
            .await
            .map(|row| row.map(|r| r.get(0)))
            .map_err(|e| format!("auth token lookup: {e}"))
    }

    pub(crate) async fn authenticate_token(
        &self,
        token_hash: &str,
        cutoffs: &SessionCutoffs,
    ) -> Result<Option<String>, String> {
        let account_id = self.session_account(token_hash, cutoffs).await?;
        if account_id.is_some() {
            sqlx::query(
                "UPDATE sessions SET last_used_at = $1 WHERE token_hash = $2 AND last_used_at <= $3",
            )
            .bind(&cutoffs.now)
            .bind(token_hash)
            .bind(&cutoffs.stale)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("update session last use: {e}"))?;
        }
        Ok(account_id)
    }

    #[cfg(test)]
    pub(crate) async fn set_session_last_use(
        &self,
        token_hash: &str,
        at: &str,
    ) -> Result<(), String> {
        sqlx::query("UPDATE sessions SET last_used_at = $1 WHERE token_hash = $2")
            .bind(at)
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| format!("set session last use: {e}"))
    }

    pub(crate) async fn delete_session(&self, token_hash: &str) -> Result<(), String> {
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("delete session: {e}"))?;
        Ok(())
    }

    pub(crate) async fn save_push_subscription(
        &self,
        token_hash: &str,
        device_id: &str,
        target: &PushTarget,
    ) -> Result<(), String> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("begin push subscription: {e}"))?;
        sqlx::query(
            "DELETE FROM push_subscriptions WHERE push_token = $1 OR session_token_hash = $2",
        )
        .bind(&target.token)
        .bind(token_hash)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("replace push subscription: {e}"))?;
        sqlx::query(
            "INSERT INTO push_subscriptions
                 (session_token_hash, push_token, environment, device_id, last_alert_seq_id, created_at)
             VALUES ($1, $2, $3, $4, COALESCE((SELECT MAX(seq_id) FROM envelopes), 0), $5)",
        )
        .bind(token_hash)
        .bind(&target.token)
        .bind(target.environment.as_str())
        .bind(device_id)
        .bind(Timestamp::now().to_rfc3339())
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert push subscription: {e}"))?;
        tx.commit()
            .await
            .map_err(|e| format!("commit push subscription: {e}"))
    }

    pub(crate) async fn delete_push_subscription(&self, token_hash: &str) -> Result<(), String> {
        sqlx::query("DELETE FROM push_subscriptions WHERE session_token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| format!("delete push subscription: {e}"))
    }

    pub(crate) async fn delete_push_token(&self, push_token: &str) -> Result<(), String> {
        sqlx::query("DELETE FROM push_subscriptions WHERE push_token = $1")
            .bind(push_token)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| format!("delete push token: {e}"))
    }

    pub(crate) async fn push_targets(
        &self,
        message: &NewMessage,
        cutoffs: &SessionCutoffs,
    ) -> Result<Vec<PushTarget>, String> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT p.push_token, p.environment FROM push_subscriptions p
             JOIN sessions s ON s.token_hash = p.session_token_hash
             JOIN workspace_members m ON m.account_id = s.account_id
             WHERE m.workspace_id = $1 AND COALESCE(m.channel_scope, '') IN ('', $2)
               AND p.device_id <> $3 AND s.last_used_at > $4
               AND NOT EXISTS (
                   SELECT 1 FROM devices d
                   WHERE d.workspace_id = m.workspace_id
                     AND d.device_id = p.device_id
                     AND d.removed_at IS NOT NULL
               )",
        )
        .bind(&message.workspace_id)
        .bind(&message.channel_id)
        .bind(&message.from_device)
        .bind(&cutoffs.expired)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("query push targets: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|(token, environment)| PushTarget::from_row(token, &environment))
            .collect())
    }

    pub(crate) async fn issue_push_ticket(
        &self,
        push_token: &str,
        ticket_hash: &str,
        now: Timestamp,
        expires_at: i64,
        cutoffs: &SessionCutoffs,
    ) -> Result<Option<IssuedPushTicket>, String> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("begin push ticket: {e}"))?;
        let _ = sqlx::query("DELETE FROM push_tickets WHERE expires_at <= $1")
            .bind(now.timestamp())
            .execute(&mut *tx)
            .await;
        let sub: Option<(String, i64, String, String)> = sqlx::query_as(
            "SELECT p.session_token_hash, p.last_alert_seq_id, p.device_id, s.account_id
             FROM push_subscriptions p
             JOIN sessions s ON s.token_hash = p.session_token_hash
             WHERE p.push_token = $1 AND s.last_used_at > $2",
        )
        .bind(push_token)
        .bind(&cutoffs.expired)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("lookup push subscription: {e}"))?;
        let Some((session_token_hash, after_seq_id, device_id, account_id)) = sub else {
            return Ok(None);
        };
        let up_to_seq_id: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(e.seq_id), $3)
             FROM envelopes e
             JOIN workspace_members m
               ON m.workspace_id = e.workspace_id
              AND m.account_id = $1
             WHERE e.seq_id > $3
               AND COALESCE(m.channel_scope, '') IN ('', e.channel_id)
               AND e.sender_device_id <> $2
               AND NOT EXISTS (
                   SELECT 1 FROM devices d
                   WHERE d.workspace_id = e.workspace_id
                     AND d.device_id = $2
                     AND d.removed_at IS NOT NULL
               )",
        )
        .bind(&account_id)
        .bind(&device_id)
        .bind(after_seq_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| format!("compute push cursor: {e}"))?;
        sqlx::query(
            "INSERT INTO push_tickets
                 (ticket_hash, session_token_hash, after_seq_id, created_at, expires_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(ticket_hash)
        .bind(&session_token_hash)
        .bind(after_seq_id)
        .bind(now.to_rfc3339())
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert push ticket: {e}"))?;
        tx.commit()
            .await
            .map_err(|e| format!("commit push ticket: {e}"))?;
        Ok(Some(IssuedPushTicket {
            session_token_hash,
            up_to_seq_id,
        }))
    }

    pub(crate) async fn advance_push_alert_cursor(
        &self,
        session_token_hash: &str,
        up_to_seq_id: i64,
    ) -> Result<(), String> {
        sqlx::query(
            "UPDATE push_subscriptions
             SET last_alert_seq_id = GREATEST(last_alert_seq_id, $2)
             WHERE session_token_hash = $1",
        )
        .bind(session_token_hash)
        .bind(up_to_seq_id)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(|e| format!("advance push alert cursor: {e}"))
    }

    pub(crate) async fn delete_push_ticket(&self, ticket_hash: &str) -> Result<(), String> {
        sqlx::query("DELETE FROM push_tickets WHERE ticket_hash = $1")
            .bind(ticket_hash)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| format!("delete push ticket: {e}"))
    }

    pub(crate) async fn push_ticket_envelopes(
        &self,
        ticket_hash: &str,
        now_secs: i64,
        cutoffs: &SessionCutoffs,
    ) -> Result<Option<Vec<WireEnvelope>>, String> {
        let row: Option<(i64, String, String)> = sqlx::query_as(
            "SELECT t.after_seq_id, p.device_id, s.account_id
             FROM push_tickets t
             JOIN push_subscriptions p ON p.session_token_hash = t.session_token_hash
             JOIN sessions s ON s.token_hash = p.session_token_hash
             WHERE t.ticket_hash = $1
               AND t.expires_at > $2
               AND s.last_used_at > $3",
        )
        .bind(ticket_hash)
        .bind(now_secs)
        .bind(&cutoffs.expired)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("lookup push ticket: {e}"))?;
        let Some((after_seq_id, device_id, account_id)) = row else {
            return Ok(None);
        };
        let device_fully_removed: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM devices
                 WHERE device_id = $1 AND account_id = $2 AND removed_at IS NOT NULL
             ) AND NOT EXISTS(
                 SELECT 1 FROM devices
                 WHERE device_id = $1 AND account_id = $2 AND removed_at IS NULL
             )",
        )
        .bind(&device_id)
        .bind(&account_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("check removed push device: {e}"))?;
        if device_fully_removed {
            return Ok(None);
        }
        let rows = sqlx::query(
            "SELECT e.seq_id, e.protocol_version, e.workspace_id, e.channel_id, e.message_id,
                    e.sender_device_id, e.key_epoch, e.nonce_b64, e.ciphertext_b64,
                    e.signature_b64, e.created_at
             FROM envelopes e
             JOIN workspace_members m
               ON m.workspace_id = e.workspace_id
              AND m.account_id = $1
             WHERE e.seq_id > $2
               AND COALESCE(m.channel_scope, '') IN ('', e.channel_id)
               AND e.sender_device_id <> $3
               AND NOT EXISTS (
                   SELECT 1 FROM devices d
                   WHERE d.workspace_id = e.workspace_id
                     AND d.device_id = $3
                     AND d.removed_at IS NOT NULL
               )
             ORDER BY e.seq_id DESC
             LIMIT $4",
        )
        .bind(&account_id)
        .bind(after_seq_id)
        .bind(&device_id)
        .bind(MAX_TICKET_ENVELOPES)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("query push ticket envelopes: {e}"))?;
        let mut envelopes: Vec<WireEnvelope> = rows.iter().map(row_to_envelope).collect();
        envelopes.reverse();
        Ok(Some(envelopes))
    }

    pub(crate) async fn purge_expired_push_tickets(&self, now_secs: i64) -> Result<u64, String> {
        sqlx::query("DELETE FROM push_tickets WHERE expires_at <= $1")
            .bind(now_secs)
            .execute(&self.pool)
            .await
            .map(|result| result.rows_affected())
            .map_err(|e| format!("sweep push tickets: {e}"))
    }

    pub(crate) async fn purge_expired_sessions(
        &self,
        cutoffs: &SessionCutoffs,
    ) -> Result<u64, String> {
        sqlx::query("DELETE FROM sessions WHERE last_used_at <= $1")
            .bind(&cutoffs.expired)
            .execute(&self.pool)
            .await
            .map(|result| result.rows_affected())
            .map_err(|e| format!("sweep sessions: {e}"))
    }

    pub(crate) async fn create_workspace(
        &self,
        account_id: &str,
        name: &str,
    ) -> Result<WorkspaceSummary, CreateWorkspaceError> {
        let workspace_id = Uuid::now_v7().to_string();
        let now = Timestamp::now();
        let now_str = now.to_rfc3339();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("begin tx: {e}"))?;
        if !lock_account(&mut tx, account_id).await? {
            return Err(ACCOUNT_DELETED.to_owned().into());
        }
        // One at a time, so that requests at the same time are counted too.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('new workspace ' || $1, 0))")
            .bind(account_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("lock owned workspaces: {e}"))?;
        let owned: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM workspaces WHERE owner_account_id = $1")
                .bind(account_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| format!("count workspaces: {e}"))?;
        if owned >= MAX_OWNED_WORKSPACES {
            return Err(CreateWorkspaceError::TooMany);
        }
        sqlx::query(
            "INSERT INTO workspaces (workspace_id, owner_account_id, name, created_at, storage_limit_bytes)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&workspace_id)
        .bind(account_id)
        .bind(name)
        .bind(&now_str)
        .bind(NEW_WORKSPACE_LIMIT_BYTES)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert workspace: {e}"))?;
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, account_id, channel_scope) VALUES ($1, $2, NULL)",
        )
        .bind(&workspace_id)
        .bind(account_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert workspace member: {e}"))?;
        tx.commit().await.map_err(|e| format!("commit tx: {e}"))?;
        Ok(WorkspaceSummary {
            workspace_id,
            name: name.to_owned(),
            retention: RetentionPolicy::Ephemeral,
            channel_scope: None,
            created_at: now,
        })
    }

    pub(crate) async fn list_workspaces(
        &self,
        account_id: &str,
    ) -> Result<Vec<WorkspaceSummary>, String> {
        let rows = sqlx::query(
            "SELECT w.workspace_id, w.name, w.retention_mode, w.retention_ttl_hours, m.channel_scope, w.created_at
             FROM workspaces w
             INNER JOIN workspace_members m ON m.workspace_id = w.workspace_id
             WHERE m.account_id = $1
             ORDER BY w.created_at DESC",
        )
        .bind(account_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("query workspaces: {e}"))?;

        Ok(rows
            .into_iter()
            .map(|r| {
                let mode: String = r.get(2);
                let ttl: i64 = r.get(3);
                let ts: String = r.get(5);
                let retention = match mode.as_str() {
                    "ttl_hours" => RetentionPolicy::TtlHours {
                        hours: u32::try_from(ttl).unwrap_or(168),
                    },
                    "retain_until_cleared" => RetentionPolicy::RetainUntilCleared,
                    _ => RetentionPolicy::Ephemeral,
                };
                WorkspaceSummary {
                    workspace_id: r.get(0),
                    name: r.get(1),
                    retention,
                    channel_scope: r.get(4),
                    created_at: parse_ts(&ts),
                }
            })
            .collect())
    }

    pub(crate) async fn set_retention_policy(
        &self,
        workspace_id: &str,
        policy: RetentionPolicy,
    ) -> Result<(), String> {
        let (mode, ttl_hours): (&str, i64) = match policy {
            RetentionPolicy::Ephemeral => ("ephemeral", 168),
            RetentionPolicy::TtlHours { hours } => ("ttl_hours", i64::from(hours.max(1))),
            RetentionPolicy::RetainUntilCleared => ("retain_until_cleared", 0),
        };
        sqlx::query(
            "UPDATE workspaces SET retention_mode = $1, retention_ttl_hours = $2 WHERE workspace_id = $3",
        )
        .bind(mode)
        .bind(ttl_hours)
        .bind(workspace_id)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("update retention: {e}"))?;
        Ok(())
    }

    pub(crate) async fn ack_device_delivery(
        &self,
        workspace_id: &str,
        account_id: &str,
        device_id: &str,
        seq_id: i64,
    ) -> Result<u64, ReceiptError> {
        if seq_id <= 0 {
            return Err(ReceiptError::InvalidNumber);
        }
        let max_row =
            sqlx::query("SELECT COALESCE(MAX(seq_id), 0) FROM envelopes WHERE workspace_id = $1")
                .bind(workspace_id)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| ReceiptError::Database(format!("query max seq_id: {e}")))?;
        let max_seq: i64 = max_row.get(0);
        let effective_seq = seq_id.min(max_seq);

        let res = sqlx::query(
            "UPDATE devices
             SET acked_seq_id = GREATEST(acked_seq_id, $1)
             WHERE workspace_id = $2 AND device_id = $3
               AND account_id = $4",
        )
        .bind(effective_seq)
        .bind(workspace_id)
        .bind(device_id)
        .bind(account_id)
        .execute(&self.pool)
        .await
        .map_err(|e| ReceiptError::Database(format!("update acked_seq_id: {e}")))?;
        if res.rows_affected() == 0 {
            return Err(ReceiptError::NotYourDevice);
        }

        let mode_row = sqlx::query("SELECT retention_mode FROM workspaces WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| ReceiptError::Database(format!("query retention_mode: {e}")))?;
        let mode: Option<String> = mode_row.map(|r| r.get(0));
        if mode.as_deref() != Some("ephemeral") {
            return Ok(0);
        }

        let min_row = sqlx::query("SELECT MIN(acked_seq_id) FROM devices WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| ReceiptError::Database(format!("query min_acked: {e}")))?;
        let floor_seq: Option<i64> = min_row.and_then(|r| r.get(0));
        let Some(floor) = floor_seq.filter(|&v| v > 0) else {
            return Ok(0);
        };

        let purged = sqlx::query("DELETE FROM envelopes WHERE workspace_id = $1 AND seq_id <= $2")
            .bind(workspace_id)
            .bind(floor)
            .execute(&self.pool)
            .await
            .map_err(|e| ReceiptError::Database(format!("purge acked envelopes: {e}")))?;
        Ok(purged.rows_affected())
    }

    pub(crate) async fn purge_expired(&self) -> Result<(u64, u64), String> {
        let rows = sqlx::query(
            "SELECT workspace_id, retention_ttl_hours FROM workspaces
             WHERE retention_mode IN ('ephemeral', 'ttl_hours') AND retention_ttl_hours > 0",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("query ttl workspaces: {e}"))?;

        let mut purged_envs = 0u64;
        let mut purged_blobs = 0u64;
        for row in rows {
            let ws_id: String = row.get(0);
            let ttl_hours: i64 = row.get(1);
            let cutoff = (Timestamp::now() - time::Duration::hours(ttl_hours)).to_rfc3339();
            let e =
                sqlx::query("DELETE FROM envelopes WHERE workspace_id = $1 AND created_at < $2")
                    .bind(&ws_id)
                    .bind(&cutoff)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| format!("sweep envelopes: {e}"))?;
            let b = sqlx::query(crate::billing::DELETE_EXPIRED_FILES)
                .bind(&ws_id)
                .bind(&cutoff)
                .bind(Timestamp::now().timestamp())
                .execute(&self.pool)
                .await
                .map_err(|e| format!("sweep blobs: {e}"))?;
            purged_envs += e.rows_affected();
            purged_blobs += b.rows_affected();
        }
        Ok((purged_envs, purged_blobs))
    }

    pub(crate) async fn member_scope(
        &self,
        workspace_id: &str,
        account_id: &str,
    ) -> Result<Option<MemberScope>, String> {
        let row = sqlx::query(
            "SELECT channel_scope FROM workspace_members WHERE workspace_id = $1 AND account_id = $2",
        )
        .bind(workspace_id)
        .bind(account_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("membership check: {e}"))?;
        Ok(row.map(|r| {
            let scope: Option<String> = r.get(0);
            match scope {
                Some(ch) if !ch.is_empty() => MemberScope::ChannelOnly(ch),
                _ => MemberScope::Full,
            }
        }))
    }

    pub(crate) async fn register_device(
        &self,
        workspace_id: &str,
        account_id: &str,
        req: &RegisterDeviceRequest,
    ) -> Result<DeviceRegistration, RegisterDeviceError> {
        let now = Timestamp::now();
        let now_str = now.to_rfc3339();
        let failed =
            |e: sqlx::Error| RegisterDeviceError::Database(format!("register device: {e}"));
        let mut tx = self.pool.begin().await.map_err(failed)?;
        if !lock_account(&mut tx, account_id)
            .await
            .map_err(RegisterDeviceError::Database)?
        {
            return Err(RegisterDeviceError::AccountDeleted);
        }
        // One statement, so two accounts registering the same device cannot both succeed.
        let stored: Option<(String, Option<String>)> = sqlx::query_as(
            "INSERT INTO devices (
                 device_id, workspace_id, account_id, label, ed25519_public_b64, x25519_public_b64,
                 created_at, kind, keys_signature_b64
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (workspace_id, device_id) DO UPDATE SET label = EXCLUDED.label,
                     kind = CASE EXCLUDED.kind WHEN 'unknown' THEN devices.kind ELSE EXCLUDED.kind END,
                     keys_signature_b64 = CASE
                         WHEN devices.ed25519_public_b64 = EXCLUDED.ed25519_public_b64
                          AND devices.x25519_public_b64 = EXCLUDED.x25519_public_b64
                         THEN COALESCE(EXCLUDED.keys_signature_b64, devices.keys_signature_b64)
                         ELSE devices.keys_signature_b64
                     END
             WHERE devices.account_id = EXCLUDED.account_id AND devices.removed_at IS NULL
                 RETURNING kind, keys_signature_b64",
        )
        .bind(&req.device_id)
        .bind(workspace_id)
        .bind(account_id)
        .bind(&req.label)
        .bind(&req.ed25519_public_b64)
        .bind(&req.x25519_public_b64)
        .bind(&now_str)
        .bind(req.kind.as_str())
        .bind(&req.keys_signature_b64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed)?;
        let Some((kind, keys_signature_b64)) = stored else {
            if device_removal::is_removed(&mut tx, workspace_id, &req.device_id)
                .await
                .map_err(RegisterDeviceError::Database)?
            {
                return Err(RegisterDeviceError::Removed);
            }
            return Err(RegisterDeviceError::OwnedByAnotherAccount);
        };
        tx.commit().await.map_err(failed)?;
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

    pub(crate) async fn list_devices(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<DeviceRegistration>, String> {
        let rows = sqlx::query(
            "SELECT device_id, workspace_id, label, ed25519_public_b64, x25519_public_b64, created_at, kind,
                        removed_at IS NOT NULL, keys_signature_b64
             FROM devices WHERE workspace_id = $1 AND NOT lacks_key ORDER BY created_at ASC",
        )
        .bind(workspace_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("query devices: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let ts: String = r.get(5);
                DeviceRegistration {
                    device_id: r.get(0),
                    workspace_id: r.get(1),
                    label: r.get(2),
                    ed25519_public_b64: r.get(3),
                    x25519_public_b64: r.get(4),
                    created_at: parse_ts(&ts),
                    kind: DeviceKind::from_stored(r.get(6)),
                    is_removed: r.get(7),
                    keys_signature_b64: r.get(8),
                }
            })
            .collect())
    }

    pub(crate) async fn create_channel_invite(
        &self,
        workspace_id: &str,
        channel_id: &str,
        req: &CreateChannelInviteRequest,
    ) -> Result<ChannelInvite, String> {
        let invite_code = generate_invite_code();
        let now = Timestamp::now();
        let now_str = now.to_rfc3339();
        sqlx::query(
            "INSERT INTO channel_invites (
                invite_code, workspace_id, channel_id, inviter_device_id, inviter_label,
                inviter_ed25519_public_b64, inviter_x25519_public_b64,
                wakeup_policy, max_turns, status, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending', $10)",
        )
        .bind(&invite_code)
        .bind(workspace_id)
        .bind(channel_id)
        .bind(&req.inviter_device_id)
        .bind(&req.inviter_label)
        .bind(&req.inviter_ed25519_public_b64)
        .bind(&req.inviter_x25519_public_b64)
        .bind(&req.wakeup_policy)
        .bind(i64::from(req.max_turns))
        .bind(&now_str)
        .execute(&self.pool)
        .await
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

    pub(crate) async fn get_channel_invite(
        &self,
        invite_code: &str,
    ) -> Result<Option<ChannelInvite>, String> {
        let row = sqlx::query(
            "SELECT invite_code, workspace_id, channel_id, inviter_device_id, inviter_label,
                    inviter_ed25519_public_b64, inviter_x25519_public_b64,
                    wakeup_policy, max_turns, status,
                    joiner_account_id, joiner_device_id, joiner_label,
                    joiner_ed25519_public_b64, joiner_x25519_public_b64,
                    grant_json, created_at,
                    joiner_enrollment_nonce, joiner_enrollment_expires_at,
                    joiner_enrollment_signature_b64
             FROM channel_invites WHERE invite_code = $1",
        )
        .bind(invite_code)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("get channel invite: {e}"))?;
        Ok(row.map(|r| row_to_invite(&r)))
    }

    pub(crate) async fn list_channel_invites(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ChannelInvite>, String> {
        let rows = sqlx::query(
            "SELECT invite_code, workspace_id, channel_id, inviter_device_id, inviter_label,
                    inviter_ed25519_public_b64, inviter_x25519_public_b64,
                    wakeup_policy, max_turns, status,
                    joiner_account_id, joiner_device_id, joiner_label,
                    joiner_ed25519_public_b64, joiner_x25519_public_b64,
                    grant_json, created_at,
                    joiner_enrollment_nonce, joiner_enrollment_expires_at,
                    joiner_enrollment_signature_b64
             FROM channel_invites WHERE workspace_id = $1 ORDER BY created_at DESC",
        )
        .bind(workspace_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("query channel invites: {e}"))?;
        Ok(rows.iter().map(row_to_invite).collect())
    }

    pub(crate) async fn accept_channel_invite(
        &self,
        invite_code: &str,
        joiner_account_id: &str,
        req: &AcceptChannelInviteRequest,
    ) -> Result<ChannelInvite, String> {
        let mut tx = self.pool.begin().await.map_err(|e| format!("begin: {e}"))?;
        if !lock_account(&mut tx, joiner_account_id).await? {
            return Err(ACCOUNT_DELETED.into());
        }
        let res = sqlx::query(
            "UPDATE channel_invites
             SET status = 'accepted',
                 joiner_account_id = $1,
                 joiner_device_id = $2,
                 joiner_label = $3,
                 joiner_ed25519_public_b64 = $4,
                 joiner_x25519_public_b64 = $5,
                 joiner_enrollment_nonce = $6,
                 joiner_enrollment_expires_at = $7,
                 joiner_enrollment_signature_b64 = $8
             WHERE invite_code = $9 AND status = 'pending'",
        )
        .bind(joiner_account_id)
        .bind(&req.device_id)
        .bind(&req.label)
        .bind(&req.ed25519_public_b64)
        .bind(&req.x25519_public_b64)
        .bind(&req.enrollment_nonce)
        .bind(&req.enrollment_expires_at)
        .bind(&req.enrollment_signature_b64)
        .bind(invite_code)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("accept channel invite: {e}"))?;
        if res.rows_affected() == 0 {
            return Err("invite not found or already accepted/granted".into());
        }
        tx.commit().await.map_err(|e| format!("commit: {e}"))?;
        self.get_channel_invite(invite_code)
            .await?
            .ok_or_else(|| "invite disappeared".into())
    }

    pub(crate) async fn grant_channel_invite(
        &self,
        invite_code: &str,
        grant: &RelayChannelKeyGrant,
    ) -> Result<ChannelInvite, String> {
        let existing = self
            .get_channel_invite(invite_code)
            .await?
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

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("begin tx: {e}"))?;
        // The same order as a deletion of either account, so that neither blocks the other.
        if !lock_account(&mut tx, &joiner_account_id).await? {
            return Err(ACCOUNT_DELETED.into());
        }
        lock_workspace(&mut tx, &existing.workspace_id).await?;
        let grant_res = sqlx::query(
            "UPDATE channel_invites SET status = 'granted', grant_json = $1
             WHERE invite_code = $2 AND status = 'accepted'",
        )
        .bind(&grant_json)
        .bind(invite_code)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("save channel grant: {e}"))?;
        if grant_res.rows_affected() == 0 {
            return Err("invite already granted".to_owned());
        }

        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, account_id, channel_scope)
             VALUES ($1, $2, $3)
             ON CONFLICT (workspace_id, account_id) DO NOTHING",
        )
        .bind(&existing.workspace_id)
        .bind(&joiner_account_id)
        .bind(&existing.channel_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("add scoped member: {e}"))?;

        if let (Some(dev_id), Some(label), Some(ed_b64), Some(x_b64)) = (
            &existing.joiner_device_id,
            &existing.joiner_label,
            &existing.joiner_ed25519_public_b64,
            &existing.joiner_x25519_public_b64,
        ) {
            let _ = sqlx::query(
                "INSERT INTO devices (device_id, workspace_id, account_id, label, ed25519_public_b64, x25519_public_b64, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (workspace_id, device_id) DO UPDATE SET label = EXCLUDED.label
                 WHERE devices.account_id = EXCLUDED.account_id",
            )
            .bind(dev_id)
            .bind(&existing.workspace_id)
            .bind(&joiner_account_id)
            .bind(label)
            .bind(ed_b64)
            .bind(x_b64)
            .bind(&now_str)
            .execute(&mut *tx)
            .await;
        }

        tx.commit().await.map_err(|e| format!("commit tx: {e}"))?;
        self.get_channel_invite(invite_code)
            .await?
            .ok_or_else(|| "invite disappeared".into())
    }

    pub(crate) async fn message_bytes(&self, workspace_id: &str) -> Result<i64, String> {
        sqlx::query_scalar(
            "SELECT COALESCE(SUM(OCTET_LENGTH(ciphertext_b64) + $2), 0)::BIGINT
             FROM envelopes WHERE workspace_id = $1",
        )
        .bind(workspace_id)
        .bind(MESSAGE_OVERHEAD_BYTES)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("measure messages: {e}"))
    }

    pub(crate) async fn has_message(
        &self,
        workspace_id: &str,
        message_id: &str,
    ) -> Result<bool, String> {
        sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM envelopes WHERE workspace_id = $1 AND message_id = $2)",
        )
        .bind(workspace_id)
        .bind(message_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("query message: {e}"))
    }

    pub(crate) async fn insert_envelope(
        &self,
        req: &PublishEnvelopeRequest,
        account_id: &str,
    ) -> Result<WireEnvelope, PublishError> {
        let now = Timestamp::now();
        let now_str = now.to_rfc3339();
        let mut tx = self.pool.begin().await.map_err(|e| format!("begin: {e}"))?;
        if !lock_account(&mut tx, account_id).await? {
            return Err(PublishError::AccountDeleted);
        }
        // A removal takes this lock too, so what is checked below stays true until the commit.
        lock_workspace(&mut tx, &req.workspace_id).await?;
        if device_removal::is_removed(&mut tx, &req.workspace_id, &req.sender_device_id).await? {
            return Err(PublishError::DeviceRemoved);
        }
        let row = sqlx::query(
            "INSERT INTO envelopes (
                protocol_version, workspace_id, channel_id, message_id,
                sender_device_id, key_epoch, nonce_b64, ciphertext_b64, signature_b64, created_at
             )
             SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10
             WHERE NOT EXISTS (
                 SELECT 1 FROM deletions
                 WHERE workspace_id = $2 AND channel_id = $3 AND message_id = $4)
               AND EXISTS (
                 SELECT 1 FROM workspaces WHERE workspace_id = $2 AND key_epoch = $6)
             ON CONFLICT (workspace_id, message_id) DO NOTHING
             RETURNING seq_id",
        )
        .bind(i64::from(req.protocol_version))
        .bind(&req.workspace_id)
        .bind(&req.channel_id)
        .bind(&req.message_id)
        .bind(&req.sender_device_id)
        .bind(i64::from(req.key_epoch))
        .bind(&req.nonce_b64)
        .bind(&req.ciphertext_b64)
        .bind(&req.signature_b64)
        .bind(&now_str)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("insert envelope: {e}"))?;
        let Some(row) = row else {
            return Err(why_not_stored(&mut tx, req, account_id).await?);
        };
        tx.commit()
            .await
            .map_err(|e| format!("commit envelope: {e}"))?;
        let seq_id: i64 = row.get(0);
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

    pub(crate) async fn list_envelopes(
        &self,
        workspace_id: &str,
        channel_id: Option<&str>,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<WireEnvelope>, String> {
        let clamped_limit = limit.clamp(1, 200);
        let rows = if let Some(ch) = channel_id {
            sqlx::query(
                "SELECT seq_id, protocol_version, workspace_id, channel_id, message_id,
                        sender_device_id, key_epoch, nonce_b64, ciphertext_b64, signature_b64, created_at
                 FROM envelopes
                 WHERE workspace_id = $1 AND channel_id = $2 AND seq_id > $3
                 ORDER BY seq_id ASC LIMIT $4",
            )
            .bind(workspace_id)
            .bind(ch)
            .bind(after_seq)
            .bind(clamped_limit)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("query envelopes: {e}"))?
        } else {
            sqlx::query(
                "SELECT seq_id, protocol_version, workspace_id, channel_id, message_id,
                        sender_device_id, key_epoch, nonce_b64, ciphertext_b64, signature_b64, created_at
                 FROM envelopes
                 WHERE workspace_id = $1 AND seq_id > $2
                 ORDER BY seq_id ASC LIMIT $3",
            )
            .bind(workspace_id)
            .bind(after_seq)
            .bind(clamped_limit)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("query envelopes: {e}"))?
        };
        Ok(rows.iter().map(row_to_envelope).collect())
    }

    /// Stores the file before checking its size, so that a slow upload does not hold the lock that
    /// messages need too.
    pub(crate) async fn save_blob(
        &self,
        workspace_id: &str,
        account_id: &str,
        file: NewFile<'_>,
    ) -> Result<String, SaveBlobError> {
        let (ciphertext, stored_bytes) = file.columns();
        let blob_id = Uuid::now_v7().to_string();
        let mut tx = self.pool.begin().await.map_err(|e| format!("begin: {e}"))?;
        if !lock_account(&mut tx, account_id).await? {
            return Err(SaveBlobError::AccountDeleted);
        }
        sqlx::query(
            "INSERT INTO blobs (blob_id, workspace_id, account_id, ciphertext, created_at, stored_bytes)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&blob_id)
        .bind(workspace_id)
        .bind(account_id)
        .bind(ciphertext)
        .bind(Timestamp::now().to_rfc3339())
        .bind(stored_bytes)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert blob: {e}"))?;
        lock_workspace(&mut tx, workspace_id).await?;
        // Sees every upload that had the lock before, and this one.
        let with_this = read_storage(&mut *tx, workspace_id).await?;
        if with_this.is_over_limit() {
            tx.rollback()
                .await
                .map_err(|e| format!("roll back blob: {e}"))?;
            return Err(SaveBlobError::Full(with_this.without(file.size())));
        }
        tx.commit().await.map_err(|e| format!("commit blob: {e}"))?;
        Ok(blob_id)
    }

    pub(crate) async fn delete_blobs(
        &self,
        workspace_id: &str,
        blob_ids: &[String],
        uploaded_by: Option<&str>,
    ) -> Result<u64, String> {
        sqlx::query(
            "DELETE FROM blobs WHERE workspace_id = $1 AND blob_id = ANY($2)
               AND ($3::text IS NULL OR account_id = $3)",
        )
        .bind(workspace_id)
        .bind(blob_ids)
        .bind(uploaded_by)
        .execute(&self.pool)
        .await
        .map(|deleted| deleted.rows_affected())
        .map_err(|e| format!("delete blobs: {e}"))
    }

    pub(crate) async fn storage(&self, workspace_id: &str) -> Result<Storage, String> {
        read_storage(&self.pool, workspace_id).await
    }

    pub(crate) async fn add_transfer(
        &self,
        workspace_id: &str,
        month: &str,
        transfer: Transfer,
    ) -> Result<(), String> {
        sqlx::query(
            "INSERT INTO workspace_transfer AS t
                 (workspace_id, month, uploaded_bytes, downloaded_bytes)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (workspace_id, month) DO UPDATE SET
                 uploaded_bytes = t.uploaded_bytes + excluded.uploaded_bytes,
                 downloaded_bytes = t.downloaded_bytes + excluded.downloaded_bytes",
        )
        .bind(workspace_id)
        .bind(month)
        .bind(transfer.uploaded_bytes)
        .bind(transfer.downloaded_bytes)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(|e| format!("add transfer: {e}"))
    }

    pub(crate) async fn transfer(
        &self,
        workspace_id: &str,
        month: &str,
    ) -> Result<Transfer, String> {
        let row = sqlx::query(
            "SELECT uploaded_bytes, downloaded_bytes FROM workspace_transfer
             WHERE workspace_id = $1 AND month = $2",
        )
        .bind(workspace_id)
        .bind(month)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("query transfer: {e}"))?;
        Ok(row
            .map(|r| Transfer {
                uploaded_bytes: r.get(0),
                downloaded_bytes: r.get(1),
            })
            .unwrap_or_default())
    }

    #[cfg(test)]
    pub(crate) async fn set_storage_limit(
        &self,
        workspace_id: &str,
        limit_bytes: i64,
    ) -> Result<(), String> {
        sqlx::query("UPDATE workspaces SET storage_limit_bytes = $1 WHERE workspace_id = $2")
            .bind(limit_bytes)
            .bind(workspace_id)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| format!("set storage limit: {e}"))
    }

    #[cfg(test)]
    pub(crate) async fn set_blobs_created_at(
        &self,
        workspace_id: &str,
        at: Timestamp,
    ) -> Result<(), String> {
        sqlx::query("UPDATE blobs SET created_at = $1 WHERE workspace_id = $2")
            .bind(at.to_rfc3339())
            .bind(workspace_id)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| format!("set blob age: {e}"))
    }

    pub(crate) async fn get_blob(
        &self,
        workspace_id: &str,
        blob_id: &str,
    ) -> Result<Option<SavedFile>, String> {
        let row = sqlx::query(
            "SELECT ciphertext, stored_bytes FROM blobs WHERE workspace_id = $1 AND blob_id = $2",
        )
        .bind(workspace_id)
        .bind(blob_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("get blob: {e}"))?;
        Ok(row.map(|r| SavedFile::from_columns(r.get(0), r.get(1))))
    }

    /// Those of `blob_ids` that are in the database.
    pub(crate) async fn known_blobs(&self, blob_ids: &[String]) -> Result<HashSet<String>, String> {
        sqlx::query_scalar::<_, String>("SELECT blob_id FROM blobs WHERE blob_id = ANY($1)")
            .bind(blob_ids)
            .fetch_all(&self.pool)
            .await
            .map(HashSet::from_iter)
            .map_err(|e| format!("query blobs: {e}"))
    }

    pub(crate) async fn list_channels(
        &self,
        workspace_id: &str,
        scope: &MemberScope,
    ) -> Result<Vec<ChannelSummary>, String> {
        let rows = sqlx::query(
            "SELECT channel_id, COUNT(*), MAX(seq_id), MAX(created_at)
             FROM envelopes
             WHERE workspace_id = $1
             GROUP BY channel_id
             ORDER BY MAX(seq_id) DESC",
        )
        .bind(workspace_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("query channels: {e}"))?;
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                let channel_id: String = r.get(0);
                if !scope.allows_channel(&channel_id) {
                    return None;
                }
                let ts: String = r.get(3);
                Some(ChannelSummary {
                    channel_id,
                    message_count: r.get(1),
                    last_seq_id: r.get(2),
                    last_message_at: parse_ts(&ts),
                })
            })
            .collect())
    }

    /// Deletes a channel's messages, and records it for devices that are not connected.
    pub(crate) async fn delete_channel_envelopes(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<u64, String> {
        let mut tx = self.begin_numbered(workspace_id).await?;
        let deleted = empty_channel(&mut tx, workspace_id, channel_id).await?;
        tx.commit()
            .await
            .map_err(|e| format!("commit channel deletion: {e}"))?;
        Ok(deleted)
    }

    pub(crate) async fn delete_channel(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<u64, String> {
        let mut tx = self.begin_numbered(workspace_id).await?;
        let deleted = empty_channel(&mut tx, workspace_id, channel_id).await?;
        channel_keys::forget_channel(&mut tx, workspace_id, channel_id).await?;
        tx.commit()
            .await
            .map_err(|e| format!("commit channel deletion: {e}"))?;
        Ok(deleted)
    }

    /// Deletes a message, and records it for devices that are not connected.
    ///
    /// The message may already have left the relay while devices still hold a copy. A sender who
    /// may delete any message is believed then; others only if the message was theirs.
    pub(crate) async fn delete_envelope(
        &self,
        workspace_id: &str,
        channel_id: &str,
        message_id: &str,
        account_id: &str,
        allow_any_sender: bool,
    ) -> Result<bool, String> {
        let mut tx = self.begin_numbered(workspace_id).await?;
        let deleted = sqlx::query(
            "DELETE FROM envelopes
             WHERE workspace_id = $1 AND channel_id = $2 AND message_id = $3
               AND ($5 OR EXISTS (
                   SELECT 1 FROM devices d
                   WHERE d.workspace_id = envelopes.workspace_id
                     AND d.device_id = envelopes.sender_device_id
                     AND d.account_id = $4
               ))",
        )
        .bind(workspace_id)
        .bind(channel_id)
        .bind(message_id)
        .bind(account_id)
        .bind(allow_any_sender)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("delete envelope: {e}"))?
        .rows_affected()
            > 0;
        if deleted || allow_any_sender {
            record_deletion(&mut tx, workspace_id, channel_id, Some(message_id)).await?;
        }
        tx.commit()
            .await
            .map_err(|e| format!("commit message deletion: {e}"))?;
        Ok(deleted)
    }

    pub(crate) async fn list_deletions(
        &self,
        workspace_id: &str,
        channel_id: Option<&str>,
        after_id: i64,
        limit: i64,
    ) -> Result<Vec<DeletionRecord>, String> {
        let rows = sqlx::query(
            "SELECT deletion_id, channel_id, message_id, up_to_seq, deleted_at FROM deletions
             WHERE workspace_id = $1 AND deletion_id > $2 AND ($3::text IS NULL OR channel_id = $3)
             ORDER BY deletion_id LIMIT $4",
        )
        .bind(workspace_id)
        .bind(after_id)
        .bind(channel_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("list deletions: {e}"))?;
        Ok(rows
            .iter()
            .map(|r| DeletionRecord {
                deletion_id: r.get(0),
                channel_id: r.get(1),
                message_id: r.get(2),
                up_to_seq: r.get(3),
                deleted_at: parse_ts(r.get(4)),
            })
            .collect())
    }

    pub(crate) async fn purge_deletions(&self, before: Timestamp) -> Result<u64, String> {
        sqlx::query("DELETE FROM deletions WHERE deleted_at < $1")
            .bind(before.to_rfc3339())
            .execute(&self.pool)
            .await
            .map(|purged| purged.rows_affected())
            .map_err(|e| format!("purge deletions: {e}"))
    }

    /// Begins a transaction that gives a message or deletion its number.
    ///
    /// Postgres hands out numbers before a transaction commits. Without this lock, number 7 could
    /// become visible before number 6, and a device that has read 7 would never ask for 6.
    async fn begin_numbered(
        &self,
        workspace_id: &str,
    ) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, String> {
        let mut tx = self.pool.begin().await.map_err(|e| format!("begin: {e}"))?;
        lock_workspace(&mut tx, workspace_id).await?;
        Ok(tx)
    }
}

/// Waits for other transactions that locked this workspace, until this one ends.
async fn lock_workspace(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    workspace_id: &str,
) -> Result<(), String> {
    sqlx::query("SELECT 1 FROM workspaces WHERE workspace_id = $1 FOR NO KEY UPDATE")
        .bind(workspace_id)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|e| format!("lock workspace: {e}"))
}

/// Only the sender of a message learns that the relay has it.
async fn why_not_stored(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    req: &PublishEnvelopeRequest,
    account_id: &str,
) -> Result<PublishError, String> {
    let own = sqlx::query(
        "SELECT seq_id, protocol_version, workspace_id, channel_id, message_id,
                sender_device_id, key_epoch, nonce_b64, ciphertext_b64, signature_b64, created_at
         FROM envelopes
         WHERE workspace_id = $1 AND message_id = $2 AND channel_id = $3
           AND sender_device_id = $4
           AND EXISTS (
               SELECT 1 FROM devices
               WHERE workspace_id = $1 AND device_id = $4 AND account_id = $5)",
    )
    .bind(&req.workspace_id)
    .bind(&req.message_id)
    .bind(&req.channel_id)
    .bind(&req.sender_device_id)
    .bind(account_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| format!("query own envelope: {e}"))?;
    if let Some(row) = own {
        return Ok(PublishError::AlreadySent(Box::new(row_to_envelope(&row))));
    }
    let deleted: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM deletions
             WHERE workspace_id = $1 AND channel_id = $2 AND message_id = $3)",
    )
    .bind(&req.workspace_id)
    .bind(&req.channel_id)
    .bind(&req.message_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| format!("query deletion: {e}"))?;
    Ok(if deleted {
        PublishError::Deleted
    } else if device_removal::key_epoch(tx, &req.workspace_id).await? != i64::from(req.key_epoch) {
        PublishError::KeyReplaced
    } else {
        PublishError::IdTaken
    })
}

async fn read_storage(
    executor: impl sqlx::PgExecutor<'_>,
    workspace_id: &str,
) -> Result<Storage, String> {
    let row = sqlx::query(
        "SELECT GREATEST(
                    COALESCE(storage_limit_bytes, $2),
                    (SELECT storage_bytes FROM workspace_billing WHERE workspace_id = $1)),
                (SELECT COALESCE(SUM(COALESCE(stored_bytes, OCTET_LENGTH(ciphertext))), 0)::BIGINT
                 FROM blobs
                 WHERE workspace_id = $1)
         FROM workspaces WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .bind(DEFAULT_LIMIT_BYTES)
    .fetch_one(executor)
    .await
    .map_err(|e| format!("query storage: {e}"))?;
    Ok(Storage {
        limit_bytes: row.get(0),
        used_bytes: row.get(1),
    })
}

async fn empty_channel(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    workspace_id: &str,
    channel_id: &str,
) -> Result<u64, String> {
    let deleted = sqlx::query("DELETE FROM envelopes WHERE workspace_id = $1 AND channel_id = $2")
        .bind(workspace_id)
        .bind(channel_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| format!("delete channel envelopes: {e}"))?;
    record_deletion(tx, workspace_id, channel_id, None).await?;
    Ok(deleted.rows_affected())
}

/// Uses the message counter, because the newest messages may already have left the relay.
async fn record_deletion(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    workspace_id: &str,
    channel_id: &str,
    message_id: Option<&str>,
) -> Result<(), String> {
    sqlx::query(
        "INSERT INTO deletions (workspace_id, channel_id, message_id, up_to_seq, deleted_at)
         SELECT $1, $2, $3::text,
                (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM envelopes_seq_id_seq),
                $4
         WHERE $3::text IS NULL OR NOT EXISTS (
             SELECT 1 FROM deletions
             WHERE workspace_id = $1 AND channel_id = $2 AND message_id = $3::text)",
    )
    .bind(workspace_id)
    .bind(channel_id)
    .bind(message_id)
    .bind(Timestamp::now().to_rfc3339())
    .execute(&mut **tx)
    .await
    .map_err(|e| format!("record deletion: {e}"))?;
    Ok(())
}

fn parse_ts(ts: &str) -> Timestamp {
    Timestamp::parse_rfc3339(ts).unwrap_or_else(|_| Timestamp::now())
}

fn row_to_envelope(r: &PgRow) -> WireEnvelope {
    let pv: i64 = r.get(1);
    let epoch: i64 = r.get(6);
    let ts: String = r.get(10);
    WireEnvelope {
        seq_id: r.get(0),
        protocol_version: u8::try_from(pv).unwrap_or(1),
        workspace_id: r.get(2),
        channel_id: r.get(3),
        message_id: r.get(4),
        sender_device_id: r.get(5),
        key_epoch: u32::try_from(epoch).unwrap_or(0),
        nonce_b64: r.get(7),
        ciphertext_b64: r.get(8),
        signature_b64: r.get(9),
        created_at: parse_ts(&ts),
    }
}

fn row_to_invite(r: &PgRow) -> ChannelInvite {
    let max_turns: i64 = r.get(8);
    let grant_json: Option<String> = r.get(15);
    let ts: String = r.get(16);
    let grant = grant_json.and_then(|s| serde_json::from_str::<RelayChannelKeyGrant>(&s).ok());
    ChannelInvite {
        invite_code: r.get(0),
        workspace_id: r.get(1),
        channel_id: r.get(2),
        inviter_device_id: r.get(3),
        inviter_label: r.get(4),
        inviter_ed25519_public_b64: r.get(5),
        inviter_x25519_public_b64: r.get(6),
        wakeup_policy: r.get(7),
        max_turns: u32::try_from(max_turns).unwrap_or(10),
        status: r.get(9),
        joiner_account_id: r.get(10),
        joiner_device_id: r.get(11),
        joiner_label: r.get(12),
        joiner_ed25519_public_b64: r.get(13),
        joiner_x25519_public_b64: r.get(14),
        joiner_enrollment_nonce: r.get(17),
        joiner_enrollment_expires_at: r.get(18),
        joiner_enrollment_signature_b64: r.get(19),
        grant,
        created_at: parse_ts(&ts),
    }
}

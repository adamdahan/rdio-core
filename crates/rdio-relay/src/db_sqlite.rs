use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use chrono::{DateTime, Utc};
use rdio_protocol::{
    AcceptChannelInviteRequest, ChannelInvite, ChannelSummary, CreateChannelInviteRequest,
    DeviceRegistration, PublishEnvelopeRequest, RegisterDeviceRequest, RelayChannelKeyGrant,
    RelayPairingBundle, RelayPairingRequest, RetentionPolicy, SubmitPairingBundle,
    SubmitPairingRequest, WireEnvelope, WorkspaceSummary,
};
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::db::MemberScope;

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

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);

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

CREATE TABLE IF NOT EXISTS blobs (
    blob_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    ciphertext BLOB NOT NULL,
    created_at TEXT NOT NULL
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
            .map_err(|e| format!("init schema: {e}"))?;
        let _ = conn.execute(
            "ALTER TABLE workspace_members ADD COLUMN channel_scope TEXT",
            [],
        );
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
        let now = Utc::now().to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO accounts (account_id, email, password_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![account_id, email, password_hash, now],
        )
        .map_err(|e| format!("account creation failed: {e}"))?;
        conn.execute(
            "INSERT INTO sessions (token_hash, account_id, created_at) VALUES (?1, ?2, ?3)",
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

    pub(crate) fn create_session(&self, account_id: &str, token_hash: &str) -> Result<(), String> {
        let now = Utc::now().to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO sessions (token_hash, account_id, created_at) VALUES (?1, ?2, ?3)",
            params![token_hash, account_id, now],
        )
        .map_err(|e| format!("insert session: {e}"))?;
        Ok(())
    }

    pub(crate) fn authenticate_token(&self, token_hash: &str) -> Result<Option<String>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT account_id FROM sessions WHERE token_hash = ?1",
            params![token_hash],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("auth token lookup: {e}"))
    }

    pub(crate) fn create_workspace(
        &self,
        account_id: &str,
        name: &str,
    ) -> Result<WorkspaceSummary, String> {
        let workspace_id = Uuid::now_v7().to_string();
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO workspaces (workspace_id, owner_account_id, name, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![workspace_id, account_id, name, now_str],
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
                let created_at = DateTime::parse_from_rfc3339(&ts)
                    .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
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
        device_id: &str,
        seq_id: i64,
    ) -> Result<u64, String> {
        let conn = self.lock()?;
        let updated = conn
            .execute(
                "UPDATE devices
                 SET acked_seq_id = MAX(acked_seq_id, ?1)
                 WHERE workspace_id = ?2 AND device_id = ?3",
                params![seq_id, workspace_id, device_id],
            )
            .map_err(|e| format!("update acked_seq_id: {e}"))?;
        if updated == 0 {
            return Err("device not registered in workspace".into());
        }

        let mode: Option<String> = conn
            .query_row(
                "SELECT retention_mode FROM workspaces WHERE workspace_id = ?1",
                params![workspace_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("query retention_mode: {e}"))?;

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
            .map_err(|e| format!("query min_acked: {e}"))?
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
            .map_err(|e| format!("purge acked envelopes: {e}"))?;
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
            let cutoff = (Utc::now() - chrono::Duration::hours(ttl_hours)).to_rfc3339();
            let e_del = conn
                .execute(
                    "DELETE FROM envelopes WHERE workspace_id = ?1 AND created_at < ?2",
                    params![ws_id, cutoff],
                )
                .map_err(|e| format!("sweep envelopes: {e}"))?;
            let b_del = conn
                .execute(
                    "DELETE FROM blobs WHERE workspace_id = ?1 AND created_at < ?2",
                    params![ws_id, cutoff],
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
        req: &RegisterDeviceRequest,
    ) -> Result<DeviceRegistration, String> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO devices (device_id, workspace_id, label, ed25519_public_b64, x25519_public_b64, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(workspace_id, device_id) DO UPDATE SET label = excluded.label",
            params![
                req.device_id,
                workspace_id,
                req.label,
                req.ed25519_public_b64,
                req.x25519_public_b64,
                now_str
            ],
        )
        .map_err(|e| format!("register device: {e}"))?;
        Ok(DeviceRegistration {
            device_id: req.device_id.clone(),
            workspace_id: workspace_id.to_owned(),
            label: req.label.clone(),
            ed25519_public_b64: req.ed25519_public_b64.clone(),
            x25519_public_b64: req.x25519_public_b64.clone(),
            created_at: now,
        })
    }

    pub(crate) fn list_devices(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<DeviceRegistration>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT device_id, workspace_id, label, ed25519_public_b64, x25519_public_b64, created_at
                 FROM devices WHERE workspace_id = ?1 ORDER BY created_at ASC",
            )
            .map_err(|e| format!("prepare list_devices: {e}"))?;
        let rows = stmt
            .query_map(params![workspace_id], |row| {
                let ts: String = row.get(5)?;
                let created_at = DateTime::parse_from_rfc3339(&ts)
                    .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
                Ok(DeviceRegistration {
                    device_id: row.get(0)?,
                    workspace_id: row.get(1)?,
                    label: row.get(2)?,
                    ed25519_public_b64: row.get(3)?,
                    x25519_public_b64: row.get(4)?,
                    created_at,
                })
            })
            .map_err(|e| format!("query devices: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("collect devices: {e}"))
    }

    pub(crate) fn save_pairing_request(
        &self,
        workspace_id: &str,
        req: &SubmitPairingRequest,
    ) -> Result<RelayPairingRequest, String> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO pairing_requests (
                workspace_id, device_id, label, ed25519_public_b64, x25519_public_b64, signature_b64, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(workspace_id, device_id) DO UPDATE SET
                label = excluded.label,
                ed25519_public_b64 = excluded.ed25519_public_b64,
                x25519_public_b64 = excluded.x25519_public_b64,
                signature_b64 = excluded.signature_b64,
                created_at = excluded.created_at",
            params![
                workspace_id,
                req.device_id,
                req.label,
                req.ed25519_public_b64,
                req.x25519_public_b64,
                req.signature_b64,
                now_str
            ],
        )
        .map_err(|e| format!("save pairing request: {e}"))?;
        Ok(RelayPairingRequest {
            workspace_id: workspace_id.to_owned(),
            device_id: req.device_id.clone(),
            label: req.label.clone(),
            ed25519_public_b64: req.ed25519_public_b64.clone(),
            x25519_public_b64: req.x25519_public_b64.clone(),
            signature_b64: req.signature_b64.clone(),
            created_at: now,
        })
    }

    pub(crate) fn list_pairing_requests(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<RelayPairingRequest>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT workspace_id, device_id, label, ed25519_public_b64, x25519_public_b64, signature_b64, created_at
                 FROM pairing_requests WHERE workspace_id = ?1 ORDER BY created_at DESC",
            )
            .map_err(|e| format!("prepare list_pairing_requests: {e}"))?;
        let rows = stmt
            .query_map(params![workspace_id], |row| {
                let ts: String = row.get(6)?;
                let created_at = DateTime::parse_from_rfc3339(&ts)
                    .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
                Ok(RelayPairingRequest {
                    workspace_id: row.get(0)?,
                    device_id: row.get(1)?,
                    label: row.get(2)?,
                    ed25519_public_b64: row.get(3)?,
                    x25519_public_b64: row.get(4)?,
                    signature_b64: row.get(5)?,
                    created_at,
                })
            })
            .map_err(|e| format!("query pairing requests: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("collect pairing requests: {e}"))
    }

    pub(crate) fn save_pairing_bundle(
        &self,
        workspace_id: &str,
        req: &SubmitPairingBundle,
    ) -> Result<RelayPairingBundle, String> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO pairing_bundles (
                workspace_id, requester_device_id, approver_device_id, key_epoch,
                ephemeral_x25519_public_b64, nonce_b64, ciphertext_b64, signature_b64, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(workspace_id, requester_device_id) DO UPDATE SET
                approver_device_id = excluded.approver_device_id,
                key_epoch = excluded.key_epoch,
                ephemeral_x25519_public_b64 = excluded.ephemeral_x25519_public_b64,
                nonce_b64 = excluded.nonce_b64,
                ciphertext_b64 = excluded.ciphertext_b64,
                signature_b64 = excluded.signature_b64,
                created_at = excluded.created_at",
            params![
                workspace_id,
                req.requester_device_id,
                req.approver_device_id,
                i64::from(req.key_epoch),
                req.ephemeral_x25519_public_b64,
                req.nonce_b64,
                req.ciphertext_b64,
                req.signature_b64,
                now_str
            ],
        )
        .map_err(|e| format!("save pairing bundle: {e}"))?;
        let _ = conn.execute(
            "DELETE FROM pairing_requests WHERE workspace_id = ?1 AND device_id = ?2",
            params![workspace_id, req.requester_device_id],
        );
        Ok(RelayPairingBundle {
            workspace_id: workspace_id.to_owned(),
            key_epoch: req.key_epoch,
            approver_device_id: req.approver_device_id.clone(),
            requester_device_id: req.requester_device_id.clone(),
            ephemeral_x25519_public_b64: req.ephemeral_x25519_public_b64.clone(),
            nonce_b64: req.nonce_b64.clone(),
            ciphertext_b64: req.ciphertext_b64.clone(),
            signature_b64: req.signature_b64.clone(),
            created_at: now,
        })
    }

    pub(crate) fn get_pairing_bundle(
        &self,
        workspace_id: &str,
        requester_device_id: &str,
    ) -> Result<Option<RelayPairingBundle>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT workspace_id, key_epoch, approver_device_id, requester_device_id,
                    ephemeral_x25519_public_b64, nonce_b64, ciphertext_b64, signature_b64, created_at
             FROM pairing_bundles
             WHERE workspace_id = ?1 AND requester_device_id = ?2",
            params![workspace_id, requester_device_id],
            |row| {
                let epoch: i64 = row.get(1)?;
                let ts: String = row.get(8)?;
                let created_at = DateTime::parse_from_rfc3339(&ts)
                    .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
                Ok(RelayPairingBundle {
                    workspace_id: row.get(0)?,
                    key_epoch: u32::try_from(epoch).unwrap_or(0),
                    approver_device_id: row.get(2)?,
                    requester_device_id: row.get(3)?,
                    ephemeral_x25519_public_b64: row.get(4)?,
                    nonce_b64: row.get(5)?,
                    ciphertext_b64: row.get(6)?,
                    signature_b64: row.get(7)?,
                    created_at,
                })
            },
        )
        .optional()
        .map_err(|e| format!("get pairing bundle: {e}"))
    }

    pub(crate) fn create_channel_invite(
        &self,
        workspace_id: &str,
        channel_id: &str,
        req: &CreateChannelInviteRequest,
    ) -> Result<ChannelInvite, String> {
        let raw = Uuid::now_v7().simple().to_string();
        let invite_code = format!("rdio-{}-{}", &raw[..4], &raw[4..8]);
        let now = Utc::now();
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
                    grant_json, created_at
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
                        grant_json, created_at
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
            let updated = conn
                .execute(
                    "UPDATE channel_invites
                     SET status = 'accepted',
                         joiner_account_id = ?1,
                         joiner_device_id = ?2,
                         joiner_label = ?3,
                         joiner_ed25519_public_b64 = ?4,
                         joiner_x25519_public_b64 = ?5
                     WHERE invite_code = ?6 AND status IN ('pending', 'accepted')",
                    params![
                        joiner_account_id,
                        req.device_id,
                        req.label,
                        req.ed25519_public_b64,
                        req.x25519_public_b64,
                        invite_code
                    ],
                )
                .map_err(|e| format!("accept channel invite: {e}"))?;
            if updated == 0 {
                return Err("invite not found or already granted".into());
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
        let joiner_account_id = existing
            .joiner_account_id
            .clone()
            .ok_or_else(|| "invite has not been accepted by a joiner yet".to_owned())?;
        let grant_json = serde_json::to_string(grant).map_err(|e| format!("encode grant: {e}"))?;
        let now_str = Utc::now().to_rfc3339();

        {
            let conn = self.lock()?;
            conn.execute(
                "UPDATE channel_invites SET status = 'granted', grant_json = ?1 WHERE invite_code = ?2",
                params![grant_json, invite_code],
            )
            .map_err(|e| format!("save channel grant: {e}"))?;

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
                    "INSERT INTO devices (device_id, workspace_id, label, ed25519_public_b64, x25519_public_b64, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(workspace_id, device_id) DO UPDATE SET label = excluded.label",
                    params![dev_id, existing.workspace_id, label, ed_b64, x_b64, now_str],
                );
            }
        }

        self.get_channel_invite(invite_code)?
            .ok_or_else(|| "invite disappeared".into())
    }

    pub(crate) fn insert_envelope(
        &self,
        req: &PublishEnvelopeRequest,
    ) -> Result<WireEnvelope, String> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO envelopes (
                protocol_version, workspace_id, channel_id, message_id,
                sender_device_id, key_epoch, nonce_b64, ciphertext_b64, signature_b64, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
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
        ciphertext: &[u8],
    ) -> Result<String, String> {
        let blob_id = Uuid::now_v7().to_string();
        let now = Utc::now().to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO blobs (blob_id, workspace_id, ciphertext, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![blob_id, workspace_id, ciphertext, now],
        )
        .map_err(|e| format!("insert blob: {e}"))?;
        Ok(blob_id)
    }

    pub(crate) fn get_blob(
        &self,
        workspace_id: &str,
        blob_id: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT ciphertext FROM blobs WHERE workspace_id = ?1 AND blob_id = ?2",
            params![workspace_id, blob_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("get blob: {e}"))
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
                let last_message_at = DateTime::parse_from_rfc3339(&ts)
                    .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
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

    pub(crate) fn delete_channel_envelopes(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<u64, String> {
        let conn = self.lock()?;
        let deleted = conn
            .execute(
                "DELETE FROM envelopes WHERE workspace_id = ?1 AND channel_id = ?2",
                params![workspace_id, channel_id],
            )
            .map_err(|e| format!("delete channel envelopes: {e}"))?;
        Ok(u64::try_from(deleted).unwrap_or(0))
    }

    pub(crate) fn delete_envelope(
        &self,
        workspace_id: &str,
        channel_id: &str,
        message_id: &str,
    ) -> Result<bool, String> {
        let conn = self.lock()?;
        let deleted = conn
            .execute(
                "DELETE FROM envelopes WHERE workspace_id = ?1 AND channel_id = ?2 AND message_id = ?3",
                params![workspace_id, channel_id, message_id],
            )
            .map_err(|e| format!("delete envelope: {e}"))?;
        Ok(deleted > 0)
    }
}

fn row_to_envelope(row: &rusqlite::Row<'_>) -> rusqlite::Result<WireEnvelope> {
    let pv: i64 = row.get(1)?;
    let epoch: i64 = row.get(6)?;
    let ts: String = row.get(10)?;
    let created_at =
        DateTime::parse_from_rfc3339(&ts).map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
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
    let created_at =
        DateTime::parse_from_rfc3339(&ts).map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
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
        grant,
        created_at,
    })
}

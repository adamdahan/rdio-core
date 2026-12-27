use std::str::FromStr;

use chrono::{DateTime, Utc};
use rdio_protocol::{
    AcceptChannelInviteRequest, ChannelInvite, ChannelSummary, CreateChannelInviteRequest,
    DeviceRegistration, PublishEnvelopeRequest, RegisterDeviceRequest, RelayChannelKeyGrant,
    RelayPairingBundle, RelayPairingRequest, RetentionPolicy, SubmitPairingBundle,
    SubmitPairingRequest, WireEnvelope, WorkspaceSummary,
};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgRow, PgSslMode},
    PgPool, Row,
};
use uuid::Uuid;

use crate::db::MemberScope;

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
    "CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
        created_at TEXT NOT NULL
    )",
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
    "CREATE TABLE IF NOT EXISTS blobs (
        blob_id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
        ciphertext BYTEA NOT NULL,
        created_at TEXT NOT NULL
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
        grant_json TEXT,
        created_at TEXT NOT NULL
    )",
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

        for stmt in PG_MIGRATIONS {
            sqlx::query(stmt)
                .execute(&pool)
                .await
                .map_err(|e| format!("pg migration failed: {e}"))?;
        }
        Ok(Self { pool })
    }

    pub(crate) async fn create_account(
        &self,
        email: &str,
        password_hash: &str,
        token_hash: &str,
    ) -> Result<String, String> {
        let account_id = Uuid::now_v7().to_string();
        let now = Utc::now().to_rfc3339();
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
            "INSERT INTO sessions (token_hash, account_id, created_at) VALUES ($1, $2, $3)",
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

    pub(crate) async fn create_session(
        &self,
        account_id: &str,
        token_hash: &str,
    ) -> Result<(), String> {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO sessions (token_hash, account_id, created_at) VALUES ($1, $2, $3)",
        )
        .bind(token_hash)
        .bind(account_id)
        .bind(&now)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("insert session: {e}"))?;
        Ok(())
    }

    pub(crate) async fn authenticate_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<String>, String> {
        let row = sqlx::query("SELECT account_id FROM sessions WHERE token_hash = $1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("auth token lookup: {e}"))?;
        Ok(row.map(|r| r.get(0)))
    }

    pub(crate) async fn create_workspace(
        &self,
        account_id: &str,
        name: &str,
    ) -> Result<WorkspaceSummary, String> {
        let workspace_id = Uuid::now_v7().to_string();
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("begin tx: {e}"))?;
        sqlx::query(
            "INSERT INTO workspaces (workspace_id, owner_account_id, name, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(&workspace_id)
        .bind(account_id)
        .bind(name)
        .bind(&now_str)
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
        device_id: &str,
        seq_id: i64,
    ) -> Result<u64, String> {
        let res = sqlx::query(
            "UPDATE devices
             SET acked_seq_id = GREATEST(acked_seq_id, $1)
             WHERE workspace_id = $2 AND device_id = $3",
        )
        .bind(seq_id)
        .bind(workspace_id)
        .bind(device_id)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("update acked_seq_id: {e}"))?;
        if res.rows_affected() == 0 {
            return Err("device not registered in workspace".into());
        }

        let mode_row = sqlx::query("SELECT retention_mode FROM workspaces WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("query retention_mode: {e}"))?;
        let mode: Option<String> = mode_row.map(|r| r.get(0));
        if mode.as_deref() != Some("ephemeral") {
            return Ok(0);
        }

        let min_row = sqlx::query("SELECT MIN(acked_seq_id) FROM devices WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("query min_acked: {e}"))?;
        let floor_seq: Option<i64> = min_row.and_then(|r| r.get(0));
        let Some(floor) = floor_seq.filter(|&v| v > 0) else {
            return Ok(0);
        };

        let purged = sqlx::query("DELETE FROM envelopes WHERE workspace_id = $1 AND seq_id <= $2")
            .bind(workspace_id)
            .bind(floor)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("purge acked envelopes: {e}"))?;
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
            let cutoff = (Utc::now() - chrono::Duration::hours(ttl_hours)).to_rfc3339();
            let e =
                sqlx::query("DELETE FROM envelopes WHERE workspace_id = $1 AND created_at < $2")
                    .bind(&ws_id)
                    .bind(&cutoff)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| format!("sweep envelopes: {e}"))?;
            let b = sqlx::query("DELETE FROM blobs WHERE workspace_id = $1 AND created_at < $2")
                .bind(&ws_id)
                .bind(&cutoff)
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
        req: &RegisterDeviceRequest,
    ) -> Result<DeviceRegistration, String> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        sqlx::query(
            "INSERT INTO devices (device_id, workspace_id, label, ed25519_public_b64, x25519_public_b64, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (workspace_id, device_id) DO UPDATE SET label = EXCLUDED.label",
        )
        .bind(&req.device_id)
        .bind(workspace_id)
        .bind(&req.label)
        .bind(&req.ed25519_public_b64)
        .bind(&req.x25519_public_b64)
        .bind(&now_str)
        .execute(&self.pool)
        .await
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

    pub(crate) async fn list_devices(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<DeviceRegistration>, String> {
        let rows = sqlx::query(
            "SELECT device_id, workspace_id, label, ed25519_public_b64, x25519_public_b64, created_at
             FROM devices WHERE workspace_id = $1 ORDER BY created_at ASC",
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
                }
            })
            .collect())
    }

    pub(crate) async fn save_pairing_request(
        &self,
        workspace_id: &str,
        req: &SubmitPairingRequest,
    ) -> Result<RelayPairingRequest, String> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        sqlx::query(
            "INSERT INTO pairing_requests (
                workspace_id, device_id, label, ed25519_public_b64, x25519_public_b64, signature_b64, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (workspace_id, device_id) DO UPDATE SET
                label = EXCLUDED.label,
                ed25519_public_b64 = EXCLUDED.ed25519_public_b64,
                x25519_public_b64 = EXCLUDED.x25519_public_b64,
                signature_b64 = EXCLUDED.signature_b64,
                created_at = EXCLUDED.created_at",
        )
        .bind(workspace_id)
        .bind(&req.device_id)
        .bind(&req.label)
        .bind(&req.ed25519_public_b64)
        .bind(&req.x25519_public_b64)
        .bind(&req.signature_b64)
        .bind(&now_str)
        .execute(&self.pool)
        .await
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

    pub(crate) async fn list_pairing_requests(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<RelayPairingRequest>, String> {
        let rows = sqlx::query(
            "SELECT workspace_id, device_id, label, ed25519_public_b64, x25519_public_b64, signature_b64, created_at
             FROM pairing_requests WHERE workspace_id = $1 ORDER BY created_at DESC",
        )
        .bind(workspace_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("query pairing requests: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let ts: String = r.get(6);
                RelayPairingRequest {
                    workspace_id: r.get(0),
                    device_id: r.get(1),
                    label: r.get(2),
                    ed25519_public_b64: r.get(3),
                    x25519_public_b64: r.get(4),
                    signature_b64: r.get(5),
                    created_at: parse_ts(&ts),
                }
            })
            .collect())
    }

    pub(crate) async fn save_pairing_bundle(
        &self,
        workspace_id: &str,
        req: &SubmitPairingBundle,
    ) -> Result<RelayPairingBundle, String> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        sqlx::query(
            "INSERT INTO pairing_bundles (
                workspace_id, requester_device_id, approver_device_id, key_epoch,
                ephemeral_x25519_public_b64, nonce_b64, ciphertext_b64, signature_b64, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (workspace_id, requester_device_id) DO UPDATE SET
                approver_device_id = EXCLUDED.approver_device_id,
                key_epoch = EXCLUDED.key_epoch,
                ephemeral_x25519_public_b64 = EXCLUDED.ephemeral_x25519_public_b64,
                nonce_b64 = EXCLUDED.nonce_b64,
                ciphertext_b64 = EXCLUDED.ciphertext_b64,
                signature_b64 = EXCLUDED.signature_b64,
                created_at = EXCLUDED.created_at",
        )
        .bind(workspace_id)
        .bind(&req.requester_device_id)
        .bind(&req.approver_device_id)
        .bind(i64::from(req.key_epoch))
        .bind(&req.ephemeral_x25519_public_b64)
        .bind(&req.nonce_b64)
        .bind(&req.ciphertext_b64)
        .bind(&req.signature_b64)
        .bind(&now_str)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("save pairing bundle: {e}"))?;
        let _ =
            sqlx::query("DELETE FROM pairing_requests WHERE workspace_id = $1 AND device_id = $2")
                .bind(workspace_id)
                .bind(&req.requester_device_id)
                .execute(&self.pool)
                .await;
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

    pub(crate) async fn get_pairing_bundle(
        &self,
        workspace_id: &str,
        requester_device_id: &str,
    ) -> Result<Option<RelayPairingBundle>, String> {
        let row = sqlx::query(
            "SELECT workspace_id, key_epoch, approver_device_id, requester_device_id,
                    ephemeral_x25519_public_b64, nonce_b64, ciphertext_b64, signature_b64, created_at
             FROM pairing_bundles
             WHERE workspace_id = $1 AND requester_device_id = $2",
        )
        .bind(workspace_id)
        .bind(requester_device_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("get pairing bundle: {e}"))?;
        Ok(row.map(|r| {
            let epoch: i64 = r.get(1);
            let ts: String = r.get(8);
            RelayPairingBundle {
                workspace_id: r.get(0),
                key_epoch: u32::try_from(epoch).unwrap_or(0),
                approver_device_id: r.get(2),
                requester_device_id: r.get(3),
                ephemeral_x25519_public_b64: r.get(4),
                nonce_b64: r.get(5),
                ciphertext_b64: r.get(6),
                signature_b64: r.get(7),
                created_at: parse_ts(&ts),
            }
        }))
    }

    pub(crate) async fn create_channel_invite(
        &self,
        workspace_id: &str,
        channel_id: &str,
        req: &CreateChannelInviteRequest,
    ) -> Result<ChannelInvite, String> {
        let raw = Uuid::now_v7().simple().to_string();
        let invite_code = format!("rdio-{}-{}", &raw[..4], &raw[4..8]);
        let now = Utc::now();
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
                    grant_json, created_at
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
                    grant_json, created_at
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
        let res = sqlx::query(
            "UPDATE channel_invites
             SET status = 'accepted',
                 joiner_account_id = $1,
                 joiner_device_id = $2,
                 joiner_label = $3,
                 joiner_ed25519_public_b64 = $4,
                 joiner_x25519_public_b64 = $5
             WHERE invite_code = $6 AND status IN ('pending', 'accepted')",
        )
        .bind(joiner_account_id)
        .bind(&req.device_id)
        .bind(&req.label)
        .bind(&req.ed25519_public_b64)
        .bind(&req.x25519_public_b64)
        .bind(invite_code)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("accept channel invite: {e}"))?;
        if res.rows_affected() == 0 {
            return Err("invite not found or already granted".into());
        }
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
        let joiner_account_id = existing
            .joiner_account_id
            .clone()
            .ok_or_else(|| "invite has not been accepted by a joiner yet".to_owned())?;
        let grant_json = serde_json::to_string(grant).map_err(|e| format!("encode grant: {e}"))?;
        let now_str = Utc::now().to_rfc3339();

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("begin tx: {e}"))?;
        sqlx::query(
            "UPDATE channel_invites SET status = 'granted', grant_json = $1 WHERE invite_code = $2",
        )
        .bind(&grant_json)
        .bind(invite_code)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("save channel grant: {e}"))?;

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
                "INSERT INTO devices (device_id, workspace_id, label, ed25519_public_b64, x25519_public_b64, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (workspace_id, device_id) DO UPDATE SET label = EXCLUDED.label",
            )
            .bind(dev_id)
            .bind(&existing.workspace_id)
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

    pub(crate) async fn insert_envelope(
        &self,
        req: &PublishEnvelopeRequest,
    ) -> Result<WireEnvelope, String> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let row = sqlx::query(
            "INSERT INTO envelopes (
                protocol_version, workspace_id, channel_id, message_id,
                sender_device_id, key_epoch, nonce_b64, ciphertext_b64, signature_b64, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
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
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("insert envelope: {e}"))?;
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

    pub(crate) async fn save_blob(
        &self,
        workspace_id: &str,
        ciphertext: &[u8],
    ) -> Result<String, String> {
        let blob_id = Uuid::now_v7().to_string();
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO blobs (blob_id, workspace_id, ciphertext, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(&blob_id)
        .bind(workspace_id)
        .bind(ciphertext)
        .bind(&now)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("insert blob: {e}"))?;
        Ok(blob_id)
    }

    pub(crate) async fn get_blob(
        &self,
        workspace_id: &str,
        blob_id: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let row =
            sqlx::query("SELECT ciphertext FROM blobs WHERE workspace_id = $1 AND blob_id = $2")
                .bind(workspace_id)
                .bind(blob_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| format!("get blob: {e}"))?;
        Ok(row.map(|r| r.get(0)))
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

    pub(crate) async fn delete_channel_envelopes(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<u64, String> {
        let res = sqlx::query("DELETE FROM envelopes WHERE workspace_id = $1 AND channel_id = $2")
            .bind(workspace_id)
            .bind(channel_id)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("delete channel envelopes: {e}"))?;
        Ok(res.rows_affected())
    }

    pub(crate) async fn delete_envelope(
        &self,
        workspace_id: &str,
        channel_id: &str,
        message_id: &str,
    ) -> Result<bool, String> {
        let res = sqlx::query(
            "DELETE FROM envelopes WHERE workspace_id = $1 AND channel_id = $2 AND message_id = $3",
        )
        .bind(workspace_id)
        .bind(channel_id)
        .bind(message_id)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("delete envelope: {e}"))?;
        Ok(res.rows_affected() > 0)
    }
}

fn parse_ts(ts: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(ts).map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc))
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
        grant,
        created_at: parse_ts(&ts),
    }
}

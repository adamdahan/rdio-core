use std::path::Path;

use rdio_protocol::{
    AcceptChannelInviteRequest, ChannelInvite, ChannelSummary, CreateChannelInviteRequest,
    DeviceRegistration, PublishEnvelopeRequest, RegisterDeviceRequest, RelayChannelKeyGrant,
    RelayPairingBundle, RelayPairingRequest, RetentionPolicy, SubmitPairingBundle,
    SubmitPairingRequest, WireEnvelope, WorkspaceSummary,
};

use crate::{db_pg::PgDb, db_sqlite::SqliteDb};

/// Unified zero-knowledge relay storage facade supporting local SQLite (dev/tests)
/// and PostgreSQL (`DATABASE_URL` in production on Heroku / Fly / Render).
#[derive(Clone)]
pub struct RelayDb {
    backend: DbBackend,
}

#[derive(Clone)]
enum DbBackend {
    Sqlite(SqliteDb),
    Postgres(PgDb),
}

impl std::fmt::Debug for RelayDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.backend {
            DbBackend::Sqlite(_) => "RelayDb(Sqlite)",
            DbBackend::Postgres(_) => "RelayDb(Postgres)",
        })
    }
}

/// Access scope an account holds in a workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MemberScope {
    Full,
    ChannelOnly(String),
}

impl MemberScope {
    pub(crate) fn allows_channel(&self, channel_id: &str) -> bool {
        match self {
            Self::Full => true,
            Self::ChannelOnly(allowed) => allowed == channel_id,
        }
    }

    pub(crate) fn is_full(&self) -> bool {
        matches!(self, Self::Full)
    }
}

impl RelayDb {
    pub fn open(path: &Path) -> Result<Self, String> {
        Ok(Self {
            backend: DbBackend::Sqlite(SqliteDb::open(path)?),
        })
    }

    pub async fn connect_postgres(database_url: &str) -> Result<Self, String> {
        Ok(Self {
            backend: DbBackend::Postgres(PgDb::connect(database_url).await?),
        })
    }

    pub fn backend_name(&self) -> &'static str {
        match self.backend {
            DbBackend::Sqlite(_) => "sqlite",
            DbBackend::Postgres(_) => "postgres",
        }
    }

    pub(crate) async fn create_account(
        &self,
        email: &str,
        password_hash: &str,
        token_hash: &str,
    ) -> Result<String, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.create_account(email, password_hash, token_hash),
            DbBackend::Postgres(db) => db.create_account(email, password_hash, token_hash).await,
        }
    }

    pub(crate) async fn find_account_by_email(
        &self,
        email: &str,
    ) -> Result<Option<(String, String)>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.find_account_by_email(email),
            DbBackend::Postgres(db) => db.find_account_by_email(email).await,
        }
    }

    pub(crate) async fn create_session(
        &self,
        account_id: &str,
        token_hash: &str,
    ) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.create_session(account_id, token_hash),
            DbBackend::Postgres(db) => db.create_session(account_id, token_hash).await,
        }
    }

    pub(crate) async fn authenticate_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<String>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.authenticate_token(token_hash),
            DbBackend::Postgres(db) => db.authenticate_token(token_hash).await,
        }
    }

    pub(crate) async fn create_workspace(
        &self,
        account_id: &str,
        name: &str,
    ) -> Result<WorkspaceSummary, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.create_workspace(account_id, name),
            DbBackend::Postgres(db) => db.create_workspace(account_id, name).await,
        }
    }

    pub(crate) async fn list_workspaces(
        &self,
        account_id: &str,
    ) -> Result<Vec<WorkspaceSummary>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.list_workspaces(account_id),
            DbBackend::Postgres(db) => db.list_workspaces(account_id).await,
        }
    }

    pub(crate) async fn set_retention_policy(
        &self,
        workspace_id: &str,
        policy: RetentionPolicy,
    ) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.set_retention_policy(workspace_id, policy),
            DbBackend::Postgres(db) => db.set_retention_policy(workspace_id, policy).await,
        }
    }

    pub(crate) async fn ack_device_delivery(
        &self,
        workspace_id: &str,
        device_id: &str,
        seq_id: i64,
    ) -> Result<u64, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.ack_device_delivery(workspace_id, device_id, seq_id),
            DbBackend::Postgres(db) => {
                db.ack_device_delivery(workspace_id, device_id, seq_id)
                    .await
            }
        }
    }

    pub async fn purge_expired(&self) -> Result<(u64, u64), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.purge_expired(),
            DbBackend::Postgres(db) => db.purge_expired().await,
        }
    }

    pub(crate) async fn member_scope(
        &self,
        workspace_id: &str,
        account_id: &str,
    ) -> Result<Option<MemberScope>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.member_scope(workspace_id, account_id),
            DbBackend::Postgres(db) => db.member_scope(workspace_id, account_id).await,
        }
    }

    pub(crate) async fn register_device(
        &self,
        workspace_id: &str,
        req: &RegisterDeviceRequest,
    ) -> Result<DeviceRegistration, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.register_device(workspace_id, req),
            DbBackend::Postgres(db) => db.register_device(workspace_id, req).await,
        }
    }

    pub(crate) async fn list_devices(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<DeviceRegistration>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.list_devices(workspace_id),
            DbBackend::Postgres(db) => db.list_devices(workspace_id).await,
        }
    }

    pub(crate) async fn save_pairing_request(
        &self,
        workspace_id: &str,
        req: &SubmitPairingRequest,
    ) -> Result<RelayPairingRequest, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.save_pairing_request(workspace_id, req),
            DbBackend::Postgres(db) => db.save_pairing_request(workspace_id, req).await,
        }
    }

    pub(crate) async fn list_pairing_requests(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<RelayPairingRequest>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.list_pairing_requests(workspace_id),
            DbBackend::Postgres(db) => db.list_pairing_requests(workspace_id).await,
        }
    }

    pub(crate) async fn save_pairing_bundle(
        &self,
        workspace_id: &str,
        req: &SubmitPairingBundle,
    ) -> Result<RelayPairingBundle, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.save_pairing_bundle(workspace_id, req),
            DbBackend::Postgres(db) => db.save_pairing_bundle(workspace_id, req).await,
        }
    }

    pub(crate) async fn get_pairing_bundle(
        &self,
        workspace_id: &str,
        requester_device_id: &str,
    ) -> Result<Option<RelayPairingBundle>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.get_pairing_bundle(workspace_id, requester_device_id),
            DbBackend::Postgres(db) => {
                db.get_pairing_bundle(workspace_id, requester_device_id)
                    .await
            }
        }
    }

    pub(crate) async fn create_channel_invite(
        &self,
        workspace_id: &str,
        channel_id: &str,
        req: &CreateChannelInviteRequest,
    ) -> Result<ChannelInvite, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.create_channel_invite(workspace_id, channel_id, req),
            DbBackend::Postgres(db) => {
                db.create_channel_invite(workspace_id, channel_id, req)
                    .await
            }
        }
    }

    pub(crate) async fn get_channel_invite(
        &self,
        invite_code: &str,
    ) -> Result<Option<ChannelInvite>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.get_channel_invite(invite_code),
            DbBackend::Postgres(db) => db.get_channel_invite(invite_code).await,
        }
    }

    pub(crate) async fn list_channel_invites(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ChannelInvite>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.list_channel_invites(workspace_id),
            DbBackend::Postgres(db) => db.list_channel_invites(workspace_id).await,
        }
    }

    pub(crate) async fn accept_channel_invite(
        &self,
        invite_code: &str,
        joiner_account_id: &str,
        req: &AcceptChannelInviteRequest,
    ) -> Result<ChannelInvite, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.accept_channel_invite(invite_code, joiner_account_id, req),
            DbBackend::Postgres(db) => {
                db.accept_channel_invite(invite_code, joiner_account_id, req)
                    .await
            }
        }
    }

    pub(crate) async fn grant_channel_invite(
        &self,
        invite_code: &str,
        grant: &RelayChannelKeyGrant,
    ) -> Result<ChannelInvite, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.grant_channel_invite(invite_code, grant),
            DbBackend::Postgres(db) => db.grant_channel_invite(invite_code, grant).await,
        }
    }

    pub(crate) async fn insert_envelope(
        &self,
        req: &PublishEnvelopeRequest,
    ) -> Result<WireEnvelope, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.insert_envelope(req),
            DbBackend::Postgres(db) => db.insert_envelope(req).await,
        }
    }

    pub(crate) async fn list_envelopes(
        &self,
        workspace_id: &str,
        channel_id: Option<&str>,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<WireEnvelope>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.list_envelopes(workspace_id, channel_id, after_seq, limit),
            DbBackend::Postgres(db) => {
                db.list_envelopes(workspace_id, channel_id, after_seq, limit)
                    .await
            }
        }
    }

    pub(crate) async fn save_blob(
        &self,
        workspace_id: &str,
        ciphertext: &[u8],
    ) -> Result<String, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.save_blob(workspace_id, ciphertext),
            DbBackend::Postgres(db) => db.save_blob(workspace_id, ciphertext).await,
        }
    }

    pub(crate) async fn get_blob(
        &self,
        workspace_id: &str,
        blob_id: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.get_blob(workspace_id, blob_id),
            DbBackend::Postgres(db) => db.get_blob(workspace_id, blob_id).await,
        }
    }

    pub(crate) async fn list_channels(
        &self,
        workspace_id: &str,
        scope: &MemberScope,
    ) -> Result<Vec<ChannelSummary>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.list_channels(workspace_id, scope),
            DbBackend::Postgres(db) => db.list_channels(workspace_id, scope).await,
        }
    }

    pub(crate) async fn delete_channel_envelopes(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<u64, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.delete_channel_envelopes(workspace_id, channel_id),
            DbBackend::Postgres(db) => db.delete_channel_envelopes(workspace_id, channel_id).await,
        }
    }

    pub(crate) async fn delete_envelope(
        &self,
        workspace_id: &str,
        channel_id: &str,
        message_id: &str,
    ) -> Result<bool, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.delete_envelope(workspace_id, channel_id, message_id),
            DbBackend::Postgres(db) => {
                db.delete_envelope(workspace_id, channel_id, message_id)
                    .await
            }
        }
    }
}

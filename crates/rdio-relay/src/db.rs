use std::{collections::HashSet, path::Path};

use rdio_protocol::Timestamp;
use rdio_protocol::{
    AcceptChannelInviteRequest, ChannelInvite, ChannelKeyList, ChannelSummary,
    CreateChannelInviteRequest, DeletionRecord, DeviceRegistration, KeyChange,
    PublishEnvelopeRequest, RegisterDeviceRequest, RelayChannelKey, RelayChannelKeyGrant,
    RelayPairingBundle, RelayPairingRequest, RetentionPolicy, SubmitPairingBundle,
    SubmitPairingRequest, WireEnvelope, WorkspaceSummary,
};

use crate::{
    account_deletion::{AccountOwner, DeletedAccount},
    activity::{last_settled_day, Day, Period},
    billing::{Subscription, KEEP_FILES_SECS},
    channel_keys::{SaveChannelKeyError, SaveChannelKeyGrantError},
    db_pg::PgDb,
    db_sqlite::SqliteDb,
    device_ownership::{ReceiptError, RegisterDeviceError},
    device_removal::{DeviceRemoval, RemovalError},
    file_store::FileStore,
    owner_keys::EndorseOwnerKeyOutcome,
    pairing::{ApprovePairingError, PairingAnswer, PairingCutoffs},
    publish::PublishError,
    push::{NewMessage, PushTarget},
    session::SessionCutoffs,
    storage::{
        CreateWorkspaceError, MessageRoom, NewFile, Room, SaveBlobError, SavedFile, Storage,
        Transfer,
    },
};

/// A device that stays offline longer than this keeps what was deleted meanwhile.
const DELETIONS_KEPT_FOR: time::Duration = time::Duration::days(30);

/// No upload takes longer. A file in the bucket without a row may belong to one until then.
const UPLOAD_TIME: time::Duration = time::Duration::hours(1);

/// Counting a message must not hold up its sender for longer than this.
const COUNTING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// Unified zero-knowledge relay storage facade supporting local SQLite (dev/tests)
/// and PostgreSQL (`DATABASE_URL` in production on Heroku / Fly / Render).
#[derive(Clone)]
pub struct RelayDb {
    backend: DbBackend,
    /// Where files go, if not into the database.
    files: Option<FileStore>,
    message_room: MessageRoom,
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

/// Returned when a push notification ticket is recorded right before APNs delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IssuedPushTicket {
    pub(crate) session_token_hash: String,
    pub(crate) up_to_seq_id: i64,
}

impl RelayDb {
    pub fn open(path: &Path) -> Result<Self, String> {
        Ok(Self {
            backend: DbBackend::Sqlite(SqliteDb::open(path)?),
            files: None,
            message_room: MessageRoom::default(),
        })
    }

    pub async fn connect_postgres(database_url: &str) -> Result<Self, String> {
        Ok(Self {
            backend: DbBackend::Postgres(PgDb::connect(database_url).await?),
            files: None,
            message_room: MessageRoom::default(),
        })
    }

    /// Puts new files into a bucket. Those that are already in the database stay there until they
    /// expire. The bucket must belong to this relay alone: see [`Self::purge_stored_files`].
    #[must_use]
    pub fn with_files_in(mut self, files: FileStore) -> Self {
        self.files = Some(files);
        self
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

    /// Returns the ID and email of the account that signs in with this Google or Apple user.
    pub(crate) async fn find_account_by_identity(
        &self,
        provider: &str,
        subject: &str,
    ) -> Result<Option<(String, String)>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.find_account_by_identity(provider, subject),
            DbBackend::Postgres(db) => db.find_account_by_identity(provider, subject).await,
        }
    }

    /// Creates an account without a password. Returns `None` if the email is already used.
    pub(crate) async fn create_account_with_identity(
        &self,
        provider: &str,
        subject: &str,
        email: &str,
    ) -> Result<Option<String>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.create_account_with_identity(provider, subject, email),
            DbBackend::Postgres(db) => {
                db.create_account_with_identity(provider, subject, email)
                    .await
            }
        }
    }

    pub(crate) async fn link_identity(
        &self,
        provider: &str,
        subject: &str,
        account_id: &str,
    ) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.link_identity(provider, subject, account_id),
            DbBackend::Postgres(db) => db.link_identity(provider, subject, account_id).await,
        }
    }

    pub(crate) async fn account_owner(
        &self,
        account_id: &str,
    ) -> Result<Option<AccountOwner>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.account_owner(account_id),
            DbBackend::Postgres(db) => db.account_owner(account_id).await,
        }
    }

    /// Deletes an account and everything that is only its own. Returns `None` if it is gone already.
    pub(crate) async fn delete_account(
        &self,
        account_id: &str,
    ) -> Result<Option<DeletedAccount>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.delete_account(account_id),
            DbBackend::Postgres(db) => db.delete_account(account_id).await,
        }
    }

    /// Returns `false` if the account ever had an owner key.
    pub(crate) async fn add_first_owner_key(
        &self,
        account_id: &str,
        key: &str,
    ) -> Result<bool, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.add_first_owner_key(account_id, key),
            DbBackend::Postgres(db) => db.add_first_owner_key(account_id, key).await,
        }
    }

    /// Registers an additional owner key endorsed by an already-active owner key of `account_id`.
    pub(crate) async fn add_endorsed_owner_key(
        &self,
        account_id: &str,
        endorser_key: &str,
        new_key: &str,
    ) -> Result<EndorseOwnerKeyOutcome, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.add_endorsed_owner_key(account_id, endorser_key, new_key),
            DbBackend::Postgres(db) => {
                db.add_endorsed_owner_key(account_id, endorser_key, new_key)
                    .await
            }
        }
    }

    /// As if one of the account's keys had signed for another.
    #[cfg(test)]
    pub(crate) async fn add_owner_key(&self, account_id: &str, key: &str) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.add_owner_key(account_id, key),
            DbBackend::Postgres(db) => db.add_owner_key(account_id, key).await,
        }
    }

    pub(crate) async fn owner_keys(&self, account_id: &str) -> Result<Vec<String>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.owner_keys(account_id),
            DbBackend::Postgres(db) => db.owner_keys(account_id).await,
        }
    }

    /// As if a removal had replaced the workspace's key.
    #[cfg(test)]
    pub(crate) async fn set_key_epoch(&self, workspace_id: &str, epoch: u32) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.set_key_epoch(workspace_id, epoch),
            DbBackend::Postgres(db) => db.set_key_epoch(workspace_id, epoch).await,
        }
    }

    /// Lists every table and column that contains `value`, to find what a deletion left behind.
    #[cfg(test)]
    pub(crate) async fn columns_with(&self, value: &str) -> Result<Vec<String>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.columns_with(value),
            DbBackend::Postgres(db) => db.columns_with(value).await,
        }
    }

    /// Removes keys of deleted accounts' devices that no stored message needs any more.
    pub async fn purge_former_devices(&self) -> Result<u64, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.purge_former_devices(),
            DbBackend::Postgres(db) => db.purge_former_devices().await,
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

    /// Returns whose session this is without counting as use, so watching cannot keep it alive.
    pub(crate) async fn session_account(&self, token_hash: &str) -> Result<Option<String>, String> {
        let cutoffs = SessionCutoffs::at(Timestamp::now());
        match &self.backend {
            DbBackend::Sqlite(db) => db.session_account(token_hash, &cutoffs),
            DbBackend::Postgres(db) => db.session_account(token_hash, &cutoffs).await,
        }
    }

    /// Returns whose session this is, and records that it was used.
    pub(crate) async fn authenticate_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<String>, String> {
        let cutoffs = SessionCutoffs::at(Timestamp::now());
        match &self.backend {
            DbBackend::Sqlite(db) => db.authenticate_token(token_hash, &cutoffs),
            DbBackend::Postgres(db) => db.authenticate_token(token_hash, &cutoffs).await,
        }
    }

    #[cfg(test)]
    #[allow(clippy::unwrap_used)]
    pub(crate) async fn set_session_last_use(
        &self,
        token_hash: &str,
        at: rdio_protocol::Timestamp,
    ) {
        let at = at.to_rfc3339();
        match &self.backend {
            DbBackend::Sqlite(db) => db.set_session_last_use(token_hash, &at).unwrap(),
            DbBackend::Postgres(db) => db.set_session_last_use(token_hash, &at).await.unwrap(),
        }
    }

    pub(crate) async fn delete_session(&self, token_hash: &str) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.delete_session(token_hash),
            DbBackend::Postgres(db) => db.delete_session(token_hash).await,
        }
    }

    /// Points the session's alerts at one phone. A phone belongs to its latest session only.
    pub(crate) async fn save_push_subscription(
        &self,
        token_hash: &str,
        device_id: &str,
        target: &PushTarget,
    ) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.save_push_subscription(token_hash, device_id, target),
            DbBackend::Postgres(db) => {
                db.save_push_subscription(token_hash, device_id, target)
                    .await
            }
        }
    }

    pub(crate) async fn delete_push_subscription(&self, token_hash: &str) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.delete_push_subscription(token_hash),
            DbBackend::Postgres(db) => db.delete_push_subscription(token_hash).await,
        }
    }

    /// Forgets a phone that Apple says no longer has the app.
    pub(crate) async fn delete_push_token(&self, push_token: &str) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.delete_push_token(push_token),
            DbBackend::Postgres(db) => db.delete_push_token(push_token).await,
        }
    }

    /// Phones to alert: signed in, allowed to see the channel, and not the one that sent it.
    pub(crate) async fn push_targets(
        &self,
        message: &NewMessage,
    ) -> Result<Vec<PushTarget>, String> {
        let cutoffs = SessionCutoffs::at(Timestamp::now());
        match &self.backend {
            DbBackend::Sqlite(db) => db.push_targets(message, &cutoffs),
            DbBackend::Postgres(db) => db.push_targets(message, &cutoffs).await,
        }
    }

    /// Persists a hashed push ticket for `push_token` covering envelopes after its last alert.
    pub(crate) async fn issue_push_ticket(
        &self,
        push_token: &str,
        ticket_hash: &str,
        expires_at: i64,
    ) -> Result<Option<IssuedPushTicket>, String> {
        let now = Timestamp::now();
        let cutoffs = SessionCutoffs::at(now);
        match &self.backend {
            DbBackend::Sqlite(db) => {
                db.issue_push_ticket(push_token, ticket_hash, now, expires_at, &cutoffs)
            }
            DbBackend::Postgres(db) => {
                db.issue_push_ticket(push_token, ticket_hash, now, expires_at, &cutoffs)
                    .await
            }
        }
    }

    /// Advances the phone's last-alert cursor after Apple accepted the notification.
    pub(crate) async fn advance_push_alert_cursor(
        &self,
        session_token_hash: &str,
        up_to_seq_id: i64,
    ) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.advance_push_alert_cursor(session_token_hash, up_to_seq_id),
            DbBackend::Postgres(db) => {
                db.advance_push_alert_cursor(session_token_hash, up_to_seq_id)
                    .await
            }
        }
    }

    /// Removes a single unused push ticket (for instance after a temporary APNs failure).
    pub(crate) async fn delete_push_ticket(&self, ticket_hash: &str) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.delete_push_ticket(ticket_hash),
            DbBackend::Postgres(db) => db.delete_push_ticket(ticket_hash).await,
        }
    }

    /// Returns the newest encrypted envelopes that arrived since the phone's previous alert,
    /// filtered to what its account is still authorized to read right now. Returns `None` if the
    /// ticket is unknown, expired, unsubscribed, or belongs to a removed device/session.
    pub(crate) async fn push_ticket_envelopes(
        &self,
        ticket_hash: &str,
    ) -> Result<Option<Vec<WireEnvelope>>, String> {
        let now = Timestamp::now();
        let cutoffs = SessionCutoffs::at(now);
        match &self.backend {
            DbBackend::Sqlite(db) => {
                db.push_ticket_envelopes(ticket_hash, now.timestamp(), &cutoffs)
            }
            DbBackend::Postgres(db) => {
                db.push_ticket_envelopes(ticket_hash, now.timestamp(), &cutoffs)
                    .await
            }
        }
    }

    /// Deletes expired push tickets, returning how many were removed.
    pub async fn purge_expired_push_tickets(&self) -> Result<u64, String> {
        let now = Timestamp::now().timestamp();
        match &self.backend {
            DbBackend::Sqlite(db) => db.purge_expired_push_tickets(now),
            DbBackend::Postgres(db) => db.purge_expired_push_tickets(now).await,
        }
    }

    /// Deletes sessions that have been idle too long, returning how many were removed.
    pub async fn purge_expired_sessions(&self) -> Result<u64, String> {
        let cutoffs = SessionCutoffs::at(Timestamp::now());
        match &self.backend {
            DbBackend::Sqlite(db) => db.purge_expired_sessions(&cutoffs),
            DbBackend::Postgres(db) => db.purge_expired_sessions(&cutoffs).await,
        }
    }

    pub(crate) async fn create_workspace(
        &self,
        account_id: &str,
        name: &str,
    ) -> Result<WorkspaceSummary, CreateWorkspaceError> {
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
        account_id: &str,
        device_id: &str,
        seq_id: i64,
    ) -> Result<u64, ReceiptError> {
        match &self.backend {
            DbBackend::Sqlite(db) => {
                db.ack_device_delivery(workspace_id, account_id, device_id, seq_id)
            }
            DbBackend::Postgres(db) => {
                db.ack_device_delivery(workspace_id, account_id, device_id, seq_id)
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
        account_id: &str,
        req: &RegisterDeviceRequest,
    ) -> Result<DeviceRegistration, RegisterDeviceError> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.register_device(workspace_id, account_id, req),
            DbBackend::Postgres(db) => db.register_device(workspace_id, account_id, req).await,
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

    /// Remembers that this session is on that device, so that removing the device can end it.
    pub(crate) async fn note_session_device(
        &self,
        token_hash: &str,
        device_id: &str,
    ) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.note_session_device(token_hash, device_id),
            DbBackend::Postgres(db) => db.note_session_device(token_hash, device_id).await,
        }
    }

    /// Removes a device for good and replaces the workspace's key. Returns the hashes of the
    /// sessions that this ended.
    pub(crate) async fn remove_device(
        &self,
        removal: &DeviceRemoval<'_>,
    ) -> Result<Vec<String>, RemovalError> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.remove_device(removal),
            DbBackend::Postgres(db) => db.remove_device(removal).await,
        }
    }

    pub(crate) async fn list_key_changes(
        &self,
        workspace_id: &str,
        after_epoch: u32,
    ) -> Result<Vec<KeyChange>, String> {
        let changes = match &self.backend {
            DbBackend::Sqlite(db) => db.list_key_changes(workspace_id, after_epoch)?,
            DbBackend::Postgres(db) => db.list_key_changes(workspace_id, after_epoch).await?,
        };
        let read = |json: &String| serde_json::from_str(json);
        let changes: Result<_, _> = changes.iter().map(read).collect();
        changes.map_err(|e| format!("read key change: {e}"))
    }

    /// Opens the device's request for the workspace key, also if an earlier one was declined.
    /// `None` if the device was removed.
    pub(crate) async fn save_pairing_request(
        &self,
        workspace_id: &str,
        account_id: &str,
        req: &SubmitPairingRequest,
    ) -> Result<Option<RelayPairingRequest>, String> {
        let now = Timestamp::now();
        match &self.backend {
            DbBackend::Sqlite(db) => db.save_pairing_request(workspace_id, account_id, req, now),
            DbBackend::Postgres(db) => {
                db.save_pairing_request(workspace_id, account_id, req, now)
                    .await
            }
        }
    }

    /// The requests that can still be approved.
    pub(crate) async fn list_pairing_requests(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<RelayPairingRequest>, String> {
        let cutoffs = PairingCutoffs::at(Timestamp::now());
        match &self.backend {
            DbBackend::Sqlite(db) => db.list_pairing_requests(workspace_id, &cutoffs),
            DbBackend::Postgres(db) => db.list_pairing_requests(workspace_id, &cutoffs).await,
        }
    }

    /// Closes the device's open request and stores its key bundle, or does neither.
    pub(crate) async fn approve_pairing_request(
        &self,
        workspace_id: &str,
        bundle: &SubmitPairingBundle,
    ) -> Result<RelayPairingBundle, ApprovePairingError> {
        let now = Timestamp::now();
        match &self.backend {
            DbBackend::Sqlite(db) => db.approve_pairing_request(workspace_id, bundle, now),
            DbBackend::Postgres(db) => db.approve_pairing_request(workspace_id, bundle, now).await,
        }
    }

    /// Declines the device's request if it is still open. Returns how the request stands now.
    pub(crate) async fn decline_pairing_request(
        &self,
        workspace_id: &str,
        device_id: &str,
    ) -> Result<PairingAnswer, String> {
        let cutoffs = PairingCutoffs::at(Timestamp::now());
        match &self.backend {
            DbBackend::Sqlite(db) => {
                db.decline_pairing_request(workspace_id, device_id, &cutoffs)?;
            }
            DbBackend::Postgres(db) => {
                db.decline_pairing_request(workspace_id, device_id, &cutoffs)
                    .await?;
            }
        }
        self.pairing_answer(workspace_id, device_id).await
    }

    /// Removes a request that `account_id` made. Returns whether there was one.
    pub(crate) async fn cancel_pairing_request(
        &self,
        workspace_id: &str,
        account_id: &str,
        device_id: &str,
    ) -> Result<bool, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.cancel_pairing_request(workspace_id, account_id, device_id),
            DbBackend::Postgres(db) => {
                db.cancel_pairing_request(workspace_id, account_id, device_id)
                    .await
            }
        }
    }

    /// Answers a device that is waiting to be approved, which also keeps its request from expiring.
    pub(crate) async fn pairing_answer(
        &self,
        workspace_id: &str,
        device_id: &str,
    ) -> Result<PairingAnswer, String> {
        let cutoffs = PairingCutoffs::at(Timestamp::now());
        // The request comes first. Approving removes it and stores the bundle at the same moment,
        // so whoever finds no request because of that also finds the bundle.
        let (request, bundle) = match &self.backend {
            DbBackend::Sqlite(db) => (
                db.refresh_pairing_request(workspace_id, device_id, &cutoffs)?,
                db.get_pairing_bundle(workspace_id, device_id)?,
            ),
            DbBackend::Postgres(db) => (
                db.refresh_pairing_request(workspace_id, device_id, &cutoffs)
                    .await?,
                db.get_pairing_bundle(workspace_id, device_id).await?,
            ),
        };
        Ok(PairingAnswer::new(request, bundle))
    }

    /// The complete days of `period` that the relay has counted.
    pub(crate) async fn daily_activity(
        &self,
        period: &Period,
        now: Timestamp,
    ) -> Result<Vec<Day>, String> {
        let (from, through) = period.bounds();
        let (first_day, rows) = match &self.backend {
            DbBackend::Sqlite(db) => db.list_activity(&from, &through)?,
            DbBackend::Postgres(db) => db.list_activity(&from, &through).await?,
        };
        Ok(period.complete_days(first_day.as_deref(), rows, now))
    }

    /// Keeps only totals of the days that are over, and forgets who was active on them.
    pub async fn add_up_activity(&self, now: Timestamp) -> Result<(), String> {
        let last_day = last_settled_day(now);
        match &self.backend {
            DbBackend::Sqlite(db) => db.add_up_activity(&last_day),
            DbBackend::Postgres(db) => db.add_up_activity(&last_day).await,
        }
    }

    #[cfg(test)]
    pub(crate) async fn execute(&self, sql: &str) {
        match &self.backend {
            DbBackend::Sqlite(db) => db.execute(sql),
            DbBackend::Postgres(db) => db.execute(sql).await,
        }
    }

    /// Forgets requests whose devices stopped waiting. Returns how many.
    pub async fn purge_expired_pairing_requests(&self) -> Result<u64, String> {
        let cutoffs = PairingCutoffs::at(Timestamp::now());
        match &self.backend {
            DbBackend::Sqlite(db) => db.purge_expired_pairing_requests(&cutoffs),
            DbBackend::Postgres(db) => db.purge_expired_pairing_requests(&cutoffs).await,
        }
    }

    /// Makes the device's request look as if it was last heard from at `at`.
    #[cfg(test)]
    #[allow(clippy::unwrap_used)]
    pub(crate) async fn set_pairing_request_seen(
        &self,
        workspace_id: &str,
        device_id: &str,
        at: Timestamp,
    ) {
        let at = at.to_rfc3339();
        match &self.backend {
            DbBackend::Sqlite(db) => db
                .set_pairing_request_seen(workspace_id, device_id, &at)
                .unwrap(),
            DbBackend::Postgres(db) => db
                .set_pairing_request_seen(workspace_id, device_id, &at)
                .await
                .unwrap(),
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

    /// Stores a message sent by `account_id`. A message ID is used once in a workspace, and not
    /// again in the same channel after its message was deleted.
    pub(crate) async fn insert_envelope(
        &self,
        req: &PublishEnvelopeRequest,
        account_id: &str,
    ) -> Result<WireEnvelope, PublishError> {
        let is_full = !self.take_message_room(req).await?;
        // A message that is stored already gets the usual answer, so that the sender stops trying.
        if is_full && !self.has_message(&req.workspace_id, &req.message_id).await? {
            return Err(PublishError::Full);
        }
        let stored = match &self.backend {
            DbBackend::Sqlite(db) => db.insert_envelope(req, account_id),
            DbBackend::Postgres(db) => db.insert_envelope(req, account_id).await,
        }?;
        self.count_message(&stored, account_id).await;
        Ok(stored)
    }

    async fn take_message_room(&self, req: &PublishEnvelopeRequest) -> Result<bool, String> {
        let (workspace_id, size) = (&req.workspace_id, req.ciphertext_b64.len());
        let mut room = self.message_room.take(workspace_id, size);
        if room == Room::Unknown {
            let used = match &self.backend {
                DbBackend::Sqlite(db) => db.message_bytes(workspace_id)?,
                DbBackend::Postgres(db) => db.message_bytes(workspace_id).await?,
            };
            let files = self.storage(workspace_id).await?;
            self.message_room.measured(workspace_id, used, files);
            room = self.message_room.take(workspace_id, size);
        }
        Ok(room != Room::Full)
    }

    async fn has_message(&self, workspace_id: &str, message_id: &str) -> Result<bool, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.has_message(workspace_id, message_id),
            DbBackend::Postgres(db) => db.has_message(workspace_id, message_id).await,
        }
    }

    #[cfg(test)]
    pub(crate) fn measure_messages_again(&self) {
        self.message_room.forget();
    }

    /// The message is stored already, so it goes through even if counting it fails or takes long.
    async fn count_message(&self, message: &WireEnvelope, account_id: &str) {
        let day = message.created_at.format_ymd();
        let counting = async {
            match &self.backend {
                DbBackend::Sqlite(db) => db.count_message(&day, account_id, &message.workspace_id),
                DbBackend::Postgres(db) => {
                    db.count_message(&day, account_id, &message.workspace_id)
                        .await
                }
            }
        };
        match tokio::time::timeout(COUNTING_TIMEOUT, counting).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::warn!(%error, "a message was not counted"),
            Err(_) => tracing::warn!("a message was not counted in time"),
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

    /// Stores a file, unless the workspace has no room for it. Files stored at the same time
    /// cannot exceed the limit together.
    pub(crate) async fn save_blob(
        &self,
        workspace_id: &str,
        account_id: &str,
        ciphertext: &[u8],
    ) -> Result<String, SaveBlobError> {
        let Some(files) = &self.files else {
            let file = NewFile::Here(ciphertext);
            return self.add_blob(workspace_id, account_id, file).await;
        };
        // First the row, which takes up the space, so that uploads at the same time cannot
        // exceed the limit together. Nobody knows the ID before this returns.
        let file = NewFile::InStore(ciphertext.len());
        let blob_id = self.add_blob(workspace_id, account_id, file).await?;
        if let Err(error) = files.put(&blob_id, ciphertext).await {
            tracing::warn!(%error, "storing a file failed");
            let ids = std::slice::from_ref(&blob_id);
            self.delete_blobs(workspace_id, ids, None).await?;
            return Err(SaveBlobError::Database(error));
        }
        Ok(blob_id)
    }

    async fn add_blob(
        &self,
        workspace_id: &str,
        account_id: &str,
        file: NewFile<'_>,
    ) -> Result<String, SaveBlobError> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.save_blob(workspace_id, account_id, file),
            DbBackend::Postgres(db) => db.save_blob(workspace_id, account_id, file).await,
        }
    }

    pub(crate) async fn delete_blobs(
        &self,
        workspace_id: &str,
        blob_ids: &[String],
        uploaded_by: Option<&str>,
    ) -> Result<u64, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.delete_blobs(workspace_id, blob_ids, uploaded_by),
            DbBackend::Postgres(db) => db.delete_blobs(workspace_id, blob_ids, uploaded_by).await,
        }
    }

    pub(crate) async fn storage(&self, workspace_id: &str) -> Result<Storage, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.storage(workspace_id),
            DbBackend::Postgres(db) => db.storage(workspace_id).await,
        }
    }

    /// Adds to the bytes a workspace transferred in a month, such as `2026-12`.
    pub(crate) async fn add_transfer(
        &self,
        workspace_id: &str,
        month: &str,
        transfer: Transfer,
    ) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.add_transfer(workspace_id, month, transfer),
            DbBackend::Postgres(db) => db.add_transfer(workspace_id, month, transfer).await,
        }
    }

    pub(crate) async fn transfer(
        &self,
        workspace_id: &str,
        month: &str,
    ) -> Result<Transfer, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.transfer(workspace_id, month),
            DbBackend::Postgres(db) => db.transfer(workspace_id, month).await,
        }
    }

    pub(crate) async fn workspace_owner(&self, workspace: &str) -> Result<Option<String>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.workspace_owner(workspace),
            DbBackend::Postgres(db) => db.workspace_owner(workspace).await,
        }
    }

    pub(crate) async fn stripe_customer(&self, workspace: &str) -> Result<Option<String>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.stripe_customer(workspace),
            DbBackend::Postgres(db) => db.stripe_customer(workspace).await,
        }
    }

    pub(crate) async fn add_stripe_customer(
        &self,
        workspace: &str,
        customer: &str,
    ) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.add_stripe_customer(workspace, customer),
            DbBackend::Postgres(db) => db.add_stripe_customer(workspace, customer).await,
        }
    }

    pub(crate) async fn is_stripe_customer(&self, customer: &str) -> Result<bool, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.is_stripe_customer(customer),
            DbBackend::Postgres(db) => db.is_stripe_customer(customer).await,
        }
    }

    pub(crate) async fn subscription(
        &self,
        workspace: &str,
    ) -> Result<Option<Subscription>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.subscription(workspace),
            DbBackend::Postgres(db) => db.subscription(workspace).await,
        }
    }

    pub(crate) async fn save_subscription(
        &self,
        customer: &str,
        found: Option<&Subscription>,
    ) -> Result<(), String> {
        let kept_until = Timestamp::now().timestamp() + KEEP_FILES_SECS;
        match &self.backend {
            DbBackend::Sqlite(db) => db.save_subscription(customer, found, kept_until),
            DbBackend::Postgres(db) => db.save_subscription(customer, found, kept_until).await,
        }
    }

    /// Customers whose workspace is gone.
    pub(crate) async fn abandoned_customers(&self) -> Result<Vec<String>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.abandoned_customers(),
            DbBackend::Postgres(db) => db.abandoned_customers().await,
        }
    }

    pub(crate) async fn forget_customer(&self, customer: &str) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.forget_customer(customer),
            DbBackend::Postgres(db) => db.forget_customer(customer).await,
        }
    }

    #[cfg(test)]
    pub(crate) async fn set_storage_limit(
        &self,
        workspace_id: &str,
        limit_bytes: i64,
    ) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.set_storage_limit(workspace_id, limit_bytes),
            DbBackend::Postgres(db) => db.set_storage_limit(workspace_id, limit_bytes).await,
        }
    }

    #[cfg(test)]
    pub(crate) async fn set_blobs_created_at(
        &self,
        workspace_id: &str,
        at: Timestamp,
    ) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.set_blobs_created_at(workspace_id, at),
            DbBackend::Postgres(db) => db.set_blobs_created_at(workspace_id, at).await,
        }
    }

    pub(crate) async fn get_blob(
        &self,
        workspace_id: &str,
        blob_id: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let found = match &self.backend {
            DbBackend::Sqlite(db) => db.get_blob(workspace_id, blob_id)?,
            DbBackend::Postgres(db) => db.get_blob(workspace_id, blob_id).await?,
        };
        match (found, &self.files) {
            (None, _) => Ok(None),
            (Some(SavedFile::Here(ciphertext)), _) => Ok(Some(ciphertext)),
            (Some(SavedFile::InStore), Some(files)) => files.get(blob_id).await,
            (Some(SavedFile::InStore), None) => {
                Err("the file is in a bucket, but none is set up".to_owned())
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn without_bucket(&self) -> Self {
        Self {
            files: None,
            ..self.clone()
        }
    }

    /// Deletes files from the bucket that the database no longer knows. That covers everything
    /// that takes files away: people, expiry, and deleted workspaces and accounts.
    pub async fn purge_stored_files(&self) -> Result<u64, String> {
        self.purge_files_stored_before(Timestamp::now() - UPLOAD_TIME)
            .await
    }

    pub(crate) async fn purge_files_stored_before(&self, latest: Timestamp) -> Result<u64, String> {
        let Some(files) = &self.files else {
            return Ok(0);
        };
        let (mut deleted, mut start) = (0, None);
        loop {
            let listing = files.list(start.as_deref()).await?;
            // The ID says when the upload began.
            let is_old = |id: &uuid::Uuid| {
                id.get_timestamp().is_some_and(|began| {
                    i64::try_from(began.to_unix().0).is_ok_and(|began| began < latest.timestamp())
                })
            };
            let old = listing.blob_ids.iter().filter(|id| is_old(id));
            let old: Vec<String> = old.map(uuid::Uuid::to_string).collect();
            let known = match &self.backend {
                _ if old.is_empty() => HashSet::new(),
                DbBackend::Sqlite(db) => db.known_blobs(&old)?,
                DbBackend::Postgres(db) => db.known_blobs(&old).await?,
            };
            for id in old.iter().filter(|id| !known.contains(*id)) {
                files.delete(id).await?;
                deleted += 1;
            }
            match listing.next {
                Some(next) => start = Some(next),
                None => return Ok(deleted),
            }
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

    /// Like [`Self::delete_channel_envelopes`], and also forgets the channel's key and invites.
    pub(crate) async fn delete_channel(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<u64, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.delete_channel(workspace_id, channel_id),
            DbBackend::Postgres(db) => db.delete_channel(workspace_id, channel_id).await,
        }
    }

    pub(crate) async fn list_channel_keys(
        &self,
        workspace_id: &str,
    ) -> Result<ChannelKeyList, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.list_channel_keys(workspace_id),
            DbBackend::Postgres(db) => db.list_channel_keys(workspace_id).await,
        }
    }

    /// Stores `offered` unless the channel already has a key. Returns what is stored afterwards.
    pub(crate) async fn save_channel_key(
        &self,
        workspace_id: &str,
        offered: &RelayChannelKey,
    ) -> Result<RelayChannelKey, SaveChannelKeyError> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.save_channel_key(workspace_id, offered),
            DbBackend::Postgres(db) => db.save_channel_key(workspace_id, offered).await,
        }
    }

    pub(crate) async fn save_channel_key_grant(
        &self,
        workspace_id: &str,
        account_id: &str,
        grant: &RelayChannelKeyGrant,
    ) -> Result<(), SaveChannelKeyGrantError> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.save_channel_key_grant(workspace_id, account_id, grant),
            DbBackend::Postgres(db) => {
                db.save_channel_key_grant(workspace_id, account_id, grant)
                    .await
            }
        }
    }

    pub(crate) async fn list_channel_key_grants(
        &self,
        workspace_id: &str,
        account_id: &str,
        channel_scope: Option<&str>,
        recipient_device_id: Option<&str>,
        after_epoch: u32,
    ) -> Result<Vec<RelayChannelKeyGrant>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.list_channel_key_grants(
                workspace_id,
                account_id,
                channel_scope,
                recipient_device_id,
                after_epoch,
            ),
            DbBackend::Postgres(db) => {
                db.list_channel_key_grants(
                    workspace_id,
                    account_id,
                    channel_scope,
                    recipient_device_id,
                    after_epoch,
                )
                .await
            }
        }
    }

    /// Deletions after `after_id`, oldest first, in one channel or in all of them.
    pub(crate) async fn list_deletions(
        &self,
        workspace_id: &str,
        channel_id: Option<&str>,
        after_id: i64,
        limit: i64,
    ) -> Result<Vec<DeletionRecord>, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.list_deletions(workspace_id, channel_id, after_id, limit),
            DbBackend::Postgres(db) => {
                db.list_deletions(workspace_id, channel_id, after_id, limit)
                    .await
            }
        }
    }

    /// Forgets deletions older than 30 days. Returns how many.
    pub async fn purge_old_deletions(&self) -> Result<u64, String> {
        self.purge_deletions(Timestamp::now() - DELETIONS_KEPT_FOR)
            .await
    }

    pub(crate) async fn purge_deletions(&self, before: Timestamp) -> Result<u64, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.purge_deletions(before),
            DbBackend::Postgres(db) => db.purge_deletions(before).await,
        }
    }

    pub(crate) async fn delete_envelope(
        &self,
        workspace_id: &str,
        channel_id: &str,
        message_id: &str,
        account_id: &str,
        allow_any_sender: bool,
    ) -> Result<bool, String> {
        match &self.backend {
            DbBackend::Sqlite(db) => db.delete_envelope(
                workspace_id,
                channel_id,
                message_id,
                account_id,
                allow_any_sender,
            ),
            DbBackend::Postgres(db) => {
                db.delete_envelope(
                    workspace_id,
                    channel_id,
                    message_id,
                    account_id,
                    allow_any_sender,
                )
                .await
            }
        }
    }
}

/// Uses the Postgres server in `RDIO_TEST_POSTGRES_URL` if set, and `SQLite` otherwise.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    async fn workspace() -> (RelayDb, String, String) {
        let id = uuid::Uuid::now_v7();
        let db = match std::env::var("RDIO_TEST_POSTGRES_URL") {
            Ok(url) => RelayDb::connect_postgres(&url).await.unwrap(),
            Err(_) => {
                RelayDb::open(&std::env::temp_dir().join(format!("rdio-db-{id}.db"))).unwrap()
            }
        };
        let owner = db
            .create_account(&format!("{id}@example.com"), "hash", &format!("token-{id}"))
            .await
            .unwrap();
        let workspace = db.create_workspace(&owner, "Home").await.unwrap();
        (db, workspace.workspace_id, owner)
    }

    async fn publish(db: &RelayDb, workspace_id: &str, owner: &str, message_id: String) -> i64 {
        let message = PublishEnvelopeRequest {
            protocol_version: 1,
            workspace_id: workspace_id.into(),
            channel_id: "general".into(),
            message_id,
            sender_device_id: "mac".into(),
            key_epoch: 0,
            nonce_b64: "n".into(),
            ciphertext_b64: "c".into(),
            signature_b64: "s".into(),
        };
        db.insert_envelope(&message, owner).await.unwrap().seq_id
    }

    #[tokio::test]
    async fn google_and_apple_users_lead_to_one_account_each() {
        let (db, _, owner) = workspace().await;
        let subject = uuid::Uuid::now_v7().to_string();
        let email = format!("{subject}@example.com");
        assert_eq!(
            db.find_account_by_identity("google", &subject).await,
            Ok(None)
        );
        let account = db
            .create_account_with_identity("google", &subject, &email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            db.find_account_by_identity("google", &subject).await,
            Ok(Some((account, email.clone())))
        );

        // The email is taken now, and the failed attempt leaves nothing behind.
        let taken = db
            .create_account_with_identity("apple", &subject, &email)
            .await;
        assert_eq!(taken, Ok(None));
        assert_eq!(
            db.find_account_by_identity("apple", &subject).await,
            Ok(None)
        );
        db.link_identity("apple", &subject, &owner).await.unwrap();
        let linked = db.find_account_by_identity("apple", &subject).await;
        assert_eq!(linked.unwrap().unwrap().0, owner);
    }

    #[tokio::test]
    async fn clearing_covers_messages_that_already_left_the_relay() {
        let (db, workspace, owner) = workspace().await;
        let seq_id = publish(&db, &workspace, &owner, "m".into()).await;
        db.delete_envelope(&workspace, "general", "m", &owner, true)
            .await
            .unwrap();
        db.delete_channel_envelopes(&workspace, "general")
            .await
            .unwrap();
        let deletions = db.list_deletions(&workspace, None, 0, 10).await.unwrap();
        assert_eq!(deletions[0].message_id.as_deref(), Some("m"));
        assert_eq!(deletions[1].message_id, None);
        assert!(deletions[1].up_to_seq >= seq_id);
        assert!(publish(&db, &workspace, &owner, "later".into()).await > deletions[1].up_to_seq);
    }

    /// Only proves something on Postgres if no message was ever stored there. Its counter then says
    /// 1 although number 1 has not been given out.
    #[tokio::test]
    async fn clearing_before_the_first_message_does_not_cover_it() {
        let (db, workspace, owner) = workspace().await;
        db.delete_channel_envelopes(&workspace, "general")
            .await
            .unwrap();
        let cleared = db.list_deletions(&workspace, None, 0, 10).await.unwrap();
        assert!(publish(&db, &workspace, &owner, "first".into()).await > cleared[0].up_to_seq);
    }

    #[tokio::test]
    async fn a_guest_deleting_somebody_elses_message_is_not_recorded() {
        let (db, workspace, owner) = workspace().await;
        publish(&db, &workspace, &owner, "m".into()).await;
        let deleted = db
            .delete_envelope(&workspace, "general", "m", "guest", false)
            .await;
        assert_eq!(deleted, Ok(false));
        assert_eq!(db.list_deletions(&workspace, None, 0, 10).await, Ok(vec![]));
    }

    #[tokio::test]
    async fn old_deletions_are_forgotten() {
        let (db, workspace, _) = workspace().await;
        db.delete_channel_envelopes(&workspace, "general")
            .await
            .unwrap();
        let minute = time::Duration::minutes(1);
        db.purge_deletions(Timestamp::now() - minute).await.unwrap();
        let deletions = db.list_deletions(&workspace, None, 0, 10).await.unwrap();
        assert_eq!(deletions.len(), 1);
        db.purge_deletions(Timestamp::now() + minute).await.unwrap();
        assert_eq!(db.list_deletions(&workspace, None, 0, 10).await, Ok(vec![]));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_reader_never_misses_a_message_while_many_are_written() {
        const WRITERS: usize = 8;
        const EACH: usize = 40;
        let (db, workspace, owner) = workspace().await;
        let writers: Vec<_> = (0..WRITERS)
            .map(|writer| {
                let (db, workspace, owner) = (db.clone(), workspace.clone(), owner.clone());
                tokio::spawn(async move {
                    for number in 0..EACH {
                        publish(&db, &workspace, &owner, format!("{writer}-{number}")).await;
                    }
                })
            })
            .collect();
        let (mut after, mut seen) = (0, 0);
        loop {
            // Asked before reading, so the last read happens after everything was written.
            let finished = writers.iter().all(tokio::task::JoinHandle::is_finished);
            let page = db.list_envelopes(&workspace, None, after, 200).await;
            let page = page.unwrap();
            seen += page.len();
            after = page.last().map_or(after, |last| last.seq_id);
            if finished && page.is_empty() {
                break;
            }
        }
        assert_eq!(seen, WRITERS * EACH);
    }
}

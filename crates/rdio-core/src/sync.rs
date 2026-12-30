mod access;
mod account_deletion;
mod billing;
mod channel_keys;
mod device_removal;
mod pairing;
mod retry;
mod storage;

pub use billing::{Billing, StorageOffer, StoragePlans, StorageSubscription};

use std::{
    collections::{BTreeSet, HashSet},
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rdio_crypto::{
    decrypt_attachment, encrypt_attachment, sign_device_keys, unwrap_attachment_key_for_device,
    wrap_attachment_key_for_device, CryptoError, DeviceIdentity, DevicePublicIdentity,
    EncryptedAttachmentDescriptor, WrappedAttachmentKey,
};
use rdio_protocol::{
    AcceptChannelInviteRequest, AuthRequest, AuthResponse, BlobUploadResponse, ChannelInvite,
    ControlPauseRequest, CreateChannelInviteRequest, CreateWorkspaceRequest, DecryptedMessage,
    DeletionRecord, DeliveryReceiptRequest, DeviceKind, DeviceRegistration, DeviceWrappedKey,
    FinishSocialSignInRequest, PlaintextAttachmentRef, PlaintextMessagePayload,
    PublishEnvelopeRequest, RegisterDeviceRequest, RelayChannelKeyGrant, SocialProvider,
    SocialProvidersResponse, StartSocialSignInRequest, StartSocialSignInResponse, WireEnvelope,
    WorkspaceSummary,
};
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use thiserror::Error;
use uuid::Uuid;

pub use access::LostAccess;

use crate::engine::{EngineError, RdioEngine};

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("relay returned {status}: {body}")]
    RelayStatus { status: u16, body: String },
    #[error("engine error: {0}")]
    Engine(#[from] EngineError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("invalid peer key encoding: {0}")]
    InvalidPeerKey(String),
    /// Guests are not told the amounts, in bytes.
    #[error("{}", storage::storage_full_message(*used_and_limit))]
    StorageFull { used_and_limit: Option<(i64, i64)> },
    #[error(
        "This workspace has no room for more messages. \
         Clear the history of a channel, or wait for older messages to expire."
    )]
    MessagesFull,
    #[error("the relay does not have this file")]
    FileNotOnRelay,
    #[error("This message was already sent, and then deleted.")]
    MessageDeleted,
    /// The relay did not store the message. It can be sent again once the new key is here.
    #[error("This message was not sent, because the workspace's key was just replaced.")]
    KeyReplaced,
    /// Another removal or too many messages landed after the owner signed this removal.
    #[error("this workspace changed since the removal was signed; try again")]
    RemovalOutdated,
    /// Also how an older relay answers when it has this message from an earlier attempt.
    #[error(
        "The relay did not confirm this message, but it may have it. \
         Wait for new messages to load, then try again."
    )]
    MessageIdTaken,
    #[error("Your other device declined this one. Start again to ask once more.")]
    PairingDeclined,
    #[error("Nobody approved this device in time. Start again to ask once more.")]
    PairingExpired,
    /// The device was approved, declined or cancelled meanwhile, or stopped waiting.
    #[error("This device is no longer asking to be paired.")]
    PairingRequestClosed,
    #[error("The relay did not answer with a page of Stripe.")]
    NotStripe,
}

impl SyncError {
    /// Whether the same request may work later, such as when this device is offline.
    pub fn is_temporary(&self) -> bool {
        match self {
            Self::Http(e) => !e.is_decode(),
            Self::RelayStatus { status, .. } => matches!(status, 408 | 429 | 500..),
            _ => false,
        }
    }
}

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_BLOB_TIMEOUT: Duration = Duration::from_secs(180);
/// The relay accepts no larger file.
const MAX_BLOB_BYTES: usize = 50 * 1024 * 1024;
/// Encryption adds this many bytes to a file.
pub(crate) const ENCRYPTION_OVERHEAD: usize = 16;
/// The largest file that can be shared.
pub const MAX_FILE_BYTES: usize = MAX_BLOB_BYTES - ENCRYPTION_OVERHEAD;
const GAP_RETRY_PAGE_LIMIT: usize = 200;
const MAX_GAP_RETRY_PAGES: usize = 5;
const MAX_CATCH_UP_PAGES: usize = 20;
const MAX_KEY_ROTATION_RETRIES: usize = 4;
const DELETIONS_CURSOR_KEY: &str = "deletions_cursor";

/// Result of fetching one page of encrypted envelopes from `rdio-relay`.
#[derive(Clone, Debug)]
pub struct SyncEnvelopePage {
    pub fetched_count: usize,
    pub last_fetched_seq: i64,
    pub has_more: bool,
    pub decrypted: Vec<DecryptedMessage>,
}

/// Result of paginating stored envelopes from `ws_last_received_seq`.
#[derive(Clone, Debug, Default)]
pub struct CatchUpReport {
    pub recovered: Vec<DecryptedMessage>,
    /// `true` iff catch-up reached the end of stored relay history (`page.len() < 200`).
    /// Callers must not begin reading live WebSocket events while this is `false`.
    pub reached_end: bool,
}

/// Authenticated HTTPS client for the zero-knowledge `rdio-relay`.
/// Every message and attachment is encrypted locally before leaving this client.
#[derive(Clone, Debug)]
pub struct RelayClient {
    base_url: String,
    access_token: Option<String>,
    http: Client,
}

#[derive(Deserialize)]
struct DevicesResponse {
    devices: Vec<DeviceRegistration>,
}

#[derive(Debug, Deserialize)]
struct DeletionsResponse {
    deletions: Vec<DeletionRecord>,
}

#[derive(Deserialize)]
struct EnvelopesResponse {
    envelopes: Vec<WireEnvelope>,
}

#[derive(Deserialize)]
struct WorkspacesResponse {
    workspaces: Vec<WorkspaceSummary>,
}

#[derive(Deserialize)]
struct InvitesResponse {
    invites: Vec<ChannelInvite>,
}

impl RelayClient {
    pub fn new(base_url: impl Into<String>, access_token: Option<String>) -> Self {
        let http = Client::builder()
            .connect_timeout(HTTP_CONNECT_TIMEOUT)
            .timeout(HTTP_REQUEST_TIMEOUT)
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            access_token,
            http,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn access_token(&self) -> Option<&str> {
        self.access_token.as_deref()
    }

    #[must_use]
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.access_token = Some(token.into());
        self
    }

    fn auth_header(&self) -> Option<String> {
        self.access_token.as_ref().map(|t| format!("Bearer {t}"))
    }

    pub async fn signup(&self, email: &str, password: &str) -> Result<AuthResponse, SyncError> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/signup", self.base_url))
            .json(&AuthRequest {
                email: email.to_owned(),
                password: password.to_owned(),
            })
            .send()
            .await?;
        parse_json_response(resp).await
    }

    pub async fn login(&self, email: &str, password: &str) -> Result<AuthResponse, SyncError> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/login", self.base_url))
            .json(&AuthRequest {
                email: email.to_owned(),
                password: password.to_owned(),
            })
            .send()
            .await?;
        parse_json_response(resp).await
    }

    /// The Google and Apple sign-ins that this relay offers. Older relays offer none.
    pub async fn social_providers(&self) -> Result<Vec<SocialProvider>, SyncError> {
        let resp = self
            .http
            .get(format!("{}/v1/auth/social/providers", self.base_url))
            .send()
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        let parsed: SocialProvidersResponse = parse_json_response(resp).await?;
        Ok(parsed.providers)
    }

    pub(crate) async fn start_social_sign_in(
        &self,
        request: &StartSocialSignInRequest,
    ) -> Result<StartSocialSignInResponse, SyncError> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/social/start", self.base_url))
            .json(request)
            .send()
            .await?;
        parse_json_response(resp).await
    }

    pub(crate) async fn finish_social_sign_in(
        &self,
        code: &str,
        code_verifier: &str,
        password: Option<&str>,
    ) -> Result<AuthResponse, SyncError> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/social/finish", self.base_url))
            .json(&FinishSocialSignInRequest {
                code: code.to_owned(),
                code_verifier: code_verifier.to_owned(),
                password: password.map(ToOwned::to_owned),
            })
            .send()
            .await?;
        parse_json_response(resp).await
    }

    /// Ends this session on the relay, so its access token stops working.
    pub async fn logout(&self) -> Result<(), SyncError> {
        let mut req = self.http.post(format!("{}/v1/auth/logout", self.base_url));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        if resp.status().is_success() {
            return Ok(());
        }
        Err(SyncError::RelayStatus {
            status: resp.status().as_u16(),
            body: resp.text().await.unwrap_or_default(),
        })
    }

    pub async fn list_workspaces(&self) -> Result<Vec<WorkspaceSummary>, SyncError> {
        let mut req = self.http.get(format!("{}/v1/workspaces", self.base_url));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let parsed: WorkspacesResponse = parse_json_response(req.send().await?).await?;
        Ok(parsed.workspaces)
    }

    pub async fn create_workspace(&self, name: &str) -> Result<WorkspaceSummary, SyncError> {
        let mut req = self
            .http
            .post(format!("{}/v1/workspaces", self.base_url))
            .json(&CreateWorkspaceRequest {
                name: name.to_owned(),
            });
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?).await
    }

    /// Registers this device and signs its X25519 key for `workspace_id` so other paired devices
    /// can safely encrypt future rotated workspace keys to it.
    pub async fn register_own_device(
        &self,
        workspace_id: &str,
        identity: &DeviceIdentity,
        label: &str,
        kind: DeviceKind,
    ) -> Result<DeviceRegistration, SyncError> {
        let public_id = identity.public_identity();
        let signature = sign_device_keys(identity, workspace_id);
        self.register_device_with_signature(workspace_id, &public_id, label, kind, Some(signature))
            .await
    }

    pub async fn register_device(
        &self,
        workspace_id: &str,
        public_id: &DevicePublicIdentity,
        label: &str,
        kind: DeviceKind,
    ) -> Result<DeviceRegistration, SyncError> {
        self.register_device_with_signature(workspace_id, public_id, label, kind, None)
            .await
    }

    async fn register_device_with_signature(
        &self,
        workspace_id: &str,
        public_id: &DevicePublicIdentity,
        label: &str,
        kind: DeviceKind,
        keys_signature_b64: Option<String>,
    ) -> Result<DeviceRegistration, SyncError> {
        let body = RegisterDeviceRequest {
            device_id: public_id.device_id.clone(),
            label: label.to_owned(),
            ed25519_public_b64: B64.encode(public_id.ed25519_public),
            x25519_public_b64: B64.encode(public_id.x25519_public),
            kind,
            keys_signature_b64,
        };
        let mut req = self
            .http
            .post(format!(
                "{}/v1/workspaces/{workspace_id}/devices",
                self.base_url
            ))
            .json(&body);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?).await
    }

    pub async fn list_devices(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<DeviceRegistration>, SyncError> {
        let mut req = self.http.get(format!(
            "{}/v1/workspaces/{workspace_id}/devices",
            self.base_url
        ));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let parsed: DevicesResponse = parse_json_response(req.send().await?).await?;
        Ok(parsed.devices)
    }

    pub async fn create_channel_invite(
        &self,
        workspace_id: &str,
        channel_id: &str,
        body: &CreateChannelInviteRequest,
    ) -> Result<ChannelInvite, SyncError> {
        let mut req = self
            .http
            .post(format!(
                "{}/v1/workspaces/{workspace_id}/channels/{channel_id}/invites",
                self.base_url
            ))
            .json(body);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?).await
    }

    pub async fn list_channel_invites(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ChannelInvite>, SyncError> {
        let mut req = self.http.get(format!(
            "{}/v1/workspaces/{workspace_id}/invites",
            self.base_url
        ));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let parsed: InvitesResponse = parse_json_response(req.send().await?).await?;
        Ok(parsed.invites)
    }

    pub async fn get_channel_invite(&self, invite_code: &str) -> Result<ChannelInvite, SyncError> {
        let mut req = self
            .http
            .get(format!("{}/v1/invites/{invite_code}", self.base_url));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?).await
    }

    pub async fn accept_channel_invite(
        &self,
        invite_code: &str,
        body: &AcceptChannelInviteRequest,
    ) -> Result<ChannelInvite, SyncError> {
        let mut req = self
            .http
            .post(format!("{}/v1/invites/{invite_code}/accept", self.base_url))
            .json(body);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?).await
    }

    pub async fn grant_channel_invite(
        &self,
        invite_code: &str,
        grant: &RelayChannelKeyGrant,
    ) -> Result<ChannelInvite, SyncError> {
        let mut req = self
            .http
            .post(format!("{}/v1/invites/{invite_code}/grant", self.base_url))
            .json(grant);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?).await
    }

    /// Publishes a message. If the relay has it from an earlier attempt, returns that one.
    pub async fn publish_envelope(
        &self,
        workspace_id: &str,
        envelope: &PublishEnvelopeRequest,
    ) -> Result<WireEnvelope, SyncError> {
        let mut req = self
            .http
            .post(format!(
                "{}/v1/workspaces/{workspace_id}/envelopes",
                self.base_url
            ))
            .json(envelope);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?)
            .await
            .or_else(|error| retry::recognize_refusal(envelope, error))
    }

    pub async fn list_envelopes(
        &self,
        workspace_id: &str,
        channel_id: Option<&str>,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<WireEnvelope>, SyncError> {
        let mut req = self.http.get(format!(
            "{}/v1/workspaces/{workspace_id}/envelopes?after_seq={after_seq}&limit={limit}",
            self.base_url
        ));
        if let Some(ch) = channel_id {
            req = req.query(&[("channel_id", ch)]);
        }
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let parsed: EnvelopesResponse = parse_json_response(req.send().await?).await?;
        Ok(parsed.envelopes)
    }

    pub async fn upload_blob(
        &self,
        workspace_id: &str,
        ciphertext: Vec<u8>,
    ) -> Result<BlobUploadResponse, SyncError> {
        let mut req = self
            .http
            .post(format!(
                "{}/v1/workspaces/{workspace_id}/blobs",
                self.base_url
            ))
            .timeout(HTTP_BLOB_TIMEOUT)
            .header("Content-Type", "application/octet-stream")
            .body(ciphertext);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?)
            .await
            .map_err(storage::recognize_storage_full)
    }

    /// Downloads encrypted bytes. `blob_id` may come from another person, so one that could change
    /// the address is refused.
    pub async fn download_blob(
        &self,
        workspace_id: &str,
        blob_id: &str,
    ) -> Result<Vec<u8>, SyncError> {
        self.fetch_blob(workspace_id, blob_id, MAX_BLOB_BYTES, |_| {})
            .await
    }

    /// Stops as soon as there are more than `max_bytes`. Calls `on_received` with how many bytes
    /// have arrived so far.
    async fn fetch_blob(
        &self,
        workspace_id: &str,
        blob_id: &str,
        max_bytes: usize,
        on_received: impl Fn(usize),
    ) -> Result<Vec<u8>, SyncError> {
        let is_plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
        if blob_id.is_empty() || !blob_id.bytes().all(is_plain) {
            return Err(SyncError::FileNotOnRelay);
        }
        let mut req = self
            .http
            .get(format!(
                "{}/v1/workspaces/{workspace_id}/blobs/{blob_id}",
                self.base_url
            ))
            .timeout(HTTP_BLOB_TIMEOUT);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let mut resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            // A proxy in front of the relay can answer 404 too, while the relay is down.
            if status == StatusCode::NOT_FOUND && body.contains("blob not found") {
                return Err(SyncError::FileNotOnRelay);
            }
            return Err(SyncError::RelayStatus {
                status: status.as_u16(),
                body,
            });
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if bytes.len() + chunk.len() > max_bytes {
                return Err(CryptoError::IntegrityMismatch.into());
            }
            bytes.extend_from_slice(&chunk);
            on_received(bytes.len());
        }
        Ok(bytes)
    }

    /// Downloads an attachment, still encrypted.
    pub(crate) async fn download_attachment(
        &self,
        workspace_id: &str,
        attachment: &PlaintextAttachmentRef,
    ) -> Result<Vec<u8>, SyncError> {
        let (server_blob_id, _) = split_blob_id(attachment);
        self.download_blob(workspace_id, server_blob_id).await
    }

    /// Encrypts any attachments with fresh 256-bit keys, uploads opaque ciphertext blobs,
    /// seals the full `PlaintextMessagePayload` with `XChaCha20-Poly1305` + `Ed25519`,
    /// publishes to relay, and caches locally.
    pub async fn send_encrypted_payload(
        &self,
        engine: &RdioEngine,
        channel_id: &str,
        payload: PlaintextMessagePayload,
        attachments: Vec<(String, String, Vec<u8>)>,
    ) -> Result<DecryptedMessage, SyncError> {
        self.send_encrypted_payload_as(engine, channel_id, Uuid::now_v7(), payload, attachments)
            .await
    }

    /// Sends an E2EE message whose attachments are optionally wrapped strictly to a single
    /// `recipient_device` via ephemeral X25519 DH + XChaCha20-Poly1305 so no other peer in the
    /// channel can decrypt the blobs.
    pub async fn send_encrypted_payload_with_recipient(
        &self,
        engine: &RdioEngine,
        channel_id: &str,
        payload: PlaintextMessagePayload,
        attachments: Vec<(String, String, Vec<u8>)>,
        recipient_device: Option<&DevicePublicIdentity>,
    ) -> Result<DecryptedMessage, SyncError> {
        self.send_encrypted_payload_as_with_recipient(
            engine,
            channel_id,
            Uuid::now_v7(),
            payload,
            attachments,
            recipient_device,
        )
        .await
    }

    /// Like [`Self::send_encrypted_payload`], with a message ID chosen by the caller. To try again
    /// after a failure, use the same ID: the message is then sent only once.
    ///
    /// If the relay refuses the envelope with [`SyncError::KeyReplaced`] and `engine` has a vault
    /// attached, this fetches and verifies the new workspace key, seals the same message ID again
    /// under the new key, and sends it once without re-uploading attachments.
    pub async fn send_encrypted_payload_as(
        &self,
        engine: &RdioEngine,
        channel_id: &str,
        message_id: Uuid,
        payload: PlaintextMessagePayload,
        attachments: Vec<(String, String, Vec<u8>)>,
    ) -> Result<DecryptedMessage, SyncError> {
        Box::pin(self.send_encrypted_payload_as_with_recipient(
            engine,
            channel_id,
            message_id,
            payload,
            attachments,
            None,
        ))
        .await
    }

    async fn send_encrypted_payload_as_with_recipient(
        &self,
        engine: &RdioEngine,
        channel_id: &str,
        message_id: Uuid,
        mut payload: PlaintextMessagePayload,
        attachments: Vec<(String, String, Vec<u8>)>,
        recipient_device: Option<&DevicePublicIdentity>,
    ) -> Result<DecryptedMessage, SyncError> {
        if let Some(sent) = engine.find_sent(channel_id, message_id)? {
            return Ok(sent);
        }
        // Another device may have shared this channel, or shared it anew, a moment ago.
        self.sync_channel_keys(engine).await?;
        // If this workspace rotated while a remover disconnected before rekeying a shared channel
        // that we already know from an earlier epoch, rotate it onto the current epoch now.
        if engine.is_full_member()
            && engine.is_shared_channel(channel_id)
            && !engine.is_channel_locked(channel_id)?
            && matches!(
                engine.shared_key(channel_id),
                Err(EngineError::ChannelLocked(_))
            )
        {
            self.rotate_shared_channel_key(engine, channel_id).await?;
        }
        let workspace_id = engine.workspace_id();
        let mut uploaded = Vec::new();
        let (sent, may_use_files) = match self
            .upload_attachments(
                workspace_id,
                &mut payload,
                attachments,
                recipient_device,
                &mut uploaded,
            )
            .await
        {
            Ok(()) => {
                self.seal_and_publish_with_key_retry(engine, channel_id, message_id, &payload)
                    .await
            }
            Err(error) => (Err(error), false),
        };
        if !may_use_files {
            // No message has these files, so they would only take up space.
            let _ = self.delete_blobs(workspace_id, uploaded).await;
        }
        Ok(engine.ingest_envelope(&sent?)?)
    }

    async fn seal_and_publish_with_key_retry(
        &self,
        engine: &RdioEngine,
        channel_id: &str,
        message_id: Uuid,
        payload: &PlaintextMessagePayload,
    ) -> (Result<WireEnvelope, SyncError>, bool) {
        let workspace_id = engine.workspace_id();
        for attempt in 0..=MAX_KEY_ROTATION_RETRIES {
            let message = match engine.seal_message_as(channel_id, message_id, payload) {
                Ok(message) => message,
                Err(error) => return (Err(error.into()), false),
            };
            match self.publish_envelope(workspace_id, &message).await {
                Ok(stored) => {
                    // An earlier attempt has its own copies of the files.
                    let may_use_files = stored.signature_b64 == message.signature_b64;
                    return (Ok(stored), may_use_files);
                }
                Err(SyncError::KeyReplaced) if attempt < MAX_KEY_ROTATION_RETRIES => {
                    match self.sync_saved_key_changes(engine).await {
                        Ok(_) if engine.key_epoch() > message.key_epoch => {}
                        Ok(_) => return (Err(SyncError::KeyReplaced), false),
                        Err(error) => return (Err(error), false),
                    }
                }
                Err(error) => {
                    let may_use_files = !storage::is_definite_refusal(&error);
                    return (Err(error), may_use_files);
                }
            }
        }
        (Err(SyncError::KeyReplaced), false)
    }

    /// Adds the relay's id of each file to `uploaded`, also if a later step fails.
    async fn upload_attachments(
        &self,
        workspace_id: &str,
        payload: &mut PlaintextMessagePayload,
        attachments: Vec<(String, String, Vec<u8>)>,
        recipient_device: Option<&DevicePublicIdentity>,
        uploaded: &mut Vec<String>,
    ) -> Result<(), SyncError> {
        for (filename, content_type, raw_bytes) in attachments {
            let aad_blob_id = Uuid::now_v7().to_string();
            let (ciphertext, desc) = encrypt_attachment(workspace_id, &aad_blob_id, &raw_bytes)?;
            let blob_id = self.upload_blob(workspace_id, ciphertext).await?.blob_id;
            let (key_b64, recipient_wrap) = if let Some(recipient) = recipient_device {
                let wrapped = wrap_attachment_key_for_device(
                    workspace_id,
                    &aad_blob_id,
                    &desc.key_b64,
                    recipient,
                )?;
                (
                    wrapped.wrapped_key_b64,
                    Some(Box::new(DeviceWrappedKey {
                        recipient_device_id: wrapped.recipient_device_id,
                        ephemeral_x25519_b64: wrapped.ephemeral_x25519_b64,
                        nonce_b64: wrapped.nonce_b64,
                    })),
                )
            } else {
                (desc.key_b64, None)
            };
            payload.attachments.push(PlaintextAttachmentRef {
                blob_id: format!("{blob_id}:{aad_blob_id}"),
                filename,
                content_type,
                size_bytes: desc.size_bytes,
                key_b64,
                nonce_b64: desc.nonce_b64,
                ciphertext_sha256_hex: desc.ciphertext_sha256_hex,
                recipient_wrap,
            });
            uploaded.push(blob_id);
        }
        Ok(())
    }

    /// Convenience wrapper around `send_encrypted_payload` for standard chat messages.
    pub async fn send_encrypted_message(
        &self,
        engine: &RdioEngine,
        channel_id: &str,
        author: &str,
        body: &str,
        tags: Vec<String>,
        attachments: Vec<(String, String, Vec<u8>)>,
    ) -> Result<DecryptedMessage, SyncError> {
        let mut payload = PlaintextMessagePayload::chat(author, body);
        payload.tags = tags;
        self.send_encrypted_payload(engine, channel_id, payload, attachments)
            .await
    }

    /// Downloads an opaque ciphertext blob from the relay, verifies constant-time SHA-256,
    /// and decrypts it locally using the key sealed inside the message payload.
    pub async fn download_and_decrypt_attachment(
        &self,
        workspace_id: &str,
        attachment: &PlaintextAttachmentRef,
    ) -> Result<Vec<u8>, SyncError> {
        self.download_and_decrypt_with_progress(workspace_id, attachment, |_| {})
            .await
    }

    /// Like [`Self::download_and_decrypt_attachment`]. Calls `on_received` with how many bytes have
    /// arrived so far, and stops when the file is larger than its message says.
    pub async fn download_and_decrypt_with_progress(
        &self,
        workspace_id: &str,
        attachment: &PlaintextAttachmentRef,
        on_received: impl Fn(usize),
    ) -> Result<Vec<u8>, SyncError> {
        let (blob_id, _) = split_blob_id(attachment);
        let expected = attachment.size_bytes.saturating_add(ENCRYPTION_OVERHEAD);
        let ciphertext = self
            .fetch_blob(
                workspace_id,
                blob_id,
                expected.min(MAX_BLOB_BYTES),
                on_received,
            )
            .await?;
        Ok(open_attachment(workspace_id, attachment, &ciphertext)?)
    }

    /// Syncs registered peer device public keys into the local engine's trust store.
    pub async fn sync_peers(&self, engine: &RdioEngine) -> Result<usize, SyncError> {
        let devices = self.list_devices(engine.workspace_id()).await?;
        let mut count = 0;
        for d in devices {
            let pub_id =
                decode_device_public(&d.device_id, &d.ed25519_public_b64, &d.x25519_public_b64)?;
            engine.trust_peer(&pub_id, &d.label)?;
            count += 1;
        }
        Ok(count)
    }

    /// Retries any persisted WS unpersisted gaps (for example right after `sync_peers` learns a
    /// newly registered device key). Fetches bounded pages starting at `min_gap_seq - 1`, decrypts
    /// and persists newly readable envelopes, closes gaps whose envelopes were deleted on the
    /// relay, and returns every newly recovered `DecryptedMessage`.
    pub async fn retry_unpersisted_gaps(
        &self,
        engine: &RdioEngine,
    ) -> Result<Vec<DecryptedMessage>, SyncError> {
        let store = engine.store();
        let gaps = store.list_unpersisted_gaps().map_err(EngineError::Store)?;
        let mut pending = BTreeSet::new();
        for gap in gaps {
            if store
                .get_message(gap.seq_id)
                .map_err(EngineError::Store)?
                .is_some()
            {
                let _ = store.remove_unpersisted_gap_by_seq(gap.seq_id);
            } else {
                pending.insert(gap.seq_id);
            }
        }
        if pending.is_empty() {
            return Ok(Vec::new());
        }

        let Some(&min_seq) = pending.first() else {
            return Ok(Vec::new());
        };
        let Some(&max_seq) = pending.last() else {
            return Ok(Vec::new());
        };

        let page_limit_i64 = i64::try_from(GAP_RETRY_PAGE_LIMIT).unwrap_or(200);
        let mut cursor = min_seq.saturating_sub(1);
        let mut recovered = Vec::new();
        for _ in 0..MAX_GAP_RETRY_PAGES {
            if pending.is_empty() {
                break;
            }
            let page = self
                .list_envelopes(engine.workspace_id(), None, cursor, page_limit_i64)
                .await?;
            let reached_end = page.len() < GAP_RETRY_PAGE_LIMIT;
            let last_seq = page.last().map(|e| e.seq_id);
            let batch = reconcile_gap_page(engine, &mut pending, &page, reached_end)?;
            recovered.extend(batch);
            match last_seq {
                Some(seq) if seq > cursor && !reached_end && seq < max_seq => cursor = seq,
                _ => break,
            }
        }
        Ok(recovered)
    }

    /// Catches up the local workspace from `ws_last_received_seq` via paginated HTTP envelope
    /// fetches, recording any undecryptable envelopes in `ws_unpersisted_gaps` and advancing
    /// `ws_last_received_seq` after each cleanly processed page. When all pages through the end
    /// of relay history succeed with zero storage errors, clears any latched `ws_storage_fault`.
    pub async fn catch_up_workspace(
        &self,
        engine: &RdioEngine,
    ) -> Result<CatchUpReport, SyncError> {
        // Apply any verified key changes (or rotated guest channel grants) before ingesting
        // envelopes encrypted under a newer epoch.
        let keys_applied = self.sync_saved_key_changes(engine).await?;
        let store = engine.store();
        let page_limit_i64 = i64::try_from(GAP_RETRY_PAGE_LIMIT).unwrap_or(200);
        let mut cursor = store
            .ws_last_received_seq(engine.workspace_id())
            .map_err(EngineError::Store)?;
        let mut recovered = if keys_applied > 0 {
            self.retry_unpersisted_gaps(engine).await?
        } else {
            Vec::new()
        };
        let mut reached_end = false;

        for _ in 0..MAX_CATCH_UP_PAGES {
            let page = self
                .list_envelopes(engine.workspace_id(), None, cursor, page_limit_i64)
                .await?;
            let page_is_final = page.len() < GAP_RETRY_PAGE_LIMIT;
            let (batch, next_cursor) =
                apply_catch_up_page(engine, &page, cursor, rdio_protocol::Timestamp::now())?;
            recovered.extend(batch);
            cursor = next_cursor;
            if page_is_final {
                reached_end = true;
                break;
            }
        }

        if reached_end && store.has_ws_storage_fault() {
            store.clear_ws_storage_fault().map_err(EngineError::Store)?;
        }
        Ok(CatchUpReport {
            recovered,
            reached_end,
        })
    }

    /// Applies what was deleted while this device was not connected, and returns the deletions that
    /// removed something here.
    ///
    /// Call after fetching messages. The other way around, a message deleted in between would be
    /// saved after its deletion had already been handled.
    pub async fn catch_up_deletions(
        &self,
        engine: &RdioEngine,
    ) -> Result<Vec<DeletionRecord>, SyncError> {
        let workspace_id = engine.workspace_id();
        let store = engine.store();
        let cursor_key = format!("{DELETIONS_CURSOR_KEY}:{workspace_id}");
        let mut after_id = store
            .get_sync_cursor(&cursor_key)
            .map_err(EngineError::Store)?;
        let mut applied = Vec::new();
        loop {
            let page = self.list_deletions(workspace_id, after_id).await?;
            let Some(last) = page.last().filter(|last| last.deletion_id > after_id) else {
                return Ok(applied);
            };
            after_id = last.deletion_id;
            for deletion in page {
                if store
                    .apply_deletion(workspace_id, &deletion)
                    .map_err(EngineError::Store)?
                {
                    applied.push(deletion);
                }
            }
            store
                .set_sync_cursor(&cursor_key, after_id)
                .map_err(EngineError::Store)?;
        }
    }

    /// Lists deletions after `after_id`, oldest first. May return only some of them.
    pub async fn list_deletions(
        &self,
        workspace_id: &str,
        after_id: i64,
    ) -> Result<Vec<DeletionRecord>, SyncError> {
        let mut req = self.http.get(format!(
            "{}/v1/workspaces/{workspace_id}/deletions?after_id={after_id}",
            self.base_url
        ));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let parsed: DeletionsResponse = parse_json_response(req.send().await?).await?;
        Ok(parsed.deletions)
    }

    /// Confirms that this device has saved every message up to `seq_id`, for devices without a live
    /// connection. The relay may drop a message once every device has confirmed it.
    pub async fn confirm_delivery(
        &self,
        workspace_id: &str,
        device_id: &str,
        seq_id: i64,
    ) -> Result<(), SyncError> {
        let mut req = self
            .http
            .post(format!(
                "{}/v1/workspaces/{workspace_id}/devices/{device_id}/receipts",
                self.base_url
            ))
            .json(&DeliveryReceiptRequest { seq_id });
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let response = req.send().await?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        Err(SyncError::RelayStatus {
            status: status.as_u16(),
            body: response.text().await.unwrap_or_default(),
        })
    }

    /// Pulls and decrypts one page of encrypted envelopes after `after_seq`, advancing
    /// `last_fetched_seq` even across undecryptable envelopes so callers never get stuck,
    /// while recording every undecryptable envelope in `ws_unpersisted_gaps` (or latching a
    /// storage fault if saving the gap fails) so delivery receipts never skip past it.
    pub async fn sync_envelopes_page(
        &self,
        engine: &RdioEngine,
        channel_id: Option<&str>,
        after_seq: i64,
        limit: usize,
    ) -> Result<SyncEnvelopePage, SyncError> {
        let page_limit = limit.clamp(1, 200);
        let page_limit_i64 = i64::try_from(page_limit).unwrap_or(200);
        let envelopes = self
            .list_envelopes(engine.workspace_id(), channel_id, after_seq, page_limit_i64)
            .await?;
        let fetched_count = envelopes.len();
        let last_fetched_seq = envelopes.last().map_or(after_seq, |e| e.seq_id);
        let has_more = fetched_count >= page_limit;
        let decrypted =
            ingest_synced_envelopes(engine, &envelopes, rdio_protocol::Timestamp::now());
        Ok(SyncEnvelopePage {
            fetched_count,
            last_fetched_seq,
            has_more,
            decrypted,
        })
    }

    /// Pulls and decrypts all new encrypted envelopes after `after_seq`.
    pub async fn sync_envelopes(
        &self,
        engine: &RdioEngine,
        channel_id: Option<&str>,
        after_seq: i64,
    ) -> Result<Vec<DecryptedMessage>, SyncError> {
        let page = self
            .sync_envelopes_page(engine, channel_id, after_seq, 200)
            .await?;
        Ok(page.decrypted)
    }

    /// Deletes a channel and all its encrypted envelopes on the relay (broadcasts over WebSocket).
    pub async fn delete_channel(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<u64, SyncError> {
        let mut req = self.http.delete(format!(
            "{}/v1/workspaces/{workspace_id}/channels/{channel_id}",
            self.base_url
        ));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let val: serde_json::Value = parse_json_response(req.send().await?).await?;
        Ok(val
            .get("deleted_messages")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0))
    }

    /// Clears a channel's message history while keeping the channel open (broadcasts over WebSocket).
    pub async fn clear_channel(
        &self,
        workspace_id: &str,
        channel_id: &str,
    ) -> Result<u64, SyncError> {
        let mut req = self.http.post(format!(
            "{}/v1/workspaces/{workspace_id}/channels/{channel_id}/clear",
            self.base_url
        ));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let val: serde_json::Value = parse_json_response(req.send().await?).await?;
        Ok(val
            .get("deleted_messages")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0))
    }

    /// Deletes a single message on the relay and broadcasts a real-time removal over WebSocket.
    pub async fn delete_message(
        &self,
        workspace_id: &str,
        channel_id: &str,
        message_id: &str,
    ) -> Result<bool, SyncError> {
        let mut req = self.http.delete(format!(
            "{}/v1/workspaces/{workspace_id}/channels/{channel_id}/messages/{message_id}",
            self.base_url
        ));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let val: serde_json::Value = parse_json_response(req.send().await?).await?;
        Ok(val
            .get("deleted_from_relay")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false))
    }

    /// Broadcasts a real-time Pause/Resume human control plane signal over WebSocket.
    pub async fn set_pause(
        &self,
        workspace_id: &str,
        paused: bool,
        target_agent: Option<String>,
        by: &str,
    ) -> Result<(), SyncError> {
        let mut req = self
            .http
            .post(format!(
                "{}/v1/workspaces/{workspace_id}/control/pause",
                self.base_url
            ))
            .json(&ControlPauseRequest {
                paused,
                target_agent,
                by: by.to_owned(),
            });
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let _: serde_json::Value = parse_json_response(req.send().await?).await?;
        Ok(())
    }
}

/// Splits an attachment's id into the relay's own id and the one its encryption is bound to.
pub(crate) fn split_blob_id(attachment: &PlaintextAttachmentRef) -> (&str, &str) {
    let id = attachment.blob_id.as_str();
    id.split_once(':').unwrap_or((id, id))
}

/// Checks the encrypted bytes of an attachment, and decrypts them (unwrapping 1:1 device-wrapped
/// keys when `attachment.recipient_wrap` is set).
pub(crate) fn open_attachment_for_device(
    workspace_id: &str,
    attachment: &PlaintextAttachmentRef,
    ciphertext: &[u8],
    local_identity: Option<&DeviceIdentity>,
) -> Result<Vec<u8>, CryptoError> {
    let (_, aad_blob_id) = split_blob_id(attachment);
    let key_b64 = if let Some(ref wrap) = attachment.recipient_wrap {
        let Some(identity) = local_identity else {
            return Err(CryptoError::DeviceIdMismatch);
        };
        let wrapped = WrappedAttachmentKey {
            recipient_device_id: wrap.recipient_device_id.clone(),
            ephemeral_x25519_b64: wrap.ephemeral_x25519_b64.clone(),
            nonce_b64: wrap.nonce_b64.clone(),
            wrapped_key_b64: attachment.key_b64.clone(),
        };
        unwrap_attachment_key_for_device(workspace_id, aad_blob_id, &wrapped, identity)?
    } else {
        attachment.key_b64.clone()
    };
    let descriptor = EncryptedAttachmentDescriptor {
        blob_id: aad_blob_id.to_owned(),
        key_b64,
        nonce_b64: attachment.nonce_b64.clone(),
        ciphertext_sha256_hex: attachment.ciphertext_sha256_hex.clone(),
        size_bytes: attachment.size_bytes,
    };
    decrypt_attachment(workspace_id, aad_blob_id, ciphertext, &descriptor)
}

/// Checks the encrypted bytes of a channel-scoped attachment, and decrypts them.
pub(crate) fn open_attachment(
    workspace_id: &str,
    attachment: &PlaintextAttachmentRef,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    open_attachment_for_device(workspace_id, attachment, ciphertext, None)
}

/// Decodes base64 Ed25519 + X25519 public keys into a `DevicePublicIdentity`.
pub fn decode_device_public(
    device_id: &str,
    ed25519_public_b64: &str,
    x25519_public_b64: &str,
) -> Result<DevicePublicIdentity, SyncError> {
    let ed_vec = B64
        .decode(ed25519_public_b64)
        .map_err(|e| SyncError::InvalidPeerKey(e.to_string()))?;
    let x_vec = B64
        .decode(x25519_public_b64)
        .map_err(|e| SyncError::InvalidPeerKey(e.to_string()))?;
    let ed_arr: [u8; 32] = ed_vec
        .try_into()
        .map_err(|_| SyncError::InvalidPeerKey("ed25519 key != 32 bytes".into()))?;
    let x_arr: [u8; 32] = x_vec
        .try_into()
        .map_err(|_| SyncError::InvalidPeerKey("x25519 key != 32 bytes".into()))?;
    Ok(DevicePublicIdentity {
        device_id: device_id.to_owned(),
        ed25519_public: ed_arr,
        x25519_public: x_arr,
    })
}

async fn parse_json_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, SyncError> {
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(SyncError::RelayStatus {
            status: status.as_u16(),
            body,
        });
    }
    Ok(resp.json::<T>().await?)
}

/// Ingests a fetched envelope page for polling callers (`sync_envelopes_page`): clears resolved
/// gaps on success and records undecryptable envelopes in `ws_unpersisted_gaps` (or latches
/// `ws_storage_fault` if recording fails) so HTTP delivery receipts never skip unreadable messages.
fn ingest_synced_envelopes(
    engine: &RdioEngine,
    envelopes: &[WireEnvelope],
    now: rdio_protocol::Timestamp,
) -> Vec<DecryptedMessage> {
    let store = engine.store();
    let mut decrypted = Vec::with_capacity(envelopes.len());
    for env in envelopes {
        match engine.ingest_envelope(env) {
            Ok(msg) => {
                let _ = store.remove_unpersisted_gap_by_seq(env.seq_id);
                decrypted.push(msg);
            }
            Err(_) => {
                if env.seq_id > 0
                    && store
                        .record_unpersisted_gap(env.seq_id, &env.channel_id, &env.message_id, now)
                        .is_err()
                {
                    store.mark_ws_storage_fault();
                }
            }
        }
    }
    decrypted
}

/// Applies one ascending relay envelope page against `pending_gaps`:
/// - Newly decryptable envelopes are persisted and their gaps removed.
/// - Gaps strictly covered by the page (or past the end of relay history) that are absent from
///   `envelopes` were deleted/purged on the relay and are closed immediately.
fn reconcile_gap_page(
    engine: &RdioEngine,
    pending_gaps: &mut BTreeSet<i64>,
    envelopes: &[WireEnvelope],
    reached_end: bool,
) -> Result<Vec<DecryptedMessage>, SyncError> {
    let store = engine.store();
    let mut recovered = Vec::new();
    let mut seen_seqs = HashSet::with_capacity(envelopes.len());
    let last_seq = envelopes.last().map_or(0, |e| e.seq_id);

    for env in envelopes {
        seen_seqs.insert(env.seq_id);
        if !pending_gaps.contains(&env.seq_id) {
            continue;
        }
        if let Ok(msg) = engine.ingest_envelope(env) {
            store
                .remove_unpersisted_gap_by_seq(env.seq_id)
                .map_err(EngineError::Store)?;
            pending_gaps.remove(&env.seq_id);
            recovered.push(msg);
        }
    }

    let missing_on_relay: Vec<i64> = pending_gaps
        .iter()
        .copied()
        .filter(|seq| (reached_end || last_seq >= *seq) && !seen_seqs.contains(seq))
        .collect();
    for seq in missing_on_relay {
        store
            .remove_unpersisted_gap_by_seq(seq)
            .map_err(EngineError::Store)?;
        pending_gaps.remove(&seq);
    }

    Ok(recovered)
}

/// Applies one ascending catch-up page from `ws_last_received_seq`, persisting decrypted messages,
/// recording undecryptable envelopes as explicit gaps, and advancing `ws_last_received_seq`.
/// Propagates any SQLite error immediately so a broken store can never clear a storage fault.
fn apply_catch_up_page(
    engine: &RdioEngine,
    envelopes: &[WireEnvelope],
    after_seq: i64,
    now: rdio_protocol::Timestamp,
) -> Result<(Vec<DecryptedMessage>, i64), SyncError> {
    let store = engine.store();
    let mut decrypted = Vec::new();
    let mut cursor = after_seq;

    for env in envelopes {
        match engine.ingest_envelope(env) {
            Ok(msg) => {
                store
                    .remove_unpersisted_gap_by_seq(env.seq_id)
                    .map_err(EngineError::Store)?;
                decrypted.push(msg);
            }
            Err(_) => {
                store
                    .record_unpersisted_gap(env.seq_id, &env.channel_id, &env.message_id, now)
                    .map_err(EngineError::Store)?;
            }
        }
        if env.seq_id > cursor {
            cursor = env.seq_id;
        }
    }

    if cursor > after_seq {
        store
            .advance_ws_last_received_seq(engine.workspace_id(), cursor)
            .map_err(EngineError::Store)?;
    }

    Ok((decrypted, cursor))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rdio_crypto::{DeviceIdentity, WorkspaceRootKey};
    use rdio_protocol::Timestamp;

    use super::*;
    use crate::LocalStore;

    #[test]
    fn catch_up_page_recovers_from_storage_fault_and_records_unreadable_gaps() {
        let root_key = WorkspaceRootKey::generate();
        let db_a = std::env::temp_dir().join(format!("rdio-catchup-a-{}.db", Uuid::now_v7()));
        let db_b = std::env::temp_dir().join(format!("rdio-catchup-b-{}.db", Uuid::now_v7()));
        let sender_id = DeviceIdentity::generate();
        let sender_pub = sender_id.public_identity();
        let sender = RdioEngine::new(
            "ws-cu",
            0,
            sender_id,
            root_key.clone(),
            LocalStore::open(&db_a).unwrap(),
            "sender",
        )
        .unwrap();
        let receiver = RdioEngine::new(
            "ws-cu",
            0,
            DeviceIdentity::generate(),
            root_key,
            LocalStore::open(&db_b).unwrap(),
            "receiver",
        )
        .unwrap();
        receiver.trust_peer(&sender_pub, "sender").unwrap();

        let pub_6 = sender
            .seal_message("general", &PlaintextMessagePayload::chat("alice", "six"))
            .unwrap();
        let wire_6 = WireEnvelope {
            seq_id: 6,
            protocol_version: pub_6.protocol_version,
            workspace_id: pub_6.workspace_id,
            channel_id: pub_6.channel_id,
            message_id: pub_6.message_id,
            sender_device_id: pub_6.sender_device_id,
            key_epoch: pub_6.key_epoch,
            nonce_b64: pub_6.nonce_b64,
            ciphertext_b64: pub_6.ciphertext_b64,
            signature_b64: pub_6.signature_b64,
            created_at: Timestamp::now(),
        };
        let wire_7_corrupt = WireEnvelope {
            seq_id: 7,
            protocol_version: 1,
            workspace_id: "ws-cu".into(),
            channel_id: "general".into(),
            message_id: "msg-7".into(),
            sender_device_id: "unknown-peer".into(),
            key_epoch: 0,
            nonce_b64: "AAAA".into(),
            ciphertext_b64: "BBBB".into(),
            signature_b64: "CCCC".into(),
            created_at: Timestamp::now(),
        };

        // Simulate a latched storage fault frozen at seq 5
        receiver
            .store()
            .advance_ws_last_received_seq(receiver.workspace_id(), 5)
            .unwrap();
        receiver.store().mark_ws_storage_fault();

        let (msgs, cursor) =
            apply_catch_up_page(&receiver, &[wire_6, wire_7_corrupt], 5, Timestamp::now()).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].seq_id, 6);
        assert_eq!(cursor, 7);
        assert_eq!(
            receiver
                .store()
                .ws_last_received_seq(receiver.workspace_id())
                .unwrap(),
            7
        );
        let gaps = receiver.store().list_unpersisted_gaps().unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].seq_id, 7);

        receiver.store().clear_ws_storage_fault().unwrap();
        assert!(!receiver.store().has_ws_storage_fault());

        let _ = std::fs::remove_file(db_a);
        let _ = std::fs::remove_file(db_b);
    }

    #[test]
    fn retry_gap_reconciliation_recovers_after_trusting_peer_and_closes_deleted_gaps() {
        let root_key = WorkspaceRootKey::generate();
        let db_a = std::env::temp_dir().join(format!("rdio-gap-a-{}.db", Uuid::now_v7()));
        let db_b = std::env::temp_dir().join(format!("rdio-gap-b-{}.db", Uuid::now_v7()));
        let sender_id = DeviceIdentity::generate();
        let sender_pub = sender_id.public_identity();
        let sender = RdioEngine::new(
            "ws-gap",
            0,
            sender_id,
            root_key.clone(),
            LocalStore::open(&db_a).unwrap(),
            "sender",
        )
        .unwrap();
        let receiver = RdioEngine::new(
            "ws-gap",
            0,
            DeviceIdentity::generate(),
            root_key,
            LocalStore::open(&db_b).unwrap(),
            "receiver",
        )
        .unwrap();

        // Sender seals #8 and #11 while receiver does not know sender yet
        let pub_8 = sender
            .seal_message("general", &PlaintextMessagePayload::chat("alice", "eight"))
            .unwrap();
        let wire_8 = WireEnvelope {
            seq_id: 8,
            protocol_version: pub_8.protocol_version,
            workspace_id: pub_8.workspace_id,
            channel_id: pub_8.channel_id,
            message_id: pub_8.message_id,
            sender_device_id: pub_8.sender_device_id,
            key_epoch: pub_8.key_epoch,
            nonce_b64: pub_8.nonce_b64,
            ciphertext_b64: pub_8.ciphertext_b64,
            signature_b64: pub_8.signature_b64,
            created_at: Timestamp::now(),
        };
        let pub_11 = sender
            .seal_message("general", &PlaintextMessagePayload::chat("alice", "eleven"))
            .unwrap();
        let wire_11 = WireEnvelope {
            seq_id: 11,
            protocol_version: pub_11.protocol_version,
            workspace_id: pub_11.workspace_id,
            channel_id: pub_11.channel_id,
            message_id: pub_11.message_id,
            sender_device_id: pub_11.sender_device_id,
            key_epoch: pub_11.key_epoch,
            nonce_b64: pub_11.nonce_b64,
            ciphertext_b64: pub_11.ciphertext_b64,
            signature_b64: pub_11.signature_b64,
            created_at: Timestamp::now(),
        };

        // Initially #8 fails decryption and is recorded alongside #10 (later deleted on relay)
        assert!(receiver.ingest_envelope(&wire_8).is_err());
        receiver
            .store()
            .record_unpersisted_gap(8, "general", &wire_8.message_id, Timestamp::now())
            .unwrap();
        receiver
            .store()
            .record_unpersisted_gap(10, "general", "msg-deleted", Timestamp::now())
            .unwrap();

        // Simulate `sync_peers` learning sender's public key, then retrying gaps against relay page
        receiver.trust_peer(&sender_pub, "sender").unwrap();
        let mut pending: BTreeSet<i64> = [8, 10].into_iter().collect();
        let recovered =
            reconcile_gap_page(&receiver, &mut pending, &[wire_8, wire_11], true).unwrap();

        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].seq_id, 8);
        assert_eq!(recovered[0].payload.body, "eight");
        assert!(pending.is_empty());
        assert_eq!(receiver.store().list_unpersisted_gaps().unwrap().len(), 0);
        assert!(receiver.store().get_message(8).unwrap().is_some());

        let _ = std::fs::remove_file(db_a);
        let _ = std::fs::remove_file(db_b);
    }

    #[test]
    fn polling_sync_records_unreadable_gaps_and_safe_ack_stops_below_earliest_gap() {
        let root_key = WorkspaceRootKey::generate();
        let db_a = std::env::temp_dir().join(format!("rdio-poll-a-{}.db", Uuid::now_v7()));
        let db_b = std::env::temp_dir().join(format!("rdio-poll-b-{}.db", Uuid::now_v7()));
        let sender_id = DeviceIdentity::generate();
        let sender_pub = sender_id.public_identity();
        let sender = RdioEngine::new(
            "ws-poll",
            0,
            sender_id,
            root_key.clone(),
            LocalStore::open(&db_a).unwrap(),
            "sender",
        )
        .unwrap();
        let phone = RdioEngine::new(
            "ws-poll",
            0,
            DeviceIdentity::generate(),
            root_key,
            LocalStore::open(&db_b).unwrap(),
            "phone",
        )
        .unwrap();
        phone.trust_peer(&sender_pub, "sender").unwrap();

        let seal_wire = |seq_id: i64, text: &str| {
            let p = sender
                .seal_message("general", &PlaintextMessagePayload::chat("alice", text))
                .unwrap();
            WireEnvelope {
                seq_id,
                protocol_version: p.protocol_version,
                workspace_id: p.workspace_id,
                channel_id: p.channel_id,
                message_id: p.message_id,
                sender_device_id: p.sender_device_id,
                key_epoch: p.key_epoch,
                nonce_b64: p.nonce_b64,
                ciphertext_b64: p.ciphertext_b64,
                signature_b64: p.signature_b64,
                created_at: Timestamp::now(),
            }
        };
        let wire_1 = seal_wire(1, "one");
        let wire_2 = seal_wire(2, "two");
        let wire_3_corrupt = WireEnvelope {
            seq_id: 3,
            protocol_version: 1,
            workspace_id: "ws-poll".into(),
            channel_id: "general".into(),
            message_id: "msg-3".into(),
            sender_device_id: "unknown-peer".into(),
            key_epoch: 0,
            nonce_b64: "AAAA".into(),
            ciphertext_b64: "BBBB".into(),
            signature_b64: "CCCC".into(),
            created_at: Timestamp::now(),
        };
        let wire_4 = seal_wire(4, "four");

        // iPhone fetches a single batch [#1, #2, #3(unreadable), #4].
        let decrypted = ingest_synced_envelopes(
            &phone,
            &[wire_1, wire_2, wire_3_corrupt, wire_4],
            Timestamp::now(),
        );
        assert_eq!(decrypted.len(), 3);
        assert_eq!(phone.store().list_unpersisted_gaps().unwrap().len(), 1);
        // Shared safe-ACK rule confirms #2 (strictly below gap #3), never #3 or #4!
        let report = phone.evaluate_delivery_ack(4).unwrap();
        assert_eq!(report.acked_seq, Some(2));

        let _ = std::fs::remove_file(db_a);
        let _ = std::fs::remove_file(db_b);
    }
}

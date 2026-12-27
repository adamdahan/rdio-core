use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rdio_crypto::{
    decrypt_attachment, encrypt_attachment, CryptoError, DevicePublicIdentity,
    EncryptedAttachmentDescriptor,
};
use rdio_protocol::{
    AcceptChannelInviteRequest, AuthRequest, AuthResponse, BlobUploadResponse, ChannelInvite,
    ControlPauseRequest, CreateChannelInviteRequest, CreateWorkspaceRequest, DecryptedMessage,
    DeviceRegistration, PlaintextAttachmentRef, PlaintextMessagePayload, PublishEnvelopeRequest,
    RegisterDeviceRequest, RelayChannelKeyGrant, RelayPairingBundle, RelayPairingRequest,
    SubmitPairingBundle, SubmitPairingRequest, WireEnvelope, WorkspaceSummary,
};
use reqwest::Client;
use serde::Deserialize;
use thiserror::Error;
use uuid::Uuid;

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

#[derive(Deserialize)]
struct EnvelopesResponse {
    envelopes: Vec<WireEnvelope>,
}

#[derive(Deserialize)]
struct WorkspacesResponse {
    workspaces: Vec<WorkspaceSummary>,
}

#[derive(Deserialize)]
struct PairingRequestsResponse {
    requests: Vec<RelayPairingRequest>,
}

#[derive(Deserialize)]
struct InvitesResponse {
    invites: Vec<ChannelInvite>,
}

impl RelayClient {
    pub fn new(base_url: impl Into<String>, access_token: Option<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            access_token,
            http: Client::new(),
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

    pub async fn register_device(
        &self,
        workspace_id: &str,
        public_id: &DevicePublicIdentity,
        label: &str,
    ) -> Result<DeviceRegistration, SyncError> {
        let body = RegisterDeviceRequest {
            device_id: public_id.device_id.clone(),
            label: label.to_owned(),
            ed25519_public_b64: B64.encode(public_id.ed25519_public),
            x25519_public_b64: B64.encode(public_id.x25519_public),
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

    pub async fn submit_pairing_request(
        &self,
        workspace_id: &str,
        body: &SubmitPairingRequest,
    ) -> Result<RelayPairingRequest, SyncError> {
        let mut req = self
            .http
            .post(format!(
                "{}/v1/workspaces/{workspace_id}/pairing/requests",
                self.base_url
            ))
            .json(body);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?).await
    }

    pub async fn list_pairing_requests(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<RelayPairingRequest>, SyncError> {
        let mut req = self.http.get(format!(
            "{}/v1/workspaces/{workspace_id}/pairing/requests",
            self.base_url
        ));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let parsed: PairingRequestsResponse = parse_json_response(req.send().await?).await?;
        Ok(parsed.requests)
    }

    pub async fn submit_pairing_bundle(
        &self,
        workspace_id: &str,
        body: &SubmitPairingBundle,
    ) -> Result<RelayPairingBundle, SyncError> {
        let mut req = self
            .http
            .post(format!(
                "{}/v1/workspaces/{workspace_id}/pairing/bundles",
                self.base_url
            ))
            .json(body);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?).await
    }

    pub async fn get_pairing_bundle(
        &self,
        workspace_id: &str,
        requester_device_id: &str,
    ) -> Result<RelayPairingBundle, SyncError> {
        let mut req = self.http.get(format!(
            "{}/v1/workspaces/{workspace_id}/pairing/bundles/{requester_device_id}",
            self.base_url
        ));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?).await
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
        parse_json_response(req.send().await?).await
    }

    pub async fn list_envelopes(
        &self,
        workspace_id: &str,
        channel_id: Option<&str>,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<WireEnvelope>, SyncError> {
        let mut url = format!(
            "{}/v1/workspaces/{workspace_id}/envelopes?after_seq={after_seq}&limit={limit}",
            self.base_url
        );
        if let Some(ch) = channel_id {
            url.push_str("&channel_id=");
            url.push_str(ch);
        }
        let mut req = self.http.get(url);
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
            .header("Content-Type", "application/octet-stream")
            .body(ciphertext);
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        parse_json_response(req.send().await?).await
    }

    pub async fn download_blob(
        &self,
        workspace_id: &str,
        blob_id: &str,
    ) -> Result<Vec<u8>, SyncError> {
        let mut req = self.http.get(format!(
            "{}/v1/workspaces/{workspace_id}/blobs/{blob_id}",
            self.base_url
        ));
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(SyncError::RelayStatus {
                status: status.as_u16(),
                body,
            });
        }
        Ok(resp.bytes().await?.to_vec())
    }

    /// Encrypts any attachments with fresh 256-bit keys, uploads opaque ciphertext blobs,
    /// seals the full `PlaintextMessagePayload` with `XChaCha20-Poly1305` + `Ed25519`,
    /// publishes to relay, and caches locally.
    pub async fn send_encrypted_payload(
        &self,
        engine: &RdioEngine,
        channel_id: &str,
        mut payload: PlaintextMessagePayload,
        attachments: Vec<(String, String, Vec<u8>)>,
    ) -> Result<DecryptedMessage, SyncError> {
        let workspace_id = engine.workspace_id();
        for (filename, content_type, raw_bytes) in attachments {
            let aad_blob_id = Uuid::now_v7().to_string();
            let (ciphertext, desc) = encrypt_attachment(workspace_id, &aad_blob_id, &raw_bytes)?;
            let uploaded = self.upload_blob(workspace_id, ciphertext).await?;
            payload.attachments.push(PlaintextAttachmentRef {
                blob_id: format!("{}:{}", uploaded.blob_id, aad_blob_id),
                filename,
                content_type,
                size_bytes: desc.size_bytes,
                key_b64: desc.key_b64,
                nonce_b64: desc.nonce_b64,
                ciphertext_sha256_hex: desc.ciphertext_sha256_hex,
            });
        }

        let pub_req = engine.seal_message(channel_id, &payload)?;
        let wire = self.publish_envelope(workspace_id, &pub_req).await?;
        let decrypted = engine.ingest_envelope(&wire)?;
        Ok(decrypted)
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
        let (server_blob_id, aad_blob_id) = attachment
            .blob_id
            .split_once(':')
            .unwrap_or((&attachment.blob_id, &attachment.blob_id));
        let ciphertext = self.download_blob(workspace_id, server_blob_id).await?;
        let desc = EncryptedAttachmentDescriptor {
            blob_id: aad_blob_id.to_owned(),
            key_b64: attachment.key_b64.clone(),
            nonce_b64: attachment.nonce_b64.clone(),
            ciphertext_sha256_hex: attachment.ciphertext_sha256_hex.clone(),
            size_bytes: attachment.size_bytes,
        };
        Ok(decrypt_attachment(
            workspace_id,
            aad_blob_id,
            &ciphertext,
            &desc,
        )?)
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

    /// Pulls and decrypts all new encrypted envelopes after `after_seq`.
    pub async fn sync_envelopes(
        &self,
        engine: &RdioEngine,
        channel_id: Option<&str>,
        after_seq: i64,
    ) -> Result<Vec<DecryptedMessage>, SyncError> {
        let envelopes = self
            .list_envelopes(engine.workspace_id(), channel_id, after_seq, 200)
            .await?;
        let mut decrypted = Vec::with_capacity(envelopes.len());
        for env in envelopes {
            if let Ok(msg) = engine.ingest_envelope(&env) {
                decrypted.push(msg);
            }
        }
        Ok(decrypted)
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

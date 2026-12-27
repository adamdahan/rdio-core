use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use chrono::Utc;
use rdio_crypto::{
    compute_safety_number, create_channel_key_grant, create_pairing_bundle, decrypt_message,
    encrypt_message, grant_signing_payload, open_channel_key_grant, owner_key_fingerprint,
    owner_signing_payload, verify_owner_signature, ChannelKey, ChannelKeyGrant, CryptoError,
    DeviceIdentity, DevicePublicIdentity, EncryptedMessageEnvelope, MessageContext, PairingBundle,
    PairingRequest, WorkspaceRootKey,
};
use rdio_protocol::{
    DecryptedMessage, DelegationGrant, PlaintextMessagePayload, PublishEnvelopeRequest,
    WireEnvelope,
};
use thiserror::Error;
use uuid::Uuid;

use crate::store::{LocalStore, StoreError};

/// Result of verifying a biometric-gated `OwnerAttestation` against pinned `trusted_owners`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerVerification {
    /// Cryptographically valid Ed25519 signature from an explicitly pinned human owner key.
    VerifiedPinned {
        label: String,
        fingerprint: String,
        auth_method: String,
    },
    /// Valid Ed25519 signature, but the owner public key has NOT been pinned via `rdio trust-owner`.
    UnpinnedValid {
        fingerprint: String,
        auth_method: String,
    },
    /// Signature failed verification (tampered, transplanted, or forged).
    InvalidSignature,
    /// Message does not carry a biometric owner attestation.
    None,
}

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unknown sender device: {0}")]
    UnknownSender(String),
}

/// Core local-first E2EE engine shared between `rdio-cli` and the Tauri desktop app.
#[derive(Clone, Debug)]
pub struct RdioEngine {
    workspace_id: String,
    key_epoch: u32,
    identity: Arc<DeviceIdentity>,
    workspace_key: Arc<WorkspaceRootKey>,
    channel_keys: Arc<RwLock<HashMap<(String, u32), ChannelKey>>>,
    store: LocalStore,
}

impl RdioEngine {
    pub fn new(
        workspace_id: impl Into<String>,
        key_epoch: u32,
        identity: DeviceIdentity,
        workspace_key: WorkspaceRootKey,
        store: LocalStore,
        local_label: &str,
    ) -> Result<Self, EngineError> {
        store.upsert_peer(&identity.public_identity(), local_label)?;
        Ok(Self {
            workspace_id: workspace_id.into(),
            key_epoch,
            identity: Arc::new(identity),
            workspace_key: Arc::new(workspace_key),
            channel_keys: Arc::new(RwLock::new(HashMap::new())),
            store,
        })
    }

    /// Registers an independent per-channel key (e.g. for an isolated shared/teammate channel).
    pub fn install_channel_key(&self, channel_id: &str, epoch: u32, key: ChannelKey) {
        if let Ok(mut guard) = self.channel_keys.write() {
            guard.insert((channel_id.to_owned(), epoch), key);
        }
    }

    /// Removes any installed independent `ChannelKey` entries for `channel_id`.
    pub fn remove_channel_key(&self, channel_id: &str) {
        if let Ok(mut guard) = self.channel_keys.write() {
            guard.retain(|(ch, _), _| ch != channel_id);
        }
    }

    /// Generates and installs a brand-new 256-bit independent `ChannelKey` for a shared channel.
    /// Warning: replaces any existing key for `(channel_id, key_epoch)` (use for explicit key rotation).
    pub fn create_shared_channel_key(&self, channel_id: &str) -> ChannelKey {
        let key = ChannelKey::generate();
        self.install_channel_key(channel_id, self.key_epoch, key.clone());
        key
    }

    /// Returns the existing independent `ChannelKey` for `channel_id` if already shared,
    /// or generates and installs a fresh 256-bit `ChannelKey` the first time it is shared.
    /// Preserves the active key when minting additional single-use invite links so existing
    /// channel members are never locked out.
    pub fn ensure_shared_channel_key(&self, channel_id: &str) -> ChannelKey {
        if let Ok(guard) = self.channel_keys.read() {
            if let Some(existing) = guard.get(&(channel_id.to_owned(), self.key_epoch)) {
                return existing.clone();
            }
        }
        self.create_shared_channel_key(channel_id)
    }

    /// Returns whether `channel_id` has an isolated external/shared `ChannelKey` installed.
    pub fn is_shared_channel(&self, channel_id: &str) -> bool {
        self.channel_keys
            .read()
            .is_ok_and(|guard| guard.keys().any(|(ch, _)| ch == channel_id))
    }

    /// Lists all channels that currently have an isolated `ChannelKey` installed.
    pub fn shared_channels(&self) -> Vec<String> {
        self.channel_keys
            .read()
            .map(|guard| {
                let mut names: Vec<String> = guard.keys().map(|(ch, _)| ch.clone()).collect();
                names.sort();
                names.dedup();
                names
            })
            .unwrap_or_default()
    }

    /// Cryptographically verifies a message's biometric `OwnerAttestation` (Touch ID / Face ID)
    /// against both the canonical `rdio-owner-v1` payload AND locally pinned `trusted_owners`.
    #[must_use]
    pub fn verify_owner_attestation(&self, msg: &DecryptedMessage) -> OwnerVerification {
        let Some(ref att) = msg.payload.owner_attestation else {
            return OwnerVerification::None;
        };
        let signed_at_str = att.signed_at.to_rfc3339();
        let canonical = owner_signing_payload(
            &msg.workspace_id,
            &msg.channel_id,
            &msg.payload.author,
            &msg.payload.body,
            msg.payload.command.as_deref(),
            &signed_at_str,
        );
        let Ok(pub_bytes) =
            verify_owner_signature(&att.owner_pubkey_b64, &att.signature_b64, &canonical)
        else {
            return OwnerVerification::InvalidSignature;
        };
        let fp = owner_key_fingerprint(&pub_bytes);
        if let Ok(Some(pinned)) = self.store.find_trusted_owner(&att.owner_pubkey_b64) {
            OwnerVerification::VerifiedPinned {
                label: pinned.label,
                fingerprint: fp,
                auth_method: att.auth_method.clone(),
            }
        } else {
            OwnerVerification::UnpinnedValid {
                fingerprint: fp,
                auth_method: att.auth_method.clone(),
            }
        }
    }

    /// Strictly verifies a `DelegationGrant`'s biometric Ed25519 signature over canonical
    /// `rdio-grant-v1` bytes and checks whether the signing owner key is pinned locally.
    pub fn verify_delegation_grant(&self, grant: &DelegationGrant) -> OwnerVerification {
        let att = &grant.attestation;
        let expires_str = grant.expires_at.map(|dt| dt.to_rfc3339());
        let canonical = grant_signing_payload(
            &grant.workspace_id,
            &grant.channel_id,
            &grant.grant_id,
            &grant.grantee,
            &grant.directed_by,
            &grant.scopes,
            expires_str.as_deref(),
            grant.revoked,
            &att.signed_at.to_rfc3339(),
        );
        let Ok(pub_bytes) =
            verify_owner_signature(&att.owner_pubkey_b64, &att.signature_b64, &canonical)
        else {
            return OwnerVerification::InvalidSignature;
        };
        let fp = owner_key_fingerprint(&pub_bytes);
        if let Ok(Some(trusted)) = self.store.find_trusted_owner(&att.owner_pubkey_b64) {
            OwnerVerification::VerifiedPinned {
                label: trusted.label,
                fingerprint: fp,
                auth_method: att.auth_method.clone(),
            }
        } else {
            OwnerVerification::UnpinnedValid {
                fingerprint: fp,
                auth_method: att.auth_method.clone(),
            }
        }
    }

    /// Enforces owner-signed least-privilege MCP capability grants for `(channel_id, agent)`.
    ///
    /// - If no grants exist for `(channel_id, agent)` yet, allows default channel access.
    /// - Once any grant exists, enforces active non-revoked, non-expired scopes strictly at the
    ///   MCP server boundary (never relying on agent prompt compliance).
    pub fn enforce_agent_capability(
        &self,
        channel_id: &str,
        agent: &str,
        required_scope: &str,
        own_task_assignee: Option<&str>,
    ) -> Result<(), String> {
        let grants = self
            .store
            .list_grants_for_agent(channel_id, agent)
            .map_err(|e| format!("grant lookup failed: {e}"))?;
        if grants.is_empty() {
            return Ok(());
        }
        let now = Utc::now();
        let active: Vec<&DelegationGrant> = grants
            .iter()
            .filter(|g| !g.revoked && g.expires_at.is_none_or(|exp| exp > now))
            .collect();
        if active.is_empty() {
            return Err(format!(
                "Permission denied by rdio MCP server: owner-signed grant for '@{agent}' in '#{channel_id}' is revoked or expired. Ask the owner to issue a fresh Touch ID grant."
            ));
        }

        let mut allowed_scopes: Vec<String> = Vec::new();
        for g in &active {
            for s in &g.scopes {
                let norm = s.trim().to_ascii_lowercase();
                if !allowed_scopes.contains(&norm) {
                    allowed_scopes.push(norm);
                }
            }
        }

        if required_scope == "tasks:own_or_write" {
            if allowed_scopes.iter().any(|s| s == "tasks:write") {
                return Ok(());
            }
            if allowed_scopes.iter().any(|s| s == "tasks:own") {
                let is_own =
                    own_task_assignee.is_some_and(|a| a.trim().eq_ignore_ascii_case(agent.trim()));
                if is_own {
                    return Ok(());
                }
                return Err(format!(
                    "Permission denied by rdio MCP server: '@{agent}' only holds 'tasks:own' in '#{channel_id}' and may only update or comment on tasks assigned to '@{agent}'."
                ));
            }
            return Err(format!(
                "Permission denied by rdio MCP server: '@{agent}' lacks 'tasks:own' or 'tasks:write' in '#{channel_id}' (active scopes: {}).",
                if allowed_scopes.is_empty() {
                    "none".to_owned()
                } else {
                    allowed_scopes.join(", ")
                }
            ));
        }

        if allowed_scopes
            .iter()
            .any(|s| s.eq_ignore_ascii_case(required_scope))
        {
            return Ok(());
        }

        Err(format!(
            "Permission denied by rdio MCP server: '@{agent}' lacks owner-signed capability '{required_scope}' in '#{channel_id}' (active scopes: {}).",
            if allowed_scopes.is_empty() {
                "none".to_owned()
            } else {
                allowed_scopes.join(", ")
            }
        ))
    }

    /// Returns cryptographic delegation proof tags for an incoming message from `sender_author`
    /// when a pinned human owner has Touch ID–signed an active grant allowing `sender_author`
    /// to direct one or more grantees in `channel_id`.
    #[must_use]
    pub fn peer_delegation_tags(&self, channel_id: &str, sender_author: &str) -> Vec<String> {
        let Ok(grants) = self.store.list_grants(Some(channel_id)) else {
            return Vec::new();
        };
        let now = Utc::now();
        let mut tags = Vec::new();
        for g in grants {
            if g.revoked || g.expires_at.is_some_and(|exp| exp <= now) {
                continue;
            }
            let can_direct = g
                .directed_by
                .iter()
                .any(|d| d.trim().eq_ignore_ascii_case(sender_author.trim()));
            if !can_direct {
                continue;
            }
            if let OwnerVerification::VerifiedPinned {
                label, fingerprint, ..
            } = self.verify_delegation_grant(&g)
            {
                let exp_note = g.expires_at.map_or_else(String::new, |dt| {
                    format!(" · until {}", dt.format("%Y-%m-%d"))
                });
                tags.push(format!(
                    "[DELEGATED BY OWNER {label} (Touch ID ✓ {fingerprint}) · {} -> {} · scopes: {}{exp_note}]",
                    sender_author.trim(),
                    g.grantee,
                    g.scopes.join(", ")
                ));
            }
        }
        tags
    }

    fn resolve_channel_key(
        &self,
        workspace_id: &str,
        channel_id: &str,
        epoch: u32,
    ) -> Result<ChannelKey, CryptoError> {
        if let Ok(guard) = self.channel_keys.read() {
            if let Some(key) = guard.get(&(channel_id.to_owned(), epoch)) {
                return Ok(key.clone());
            }
        }
        self.workspace_key
            .derive_channel_key(workspace_id, channel_id, epoch)
    }

    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    pub fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    pub fn device_id(&self) -> String {
        self.identity.device_id()
    }

    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    pub fn workspace_key(&self) -> &WorkspaceRootKey {
        &self.workspace_key
    }

    pub fn public_identity(&self) -> DevicePublicIdentity {
        self.identity.public_identity()
    }

    pub fn store(&self) -> &LocalStore {
        &self.store
    }

    pub fn trust_peer(&self, peer: &DevicePublicIdentity, label: &str) -> Result<(), EngineError> {
        let _ = peer.verifying_key()?;
        self.store.upsert_peer(peer, label)?;
        Ok(())
    }

    /// Computes the symmetric 24-digit Short Authentication String (Safety Number) with a peer.
    pub fn safety_number_with(&self, peer_ed25519_public: &[u8; 32]) -> String {
        compute_safety_number(
            &self.identity.public_identity().ed25519_public,
            peer_ed25519_public,
        )
    }

    /// Approves a verified `PairingRequest` from another own-device, wrapping `WorkspaceRootKey`.
    pub fn approve_pairing_request(
        &self,
        request: &PairingRequest,
    ) -> Result<PairingBundle, EngineError> {
        let bundle = create_pairing_bundle(
            &self.identity,
            request,
            &self.workspace_id,
            self.key_epoch,
            &self.workspace_key,
        )?;
        self.trust_peer(&request.public_identity, &request.device_label)?;
        Ok(bundle)
    }

    /// Wraps ONLY the isolated `ChannelKey` for `channel_id` to grant access to an external peer.
    pub fn create_channel_grant(
        &self,
        recipient: &DevicePublicIdentity,
        channel_id: &str,
    ) -> Result<ChannelKeyGrant, EngineError> {
        let key = self.resolve_channel_key(&self.workspace_id, channel_id, self.key_epoch)?;
        let grant = create_channel_key_grant(
            &self.identity,
            recipient,
            &self.workspace_id,
            channel_id,
            self.key_epoch,
            &key,
        )?;
        Ok(grant)
    }

    /// Verifies an incoming `ChannelKeyGrant` from an external inviter and installs its isolated key.
    pub fn accept_channel_grant(
        &self,
        grantor: &DevicePublicIdentity,
        grantor_label: &str,
        grant: &ChannelKeyGrant,
    ) -> Result<(String, u32, ChannelKey), EngineError> {
        let (_ws, channel_id, epoch, ch_key) =
            open_channel_key_grant(&self.identity, grantor, grant)?;
        self.trust_peer(grantor, grantor_label)?;
        self.install_channel_key(&channel_id, epoch, ch_key.clone());
        Ok((channel_id, epoch, ch_key))
    }

    /// Encrypts and signs a plaintext message payload for `channel_id`, ready to publish to `rdio-relay`.
    pub fn seal_message(
        &self,
        channel_id: &str,
        payload: &PlaintextMessagePayload,
    ) -> Result<PublishEnvelopeRequest, EngineError> {
        let message_id = Uuid::now_v7().to_string();
        let sender_device_id = self.identity.device_id();
        let ch_key = self.resolve_channel_key(&self.workspace_id, channel_id, self.key_epoch)?;
        let plaintext = serde_json::to_vec(payload)?;
        let ctx = MessageContext {
            workspace_id: &self.workspace_id,
            channel_id,
            message_id: &message_id,
            sender_device_id: &sender_device_id,
            key_epoch: self.key_epoch,
        };
        let env = encrypt_message(&ch_key, &self.identity, &ctx, &plaintext)?;
        Ok(PublishEnvelopeRequest {
            protocol_version: env.protocol_version,
            workspace_id: env.workspace_id,
            channel_id: env.channel_id,
            message_id: env.message_id,
            sender_device_id: env.sender_device_id,
            key_epoch: env.key_epoch,
            nonce_b64: env.nonce_b64,
            ciphertext_b64: env.ciphertext_b64,
            signature_b64: env.signature_b64,
        })
    }

    /// Strictly verifies the sender's Ed25519 signature, decrypts the AEAD envelope, and caches it locally.
    pub fn ingest_envelope(&self, wire: &WireEnvelope) -> Result<DecryptedMessage, EngineError> {
        let peer = self
            .store
            .get_peer(&wire.sender_device_id)?
            .ok_or_else(|| EngineError::UnknownSender(wire.sender_device_id.clone()))?;
        let vk = peer.verifying_key()?;
        let ch_key =
            self.resolve_channel_key(&wire.workspace_id, &wire.channel_id, wire.key_epoch)?;

        let crypto_env = EncryptedMessageEnvelope {
            protocol_version: wire.protocol_version,
            workspace_id: wire.workspace_id.clone(),
            channel_id: wire.channel_id.clone(),
            message_id: wire.message_id.clone(),
            sender_device_id: wire.sender_device_id.clone(),
            key_epoch: wire.key_epoch,
            nonce_b64: wire.nonce_b64.clone(),
            ciphertext_b64: wire.ciphertext_b64.clone(),
            signature_b64: wire.signature_b64.clone(),
        };
        let plaintext = decrypt_message(&ch_key, &vk, &crypto_env)?;
        let payload: PlaintextMessagePayload = serde_json::from_slice(&plaintext)?;

        let msg = DecryptedMessage {
            seq_id: wire.seq_id,
            workspace_id: wire.workspace_id.clone(),
            channel_id: wire.channel_id.clone(),
            message_id: wire.message_id.clone(),
            sender_device_id: wire.sender_device_id.clone(),
            key_epoch: wire.key_epoch,
            created_at: wire.created_at,
            payload,
        };
        self.store.save_message(&msg)?;
        if let Some(ref task) = msg.payload.task {
            if task.deleted {
                let _ = self.store.delete_task(&task.task_id);
            } else {
                let _ = self.store.upsert_task(task);
            }
        }
        if let Some(ref page) = msg.payload.page {
            if page.deleted {
                let _ = self.store.delete_page(&page.page_id);
            } else {
                let _ = self.store.upsert_page(page);
            }
        }
        if let Some(ref grant) = msg.payload.grant {
            if grant.workspace_id == msg.workspace_id
                && grant.channel_id.eq_ignore_ascii_case(&msg.channel_id)
                && matches!(
                    self.verify_delegation_grant(grant),
                    OwnerVerification::VerifiedPinned { .. }
                )
            {
                let _ = self.store.upsert_grant(grant);
            }
        }
        Ok(msg)
    }

    /// Convenience helper for local-only testing or offline posting before relay sync.
    pub fn seal_and_ingest_local(
        &self,
        seq_id: i64,
        channel_id: &str,
        payload: &PlaintextMessagePayload,
    ) -> Result<DecryptedMessage, EngineError> {
        let req = self.seal_message(channel_id, payload)?;
        let wire = WireEnvelope {
            seq_id,
            protocol_version: req.protocol_version,
            workspace_id: req.workspace_id,
            channel_id: req.channel_id,
            message_id: req.message_id,
            sender_device_id: req.sender_device_id,
            key_epoch: req.key_epoch,
            nonce_b64: req.nonce_b64,
            ciphertext_b64: req.ciphertext_b64,
            signature_b64: req.signature_b64,
            created_at: Utc::now(),
        };
        self.ingest_envelope(&wire)
    }
}

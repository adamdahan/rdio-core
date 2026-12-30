mod device_removal;
mod owner_keys;
mod shared_keys;

pub use shared_keys::ReadingAccess;

use std::{
    collections::HashMap,
    sync::{Arc, PoisonError, RwLock, RwLockReadGuard},
};

use rdio_crypto::{
    compute_safety_number, create_channel_key_grant, create_pairing_bundle, decode_owner_pubkey,
    encrypt_message, endorsed_key_proof_payload, grant_signing_payload, open_channel_key_grant,
    owner_endorsement_signing_payload, owner_key_fingerprint, verify_owner_signature, ChannelKey,
    ChannelKeyGrant, CryptoError, DeviceIdentity, DevicePublicIdentity, EncryptedMessageEnvelope,
    MessageContext, PairingBundle, PairingRequest, WorkspaceRootKey,
};
use rdio_protocol::Timestamp;
use rdio_protocol::{
    DecryptedMessage, DelegationGrant, OwnerKeyEndorsement, PlaintextMessagePayload,
    PublishEnvelopeRequest, WireEnvelope,
};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    owner_messages::verify_owner_message,
    policy::TrustTier,
    store::{LocalStore, StoreError},
    vault::{FileKeyVault, VaultError},
    workspace_keys::{WorkspaceKeys, WorkspaceKeysError},
};

pub use crate::owner_messages::{OwnerVerification, StructuredVerification};
pub use device_removal::RemovalError;
pub use owner_keys::{EndorsementDraft, OfferedOwnerKey, OwnerKeyProgress};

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
    #[error(transparent)]
    WorkspaceKeys(#[from] WorkspaceKeysError),
    #[error(transparent)]
    Removal(#[from] RemovalError),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    /// The channel has its own key, and this device does not have it yet.
    #[error("#{0} is locked on this device; open rdio on the Mac that shared it to unlock it")]
    ChannelLocked(String),
    #[error("#{0} is not shared")]
    ChannelNotShared(String),
    #[error("a guest's device cannot approve requests")]
    NotAFullMember,
    #[error("the key does not belong to the device that offered it")]
    OwnerKeyUnproven,
    /// Expired, answered or revoked.
    #[error("that device is no longer asking; start again on it")]
    OwnerKeyOfferClosed,
    #[error("the numbers do not match, so nothing was changed")]
    SafetyNumberMismatch,
    #[error("every channel is shared, so your devices have none for themselves")]
    NoPrivateChannel,
}

/// Core local-first E2EE engine shared between `rdio-cli` and the Tauri desktop app.
#[derive(Clone, Debug)]
pub struct RdioEngine {
    workspace_id: String,
    identity: Arc<DeviceIdentity>,
    /// Shared by all clones, so that none keeps writing with a key that was replaced.
    workspace_keys: Arc<RwLock<WorkspaceKeys>>,
    channel_keys: Arc<RwLock<HashMap<(String, u32), ChannelKey>>>,
    is_full_member: bool,
    key_vault: Option<FileKeyVault>,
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
        let workspace_id = workspace_id.into();
        store.upsert_peer(&identity.public_identity(), local_label)?;
        store.seed_ws_last_received_seq_if_missing(&workspace_id)?;
        Ok(Self {
            workspace_id,
            identity: Arc::new(identity),
            workspace_keys: Arc::new(RwLock::new(WorkspaceKeys::new(key_epoch, workspace_key))),
            channel_keys: Arc::new(RwLock::new(HashMap::new())),
            is_full_member: false,
            key_vault: None,
            store,
        })
    }

    /// Vault where rotated workspace keys are persisted when key changes are synced automatically.
    pub fn key_vault(&self) -> Option<&FileKeyVault> {
        self.key_vault.as_ref()
    }

    /// Attaches a vault so sync and send paths can persist verified workspace key changes.
    #[must_use]
    pub fn with_key_vault(mut self, vault: &FileKeyVault) -> Self {
        self.key_vault = Some(vault.clone());
        self
    }

    /// Whether both are clones of one engine, which share their keys and database connection.
    pub fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.channel_keys, &other.channel_keys)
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
        self.install_channel_key(channel_id, self.key_epoch(), key.clone());
        key
    }

    /// Returns the existing independent `ChannelKey` for `channel_id` if already shared,
    /// or generates and installs a fresh 256-bit `ChannelKey` the first time it is shared.
    /// Preserves the active key when minting additional single-use invite links so existing
    /// channel members are never locked out.
    pub fn ensure_shared_channel_key(&self, channel_id: &str) -> ChannelKey {
        self.installed_key(channel_id, self.key_epoch())
            .unwrap_or_else(|| self.create_shared_channel_key(channel_id))
    }

    /// Returns whether `channel_id` has an isolated external/shared `ChannelKey` installed, also if
    /// only a former one: guests are still in a channel that waits for its new key.
    pub fn is_shared_channel(&self, channel_id: &str) -> bool {
        self.channel_keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .any(|(channel, _)| channel == channel_id)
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

    /// Returns the highest sequence number `<= up_to_seq` that is safe to confirm to the relay as
    /// delivered, shared by Mac, CLI, and iPhone clients. Refuses while a storage fault is latched,
    /// holds strictly below the earliest active unpersisted gap, and writes local notices for any
    /// gaps older than 24 hours.
    pub fn evaluate_delivery_ack(
        &self,
        up_to_seq: i64,
    ) -> Result<crate::ws::DeliveryAckReport, crate::store::StoreError> {
        crate::ws::evaluate_delivery_ack_at(
            &self.workspace_id,
            &self.store,
            up_to_seq,
            Timestamp::now(),
        )
    }

    /// Whether `msg` carries the owner's signature, made with a key that may sign such a message.
    #[must_use]
    pub fn verify_owner_attestation(&self, msg: &DecryptedMessage) -> OwnerVerification {
        verify_owner_message(&self.store, &self.workspace_id, msg)
    }

    /// Machine-readable verification tier and cryptographic provenance for `msg`, separating
    /// biometric pinned/endorsed owner signatures from paired own-device messages and external peers.
    #[must_use]
    pub fn structured_verification(&self, msg: &DecryptedMessage) -> StructuredVerification {
        let own_device = self.trust_tier_for_message(msg) == TrustTier::SelfDevice;
        match self.verify_owner_attestation(msg) {
            OwnerVerification::VerifiedPinned {
                label,
                fingerprint,
                auth_method,
                endorser_fingerprint,
            } => {
                let tier = if endorser_fingerprint.is_some() {
                    "biometric_endorsed"
                } else {
                    "biometric_pinned"
                };
                StructuredVerification {
                    tier: tier.to_owned(),
                    verified_owner: true,
                    biometric: true,
                    own_device,
                    label: Some(label),
                    fingerprint: Some(fingerprint),
                    endorser_fingerprint,
                    auth_method: Some(auth_method),
                    sender_device_id: msg.sender_device_id.clone(),
                }
            }
            OwnerVerification::UnpinnedValid {
                fingerprint,
                auth_method,
            } => StructuredVerification {
                tier: "unpinned_biometric".to_owned(),
                verified_owner: false,
                biometric: false,
                own_device,
                label: None,
                fingerprint: Some(fingerprint),
                endorser_fingerprint: None,
                auth_method: Some(auth_method),
                sender_device_id: msg.sender_device_id.clone(),
            },
            OwnerVerification::InvalidSignature => StructuredVerification {
                tier: "invalid_signature".to_owned(),
                verified_owner: false,
                biometric: false,
                own_device,
                label: None,
                fingerprint: None,
                endorser_fingerprint: None,
                auth_method: None,
                sender_device_id: msg.sender_device_id.clone(),
            },
            OwnerVerification::None => StructuredVerification {
                tier: if own_device {
                    "paired_own_device".to_owned()
                } else {
                    "external_peer".to_owned()
                },
                verified_owner: false,
                biometric: false,
                own_device,
                label: None,
                fingerprint: None,
                endorser_fingerprint: None,
                auth_method: None,
                sender_device_id: msg.sender_device_id.clone(),
            },
        }
    }

    /// Strictly verifies a `DelegationGrant`'s biometric Ed25519 signature over canonical
    /// `rdio-grant-v1` bytes and checks whether the signing owner key is pinned locally.
    /// A key that was only endorsed, such as an iPhone's, may answer requests but not give agents
    /// standing permissions.
    pub fn verify_delegation_grant(&self, grant: &DelegationGrant) -> OwnerVerification {
        let att = &grant.attestation;
        if att.signed_at > Timestamp::now() + time::Duration::minutes(5) {
            return OwnerVerification::InvalidSignature;
        }
        let expires_str = grant.expires_at.map(rdio_protocol::Timestamp::to_rfc3339);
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
        if !att.fingerprint.is_empty() && att.fingerprint != fp {
            return OwnerVerification::InvalidSignature;
        }
        if let Ok(Some(trusted)) = self.store.find_trusted_owner(&att.owner_pubkey_b64) {
            OwnerVerification::VerifiedPinned {
                label: trusted.label,
                fingerprint: fp,
                auth_method: att.auth_method.clone(),
                endorser_fingerprint: None,
            }
        } else {
            OwnerVerification::UnpinnedValid {
                fingerprint: fp,
                auth_method: att.auth_method.clone(),
            }
        }
    }

    /// Checks an endorsement and returns the fingerprint of the endorsed key, if it is valid.
    ///
    /// Only a key pinned on this device can endorse or revoke. A new endorsement also needs proof
    /// from the endorsed key itself, so that nobody can claim a key they do not hold.
    fn verify_owner_endorsement(&self, endorsement: &OwnerKeyEndorsement) -> Option<String> {
        let att = &endorsement.attestation;
        if endorsement.workspace_id != self.workspace_id
            || att.signed_at > Timestamp::now() + time::Duration::minutes(5)
        {
            return None;
        }
        self.store
            .find_trusted_owner(&att.owner_pubkey_b64)
            .ok()??;
        let signed = owner_endorsement_signing_payload(
            &endorsement.workspace_id,
            &endorsement.device_id,
            &endorsement.owner_pubkey_b64,
            &endorsement.label,
            endorsement.revoked,
            &att.signed_at.to_rfc3339(),
        );
        let endorser =
            verify_owner_signature(&att.owner_pubkey_b64, &att.signature_b64, &signed).ok()?;
        if !att.fingerprint.is_empty() && att.fingerprint != owner_key_fingerprint(&endorser) {
            return None;
        }
        let phone_key = decode_owner_pubkey(&endorsement.owner_pubkey_b64).ok()?;
        if !endorsement.revoked {
            let proof = endorsed_key_proof_payload(
                &endorsement.workspace_id,
                &endorsement.device_id,
                &endorsement.owner_pubkey_b64,
            );
            verify_owner_signature(
                &endorsement.owner_pubkey_b64,
                &endorsement.key_proof_b64,
                &proof,
            )
            .ok()?;
        }
        Some(owner_key_fingerprint(&phone_key))
    }

    /// Generic, non-leaking denial message returned whenever an MCP write lacks a valid Touch ID grant.
    pub const ACCESS_DENIED_MSG: &'static str = "Access denied: insufficient capability.";

    /// Enforces owner-signed least-privilege MCP capability grants for `(channel_id, agent)`.
    ///
    /// - When a channel has strict default-deny enabled (`strict_grants = true`), agents without an
    ///   active Touch ID grant are read-only and all MCP writes are denied.
    /// - When `strict_grants` is disabled and no grants exist yet for `(channel_id, agent)`, allows
    ///   default channel access; once any grant exists, enforces active scopes strictly.
    /// - All denials return a single opaque message so no ACL metadata, grant existence, expiry,
    ///   or other agents' scopes are ever leaked.
    pub fn enforce_agent_capability(
        &self,
        channel_id: &str,
        agent: &str,
        required_scope: &str,
        own_task_assignee: Option<&str>,
    ) -> Result<(), String> {
        let strict = self
            .store
            .is_channel_strict_grants(channel_id)
            .map_err(|_| Self::ACCESS_DENIED_MSG.to_owned())?;
        let grants = self
            .store
            .list_grants_for_agent(channel_id, agent)
            .map_err(|_| Self::ACCESS_DENIED_MSG.to_owned())?;
        if grants.is_empty() {
            return if strict {
                Err(Self::ACCESS_DENIED_MSG.to_owned())
            } else {
                Ok(())
            };
        }
        let now = Timestamp::now();
        let active: Vec<&DelegationGrant> = grants
            .iter()
            .filter(|g| {
                !g.revoked
                    && g.expires_at.is_none_or(|exp| exp > now)
                    && matches!(
                        self.verify_delegation_grant(g),
                        OwnerVerification::VerifiedPinned { .. }
                    )
            })
            .collect();
        if active.is_empty() {
            return Err(Self::ACCESS_DENIED_MSG.to_owned());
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
            }
            return Err(Self::ACCESS_DENIED_MSG.to_owned());
        }

        if allowed_scopes
            .iter()
            .any(|s| s.eq_ignore_ascii_case(required_scope))
        {
            return Ok(());
        }

        Err(Self::ACCESS_DENIED_MSG.to_owned())
    }

    /// Always-deny-by-default capability check for privileged/destructive operations
    /// (such as `clear_channel` and `delete_channel`). Succeeds ONLY when an active,
    /// non-revoked, cryptographically verified pinned-owner `DelegationGrant` explicitly
    /// grants `required_scope` to `agent` on `channel_id`, even when `strict_grants` is off.
    pub fn enforce_explicit_capability(
        &self,
        channel_id: &str,
        agent: &str,
        required_scope: &str,
    ) -> Result<(), String> {
        if agent.trim().is_empty() {
            return Err(Self::ACCESS_DENIED_MSG.to_owned());
        }
        let grants = self
            .store
            .list_grants_for_agent(channel_id, agent)
            .map_err(|_| Self::ACCESS_DENIED_MSG.to_owned())?;
        let now = Timestamp::now();
        let allowed = grants.iter().any(|g| {
            !g.revoked
                && g.expires_at.is_none_or(|exp| exp > now)
                && matches!(
                    self.verify_delegation_grant(g),
                    OwnerVerification::VerifiedPinned { .. }
                )
                && g.scopes
                    .iter()
                    .any(|s| s.trim().eq_ignore_ascii_case(required_scope))
        });
        if allowed {
            Ok(())
        } else {
            Err(Self::ACCESS_DENIED_MSG.to_owned())
        }
    }

    /// Returns cryptographic delegation proof tags for an incoming message from `sender_author`
    /// when a pinned human owner has Touch ID–signed an active grant allowing `sender_author`
    /// to direct one or more grantees in `channel_id`.
    #[must_use]
    pub fn peer_delegation_tags(&self, channel_id: &str, sender_author: &str) -> Vec<String> {
        let Ok(grants) = self.store.list_grants(Some(channel_id)) else {
            return Vec::new();
        };
        let now = Timestamp::now();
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
                let exp_note = g
                    .expires_at
                    .map_or_else(String::new, |dt| format!(" · until {}", dt.format_ymd()));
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

    fn installed_key(&self, channel_id: &str, epoch: u32) -> Option<ChannelKey> {
        let keys = self.channel_keys.read().ok()?;
        keys.get(&(channel_id.to_owned(), epoch)).cloned()
    }

    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    pub fn key_epoch(&self) -> u32 {
        self.workspace_keys().epoch()
    }

    /// Do not hold this while calling anything else that needs the keys.
    fn workspace_keys(&self) -> RwLockReadGuard<'_, WorkspaceKeys> {
        self.workspace_keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces the workspace's key, here and in every clone. The former one only opens messages up
    /// to `last_seq_id`. Does not save anything.
    ///
    /// Call only for a removal whose owner signature and sender this device has checked itself.
    pub fn replace_workspace_key(
        &self,
        epoch: u32,
        key: WorkspaceRootKey,
        last_seq_id: i64,
    ) -> Result<WorkspaceKeys, EngineError> {
        let mut keys = self
            .workspace_keys
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        keys.replace(epoch, key, last_seq_id)?;
        Ok(keys.clone())
    }

    pub fn device_id(&self) -> String {
        self.identity.device_id()
    }

    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    pub fn workspace_key(&self) -> WorkspaceRootKey {
        self.workspace_keys().current().clone()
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

    /// Records a device that this device locally verified during Safety Number pairing (approver
    /// or joiner side) so agents recognise its messages in shared channels as the owner's own
    /// device rather than an external peer. Does NOT grant biometric owner approval privileges.
    pub fn record_paired_own_device(
        &self,
        peer: &DevicePublicIdentity,
        label: &str,
    ) -> Result<(), EngineError> {
        self.trust_peer(peer, label)?;
        self.store
            .record_paired_own_device(&self.workspace_id, peer, label)?;
        Ok(())
    }

    /// Records a device as the owner's after both screens showed the same number for the approval
    /// keys, which covers its device ID. This reaches devices that were paired before such records
    /// existed.
    pub fn recognize_own_device(&self, device_id: &str, label: &str) -> Result<(), EngineError> {
        let peer = self
            .store
            .get_peer(device_id)?
            .ok_or(EngineError::OwnerKeyOfferClosed)?;
        self.record_paired_own_device(&peer, label)
    }

    /// Lists all own devices locally verified during pairing in this workspace, with their full
    /// pinned Ed25519 and X25519 public keys.
    pub fn paired_own_devices(&self) -> Result<Vec<(DevicePublicIdentity, String)>, EngineError> {
        Ok(self.store.list_paired_own_devices(&self.workspace_id)?)
    }

    /// Returns whether `device_id` is this device itself or a device this device locally paired
    /// with in the current workspace (pinned by Ed25519 public key; never inferred from the relay).
    #[must_use]
    pub fn is_own_device(&self, device_id: &str) -> bool {
        device_id == self.device_id()
            || self
                .store
                .is_paired_own_device(&self.workspace_id, device_id)
                .unwrap_or(false)
    }

    /// Classifies the MCP trust framing for `msg`. Messages in shared channels from locally paired
    /// own devices stay `SelfDevice`; everyone else in a shared channel is framed as
    /// `ExternalTeammate`.
    #[must_use]
    pub fn trust_tier_for_message(&self, msg: &DecryptedMessage) -> TrustTier {
        if self.is_shared_channel(&msg.channel_id) && !self.is_own_device(&msg.sender_device_id) {
            TrustTier::ExternalTeammate
        } else {
            TrustTier::SelfDevice
        }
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
        let bundle = {
            let keys = self.workspace_keys();
            create_pairing_bundle(
                &self.identity,
                request,
                &self.workspace_id,
                keys.epoch(),
                keys.current(),
            )?
        };
        self.record_paired_own_device(&request.public_identity, &request.device_label)?;
        Ok(bundle)
    }

    /// Wraps ONLY the isolated `ChannelKey` for `channel_id` to grant access to an external peer.
    pub fn create_channel_grant(
        &self,
        recipient: &DevicePublicIdentity,
        channel_id: &str,
    ) -> Result<ChannelKeyGrant, EngineError> {
        let (key_epoch, key) = self
            .shared_key(channel_id)?
            .ok_or_else(|| EngineError::ChannelNotShared(channel_id.to_owned()))?;
        let grant = create_channel_key_grant(
            &self.identity,
            recipient,
            &self.workspace_id,
            channel_id,
            key_epoch,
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
        self.seal_message_as(channel_id, Uuid::now_v7(), payload)
    }

    /// Like [`Self::seal_message`], with a message ID chosen by the caller. Sealing twice with the
    /// same ID is safe, because every call uses a new random nonce.
    pub fn seal_message_as(
        &self,
        channel_id: &str,
        message_id: Uuid,
        payload: &PlaintextMessagePayload,
    ) -> Result<PublishEnvelopeRequest, EngineError> {
        let message_id = message_id.to_string();
        let sender_device_id = self.identity.device_id();
        let (key_epoch, ch_key) = self.sealing_key(channel_id)?;
        let plaintext = serde_json::to_vec(payload)?;
        let ctx = MessageContext {
            workspace_id: &self.workspace_id,
            channel_id,
            message_id: &message_id,
            sender_device_id: &sender_device_id,
            key_epoch,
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

    /// Finds a message from this device that has already come back from the relay.
    pub fn find_sent(
        &self,
        channel_id: &str,
        message_id: Uuid,
    ) -> Result<Option<DecryptedMessage>, EngineError> {
        let found = self.store.find_message(&message_id.to_string())?;
        Ok(found.filter(|message| {
            message.workspace_id == self.workspace_id
                && message.channel_id == channel_id
                && message.sender_device_id == self.device_id()
        }))
    }

    /// Strictly verifies the sender's Ed25519 signature, decrypts the AEAD envelope, and caches it locally.
    pub fn ingest_envelope(&self, wire: &WireEnvelope) -> Result<DecryptedMessage, EngineError> {
        let peer = self
            .store
            .get_peer(&wire.sender_device_id)?
            .ok_or_else(|| EngineError::UnknownSender(wire.sender_device_id.clone()))?;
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
        self.check_not_removed(&wire.sender_device_id, wire.seq_id)?;
        let plaintext = self.open_message(&peer, &crypto_env, wire.seq_id)?;
        self.note_key_use(wire.key_epoch, wire.seq_id)?;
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
        // Before the message, so that a revocation that could not be saved is fetched again.
        if let Some(ref endorsement) = msg.payload.owner_endorsement {
            self.apply_owner_endorsement(endorsement)?;
        }
        if let Some(ref page) = msg.payload.page {
            // Deduplicate and apply page events atomically with message storage so replaying the
            // same event ID can never re-apply a conflict merge or duplicate a paragraph.
            self.store.save_message_and_apply_page_event(
                &msg,
                page,
                msg.payload.page_edit.as_ref(),
            )?;
        } else if msg.payload.is_ephemeral_page_presence() {
            // Keep ephemeral page cursor broadcasts out of permanent `messages` rows; live UI
            // still receives the returned DecryptedMessage.
        } else if msg.payload.is_ephemeral_status() {
            // Keep pure mascot/status heartbeats out of permanent `messages` rows while ALWAYS
            // persisting owner_key_offer, owner_endorsement, and system markers.
            self.store.upsert_agent_presence(&msg)?;
        } else {
            self.store.save_message(&msg)?;
        }
        if let Some(ref task) = msg.payload.task {
            self.apply_task_event_record(&msg.channel_id, task);
        }
        if let Some(ref batch) = msg.payload.tasks_batch {
            for task in batch {
                self.apply_task_event_record(&msg.channel_id, task);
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

    fn apply_task_event_record(&self, msg_channel: &str, task: &rdio_protocol::TaskRecord) {
        if !task.channel_id.eq_ignore_ascii_case(msg_channel) {
            return;
        }
        let existing_owner_ch = self
            .store
            .get_task(&task.task_id)
            .ok()
            .flatten()
            .map(|t| t.channel_id);
        let same_channel = existing_owner_ch
            .as_deref()
            .is_none_or(|ch| ch.eq_ignore_ascii_case(msg_channel));
        if same_channel {
            if task.deleted {
                let _ = self.store.delete_task(&task.task_id);
            } else {
                let _ = self.store.upsert_task(task);
            }
        }
    }

    /// Convenience helper for local-only testing or offline posting before relay sync.
    pub fn seal_and_ingest_local(
        &self,
        seq_id: i64,
        channel_id: &str,
        payload: &PlaintextMessagePayload,
    ) -> Result<DecryptedMessage, EngineError> {
        self.ingest_local(seq_id, self.seal_message(channel_id, payload)?)
    }

    /// Stores a sealed message on this device only.
    pub fn ingest_local(
        &self,
        seq_id: i64,
        req: PublishEnvelopeRequest,
    ) -> Result<DecryptedMessage, EngineError> {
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
            created_at: Timestamp::now(),
        };
        self.ingest_envelope(&wire)
    }
}

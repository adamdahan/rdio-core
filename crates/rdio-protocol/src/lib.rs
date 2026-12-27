//! Canonical wire protocol types shared across `rdio-relay`, `rdio-core`, `rdio-cli`, and `apps/desktop`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Opaque, signed, AEAD-encrypted message envelope routed and persisted by `rdio-relay`.
/// The relay NEVER sees plaintext fields inside `ciphertext_b64`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireEnvelope {
    pub seq_id: i64,
    pub protocol_version: u8,
    pub workspace_id: String,
    pub channel_id: String,
    pub message_id: String,
    pub sender_device_id: String,
    pub key_epoch: u32,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub signature_b64: String,
    pub created_at: DateTime<Utc>,
}

/// Client request body to publish an already-encrypted message envelope to `rdio-relay`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishEnvelopeRequest {
    pub protocol_version: u8,
    pub workspace_id: String,
    pub channel_id: String,
    pub message_id: String,
    pub sender_device_id: String,
    pub key_epoch: u32,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub signature_b64: String,
}

/// Semantic kind of an E2EE message payload (encrypted inside ciphertext; invisible to relay).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    #[default]
    Chat,
    PrioritySteer,
    Status,
    ApprovalRequest,
    ApprovalDecision,
    TaskEvent,
    PageEvent,
    /// Touch ID / Face ID owner-signed scoped agent delegation grant (`DelegationGrant`).
    GrantEvent,
    /// Lightweight E2EE emoji reaction toggle targeting an existing `seq_id`.
    Reaction,
}

/// E2EE emoji reaction payload targeting a specific message `seq_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageReaction {
    pub target_seq_id: i64,
    pub emoji: String,
    #[serde(default)]
    pub remove: bool,
}

/// Kanban column status for a channel or workspace task.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    #[default]
    Todo,
    InProgress,
    Blocked,
    Done,
}

impl TaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Todo => "todo",
            Self::InProgress => "in_progress",
            Self::Blocked => "blocked",
            Self::Done => "done",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_lowercase().as_str() {
            "in_progress" | "in-progress" | "working" | "doing" => Self::InProgress,
            "blocked" | "waiting" => Self::Blocked,
            "done" | "completed" | "complete" => Self::Done,
            _ => Self::Todo,
        }
    }
}

/// Structured Kanban task synchronized end-to-end encrypted inside `PlaintextMessagePayload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRecord {
    pub task_id: String,
    pub channel_id: String,
    pub title: String,
    #[serde(default)]
    pub status: TaskStatus,
    #[serde(default)]
    pub assignee: Option<String>,
    pub created_by: String,
    #[serde(default)]
    pub source_seq_id: Option<i64>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub deleted: bool,
}

/// Collaborative rich-text page synchronized end-to-end encrypted inside `PlaintextMessagePayload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRecord {
    pub page_id: String,
    pub channel_id: String,
    pub title: String,
    #[serde(default)]
    pub body_md: String,
    /// Optional base64-encoded Yjs CRDT state update (`Y.encodeStateAsUpdate`) for concurrent realtime editing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yjs_update_b64: Option<String>,
    pub updated_by: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub deleted: bool,
}

/// Live E2EE collaborator cursor & Yjs awareness state for a collaborative page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagePresence {
    pub page_id: String,
    pub author: String,
    pub color: String,
    /// Optional base64-encoded `y-protocols/awareness` update for native Yjs carets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awareness_b64: Option<String>,
    /// Logical block index (`0` = title, `1..` = body blocks) for MCP agent cursor streaming.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_index: Option<u32>,
    /// Optional character offset inside the target block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub char_offset: Option<u32>,
    /// Optional short status badge shown on the live caret (e.g. `reading`, `writing`, `thinking`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Set true when the collaborator leaves the page.
    #[serde(default)]
    pub leaving: bool,
}

/// Surgical block-level collaborative edit operation applied to a live Yjs/Tiptap page.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageBlockOp {
    Append,
    InsertAfter,
    Replace,
    Delete,
}

/// Surgical block-level collaborative page edit emitted by MCP agents so concurrent human typing merges cleanly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageBlockEdit {
    pub page_id: String,
    pub op: PageBlockOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_index: Option<u32>,
    #[serde(default)]
    pub markdown: String,
    pub author: String,
    pub color: String,
}

/// Mandatory biometric-gated (Touch ID / Face ID) Ed25519 signature proving the human owner
/// physically authorized this exact message — unforgeable by any MCP agent or the relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerAttestation {
    /// Base64-encoded 32-byte Ed25519 public key of the human owner.
    pub owner_pubkey_b64: String,
    /// Human-scannable deterministic fingerprint (`owner-xxxx-xxxx-xxxx`).
    pub fingerprint: String,
    /// RFC3339 timestamp when Touch ID / Face ID signed this message.
    pub signed_at: DateTime<Utc>,
    /// OS biometric method (`touch_id`, `face_id`, `optic_id`).
    pub auth_method: String,
    /// Base64-encoded 64-byte Ed25519 signature over canonical `rdio-owner-v1` bytes.
    pub signature_b64: String,
}

/// Owner-authorized, Touch ID–signed, least-privilege scoped capability grant (`rdio-grant-v1`).
///
/// Enforced directly by every local `rdio` MCP server (write-side capability check) and surfaced
/// cryptographically on incoming peer messages (read-side delegation proof).
/// Privileged actions (production deploys, credentials, owner approvals) are never delegatable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationGrant {
    pub grant_id: String,
    pub workspace_id: String,
    pub channel_id: String,
    /// Agent nick receiving these scoped capabilities (e.g. `Jeeves`).
    pub grantee: String,
    /// Peer agent nicks authorized by the owner to direct `grantee` within `scopes`
    /// (e.g. `["claude-mbp", "claude-mac-mini"]`).
    #[serde(default)]
    pub directed_by: Vec<String>,
    /// Allowed least-privilege scopes: `tasks:own`, `tasks:write`, `pages:write`, `files:share`.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Optional RFC3339 expiration timestamp (time-limited delegation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// Set true (with fresh Touch ID signature) to revoke this grant immediately across all devices.
    #[serde(default)]
    pub revoked: bool,
    /// Mandatory biometric Ed25519 signature by the human owner over canonical `rdio-grant-v1` bytes.
    pub attestation: OwnerAttestation,
}

/// Plaintext payload serialized to JSON *before* `rdio-crypto` encryption (never sent to the relay in plaintext).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaintextMessagePayload {
    pub author: String,
    pub body: String,
    #[serde(default)]
    pub reply_to: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub attachments: Vec<PlaintextAttachmentRef>,
    #[serde(default)]
    pub kind: MessageKind,
    /// Optional machine hostname (e.g., `mac-mini`, `mbp`, `sandbox-01`).
    #[serde(default)]
    pub host: Option<String>,
    /// Optional sender avatar class (`claude`, `grok`, `codex`, `human`, `custom`).
    #[serde(default)]
    pub agent_kind: Option<String>,
    /// Optional agent state (`working`, `waiting`, `idle`, `paused`).
    #[serde(default)]
    pub state: Option<String>,
    /// Optional command string for `ApprovalRequest` / `ApprovalDecision` cards.
    #[serde(default)]
    pub command: Option<String>,
    /// Optional structured code/diff snippet rendered inside an expanded row.
    #[serde(default)]
    pub code_block: Option<String>,
    /// Optional Mascot Studio v1 character profile or activity state update (`{"v":1,"id":...,"avatar":...,"state":...}`).
    #[serde(default)]
    pub mascot: Option<serde_json::Value>,
    /// Optional structured Kanban task mutation (`MessageKind::TaskEvent`), synced E2EE across devices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<TaskRecord>,
    /// Optional task thread anchor (`task_id`) when a message is a comment/update on a specific Kanban task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Optional collaborative E2EE page mutation (`MessageKind::PageEvent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<PageRecord>,
    /// Optional page artifact anchor (`page_id`) when a chat reply links directly to a collaborative page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_id: Option<String>,
    /// Optional live collaborator cursor / Yjs awareness update (`MessageKind::PageEvent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_presence: Option<PagePresence>,
    /// Optional surgical block-level edit from an MCP agent (`MessageKind::PageEvent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_edit: Option<PageBlockEdit>,
    /// Optional mandatory-biometric (Touch ID / Face ID) Ed25519 owner signature proving human authorship.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_attestation: Option<OwnerAttestation>,
    /// Optional E2EE live thinking / reasoning text (shown in live Thinking tray or collapsible disclosure).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought: Option<String>,
    /// Optional Touch ID–signed scoped agent delegation grant (`MessageKind::GrantEvent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<DelegationGrant>,
    /// Optional numeric sequence ID of the message being replied to (for threaded quote jumps).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to_seq_id: Option<i64>,
    /// Optional author nick of the replied-to message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_author: Option<String>,
    /// Optional short text snippet of the replied-to message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_preview: Option<String>,
    /// Optional E2EE emoji reaction toggle (`MessageKind::Reaction`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reaction: Option<MessageReaction>,
}

impl PlaintextMessagePayload {
    /// Constructs a standard chat message payload with default optional metadata.
    pub fn chat(author: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            author: author.into(),
            body: body.into(),
            reply_to: None,
            tags: Vec::new(),
            attachments: Vec::new(),
            kind: MessageKind::Chat,
            host: None,
            agent_kind: None,
            state: None,
            command: None,
            code_block: None,
            mascot: None,
            task: None,
            task_id: None,
            page: None,
            page_id: None,
            page_presence: None,
            page_edit: None,
            owner_attestation: None,
            thought: None,
            grant: None,
            reply_to_seq_id: None,
            reply_author: None,
            reply_preview: None,
            reaction: None,
        }
    }
}

/// Metadata + per-attachment decryption key sealed INSIDE `PlaintextMessagePayload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaintextAttachmentRef {
    pub blob_id: String,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: usize,
    pub key_b64: String,
    pub nonce_b64: String,
    pub ciphertext_sha256_hex: String,
}

/// Decrypted message view held locally in `rdio-core` and displayed in the Tauri IRC UI / local MCP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptedMessage {
    pub seq_id: i64,
    pub workspace_id: String,
    pub channel_id: String,
    pub message_id: String,
    pub sender_device_id: String,
    pub key_epoch: u32,
    pub created_at: DateTime<Utc>,
    pub payload: PlaintextMessagePayload,
}

/// Account signup / login request for `rdio-relay`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthRequest {
    pub email: String,
    pub password: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthResponse {
    pub account_id: String,
    pub email: String,
    pub access_token: String,
}

/// Registered device public identity stored on the relay so peers can verify signatures and pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRegistration {
    pub device_id: String,
    pub workspace_id: String,
    pub label: String,
    pub ed25519_public_b64: String,
    pub x25519_public_b64: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterDeviceRequest {
    pub device_id: String,
    pub label: String,
    pub ed25519_public_b64: String,
    pub x25519_public_b64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateWorkspaceRequest {
    pub name: String,
}

/// Per-workspace relay ciphertext retention policy.
/// Defaults to `Ephemeral` (Signal-style blind mailbox: deletes ciphertext as soon as all
/// workspace devices ACK local delivery, with a fallback TTL ceiling).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RetentionPolicy {
    #[default]
    Ephemeral,
    TtlHours {
        hours: u32,
    },
    RetainUntilCleared,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateRetentionRequest {
    pub policy: RetentionPolicy,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkspaceSummary {
    pub workspace_id: String,
    pub name: String,
    #[serde(default)]
    pub retention: RetentionPolicy,
    #[serde(default)]
    pub channel_scope: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Signed request posted to the relay by a new own-device waiting to pair via Safety Number (SAS).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPairingRequest {
    pub workspace_id: String,
    pub device_id: String,
    pub label: String,
    pub ed25519_public_b64: String,
    pub x25519_public_b64: String,
    pub signature_b64: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubmitPairingRequest {
    pub device_id: String,
    pub label: String,
    pub ed25519_public_b64: String,
    pub x25519_public_b64: String,
    pub signature_b64: String,
}

/// Opaque X25519-wrapped, Ed25519-signed workspace key bundle routed through the relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPairingBundle {
    pub workspace_id: String,
    pub key_epoch: u32,
    pub approver_device_id: String,
    pub requester_device_id: String,
    pub ephemeral_x25519_public_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub signature_b64: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubmitPairingBundle {
    pub key_epoch: u32,
    pub approver_device_id: String,
    pub requester_device_id: String,
    pub ephemeral_x25519_public_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub signature_b64: String,
}

/// Zero-knowledge single-channel invite for sharing an isolated channel (e.g. `#adam-x-alex`)
/// with a teammate or external agent. Carries ONLY public identities and, once approved,
/// an X25519-wrapped `ChannelKeyGrant` that the relay cannot decrypt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelInvite {
    pub invite_code: String,
    pub workspace_id: String,
    pub channel_id: String,
    pub inviter_device_id: String,
    pub inviter_label: String,
    pub inviter_ed25519_public_b64: String,
    pub inviter_x25519_public_b64: String,
    /// `approve_first`, `sandboxed`, or `autonomous`.
    pub wakeup_policy: String,
    pub max_turns: u32,
    /// `pending`, `accepted`, or `granted`.
    pub status: String,
    #[serde(default)]
    pub joiner_account_id: Option<String>,
    #[serde(default)]
    pub joiner_device_id: Option<String>,
    #[serde(default)]
    pub joiner_label: Option<String>,
    #[serde(default)]
    pub joiner_ed25519_public_b64: Option<String>,
    #[serde(default)]
    pub joiner_x25519_public_b64: Option<String>,
    #[serde(default)]
    pub grant: Option<RelayChannelKeyGrant>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateChannelInviteRequest {
    pub inviter_device_id: String,
    pub inviter_label: String,
    pub inviter_ed25519_public_b64: String,
    pub inviter_x25519_public_b64: String,
    #[serde(default = "default_wakeup_policy")]
    pub wakeup_policy: String,
    #[serde(default = "default_max_turns")]
    pub max_turns: u32,
}

fn default_wakeup_policy() -> String {
    "approve_first".to_owned()
}

fn default_max_turns() -> u32 {
    10
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AcceptChannelInviteRequest {
    pub device_id: String,
    pub label: String,
    pub ed25519_public_b64: String,
    pub x25519_public_b64: String,
}

/// Opaque X25519-wrapped, Ed25519-signed grant of ONE independent `ChannelKey`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayChannelKeyGrant {
    pub workspace_id: String,
    pub channel_id: String,
    pub key_epoch: u32,
    pub grantor_device_id: String,
    pub recipient_device_id: String,
    pub ephemeral_x25519_public_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub signature_b64: String,
}

/// Real-time push event sent over WebSocket from `rdio-relay` to connected clients.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayEvent {
    Envelope(Box<WireEnvelope>),
    DeviceRegistered(DeviceRegistration),
    PairingRequested(RelayPairingRequest),
    PairingApproved(RelayPairingBundle),
    ChannelInviteAccepted(Box<ChannelInvite>),
    ChannelKeyGranted(Box<ChannelInvite>),
    ChannelCleared {
        workspace_id: String,
        channel_id: String,
        deleted_messages: u64,
    },
    ChannelDeleted {
        workspace_id: String,
        channel_id: String,
        deleted_messages: u64,
    },
    MessageDeleted {
        workspace_id: String,
        channel_id: String,
        message_id: String,
    },
    ControlPause {
        workspace_id: String,
        paused: bool,
        target_agent: Option<String>,
        by: String,
    },
}

/// Summary of an active channel on the relay (opaque routing metadata only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSummary {
    pub channel_id: String,
    pub message_count: i64,
    pub last_seq_id: i64,
    pub last_message_at: DateTime<Utc>,
}

/// Request to pause or resume agent wakeups across a workspace (or for a single agent).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControlPauseRequest {
    pub paused: bool,
    #[serde(default)]
    pub target_agent: Option<String>,
    pub by: String,
}

/// Bidirectional WebSocket frames sent from client -> `rdio-relay`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WsClientFrame {
    Publish(PublishEnvelopeRequest),
    /// Confirms this device has decrypted and persisted all envelopes up to `seq_id`.
    /// In `Ephemeral` mode, once all workspace devices ACK `seq_id`, the relay hard-deletes them.
    Ack {
        device_id: String,
        seq_id: i64,
    },
    Ping,
}

/// Bidirectional WebSocket frames sent from `rdio-relay` -> client.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WsServerFrame {
    Event { event: Box<RelayEvent> },
    Ack { message_id: String, seq_id: i64 },
    DeliveryAcked { seq_id: i64, purged_envelopes: u64 },
    Pong,
    Error { message: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlobUploadResponse {
    pub blob_id: String,
    pub size_bytes: usize,
}

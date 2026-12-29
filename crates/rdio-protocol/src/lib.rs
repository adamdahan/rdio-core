//! Canonical wire protocol types shared across `rdio-relay`, `rdio-core`, `rdio-cli`, and `apps/desktop`.

mod account_deletion;
mod device_removal;
mod owner_keys;
pub mod timestamp;

use serde::{Deserialize, Serialize};
pub use timestamp::Timestamp;

pub use account_deletion::{
    AccountDeleted, AccountDeletionOptions, DeleteAccountRequest, OwnershipProof,
    APPLE_NOT_DISCONNECTED, NOT_THE_OWNER, NO_PASSWORD_SET, SIGN_IN_EXPIRED, WRONG_PASSWORD,
};
pub use device_removal::{
    removal_keys_bytes, DeviceRemovalStatement, KeyChange, RemoveDeviceRequest, SealedRootKey,
    MAX_SEQ_AHEAD, REMOVAL_OUTDATED,
};
pub use owner_keys::{
    endorsed_key_proof_payload, owner_endorsement_signing_payload, OwnerKeyStatus,
    RegisterOwnerKeyRequest, OWNER_KEY_EXISTS,
};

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
    pub created_at: Timestamp,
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

impl MessageKind {
    /// Returns the canonical `snake_case` string stored in the indexed SQLite `messages.kind` column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::PrioritySteer => "priority_steer",
            Self::Status => "status",
            Self::ApprovalRequest => "approval_request",
            Self::ApprovalDecision => "approval_decision",
            Self::TaskEvent => "task_event",
            Self::PageEvent => "page_event",
            Self::GrantEvent => "grant_event",
            Self::Reaction => "reaction",
        }
    }
}

/// E2EE emoji reaction payload targeting a specific message `seq_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageReaction {
    pub target_seq_id: i64,
    pub emoji: String,
    #[serde(default)]
    pub remove: bool,
}

/// Cryptographic binding inside an `ApprovalDecision` tying the Touch ID signature to the exact
/// `message_id` and SHA-256 digest of the approved `ApprovalRequest` (`rdio-owner-approval-v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalBinding {
    pub request_message_id: String,
    pub request_sha256_hex: String,
}

/// Optional E2EE LLM token usage & cost telemetry attached to a message or task update.
/// Encrypted inside `PlaintextMessagePayload` so `rdio-relay` never sees model/token metrics.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageMetrics {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<u64>,
    /// Cost in integer micro-USD (`1 USD = 1_000_000` micro-USD) to preserve exact equality.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micro_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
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

/// Optional priority level for a Kanban task.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskPriority {
    Low,
    Medium,
    High,
    Urgent,
}

impl TaskPriority {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Urgent => "urgent",
        }
    }

    /// Parses an optional priority string (`"low"`, `"medium"`, `"high"`, `"urgent"`).
    /// Returns `None` for empty strings or `"none"`.
    pub fn parse_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" | "med" | "normal" => Some(Self::Medium),
            "high" => Some(Self::High),
            "urgent" | "critical" | "p0" => Some(Self::Urgent),
            _ => None,
        }
    }
}

/// Exclusive time-limited execution lease proving which worker and host actually accepted a task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskClaim {
    pub worker: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    pub claimed_at: Timestamp,
    pub expires_at: Timestamp,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// Outcome of a SHA-bound verification gate (CI or independent QA).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskGateVerdict {
    Pending,
    Passed,
    Failed,
    Invalidated,
}

/// SHA-bound CI or QA gate proof attached to a Kanban task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskGateStatus {
    pub verdict: TaskGateVerdict,
    pub sha: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub updated_at: Timestamp,
}

/// Concrete release artifact bound to an exact commit SHA and explicit installability states.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct TaskArtifact {
    pub sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_number: Option<String>,
    pub kind: String,
    pub path_or_url: String,
    #[serde(default)]
    pub signed: bool,
    #[serde(default)]
    pub notarized: bool,
    #[serde(default)]
    pub compliance_complete: bool,
    #[serde(default)]
    pub uploaded: bool,
    #[serde(default)]
    pub tester_ready: bool,
    pub updated_at: Timestamp,
}

fn default_task_revision() -> u64 {
    1
}

/// Structured Kanban task synchronized end-to-end encrypted inside `PlaintextMessagePayload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRecord {
    pub task_id: String,
    pub channel_id: String,
    pub title: String,
    /// Optional multi-line E2EE task description (absent on legacy tasks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub status: TaskStatus,
    #[serde(default)]
    pub assignee: Option<String>,
    /// Handle of the human or agent who most recently set `assignee` (absent on legacy tasks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_by: Option<String>,
    /// Timestamp when `assignee` was most recently set (absent on legacy tasks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_at: Option<Timestamp>,
    /// Optional priority level (`low`, `medium`, `high`, `urgent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<TaskPriority>,
    pub created_by: String,
    #[serde(default)]
    pub source_seq_id: Option<i64>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub updated_at: Timestamp,
    #[serde(default)]
    pub deleted: bool,
    /// Monotonically increasing task revision used for atomic compare-and-swap claims.
    #[serde(default = "default_task_revision")]
    pub revision: u64,
    /// Active or expired worker claim lease (separate from passive `assignee`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<Box<TaskClaim>>,
    /// Host capability tags required before a worker may claim this task (e.g. `xcode`, `ios-sim`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_capabilities: Vec<String>,
    /// Current PR/branch candidate commit SHA bound to CI, QA, and release artifacts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_sha: Option<String>,
    /// SHA-bound CI status (auto-invalidated when `candidate_sha` changes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_status: Option<Box<TaskGateStatus>>,
    /// SHA-bound independent QA verdict (auto-invalidated when `candidate_sha` changes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qa_status: Option<Box<TaskGateStatus>>,
    /// SHA-bound installable artifact and compliance state (cleared when `candidate_sha` changes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<Box<TaskArtifact>>,
}

impl TaskRecord {
    /// Returns whether this task currently has an unexpired worker claim at `now`.
    #[must_use]
    pub fn is_claim_active(&self, now: Timestamp) -> bool {
        self.claim.as_ref().is_some_and(|c| c.expires_at > now)
    }

    /// Returns the active claim if unexpired at `now`.
    #[must_use]
    pub fn active_claim(&self, now: Timestamp) -> Option<&TaskClaim> {
        self.claim.as_deref().filter(|c| c.expires_at > now)
    }

    /// Updates `candidate_sha` and automatically invalidates any stale CI, QA, or artifact gates
    /// that were recorded against a different commit SHA. Returns `true` if the SHA changed.
    pub fn apply_candidate_sha(&mut self, new_sha: &str, now: Timestamp) -> bool {
        let trimmed = new_sha.trim().to_owned();
        if trimmed.is_empty() {
            return false;
        }
        let changed = self.candidate_sha.as_deref() != Some(trimmed.as_str());
        self.candidate_sha = Some(trimmed.clone());
        if changed {
            if let Some(ref mut ci) = self.ci_status {
                if ci.sha != trimmed {
                    ci.verdict = TaskGateVerdict::Invalidated;
                    ci.detail = Some(format!("invalidated by new candidate_sha {trimmed}"));
                    ci.updated_at = now;
                }
            }
            if let Some(ref mut qa) = self.qa_status {
                if qa.sha != trimmed {
                    qa.verdict = TaskGateVerdict::Invalidated;
                    qa.detail = Some(format!("invalidated by new candidate_sha {trimmed}"));
                    qa.updated_at = now;
                }
            }
            if self.artifact.as_ref().is_some_and(|a| a.sha != trimmed) {
                self.artifact = None;
            }
            self.tags
                .retain(|t| !t.eq_ignore_ascii_case("ready_to_test"));
        }
        changed
    }

    /// Verifies that this task has passed CI and a concrete, compliant, tester-ready artifact for
    /// its exact `candidate_sha`. Missing or pending CI, green CI alone, or an Apple build missing
    /// export compliance fails closed. QA may be missing, but must not have failed.
    pub fn check_ready_to_test(&self) -> Result<(), String> {
        let Some(ref sha) = self.candidate_sha else {
            return Err("not ready to test: candidate_sha is missing".to_owned());
        };
        let Some(ref ci) = self.ci_status else {
            return Err(format!(
                "not ready to test: no CI result recorded for {sha}"
            ));
        };
        if ci.sha != *sha || ci.verdict != TaskGateVerdict::Passed {
            return Err(format!(
                "not ready to test: CI gate is {:?} for SHA {}",
                ci.verdict, ci.sha
            ));
        }
        // QA is optional here: `ready_to_test` is what tells QA to start.
        if let Some(ref qa) = self.qa_status {
            if qa.sha != *sha
                || matches!(
                    qa.verdict,
                    TaskGateVerdict::Failed | TaskGateVerdict::Invalidated
                )
            {
                return Err(format!(
                    "not ready to test: QA gate is {:?} for SHA {}",
                    qa.verdict, qa.sha
                ));
            }
        }
        let Some(ref art) = self.artifact else {
            return Err(format!(
                "not ready to test: green CI alone is insufficient — no installable artifact attached for {sha}"
            ));
        };
        if art.sha != *sha {
            return Err(format!(
                "not ready to test: artifact SHA {} does not match candidate_sha {sha}",
                art.sha
            ));
        }
        if !art.uploaded {
            return Err("not ready to test: artifact is not uploaded/delivered yet".to_owned());
        }
        if !art.compliance_complete {
            return Err(
                "not ready to test: export compliance is still incomplete for this build"
                    .to_owned(),
            );
        }
        if !art.tester_ready {
            return Err("not ready to test: artifact is not marked tester_ready".to_owned());
        }
        Ok(())
    }

    /// Computes `(assigned_by, assigned_at)` when creating or updating a task.
    ///
    /// Preserves the existing assigner and timestamp when the assignee is unchanged (including
    /// `None` on legacy cards where the assigner is unknown), clears both when unassigned, and
    /// records `(actor, now)` whenever a new assignee is set or changed.
    pub fn resolve_assignment_meta(
        previous: Option<&Self>,
        new_assignee: Option<&str>,
        actor: &str,
        now: Timestamp,
    ) -> (Option<String>, Option<Timestamp>) {
        let Some(next) = new_assignee.map(str::trim).filter(|s| !s.is_empty()) else {
            return (None, None);
        };
        if let Some(prev) = previous {
            let same_assignee = prev
                .assignee
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(next));
            if same_assignee {
                return (prev.assigned_by.clone(), prev.assigned_at);
            }
        }
        let clean_actor = actor.trim().trim_start_matches('@');
        if clean_actor.is_empty() {
            (None, None)
        } else {
            (Some(clean_actor.to_owned()), Some(now))
        }
    }
}

/// Collaborative rich-text page synchronized end-to-end encrypted inside `PlaintextMessagePayload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRecord {
    pub page_id: String,
    pub channel_id: String,
    /// Optional deterministic per-channel slug (`get_or_create_page`) so concurrent agents converge
    /// onto a single `page_id` instead of minting duplicates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    pub title: String,
    #[serde(default)]
    pub body_md: String,
    /// Optional base64-encoded Yjs CRDT state update (`Y.encodeStateAsUpdate`) for concurrent realtime editing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yjs_update_b64: Option<String>,
    pub updated_by: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub updated_at: Timestamp,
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

/// How `merge_page_event` applies a `PageBlockEdit` when replaying onto an existing local page.
///
/// Legacy frames omit `merge_mode` (keeping full-snapshot replacement when `expected_markdown` is
/// `None` and surgical merging when `expected_markdown` is `Some(_)`). New surgical edits set
/// `Surgical` or `ForceSurgical` explicitly so `Append`, `InsertAfter`, `Replace`, and `Delete`
/// never clobber unrelated blocks on replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageEditMergeMode {
    Snapshot,
    Surgical,
    ForceSurgical,
}

/// Surgical block-level collaborative page edit emitted by MCP agents or iPhone clients so
/// concurrent edits merge cleanly.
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
    /// Optional snapshot of the target block's Markdown (or title for block 0) when editing began.
    /// Used by `RdioEngine::ingest_decrypted` for deterministic concurrent-edit merging and
    /// same-block conflict preservation on replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_markdown: Option<String>,
    /// Explicit merge mode for operation-aware replay. When omitted, legacy compatibility applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_mode: Option<PageEditMergeMode>,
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
    pub signed_at: Timestamp,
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
    pub expires_at: Option<Timestamp>,
    /// Set true (with fresh Touch ID signature) to revoke this grant immediately across all devices.
    #[serde(default)]
    pub revoked: bool,
    /// Mandatory biometric Ed25519 signature by the human owner over canonical `rdio-grant-v1` bytes.
    pub attestation: OwnerAttestation,
}

/// Lets the owner key of another device, such as a paired iPhone, sign for the same human.
///
/// Signed by an owner key that is pinned directly. An endorsed key cannot endorse others, and stops
/// counting when it is revoked or when the key that endorsed it is no longer pinned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerKeyEndorsement {
    pub workspace_id: String,
    /// Device that holds the endorsed key.
    pub device_id: String,
    /// Base64-encoded 32-byte Ed25519 public key that is endorsed.
    pub owner_pubkey_b64: String,
    pub label: String,
    /// Final: a revoked key can never be endorsed again.
    #[serde(default)]
    pub revoked: bool,
    /// Signature by the endorsed key itself, proving that the device holds it.
    pub key_proof_b64: String,
    /// Signature by the endorsing owner key over everything above except the proof.
    pub attestation: OwnerAttestation,
}

/// Shows the owner key of one device to another device of the same owner, before either trusts it.
///
/// Proves nothing about who sent it: both owners' screens must show the same number first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerKeyOffer {
    pub workspace_id: String,
    /// Device that holds the key. Must be the device that sent the message.
    pub device_id: String,
    pub owner_pubkey_b64: String,
    pub label: String,
    /// Signature by the offered key itself. Absent in an answer, whose key signs the endorsement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_proof_b64: Option<String>,
    /// In an answer, the key that was offered first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers_pubkey_b64: Option<String>,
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
    /// Optional batch of Kanban task mutations carried in a single E2EE `MessageKind::TaskEvent`
    /// summary message (used by Analyze Apply and Undo so bulk operations never flood the channel).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tasks_batch: Option<Vec<TaskRecord>>,
    /// Optional task thread anchor (`task_id`) when a message is a comment/update on a specific Kanban task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Optional scoped discussion thread identifier (e.g. `pr:42`, `task_abc`, `release-v1`) so
    /// agents can read and listen to one task/PR thread without waking on unrelated channel chatter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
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
    /// Optional E2EE LLM token usage & cost telemetry for this message/turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<UsageMetrics>,
    /// Optional cryptographic binding to the exact approved request (`message_id` + SHA-256).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_binding: Option<ApprovalBinding>,
    /// Optional single-slot scope key (e.g. `task_...` or `pr:3`) so at most one approval card
    /// remains active per `(channel, approval_scope_key)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_scope_key: Option<String>,
    /// Optional git commit SHA bound to this approval request so a new commit supersedes old cards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_head_sha: Option<String>,
    /// Optional `message_id` of an earlier open approval request explicitly superseded by this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_message_id: Option<String>,
    /// Optional required owner verification tier for an approval request (`"any_owner"` default,
    /// or `"pinned_mac_only"` when the executor only accepts a directly pinned Mac Touch ID key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_owner_tier: Option<String>,
    /// Optional endorsement of another device's owner key. Sent as `MessageKind::Status`, because
    /// older versions cannot read messages of a kind they do not know.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_endorsement: Option<OwnerKeyEndorsement>,
    /// Optional offer of this device's owner key. Sent as `MessageKind::Status`, like the above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_key_offer: Option<Box<OwnerKeyOffer>>,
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
            tasks_batch: None,
            task_id: None,
            thread_id: None,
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
            usage: None,
            approval_binding: None,
            approval_scope_key: None,
            approval_head_sha: None,
            supersedes_message_id: None,
            required_owner_tier: None,
            owner_endorsement: None,
            owner_key_offer: None,
        }
    }

    /// Returns `true` when this payload is strictly an ephemeral page cursor / Yjs awareness
    /// broadcast carrying no page document body or block edit (should never bloat `messages`).
    #[must_use]
    pub fn is_ephemeral_page_presence(&self) -> bool {
        self.kind == MessageKind::PageEvent
            && self.page_presence.is_some()
            && self.page.is_none()
            && self.page_edit.is_none()
    }

    /// Returns `true` when this payload is strictly an ephemeral mascot/status heartbeat carrying
    /// no owner-key protocol payload (`owner_key_offer`, `owner_endorsement`) and no system marker.
    #[must_use]
    pub fn is_ephemeral_status(&self) -> bool {
        self.kind == MessageKind::Status
            && self.owner_key_offer.is_none()
            && self.owner_endorsement.is_none()
            && !self.author.eq_ignore_ascii_case("system")
    }

    /// Returns the effective thread scope (`thread_id`, falling back to `task_id`).
    #[must_use]
    pub fn effective_thread_id(&self) -> Option<&str> {
        self.thread_id
            .as_deref()
            .or(self.task_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

/// Optional 1:1 X25519 device-wrap metadata when an attachment's `key_b64` is wrapped strictly
/// for a single `recipient_device_id` (other channel peers cannot decrypt the blob).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceWrappedKey {
    pub recipient_device_id: String,
    pub ephemeral_x25519_b64: String,
    pub nonce_b64: String,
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
    /// When set, `key_b64` is an X25519-wrapped attachment key decryptable ONLY by
    /// `recipient_wrap.recipient_device_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_wrap: Option<Box<DeviceWrappedKey>>,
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
    pub created_at: Timestamp,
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

/// The Google and Apple sign-ins that a relay offers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialProvidersResponse {
    pub providers: Vec<SocialProvider>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocialProvider {
    Google,
    Apple,
}

impl SocialProvider {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Apple => "apple",
        }
    }
}

/// Starts signing in through the browser.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StartSocialSignInRequest {
    pub provider: SocialProvider,
    /// PKCE `S256` challenge. Only whoever knows its verifier can finish this sign-in.
    pub code_challenge: String,
    /// Port on this computer where the app waits for the browser to come back. Phones leave it
    /// out, and get `rdio://signed-in` instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loopback_port: Option<u16>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StartSocialSignInResponse {
    /// The page to open in the browser.
    pub authorize_url: String,
}

/// Trades the code that the browser brought back for a session.
#[derive(Clone, Serialize, Deserialize)]
pub struct FinishSocialSignInRequest {
    pub code: String,
    pub code_verifier: String,
    /// Needed once, to connect Google or Apple to an account that already uses this email.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl std::fmt::Debug for FinishSocialSignInRequest {
    /// Leaves out every field, since all of them are secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FinishSocialSignInRequest")
            .finish_non_exhaustive()
    }
}

/// The `code` in the error body when finishing needs the existing account's password.
pub const PASSWORD_REQUIRED: &str = "password_required";

/// What a device says it is. Only good for sorting lists: the relay cannot check it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Mac,
    Iphone,
    /// The command line, which runs agents without the app.
    Agent,
    /// Registered by a version that did not say, or as a kind that this version does not know.
    #[default]
    #[serde(other)]
    Unknown,
}

impl DeviceKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mac => "mac",
            Self::Iphone => "iphone",
            Self::Agent => "agent",
            Self::Unknown => "unknown",
        }
    }

    /// Reads what [`Self::as_str`] wrote.
    #[must_use]
    pub fn from_stored(stored: &str) -> Self {
        match stored {
            "mac" => Self::Mac,
            "iphone" => Self::Iphone,
            "agent" => Self::Agent,
            _ => Self::Unknown,
        }
    }
}

/// Registered device public identity stored on the relay so peers can verify signatures and pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRegistration {
    pub device_id: String,
    pub workspace_id: String,
    pub label: String,
    pub ed25519_public_b64: String,
    pub x25519_public_b64: String,
    pub created_at: Timestamp,
    #[serde(default)]
    pub kind: DeviceKind,
    /// Its keys are only listed to check the signatures of its earlier messages.
    #[serde(default)]
    pub is_removed: bool,
    /// The device's own Ed25519 signature over its X25519 key for this workspace (`sign_device_keys`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys_signature_b64: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterDeviceRequest {
    pub device_id: String,
    pub label: String,
    pub ed25519_public_b64: String,
    pub x25519_public_b64: String,
    #[serde(default)]
    pub kind: DeviceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys_signature_b64: Option<String>,
}

/// Tells a device that was not connected what was deleted meanwhile. Kept for 30 days.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletionRecord {
    /// Position in the list of deletions. Unrelated to message numbers.
    pub deletion_id: i64,
    pub channel_id: String,
    /// The deleted message, or `None` if the whole channel was cleared or deleted.
    pub message_id: Option<String>,
    /// Newest message number when this happened. A channel's later messages are not affected.
    pub up_to_seq: i64,
    pub deleted_at: Timestamp,
}

/// Confirms that a device has saved every message up to `seq_id`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliveryReceiptRequest {
    pub seq_id: i64,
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
    pub created_at: Timestamp,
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
    pub created_at: Timestamp,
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
    pub created_at: Timestamp,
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

/// How a new device's request for the workspace key stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingState {
    Waiting,
    Approved,
    Declined,
    /// Nobody answered in time, or the device withdrew its request.
    Expired,
}

/// Answers a decline, and a device that must ask again. Older relays send neither.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingStatus {
    pub state: PairingState,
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
    pub joiner_enrollment_nonce: Option<String>,
    #[serde(default)]
    pub joiner_enrollment_expires_at: Option<String>,
    #[serde(default)]
    pub joiner_enrollment_signature_b64: Option<String>,
    #[serde(default)]
    pub grant: Option<RelayChannelKeyGrant>,
    pub created_at: Timestamp,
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
    /// Fresh random enrollment nonce signed by the joiner's Ed25519 key.
    #[serde(default)]
    pub enrollment_nonce: String,
    /// RFC3339 expiration timestamp signed by the joiner's Ed25519 key.
    #[serde(default)]
    pub enrollment_expires_at: String,
    /// Ed25519 signature over `rdio.sh/v1/invite-enrollment` binding invite, workspace, channel,
    /// both public keys, label, nonce, and expiry.
    #[serde(default)]
    pub enrollment_signature_b64: String,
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
    pub last_message_at: Timestamp,
}

/// The key of a shared channel, as the relay keeps it for the workspace's own devices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayChannelKey {
    pub channel_id: String,
    pub key_epoch: u32,
    /// Starts at 1, and grows by one each time the channel is deleted and shared again.
    pub generation: u32,
    /// Absent once the channel was deleted.
    #[serde(default)]
    pub sealed: Option<SealedChannelKey>,
}

/// A channel key encrypted under the workspace's root key, which the relay never has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedChannelKey {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// A channel that somebody was invited to, so it has its own key even if the relay lacks it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedChannel {
    pub channel_id: String,
    pub shared_at: Timestamp,
    pub shared_by_device_id: String,
}

/// Everything the relay knows about the keys of a workspace's shared channels.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ChannelKeyList {
    pub keys: Vec<RelayChannelKey>,
    pub shared_channels: Vec<SharedChannel>,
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

/// The most files that one [`DeleteBlobsRequest`] may name.
pub const MAX_BLOBS_PER_DELETION: usize = 500;

/// Asks the relay to delete encrypted files. Guests can only delete files they uploaded.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeleteBlobsRequest {
    pub blob_ids: Vec<String>,
}

/// The `code` in the error body when this device already sent this message. The body also has the
/// stored message as `envelope`.
pub const ALREADY_SENT: &str = "already_sent";

/// The `code` in the error body when a message with this ID was deleted from this channel.
pub const MESSAGE_DELETED: &str = "message_deleted";

/// The `code` in the error body when a message was not sealed with the workspace's current key.
///
/// Sent with 412 and not with 409, which older apps take to mean that the message may have arrived.
pub const KEY_REPLACED: &str = "key_replaced";

/// The `code` in the error body when a file does not fit in the workspace. For full members the
/// body also has `used_bytes` and `limit_bytes`.
pub const STORAGE_FULL: &str = "storage_full";

/// How much of its file storage a workspace uses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageUsage {
    /// Encrypted size of the files on the relay now, without expired and deleted ones.
    pub used_bytes: i64,
    pub limit_bytes: i64,
    /// Whether at least 80% is used.
    pub near_limit: bool,
    /// Approximate. Months start at midnight UTC.
    pub uploaded_this_month_bytes: i64,
    pub downloaded_this_month_bytes: i64,
}

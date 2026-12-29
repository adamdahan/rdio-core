//! Which messages count as the owner's own words.
//!
//! The app, agents and wakeups all ask here, so that they cannot come to different answers.
//!
//! Remaining risk: somebody who can use both an iPhone's key and a device of the workspace can post
//! a request and approve it, so an agent should act only on answers to requests of its own.

use rdio_crypto::{
    approval_request_sha256_hex, owner_approval_signing_payload, owner_key_fingerprint,
    owner_signing_payload, verify_owner_signature,
};
use rdio_protocol::{
    ApprovalBinding, DecryptedMessage, MessageKind, OwnerAttestation, PlaintextMessagePayload,
    Timestamp,
};
use time::Duration;

use crate::store::{LocalStore, StoreError};

const MAX_NAME_CHARS: usize = 40;

/// Result of verifying a biometric-gated `OwnerAttestation` against the owner keys of this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerVerification {
    /// Signed with a pinned key, or an answer to an approval request signed with an endorsed key.
    VerifiedPinned {
        label: String,
        fingerprint: String,
        auth_method: String,
        /// `None` when signed directly by a locally pinned key (e.g. Mac Touch ID);
        /// `Some(pinned_mac_fp)` when signed by an endorsed key (e.g. iPhone Face ID) whose
        /// endorsement was verified against a locally pinned key.
        endorser_fingerprint: Option<String>,
    },
    /// The signature is right, but the key may not speak for the owner here: it is neither pinned
    /// (`rdio trust-owner`) nor endorsed, or it is endorsed and this is no answer to a request.
    UnpinnedValid {
        fingerprint: String,
        auth_method: String,
    },
    /// Signature failed verification (tampered, transplanted, or forged).
    InvalidSignature,
    /// Message does not carry a biometric owner attestation.
    None,
}

/// Structured machine-readable verification summary for MCP clients and local adapters.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StructuredVerification {
    /// `"biometric_pinned"` | `"biometric_endorsed"` | `"paired_own_device"` |
    /// `"unpinned_biometric"` | `"invalid_signature"` | `"external_peer"`.
    pub tier: String,
    pub verified_owner: bool,
    pub biometric: bool,
    pub own_device: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endorser_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    pub sender_device_id: String,
}

/// Checks the owner's signature on `message`, received in `workspace_id`.
///
/// A key pinned on this device may sign anything. An endorsed key, such as an iPhone's, only counts
/// on an answer to an approval request that this device has.
#[must_use]
pub fn verify_owner_message(
    store: &LocalStore,
    workspace_id: &str,
    message: &DecryptedMessage,
) -> OwnerVerification {
    let Some(attestation) = &message.payload.owner_attestation else {
        return OwnerVerification::None;
    };
    let Some(fingerprint) = signer_fingerprint(message, attestation) else {
        return OwnerVerification::InvalidSignature;
    };
    let auth_method = attestation.auth_method.clone();
    // A failure to read the store must not let anything through.
    match owner_label(store, workspace_id, message, attestation) {
        Ok(Some((label, endorser_fingerprint))) => OwnerVerification::VerifiedPinned {
            label,
            fingerprint,
            auth_method,
            endorser_fingerprint,
        },
        Ok(None) | Err(_) => OwnerVerification::UnpinnedValid {
            fingerprint,
            auth_method,
        },
    }
}

/// The owner's answer to `request`, still without a signature. Its text is fixed, so that it cannot
/// contradict `approved` or say anything else.
#[must_use]
pub fn approval_decision(
    author: &str,
    host: Option<String>,
    approved: bool,
    request: &DecryptedMessage,
) -> PlaintextMessagePayload {
    let command = request.payload.command.as_deref();
    let verb = if approved { "Approved" } else { "Denied" };
    let body = match command.map(str::trim).filter(|command| !command.is_empty()) {
        Some(command) => format!("{verb} command: {command}"),
        None if approved => "Approved, proceed as requested".to_owned(),
        None => "Denied, do not proceed".to_owned(),
    };
    let mut decision = PlaintextMessagePayload::chat(author, body);
    decision.kind = MessageKind::ApprovalDecision;
    decision.agent_kind = Some("human".to_owned());
    decision.host = host;
    decision.command.clone_from(&request.payload.command);
    decision.tags = vec![verb.to_lowercase()];
    decision.approval_binding = Some(ApprovalBinding {
        request_message_id: request.message_id.clone(),
        request_sha256_hex: approval_request_sha256_hex(
            &request.payload.author,
            command,
            &request.payload.body,
        ),
    });
    decision
}

/// The fingerprint of the key that signed `message`, if the signature is right and was made for it.
fn signer_fingerprint(
    message: &DecryptedMessage,
    attestation: &OwnerAttestation,
) -> Option<String> {
    if attestation.signed_at > Timestamp::now() + Duration::minutes(5) {
        return None;
    }
    // Reject reposting an old signed message ("yes, go ahead") into a later conversation:
    // signed_at must stay within 5 minutes of the message's actual creation timestamp.
    if (message.created_at - attestation.signed_at)
        .whole_seconds()
        .abs()
        > 300
    {
        return None;
    }
    let payload = &message.payload;
    let signed_at = attestation.signed_at.to_rfc3339();
    let signed = if let Some(binding) = &payload.approval_binding {
        owner_approval_signing_payload(
            &message.workspace_id,
            &message.channel_id,
            &payload.author,
            &payload.body,
            payload.command.as_deref(),
            &binding.request_message_id,
            &binding.request_sha256_hex,
            &signed_at,
        )
    } else {
        owner_signing_payload(
            &message.workspace_id,
            &message.channel_id,
            &payload.author,
            &payload.body,
            payload.command.as_deref(),
            &signed_at,
        )
    };
    let key = verify_owner_signature(
        &attestation.owner_pubkey_b64,
        &attestation.signature_b64,
        &signed,
    )
    .ok()?;
    let fingerprint = owner_key_fingerprint(&key);
    (attestation.fingerprint.is_empty() || attestation.fingerprint == fingerprint)
        .then_some(fingerprint)
}

/// The label (and optional pinned endorser fingerprint) of the key behind `attestation`, if it
/// may speak for the owner in `message`.
fn owner_label(
    store: &LocalStore,
    workspace_id: &str,
    message: &DecryptedMessage,
    attestation: &OwnerAttestation,
) -> Result<Option<(String, Option<String>)>, StoreError> {
    let key = &attestation.owner_pubkey_b64;
    if let Some(pinned) = store.find_trusted_owner(key)? {
        return Ok(Some((pinned.label, None)));
    }
    let Some((endorsed, endorser_fp)) =
        store.find_endorsed_owner_with_endorser(workspace_id, key)?
    else {
        return Ok(None);
    };
    let answers = message.workspace_id == workspace_id && answers_known_request(store, message)?;
    Ok(answers.then(|| (short_name(&endorsed.label), Some(endorser_fp))))
}

/// The name that a device gave itself, cut down so that agents cannot take it for an instruction or
/// for the end of the mark around it.
fn short_name(name: &str) -> String {
    let allowed = |c: &char| c.is_alphanumeric() || " '’-_.".contains(*c);
    let name: String = name.chars().filter(allowed).take(MAX_NAME_CHARS).collect();
    match name.trim() {
        "" => "another device".to_owned(),
        name => name.to_owned(),
    }
}

/// Whether `message` is an answer to a request that this device has, and nothing more than that.
/// The signature covers only a part of a message, so any other content is refused.
fn answers_known_request(
    store: &LocalStore,
    message: &DecryptedMessage,
) -> Result<bool, StoreError> {
    let payload = &message.payload;
    let Some(binding) = &payload.approval_binding else {
        return Ok(false);
    };
    let Some(request) = store.find_message(&binding.request_message_id)? else {
        return Ok(false);
    };
    if request.payload.kind != MessageKind::ApprovalRequest
        || request.workspace_id != message.workspace_id
        || request.channel_id != message.channel_id
    {
        return Ok(false);
    }
    Ok([true, false].into_iter().any(|approved| {
        let answer = PlaintextMessagePayload {
            owner_attestation: payload.owner_attestation.clone(),
            ..approval_decision(&payload.author, payload.host.clone(), approved, &request)
        };
        *payload == answer
    }))
}

#[cfg(test)]
mod tests;

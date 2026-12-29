//! Telling the relay which Touch ID or Face ID key belongs to the owner of an account.
//!
//! The relay uses it only to turn away requests that the owner did not sign. Devices rely on the
//! keys that they pinned themselves, never on this.

use serde::{Deserialize, Serialize};

use crate::{AccountDeletionOptions, OwnershipProof};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerKeyStatus {
    /// Base64-encoded 32-byte Ed25519 public keys. Empty until the first one is registered.
    pub owner_pubkeys_b64: Vec<String>,
    /// How to prove that the account is yours, to register the first key.
    pub proof: AccountDeletionOptions,
}

/// Registers the account's first owner key. Later ones have to be signed by one that counts already.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterOwnerKeyRequest {
    pub owner_pubkey_b64: String,
    pub proof: OwnershipProof,
}

/// The `code` in the error body when the account has another owner key already.
pub const OWNER_KEY_EXISTS: &str = "owner_key_exists";

const ENDORSEMENT_DOMAIN: &[u8] = b"rdio-owner-endorsement-v1\0";
const ENDORSED_KEY_PROOF_DOMAIN: &[u8] = b"rdio-owner-key-proof-v1\0";

fn push_field(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Canonical bytes that a new device signs with its own owner key to prove possession.
#[must_use]
pub fn endorsed_key_proof_payload(
    workspace_id: &str,
    device_id: &str,
    owner_pubkey_b64: &str,
) -> Vec<u8> {
    let mut out = ENDORSED_KEY_PROOF_DOMAIN.to_vec();
    push_field(&mut out, workspace_id);
    push_field(&mut out, device_id);
    push_field(&mut out, owner_pubkey_b64);
    out
}

/// Canonical bytes that an existing owner key signs to endorse (or revoke) another device's key.
#[must_use]
pub fn owner_endorsement_signing_payload(
    workspace_id: &str,
    device_id: &str,
    owner_pubkey_b64: &str,
    label: &str,
    revoked: bool,
    signed_at_rfc3339: &str,
) -> Vec<u8> {
    let mut out = ENDORSEMENT_DOMAIN.to_vec();
    push_field(&mut out, workspace_id);
    push_field(&mut out, device_id);
    push_field(&mut out, owner_pubkey_b64);
    push_field(&mut out, label);
    push_field(&mut out, if revoked { "1" } else { "0" });
    push_field(&mut out, signed_at_rfc3339);
    out
}

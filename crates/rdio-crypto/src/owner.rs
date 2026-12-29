//! Canonical signing & strict Ed25519 verification for biometric-gated Human Owner Attestations.
//!
//! The human owner's Ed25519 signing key lives strictly inside the OS Keychain / biometric gate
//! (Touch ID on macOS, Face ID on iOS) and is NEVER exposed to `rdio-core` or localhost MCP.
//! Remote agents pin the owner's 32-byte Ed25519 public key out-of-band (`rdio trust-owner`)
//! and verify every `OwnerAttestation` locally before treating a message as owner-authorized.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::CryptoError;

const OWNER_DOMAIN: &[u8] = b"rdio-owner-v1\0";
const OWNER_APPROVAL_DOMAIN: &[u8] = b"rdio-owner-approval-v1\0";
const APPROVAL_REQ_HASH_DOMAIN: &[u8] = b"rdio-approval-req-v1\0";
const GRANT_DOMAIN: &[u8] = b"rdio-grant-v1\0";
const ENDORSEMENT_DOMAIN: &[u8] = b"rdio-owner-endorsement-v1\0";
const ENDORSED_KEY_PROOF_DOMAIN: &[u8] = b"rdio-owner-key-proof-v1\0";
const OWNER_KEYS_SAS_DOMAIN: &[u8] = b"rdio-owner-keys-sas-v1\0";
const OWNER_FP_DOMAIN: &[u8] = b"rdio-owner-fp-v1\0";

fn push_field(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Builds the domain-separated, length-prefixed canonical bytes signed by the biometric Owner key.
///
/// Binds workspace, channel, author, body, optional command, and RFC3339 timestamp so no field
/// can be tampered with or transplanted across channels or workspaces.
#[must_use]
pub fn owner_signing_payload(
    workspace_id: &str,
    channel_id: &str,
    author: &str,
    body: &str,
    command: Option<&str>,
    signed_at_rfc3339: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        OWNER_DOMAIN.len()
            + workspace_id.len()
            + channel_id.len()
            + author.len()
            + body.len()
            + command.map_or(0, str::len)
            + signed_at_rfc3339.len()
            + 32,
    );
    out.extend_from_slice(OWNER_DOMAIN);
    push_field(&mut out, workspace_id);
    push_field(&mut out, channel_id);
    push_field(&mut out, author);
    push_field(&mut out, body);
    push_field(&mut out, command.unwrap_or(""));
    push_field(&mut out, signed_at_rfc3339);
    out
}

/// Computes the deterministic SHA-256 hex digest of an approval request's exact author, command,
/// and full text body so a Touch ID `ApprovalDecision` proves cryptographically what was approved.
#[must_use]
pub fn approval_request_sha256_hex(
    request_author: &str,
    request_command: Option<&str>,
    request_body: &str,
) -> String {
    let mut canonical = Vec::with_capacity(
        APPROVAL_REQ_HASH_DOMAIN.len()
            + request_author.len()
            + request_command.map_or(0, str::len)
            + request_body.len()
            + 16,
    );
    canonical.extend_from_slice(APPROVAL_REQ_HASH_DOMAIN);
    push_field(&mut canonical, request_author);
    push_field(&mut canonical, request_command.unwrap_or(""));
    push_field(&mut canonical, request_body);

    let digest = Sha256::digest(&canonical);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Builds the domain-separated canonical bytes for a Touch ID–signed `ApprovalDecision`
/// (`rdio-owner-approval-v1`), binding the signature to the exact `request_message_id` and
/// `request_sha256_hex` of the approved request so neither the relay nor any peer can substitute
/// or alter the request after signing.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn owner_approval_signing_payload(
    workspace_id: &str,
    channel_id: &str,
    author: &str,
    body: &str,
    command: Option<&str>,
    request_message_id: &str,
    request_sha256_hex: &str,
    signed_at_rfc3339: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        OWNER_APPROVAL_DOMAIN.len()
            + workspace_id.len()
            + channel_id.len()
            + author.len()
            + body.len()
            + command.map_or(0, str::len)
            + request_message_id.len()
            + request_sha256_hex.len()
            + signed_at_rfc3339.len()
            + 40,
    );
    out.extend_from_slice(OWNER_APPROVAL_DOMAIN);
    push_field(&mut out, workspace_id);
    push_field(&mut out, channel_id);
    push_field(&mut out, author);
    push_field(&mut out, body);
    push_field(&mut out, command.unwrap_or(""));
    push_field(&mut out, request_message_id);
    push_field(&mut out, request_sha256_hex);
    push_field(&mut out, signed_at_rfc3339);
    out
}

/// Builds the domain-separated, length-prefixed canonical bytes for a Touch ID–signed
/// `DelegationGrant` (`rdio-grant-v1`).
///
/// Sorts `directed_by` and `scopes` canonically so signature verification is deterministic
/// and any scope escalation, grantee swap, or channel transplant is rejected.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn grant_signing_payload(
    workspace_id: &str,
    channel_id: &str,
    grant_id: &str,
    grantee: &str,
    directed_by: &[String],
    scopes: &[String],
    expires_at_rfc3339: Option<&str>,
    revoked: bool,
    signed_at_rfc3339: &str,
) -> Vec<u8> {
    let mut dirs: Vec<String> = directed_by
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    dirs.sort();
    dirs.dedup();

    let mut sc: Vec<String> = scopes
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    sc.sort();
    sc.dedup();

    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(GRANT_DOMAIN);
    push_field(&mut out, workspace_id);
    push_field(&mut out, channel_id);
    push_field(&mut out, grant_id);
    push_field(&mut out, &grantee.trim().to_ascii_lowercase());
    push_field(&mut out, &dirs.join(","));
    push_field(&mut out, &sc.join(","));
    push_field(&mut out, expires_at_rfc3339.unwrap_or(""));
    push_field(&mut out, if revoked { "1" } else { "0" });
    push_field(&mut out, signed_at_rfc3339);
    out
}

/// Bytes that a new device signs with its own owner key, to prove that it holds that key.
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

/// Bytes that a pinned owner key signs to endorse the owner key of another device, or to revoke it.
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

/// The number that two devices of one owner both show before they trust each other's owner keys.
///
/// Each key counts in its role, so a key that was replaced on the way changes the number on at least
/// one screen, and so does another workspace, or another device on either side. Pass the device IDs
/// of verified message senders, never ones that somebody only claims.
#[must_use]
pub fn owner_keys_safety_number(
    workspace_id: &str,
    mac_key: &[u8; 32],
    mac_device_id: &str,
    phone_key: &[u8; 32],
    phone_device_id: &str,
) -> String {
    let mut bytes = OWNER_KEYS_SAS_DOMAIN.to_vec();
    push_field(&mut bytes, workspace_id);
    bytes.extend_from_slice(mac_key);
    push_field(&mut bytes, mac_device_id);
    bytes.extend_from_slice(phone_key);
    push_field(&mut bytes, phone_device_id);
    crate::pairing::safety_groups(&Sha256::digest(&bytes).into())
}

/// Computes a deterministic human-scannable fingerprint for a 32-byte Ed25519 owner public key
/// (e.g., `owner-a9f3-8c12-4e01`).
#[must_use]
pub fn owner_key_fingerprint(pubkey: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(OWNER_FP_DOMAIN);
    hasher.update(pubkey);
    let digest = hasher.finalize();
    format!(
        "owner-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
    )
}

/// Decodes and validates a base64-encoded 32-byte Ed25519 owner public key.
pub fn decode_owner_pubkey(pubkey_b64: &str) -> Result<[u8; 32], CryptoError> {
    let raw = B64
        .decode(pubkey_b64.trim())
        .map_err(|_| CryptoError::InvalidEncoding("invalid base64 owner public key".into()))?;
    let actual = raw.len();
    let arr: [u8; 32] = raw.try_into().map_err(|_| CryptoError::InvalidKeyLength {
        expected: 32,
        actual,
    })?;
    // Ensure the bytes represent a valid Ed25519 curve point.
    VerifyingKey::from_bytes(&arr).map_err(|_| CryptoError::SignatureVerificationFailed)?;
    Ok(arr)
}

/// Strictly verifies a base64-encoded Ed25519 owner signature over canonical `rdio-owner-v1` bytes.
pub fn verify_owner_signature(
    pubkey_b64: &str,
    signature_b64: &str,
    canonical_bytes: &[u8],
) -> Result<[u8; 32], CryptoError> {
    let pub_arr = decode_owner_pubkey(pubkey_b64)?;
    let vk =
        VerifyingKey::from_bytes(&pub_arr).map_err(|_| CryptoError::SignatureVerificationFailed)?;
    let sig_raw = B64
        .decode(signature_b64.trim())
        .map_err(|_| CryptoError::SignatureVerificationFailed)?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| CryptoError::SignatureVerificationFailed)?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(canonical_bytes, &sig)
        .map_err(|_| CryptoError::SignatureVerificationFailed)?;
    Ok(pub_arr)
}

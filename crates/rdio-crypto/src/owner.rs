//! Canonical signing & strict Ed25519 verification for biometric-gated Human Owner Attestations.
//!
//! The human owner's Ed25519 signing key lives strictly inside the OS Keychain / biometric gate
//! (Touch ID on macOS, Face ID on iOS) and is NEVER exposed to `rdio-core` or localhost MCP.
//! Remote agents pin the owner's 32-byte Ed25519 public key out-of-band (`rdio trust-owner`)
//! and verify every `OwnerAttestation` locally before treating a message as owner-authorized.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::CryptoError;

const OWNER_DOMAIN: &[u8] = b"rdio-owner-v1\0";
const OWNER_APPROVAL_DOMAIN: &[u8] = b"rdio-owner-approval-v1\0";
const APPROVAL_REQ_HASH_DOMAIN: &[u8] = b"rdio-approval-req-v1\0";
const GRANT_DOMAIN: &[u8] = b"rdio-grant-v1\0";
const ENDORSEMENT_DOMAIN: &[u8] = b"rdio-owner-endorsement-v1\0";
const ENDORSED_KEY_PROOF_DOMAIN: &[u8] = b"rdio-owner-key-proof-v1\0";
const OWNER_KEYS_SAS_DOMAIN: &[u8] = b"rdio-owner-keys-sas-v1\0";
const OWNER_FP_DOMAIN: &[u8] = b"rdio-owner-fp-v1\0";
const HARDWARE_CHALLENGE_DOMAIN: &[u8] = b"rdio-winhello-kek-v1\0";
const HARDWARE_HKDF_INFO: &[u8] = b"rdio-winhello-owner-ed25519-v1";
const HARDWARE_AAD_DOMAIN: &[u8] = b"rdio-winhello-owner-v1\0";
const SEALED_OWNER_KEY_VERSION: u8 = 1;
const MIN_HARDWARE_SIG_BYTES: usize = 32;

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

/// An Ed25519 Human Owner Key sealed at rest under a KEK derived from a deterministic
/// hardware-gated signature (e.g., Windows Hello `KeyCredentialManager` TPM RSA PKCS#1 v1.5).
///
/// Even with read access to the serialized record on disk, decrypting the Ed25519 seed requires
/// obtaining the hardware signature over `challenge`, which is gated by live user verification
/// inside the OS / TPM boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedOwnerKey {
    pub version: u8,
    pub credential_name: String,
    pub owner_pubkey_b64: String,
    pub challenge_b64: String,
    pub nonce_b64: String,
    pub sealed_seed_b64: String,
}

/// Generates a fresh 32-byte random challenge/salt for binding a hardware-sealed owner key.
#[must_use]
pub fn new_hardware_challenge() -> [u8; 32] {
    let mut challenge = [0u8; 32];
    OsRng.fill_bytes(&mut challenge);
    challenge
}

/// Builds the domain-separated message signed by the OS hardware credential to derive the KEK.
#[must_use]
pub fn hardware_challenge_message(challenge: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(HARDWARE_CHALLENGE_DOMAIN.len() + challenge.len());
    msg.extend_from_slice(HARDWARE_CHALLENGE_DOMAIN);
    msg.extend_from_slice(challenge);
    msg
}

fn derive_hardware_kek(
    challenge: &[u8; 32],
    hardware_signature: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if hardware_signature.len() < MIN_HARDWARE_SIG_BYTES {
        return Err(CryptoError::InvalidKeyLength {
            expected: MIN_HARDWARE_SIG_BYTES,
            actual: hardware_signature.len(),
        });
    }
    let hk = Hkdf::<Sha256>::new(Some(challenge), hardware_signature);
    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(HARDWARE_HKDF_INFO, &mut *kek)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(kek)
}

fn sealed_owner_aad(pubkey: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(HARDWARE_AAD_DOMAIN.len() + pubkey.len());
    aad.extend_from_slice(HARDWARE_AAD_DOMAIN);
    aad.extend_from_slice(pubkey);
    aad
}

/// Generates a fresh Ed25519 owner seed and seals it with `XChaCha20-Poly1305` under a KEK
/// derived from `hardware_signature` over `hardware_challenge_message(challenge)`.
///
/// Returns the persisted [`SealedOwnerKey`] alongside the `Zeroizing` seed so the caller can
/// immediately sign a first-run payload without prompting the user a second time.
pub fn seal_new_owner_key(
    credential_name: &str,
    challenge: &[u8; 32],
    hardware_signature: &[u8],
) -> Result<(SealedOwnerKey, Zeroizing<[u8; 32]>), CryptoError> {
    if credential_name.trim().is_empty() {
        return Err(CryptoError::InvalidEncoding(
            "credential_name must not be empty".into(),
        ));
    }
    let kek = derive_hardware_kek(challenge, hardware_signature)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *seed);

    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey_bytes = signing_key.verifying_key().to_bytes();
    let owner_pubkey_b64 = B64.encode(pubkey_bytes);

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = sealed_owner_aad(&pubkey_bytes);
    let cipher = XChaCha20Poly1305::new((&*kek).into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &*seed,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let sealed = SealedOwnerKey {
        version: SEALED_OWNER_KEY_VERSION,
        credential_name: credential_name.to_owned(),
        owner_pubkey_b64,
        challenge_b64: B64.encode(challenge),
        nonce_b64: B64.encode(nonce_bytes),
        sealed_seed_b64: B64.encode(ciphertext),
    };
    Ok((sealed, seed))
}

/// Signs `canonical_payload` with an in-memory Ed25519 owner seed and self-verifies the output.
/// Returns `(owner_pubkey_b64, signature_b64)`.
pub fn sign_with_owner_seed(
    seed: &[u8; 32],
    canonical_payload: &[u8],
) -> Result<(String, String), CryptoError> {
    let signing_key = SigningKey::from_bytes(seed);
    let owner_pubkey_b64 = B64.encode(signing_key.verifying_key().to_bytes());
    let signature = signing_key.sign(canonical_payload);
    let signature_b64 = B64.encode(signature.to_bytes());
    verify_owner_signature(&owner_pubkey_b64, &signature_b64, canonical_payload)?;
    Ok((owner_pubkey_b64, signature_b64))
}

/// Decodes the 32-byte challenge embedded in a [`SealedOwnerKey`].
pub fn decode_sealed_owner_challenge(sealed: &SealedOwnerKey) -> Result<[u8; 32], CryptoError> {
    if sealed.version != SEALED_OWNER_KEY_VERSION {
        return Err(CryptoError::UnsupportedVersion(sealed.version));
    }
    let raw = B64
        .decode(sealed.challenge_b64.trim())
        .map_err(|_| CryptoError::InvalidEncoding("invalid base64 challenge".into()))?;
    let actual = raw.len();
    raw.try_into().map_err(|_| CryptoError::InvalidKeyLength {
        expected: 32,
        actual,
    })
}

/// Unseals an Ed25519 owner key using a fresh hardware signature over its challenge, signs
/// `canonical_payload`, self-verifies, and zeroizes all secret material before returning
/// `signature_b64`.
pub fn sign_with_sealed_owner_key(
    sealed: &SealedOwnerKey,
    hardware_signature: &[u8],
    canonical_payload: &[u8],
) -> Result<String, CryptoError> {
    let challenge = decode_sealed_owner_challenge(sealed)?;
    let pubkey_bytes = decode_owner_pubkey(&sealed.owner_pubkey_b64)?;

    let nonce_raw = B64
        .decode(sealed.nonce_b64.trim())
        .map_err(|_| CryptoError::InvalidEncoding("invalid base64 nonce".into()))?;
    let nonce_len = nonce_raw.len();
    let nonce_arr: [u8; 24] = nonce_raw
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength {
            expected: 24,
            actual: nonce_len,
        })?;

    let ciphertext = B64
        .decode(sealed.sealed_seed_b64.trim())
        .map_err(|_| CryptoError::InvalidEncoding("invalid base64 sealed seed".into()))?;

    let kek = derive_hardware_kek(&challenge, hardware_signature)?;
    let aad = sealed_owner_aad(&pubkey_bytes);
    let cipher = XChaCha20Poly1305::new((&*kek).into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce_arr),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    let pt_len = plaintext.len();
    let seed_arr: [u8; 32] =
        plaintext
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength {
                expected: 32,
                actual: pt_len,
            })?;
    let seed = Zeroizing::new(seed_arr);

    let signing_key = SigningKey::from_bytes(&seed);
    let derived_pub = signing_key.verifying_key().to_bytes();
    if !bool::from(derived_pub.ct_eq(&pubkey_bytes)) {
        return Err(CryptoError::DecryptionFailed);
    }

    let signature = signing_key.sign(canonical_payload);
    let signature_b64 = B64.encode(signature.to_bytes());
    verify_owner_signature(&sealed.owner_pubkey_b64, &signature_b64, canonical_payload)?;
    Ok(signature_b64)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod sealed_tests {
    use super::*;

    #[test]
    fn sealed_owner_key_roundtrip_signs_and_verifies() {
        let challenge = new_hardware_challenge();
        let challenge_msg = hardware_challenge_message(&challenge);
        assert!(challenge_msg.starts_with(HARDWARE_CHALLENGE_DOMAIN));
        assert_eq!(challenge_msg.len(), HARDWARE_CHALLENGE_DOMAIN.len() + 32);

        // Simulated deterministic 256-byte RSA-2048 PKCS#1 v1.5 TPM signature.
        let fake_hw_sig = vec![0xA5u8; 256];
        let (sealed, seed) =
            seal_new_owner_key("sh.rdio.owner.v1", &challenge, &fake_hw_sig).unwrap();

        let payload = owner_signing_payload(
            "ws-1",
            "rdio.sh",
            "adam",
            "Approved (#42)",
            Some("git push"),
            "2026-12-30T00:00:00Z",
        );

        let (pk_first, sig_first) = sign_with_owner_seed(&seed, &payload).unwrap();
        assert_eq!(pk_first, sealed.owner_pubkey_b64);

        let sig_unsealed = sign_with_sealed_owner_key(&sealed, &fake_hw_sig, &payload).unwrap();
        // Ed25519 signing is deterministic: both signatures over the same payload must match.
        assert_eq!(sig_unsealed, sig_first);
        verify_owner_signature(&sealed.owner_pubkey_b64, &sig_unsealed, &payload).unwrap();
    }

    #[test]
    fn sealed_owner_key_rejects_wrong_hardware_sig_and_tampered_fields() {
        let challenge = new_hardware_challenge();
        let good_sig = vec![0x5Au8; 256];
        let (sealed, _) = seal_new_owner_key("sh.rdio.owner.v1", &challenge, &good_sig).unwrap();

        // Wrong hardware signature (e.g. attacker or different TPM key) must fail AEAD auth.
        let mut wrong_sig = good_sig.clone();
        wrong_sig[0] ^= 0x01;
        assert_eq!(
            sign_with_sealed_owner_key(&sealed, &wrong_sig, b"hello"),
            Err(CryptoError::DecryptionFailed)
        );

        // Swapping owner_pubkey_b64 must fail AAD verification.
        let (other_sealed, _) =
            seal_new_owner_key("sh.rdio.owner.v1", &challenge, &good_sig).unwrap();
        let mut swapped_pk = sealed.clone();
        swapped_pk.owner_pubkey_b64 = other_sealed.owner_pubkey_b64;
        assert_eq!(
            sign_with_sealed_owner_key(&swapped_pk, &good_sig, b"hello"),
            Err(CryptoError::DecryptionFailed)
        );

        // Unsupported version must fail closed.
        let mut bad_ver = sealed;
        bad_ver.version = 2;
        assert_eq!(
            sign_with_sealed_owner_key(&bad_ver, &good_sig, b"hello"),
            Err(CryptoError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn sealed_owner_key_rejects_short_hardware_signature() {
        let challenge = new_hardware_challenge();
        assert_eq!(
            seal_new_owner_key("sh.rdio.owner.v1", &challenge, &[1u8; 31]),
            Err(CryptoError::InvalidKeyLength {
                expected: 32,
                actual: 31,
            })
        );
    }
}

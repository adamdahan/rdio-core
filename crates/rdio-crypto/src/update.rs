//! Cryptographically signed desktop update manifest verification (`rdio-desktop-update-v2`).
//!
//! Update manifests are signed offline with an Ed25519 release key and verified strictly on the
//! client against one or more pinned release public keys (active + backup rotation key) before
//! any installer is downloaded or launched. Each manifest carries a signed `expires_at` deadline
//! and each platform artifact carries its exact expected byte length and SHA-256 digest, checked
//! in constant time after streaming download.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
pub use ed25519_dalek::{SigningKey as ReleaseSigningKey, VerifyingKey as ReleaseVerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::CryptoError;

const UPDATE_MANIFEST_DOMAIN: &[u8] = b"rdio-desktop-update-v2\0";
const RELEASE_KEY_FP_DOMAIN: &[u8] = b"rdio-release-key-fp-v1\0";

/// One downloadable platform installer listed in a signed desktop update manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePlatformArtifact {
    /// Direct download URL (HTTPS required; loopback HTTP allowed strictly in local test mode).
    pub url: String,
    /// Lowercase 64-character hex SHA-256 digest of the exact installer bytes.
    pub sha256_hex: String,
    /// Exact expected size of the installer in bytes.
    pub size_bytes: u64,
    /// Single-segment safe installer filename (e.g. `rdio_0.2.0_universal.dmg`).
    pub filename: String,
}

/// Unsigned desktop release manifest payload covered by the Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    /// `SemVer` release version (e.g. `0.2.0` or `0.2.0-beta.1`).
    pub version: String,
    /// RFC 3339 publication timestamp.
    pub published_at: String,
    /// RFC 3339 expiry timestamp (default 30 days after `published_at`, capped at 45 days).
    pub expires_at: String,
    /// Human-readable release notes shown in the desktop Overview panel.
    pub notes: String,
    /// Map of platform key (`macos-aarch64`, `macos-x86_64`, `macos-universal`, `windows-x86_64`,
    /// `linux-x86_64`) to verified installer metadata. `BTreeMap` guarantees deterministic ordering.
    pub platforms: BTreeMap<String, UpdatePlatformArtifact>,
}

/// Signed envelope fetched from an update manifest endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedUpdateManifest {
    /// The manifest payload.
    pub manifest: UpdateManifest,
    /// Deterministic fingerprint of the Ed25519 release signing key (`release-xxxx-xxxx-xxxx`).
    pub key_id: String,
    /// Standard base64-encoded 64-byte Ed25519 signature over `update_manifest_signing_payload`.
    pub signature_b64: String,
}

/// Parsed `SemVer` 2.0.0 version triple with optional pre-release identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<Vec<String>>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;

        let core =
            (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch));
        if core != Ordering::Equal {
            return core;
        }
        match (&self.prerelease, &other.prerelease) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => {
                for (ai, bi) in a.iter().zip(b.iter()) {
                    let ord = match (ai.parse::<u64>(), bi.parse::<u64>()) {
                        (Ok(an), Ok(bn)) => an.cmp(&bn),
                        (Ok(_), Err(_)) => Ordering::Less,
                        (Err(_), Ok(_)) => Ordering::Greater,
                        (Err(_), Err(_)) => ai.cmp(bi),
                    };
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                a.len().cmp(&b.len())
            }
        }
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Parses a strict `SemVer` version (`MAJOR.MINOR.PATCH` with optional `-PRERELEASE`, ignoring any
/// `+build` metadata per `SemVer` 2.0.0 precedence rules).
pub fn parse_semver(raw: &str) -> Result<SemVer, CryptoError> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, pre_opt) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };

    let mut parts = core.split('.');
    let major_s = parts
        .next()
        .ok_or_else(|| CryptoError::InvalidEncoding("missing major version".into()))?;
    let minor_s = parts
        .next()
        .ok_or_else(|| CryptoError::InvalidEncoding("missing minor version".into()))?;
    let patch_s = parts
        .next()
        .ok_or_else(|| CryptoError::InvalidEncoding("missing patch version".into()))?;
    if parts.next().is_some() {
        return Err(CryptoError::InvalidEncoding(
            "version must have exactly 3 numeric segments".into(),
        ));
    }

    let parse_num = |s: &str| -> Result<u64, CryptoError> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CryptoError::InvalidEncoding(format!(
                "invalid numeric version segment: {s}"
            )));
        }
        if s.len() > 1 && s.starts_with('0') {
            return Err(CryptoError::InvalidEncoding(format!(
                "leading zeros not allowed in SemVer segment: {s}"
            )));
        }
        s.parse::<u64>()
            .map_err(|_| CryptoError::InvalidEncoding("version number overflow".into()))
    };

    let major = parse_num(major_s)?;
    let minor = parse_num(minor_s)?;
    let patch = parse_num(patch_s)?;

    let prerelease = if let Some(pre) = pre_opt {
        if pre.is_empty() {
            return Err(CryptoError::InvalidEncoding(
                "empty prerelease suffix".into(),
            ));
        }
        let mut idents = Vec::new();
        for ident in pre.split('.') {
            if ident.is_empty()
                || !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(CryptoError::InvalidEncoding(format!(
                    "invalid prerelease identifier: {ident}"
                )));
            }
            idents.push(ident.to_owned());
        }
        Some(idents)
    } else {
        None
    };

    Ok(SemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

/// Returns `true` strictly when `candidate` is a newer `SemVer` than `current`.
/// Equal versions and downgrades return `Ok(false)`.
pub fn is_newer_version(current: &str, candidate: &str) -> Result<bool, CryptoError> {
    let cur = parse_semver(current)?;
    let cand = parse_semver(candidate)?;
    Ok(cand > cur)
}

fn push_len_prefixed(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Deterministic human-scannable key ID for a 32-byte Ed25519 release signing public key.
pub fn release_key_fingerprint(pubkey: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(RELEASE_KEY_FP_DOMAIN);
    hasher.update(pubkey);
    let digest = hasher.finalize();
    format!(
        "release-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
    )
}

/// Decodes and curve-validates a base64-encoded 32-byte Ed25519 release public key.
pub fn decode_release_pubkey(pubkey_b64: &str) -> Result<VerifyingKey, CryptoError> {
    let raw = B64
        .decode(pubkey_b64.trim())
        .map_err(|_| CryptoError::InvalidEncoding("invalid base64 release public key".into()))?;
    let actual = raw.len();
    let arr: [u8; 32] = raw.try_into().map_err(|_| CryptoError::InvalidKeyLength {
        expected: 32,
        actual,
    })?;
    VerifyingKey::from_bytes(&arr).map_err(|_| CryptoError::SignatureVerificationFailed)
}

/// Builds the domain-separated, length-prefixed canonical bytes signed for a desktop update manifest.
///
/// Covers `version`, `published_at`, `expires_at`, `notes`, and every platform artifact in
/// deterministic `BTreeMap` key order (`platform_key`, `url`, `sha256_hex`, `size_bytes`,
/// `filename`).
pub fn update_manifest_signing_payload(manifest: &UpdateManifest) -> Vec<u8> {
    let mut out = UPDATE_MANIFEST_DOMAIN.to_vec();
    push_len_prefixed(&mut out, &manifest.version);
    push_len_prefixed(&mut out, &manifest.published_at);
    push_len_prefixed(&mut out, &manifest.expires_at);
    push_len_prefixed(&mut out, &manifest.notes);
    out.extend_from_slice(&(manifest.platforms.len() as u64).to_be_bytes());
    for (platform, artifact) in &manifest.platforms {
        push_len_prefixed(&mut out, platform);
        push_len_prefixed(&mut out, &artifact.url);
        push_len_prefixed(&mut out, &artifact.sha256_hex);
        out.extend_from_slice(&artifact.size_bytes.to_be_bytes());
        push_len_prefixed(&mut out, &artifact.filename);
    }
    out
}

/// Generates a fresh Ed25519 release signing keypair (used by release tooling and unit tests).
pub fn generate_release_signing_key() -> ReleaseSigningKey {
    SigningKey::generate(&mut OsRng)
}

/// Signs an `UpdateManifest` using the offline Ed25519 release signing key.
pub fn sign_update_manifest(
    manifest: UpdateManifest,
    signing_key: &SigningKey,
) -> SignedUpdateManifest {
    let payload = update_manifest_signing_payload(&manifest);
    let sig = signing_key.sign(&payload);
    let pub_bytes = signing_key.verifying_key().to_bytes();
    SignedUpdateManifest {
        manifest,
        key_id: release_key_fingerprint(&pub_bytes),
        signature_b64: B64.encode(sig.to_bytes()),
    }
}

/// Strictly verifies a `SignedUpdateManifest` against a set of pinned Ed25519 release public
/// keys (for example `[active_key, backup_key]` to support zero-downtime key rotation).
///
/// Validates:
/// - `trusted_pubkeys` is non-empty and contains a key whose fingerprint matches `signed.key_id`
/// - `manifest.version` is valid `SemVer`
/// - `manifest.published_at` and `manifest.expires_at` are non-empty
/// - Ed25519 signature verifies strictly (`verify_strict`, rejecting malleable signatures)
///
/// Returns the matched trusted `VerifyingKey` on success.
pub fn verify_update_manifest_with_keys(
    signed: &SignedUpdateManifest,
    trusted_pubkeys: &[VerifyingKey],
) -> Result<VerifyingKey, CryptoError> {
    let matched = trusted_pubkeys
        .iter()
        .copied()
        .find(|vk| release_key_fingerprint(&vk.to_bytes()) == signed.key_id)
        .ok_or(CryptoError::SignatureVerificationFailed)?;

    // Validate SemVer syntax and required timestamp presence on the signed manifest.
    parse_semver(&signed.manifest.version)?;
    if signed.manifest.published_at.trim().is_empty()
        || signed.manifest.expires_at.trim().is_empty()
    {
        return Err(CryptoError::InvalidEncoding(
            "manifest published_at and expires_at are required".into(),
        ));
    }

    let sig_raw = B64
        .decode(signed.signature_b64.trim())
        .map_err(|_| CryptoError::SignatureVerificationFailed)?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| CryptoError::SignatureVerificationFailed)?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = update_manifest_signing_payload(&signed.manifest);
    matched
        .verify_strict(&payload, &sig)
        .map_err(|_| CryptoError::SignatureVerificationFailed)?;
    Ok(matched)
}

/// Strictly verifies a `SignedUpdateManifest` against a single pinned Ed25519 release public key.
pub fn verify_update_manifest(
    signed: &SignedUpdateManifest,
    trusted_pubkey: &VerifyingKey,
) -> Result<(), CryptoError> {
    let _ = verify_update_manifest_with_keys(signed, &[*trusted_pubkey])?;
    Ok(())
}

/// Decodes a 64-character hex SHA-256 string into 32 bytes.
pub fn decode_sha256_hex(hex_str: &str) -> Result<[u8; 32], CryptoError> {
    let s = hex_str.trim();
    if s.len() != 64 {
        return Err(CryptoError::InvalidEncoding(
            "expected 64-character hex SHA-256 digest".into(),
        ));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[i * 2])?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Result<u8, CryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CryptoError::InvalidEncoding("invalid hex character".into())),
    }
}

/// Formats a 32-byte SHA-256 digest as lowercase hex.
pub fn encode_sha256_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes the lowercase 64-character hex SHA-256 digest of `bytes`.
pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    encode_sha256_hex(&digest)
}

/// Constant-time comparison between a computed 32-byte SHA-256 digest and the manifest's expected hex.
pub fn verify_artifact_sha256(
    actual_digest: &[u8; 32],
    expected_sha256_hex: &str,
) -> Result<(), CryptoError> {
    let expected = decode_sha256_hex(expected_sha256_hex)?;
    if bool::from(actual_digest.ct_eq(&expected)) {
        Ok(())
    } else {
        Err(CryptoError::IntegrityMismatch)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use rand_core::OsRng;

    use super::*;

    fn sample_manifest() -> UpdateManifest {
        let mut platforms = BTreeMap::new();
        platforms.insert(
            "macos-universal".into(),
            UpdatePlatformArtifact {
                url: "https://downloads.rdio.sh/v0.2.0/rdio_0.2.0_universal.dmg".into(),
                sha256_hex: "a".repeat(64),
                size_bytes: 12_345_678,
                filename: "rdio_0.2.0_universal.dmg".into(),
            },
        );
        platforms.insert(
            "windows-x86_64".into(),
            UpdatePlatformArtifact {
                url: "https://downloads.rdio.sh/v0.2.0/rdio_0.2.0_x64-setup.exe".into(),
                sha256_hex: "b".repeat(64),
                size_bytes: 9_876_543,
                filename: "rdio_0.2.0_x64-setup.exe".into(),
            },
        );
        UpdateManifest {
            version: "0.2.0".into(),
            published_at: "2026-12-28T18:00:00Z".into(),
            expires_at: "2027-01-27T18:00:00Z".into(),
            notes: "Approval notifications and signed updater".into(),
            platforms,
        }
    }

    #[test]
    fn sign_and_verify_update_manifest_round_trip() {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        let signed = sign_update_manifest(sample_manifest(), &sk);

        assert!(verify_update_manifest(&signed, &vk).is_ok());

        // Re-encoding key through base64 works identically.
        let b64 = B64.encode(vk.to_bytes());
        let decoded = decode_release_pubkey(&b64).unwrap();
        assert!(verify_update_manifest(&signed, &decoded).is_ok());
    }

    #[test]
    fn tampered_manifest_or_wrong_key_fails_closed() {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        let other = SigningKey::generate(&mut OsRng).verifying_key();
        let signed = sign_update_manifest(sample_manifest(), &sk);

        // Wrong pinned public key
        assert_eq!(
            verify_update_manifest(&signed, &other),
            Err(CryptoError::SignatureVerificationFailed)
        );

        // Tampered artifact URL
        let mut tampered_url = signed.clone();
        tampered_url
            .manifest
            .platforms
            .get_mut("macos-universal")
            .unwrap()
            .url = "https://evil.example/rdio.dmg".into();
        assert_eq!(
            verify_update_manifest(&tampered_url, &vk),
            Err(CryptoError::SignatureVerificationFailed)
        );

        // Tampered SHA-256
        let mut tampered_hash = signed.clone();
        tampered_hash
            .manifest
            .platforms
            .get_mut("windows-x86_64")
            .unwrap()
            .sha256_hex = "c".repeat(64);
        assert_eq!(
            verify_update_manifest(&tampered_hash, &vk),
            Err(CryptoError::SignatureVerificationFailed)
        );

        // Tampered size_bytes
        let mut tampered_size = signed.clone();
        tampered_size
            .manifest
            .platforms
            .get_mut("windows-x86_64")
            .unwrap()
            .size_bytes += 1;
        assert_eq!(
            verify_update_manifest(&tampered_size, &vk),
            Err(CryptoError::SignatureVerificationFailed)
        );

        // Tampered expires_at
        let mut tampered_exp = signed.clone();
        tampered_exp.manifest.expires_at = "2099-01-01T00:00:00Z".into();
        assert_eq!(
            verify_update_manifest(&tampered_exp, &vk),
            Err(CryptoError::SignatureVerificationFailed)
        );

        // Tampered version
        let mut tampered_ver = signed;
        tampered_ver.manifest.version = "0.2.1".into();
        assert_eq!(
            verify_update_manifest(&tampered_ver, &vk),
            Err(CryptoError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn multi_key_verification_supports_active_and_backup_rotation() {
        let active_sk = SigningKey::generate(&mut OsRng);
        let backup_sk = SigningKey::generate(&mut OsRng);
        let attacker_sk = SigningKey::generate(&mut OsRng);
        let keyring = [active_sk.verifying_key(), backup_sk.verifying_key()];

        let signed_by_active = sign_update_manifest(sample_manifest(), &active_sk);
        let signed_by_backup = sign_update_manifest(sample_manifest(), &backup_sk);
        let signed_by_attacker = sign_update_manifest(sample_manifest(), &attacker_sk);

        assert_eq!(
            verify_update_manifest_with_keys(&signed_by_active, &keyring).unwrap(),
            active_sk.verifying_key()
        );
        assert_eq!(
            verify_update_manifest_with_keys(&signed_by_backup, &keyring).unwrap(),
            backup_sk.verifying_key()
        );
        assert_eq!(
            verify_update_manifest_with_keys(&signed_by_attacker, &keyring),
            Err(CryptoError::SignatureVerificationFailed)
        );
        assert_eq!(
            verify_update_manifest_with_keys(&signed_by_active, &[]),
            Err(CryptoError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn semver_comparison_blocks_downgrades_and_same_version() {
        assert!(is_newer_version("0.1.0", "0.2.0").unwrap());
        assert!(is_newer_version("0.1.0", "0.1.1").unwrap());
        assert!(is_newer_version("0.1.0", "1.0.0").unwrap());
        assert!(is_newer_version("0.2.0-rc.1", "0.2.0").unwrap());
        assert!(is_newer_version("0.2.0-rc.1", "0.2.0-rc.2").unwrap());
        assert!(is_newer_version("0.2.0-rc.2", "0.2.0-rc.10").unwrap());

        assert!(!is_newer_version("0.1.0", "0.1.0").unwrap());
        assert!(!is_newer_version("0.2.0", "0.1.9").unwrap());
        assert!(!is_newer_version("0.2.0", "0.2.0-rc.9").unwrap());

        assert!(parse_semver("01.0.0").is_err());
        assert!(parse_semver("0.1").is_err());
        assert!(parse_semver("0.1.0-").is_err());
    }

    #[test]
    fn artifact_sha256_verification_is_exact() {
        let digest: [u8; 32] = Sha256::digest(b"signed-rdio-installer").into();
        let hex = encode_sha256_hex(&digest);
        assert!(verify_artifact_sha256(&digest, &hex).is_ok());

        let mut flipped = digest;
        flipped[31] ^= 0x01;
        assert_eq!(
            verify_artifact_sha256(&flipped, &hex),
            Err(CryptoError::IntegrityMismatch)
        );
        assert!(verify_artifact_sha256(&digest, "not-hex").is_err());
    }
}

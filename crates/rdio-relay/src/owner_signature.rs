//! Checks the owner's signature on requests that a stolen session must not be enough for.
//!
//! This only keeps bad requests away. Devices check the signature themselves, against the owner keys
//! that they pinned, and never rely on what the relay says about it.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey};

/// Whether `signature_b64` is the owner's over exactly `payload`.
///
/// Has to give the same answer as `rdio_crypto::verify_owner_signature`, so it is just as strict.
pub(crate) fn is_signed_by(owner_pubkey_b64: &str, signature_b64: &str, payload: &[u8]) -> bool {
    let key = decode::<32>(owner_pubkey_b64).and_then(|key| VerifyingKey::from_bytes(&key).ok());
    let signature = decode::<64>(signature_b64).map(|bytes| Signature::from_bytes(&bytes));
    match (key, signature) {
        (Some(key), Some(signature)) => key.verify_strict(payload, &signature).is_ok(),
        _ => false,
    }
}

/// The key in the one spelling that is stored, or `None` if it cannot be an owner key. A weak key
/// would accept signatures that nobody made.
pub(crate) fn normalize_key(owner_pubkey_b64: &str) -> Option<String> {
    let key = VerifyingKey::from_bytes(&decode::<32>(owner_pubkey_b64)?).ok()?;
    (!key.is_weak()).then(|| B64.encode(key.to_bytes()))
}

fn decode<const N: usize>(b64: &str) -> Option<[u8; N]> {
    B64.decode(b64.trim()).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use rdio_protocol::DeviceRemovalStatement;

    use super::*;

    #[test]
    fn only_the_owners_signature_over_the_same_removal_counts() {
        let (owner, thief) = (
            SigningKey::from_bytes(&[1; 32]),
            SigningKey::from_bytes(&[2; 32]),
        );
        let public = |key: &SigningKey| B64.encode(key.verifying_key().to_bytes());
        let sign = |key: &SigningKey, payload: &[u8]| B64.encode(key.sign(payload).to_bytes());
        let removal = DeviceRemovalStatement {
            workspace_id: "ws",
            removed_device_id: "lost",
            withdrawn_owner_pubkey_b64: None,
            new_epoch: 1,
            last_seq_id: 7,
            key_bundles_sha256: &[3; 32],
            signed_at_rfc3339: "2026-12-28T00:00:00+00:00",
        };
        let payload = removal.signing_payload();
        let signature = sign(&owner, &payload);
        assert!(is_signed_by(&public(&owner), &signature, &payload));

        let other = DeviceRemovalStatement {
            removed_device_id: "mac",
            ..removal
        };
        assert!(!is_signed_by(
            &public(&owner),
            &signature,
            &other.signing_payload()
        ));
        assert!(!is_signed_by(
            &public(&owner),
            &sign(&thief, &payload),
            &payload
        ));
        for broken in ["", "?", "AAAA"] {
            assert!(!is_signed_by(broken, &signature, &payload));
            assert!(!is_signed_by(&public(&owner), broken, &payload));
        }
    }

    #[test]
    fn a_weak_key_that_accepts_anything_is_refused() {
        // The neutral point as key and as R, with S = 0, satisfies the plain Ed25519 equation for
        // every message.
        let mut neutral = [0; 32];
        neutral[0] = 1;
        let mut signature = [0; 64];
        signature[0] = 1;
        assert_eq!(normalize_key(&B64.encode(neutral)), None);
        assert!(!is_signed_by(
            &B64.encode(neutral),
            &B64.encode(signature),
            b"anything"
        ));
    }
}

//! Building blocks for giving a workspace a new root key after a device was removed.
//!
//! The relay supplies every device's public keys, and people only ever compare the Ed25519 ones. So
//! a device signs its X25519 key, and nothing is encrypted to one without that signature.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::Signature;

use crate::{
    channel_wrap::{open_key, root_cipher, seal_key},
    envelope::push_lp,
    error::CryptoError,
    keys::{DeviceIdentity, DevicePublicIdentity, WorkspaceRootKey},
    pairing::{seal_workspace_key, PairingBundle},
};

const DOMAIN_DEVICE_KEYS: &[u8] = b"rdio-device-x25519-v1\0";
const DOMAIN_FORMER_ROOT_KEY: &[u8] = b"rdio.sh/v1/former-root-key";
const DOMAIN_FORMER_ROOT_AAD: &[u8] = b"rdio.sh/v1/former-root-key-aad";

/// Signs this device's own X25519 key for one workspace. Returns the signature as base64.
#[must_use]
pub fn sign_device_keys(identity: &DeviceIdentity, workspace_id: &str) -> String {
    let payload = device_keys_payload(workspace_id, &identity.public_identity());
    B64.encode(identity.sign_detached(&payload))
}

/// Checks that the device itself named this X25519 key.
///
/// Says nothing about whose device it is: `device.ed25519_public` has to be one that this device has
/// checked before, not one that the relay supplied.
pub fn verify_device_keys(
    workspace_id: &str,
    device: &DevicePublicIdentity,
    signature_b64: &str,
) -> Result<(), CryptoError> {
    let key = device.verifying_key()?;
    let signature: [u8; 64] = B64
        .decode(signature_b64)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(CryptoError::SignatureVerificationFailed)?;
    key.verify_strict(
        &device_keys_payload(workspace_id, device),
        &Signature::from_bytes(&signature),
    )
    .map_err(|_| CryptoError::SignatureVerificationFailed)
}

fn device_keys_payload(workspace_id: &str, device: &DevicePublicIdentity) -> Vec<u8> {
    let mut out = DOMAIN_DEVICE_KEYS.to_vec();
    push_lp(&mut out, workspace_id.as_bytes());
    push_lp(&mut out, device.device_id.as_bytes());
    out.extend_from_slice(&device.ed25519_public);
    out.extend_from_slice(&device.x25519_public);
    out
}

/// Encrypts the workspace's new key to a device that stays, after checking that the device itself
/// named its X25519 key. The device opens it with [`crate::open_pairing_bundle`].
///
/// `device.ed25519_public` has to be one that this device has checked before.
pub fn create_new_key_bundle(
    remover: &DeviceIdentity,
    device: &DevicePublicIdentity,
    device_keys_signature_b64: &str,
    workspace_id: &str,
    new_epoch: u32,
    new_key: &WorkspaceRootKey,
) -> Result<PairingBundle, CryptoError> {
    verify_device_keys(workspace_id, device, device_keys_signature_b64)?;
    seal_workspace_key(remover, device, workspace_id, new_epoch, new_key)
}

/// Which former root key is wrapped, and under which one.
#[derive(Clone, Copy, Debug)]
pub struct FormerRootKeyContext<'a> {
    pub workspace_id: &'a str,
    pub former_epoch: u32,
    /// The epoch of the root key that wraps it.
    pub current_epoch: u32,
}

/// A former root key that only devices with the current one can open, to read older messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedRootKey {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

pub fn wrap_former_root_key(
    current: &WorkspaceRootKey,
    context: &FormerRootKeyContext<'_>,
    former: &WorkspaceRootKey,
) -> Result<WrappedRootKey, CryptoError> {
    let cipher = root_cipher(current, context.workspace_id, DOMAIN_FORMER_ROOT_KEY)?;
    let (nonce_b64, ciphertext_b64) =
        seal_key(&cipher, &former_root_aad(context), former.as_bytes())?;
    Ok(WrappedRootKey {
        nonce_b64,
        ciphertext_b64,
    })
}

pub fn unwrap_former_root_key(
    current: &WorkspaceRootKey,
    context: &FormerRootKeyContext<'_>,
    wrapped: &WrappedRootKey,
) -> Result<WorkspaceRootKey, CryptoError> {
    let cipher = root_cipher(current, context.workspace_id, DOMAIN_FORMER_ROOT_KEY)?;
    open_key(
        &cipher,
        &former_root_aad(context),
        &wrapped.nonce_b64,
        &wrapped.ciphertext_b64,
    )
    .map(|key| WorkspaceRootKey::from_bytes(*key))
}

fn former_root_aad(context: &FormerRootKeyContext<'_>) -> Vec<u8> {
    let mut aad = DOMAIN_FORMER_ROOT_AAD.to_vec();
    push_lp(&mut aad, context.workspace_id.as_bytes());
    aad.extend_from_slice(&context.former_epoch.to_be_bytes());
    aad.extend_from_slice(&context.current_epoch.to_be_bytes());
    aad
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::open_pairing_bundle;

    #[test]
    fn a_new_key_goes_only_to_a_device_that_signed_its_encryption_key() {
        let (mac, phone, relay) = (
            DeviceIdentity::generate(),
            DeviceIdentity::generate(),
            DeviceIdentity::generate(),
        );
        let key = WorkspaceRootKey::generate();
        let signature = sign_device_keys(&phone, "ws");
        let listed = phone.public_identity();
        let bundle = create_new_key_bundle(&mac, &listed, &signature, "ws", 1, &key).unwrap();
        let (workspace, epoch, opened) =
            open_pairing_bundle(&phone, &mac.public_identity(), &bundle).unwrap();
        assert_eq!((workspace.as_str(), epoch), ("ws", 1));
        assert_eq!(opened.as_bytes(), key.as_bytes());
        assert!(open_pairing_bundle(&relay, &mac.public_identity(), &bundle).is_err());

        let swapped = DevicePublicIdentity {
            x25519_public: relay.public_identity().x25519_public,
            ..listed
        };
        assert_eq!(
            create_new_key_bundle(&mac, &swapped, &signature, "ws", 1, &key),
            Err(CryptoError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn a_device_vouches_for_its_own_encryption_key_only() {
        let (mac, relay) = (DeviceIdentity::generate(), DeviceIdentity::generate());
        let signature = sign_device_keys(&mac, "ws");
        let listed = mac.public_identity();
        assert_eq!(verify_device_keys("ws", &listed, &signature), Ok(()));

        let swapped = DevicePublicIdentity {
            x25519_public: relay.public_identity().x25519_public,
            ..listed.clone()
        };
        let refused = Err(CryptoError::SignatureVerificationFailed);
        assert_eq!(verify_device_keys("ws", &swapped, &signature), refused);
        // The relay can sign the swapped key, but only as itself.
        let forged = sign_device_keys(&relay, "ws");
        assert_eq!(verify_device_keys("ws", &swapped, &forged), refused);
        assert_eq!(verify_device_keys("ws2", &listed, &signature), refused);
        assert_eq!(verify_device_keys("ws", &listed, "?"), refused);
    }

    #[test]
    fn a_device_id_must_belong_to_the_key() {
        let (mac, relay) = (DeviceIdentity::generate(), DeviceIdentity::generate());
        let posing = DevicePublicIdentity {
            device_id: mac.device_id(),
            ..relay.public_identity()
        };
        assert_eq!(
            verify_device_keys("ws", &posing, &sign_device_keys(&relay, "ws")),
            Err(CryptoError::DeviceIdMismatch)
        );
    }

    #[test]
    fn a_former_key_opens_only_with_the_current_one_and_as_what_it_is() {
        let context = FormerRootKeyContext {
            workspace_id: "ws",
            former_epoch: 0,
            current_epoch: 2,
        };
        let (current, former) = (WorkspaceRootKey::generate(), WorkspaceRootKey::generate());
        let wrapped = wrap_former_root_key(&current, &context, &former).unwrap();
        let opened = unwrap_former_root_key(&current, &context, &wrapped).unwrap();
        assert_eq!(opened.as_bytes(), former.as_bytes());

        // The removed device has the former key, which must not open anything newer.
        assert!(unwrap_former_root_key(&former, &context, &wrapped).is_err());
        let elsewhere = [
            FormerRootKeyContext {
                workspace_id: "ws2",
                ..context
            },
            FormerRootKeyContext {
                former_epoch: 1,
                ..context
            },
            FormerRootKeyContext {
                current_epoch: 3,
                ..context
            },
        ];
        for context in elsewhere {
            assert_eq!(
                unwrap_former_root_key(&current, &context, &wrapped).err(),
                Some(CryptoError::DecryptionFailed),
                "{context:?}"
            );
        }
    }
}

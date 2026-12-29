//! Wraps the random key of a shared channel for the workspace's own devices.
//!
//! The relay stores the result. It cannot read the key, and a wrap only opens for the workspace,
//! channel, epoch and generation it was made for.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    envelope::push_lp,
    error::CryptoError,
    keys::{ChannelKey, WorkspaceRootKey},
};

const DOMAIN_WRAP_KEY: &[u8] = b"rdio.sh/v1/channel-key-wrap";
const DOMAIN_WRAP_AAD: &[u8] = b"rdio.sh/v1/channel-key-wrap-aad";
const WRAP_VERSION: u8 = 1;

/// What a wrapped key is for.
#[derive(Clone, Copy, Debug)]
pub struct ChannelKeyContext<'a> {
    pub workspace_id: &'a str,
    pub channel_id: &'a str,
    pub key_epoch: u32,
    /// Counts how often the channel was deleted and shared again, so that a device can tell an old
    /// key from the current one.
    pub generation: u32,
}

/// A channel key that only devices with the workspace's root key can open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedChannelKey {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

pub fn wrap_channel_key(
    root: &WorkspaceRootKey,
    context: &ChannelKeyContext<'_>,
    key: &ChannelKey,
) -> Result<WrappedChannelKey, CryptoError> {
    let cipher = root_cipher(root, context.workspace_id, DOMAIN_WRAP_KEY)?;
    let (nonce_b64, ciphertext_b64) = seal_key(&cipher, &encode_aad(context), key.as_bytes())?;
    Ok(WrappedChannelKey {
        nonce_b64,
        ciphertext_b64,
    })
}

pub fn unwrap_channel_key(
    root: &WorkspaceRootKey,
    context: &ChannelKeyContext<'_>,
    wrapped: &WrappedChannelKey,
) -> Result<ChannelKey, CryptoError> {
    let cipher = root_cipher(root, context.workspace_id, DOMAIN_WRAP_KEY)?;
    open_key(
        &cipher,
        &encode_aad(context),
        &wrapped.nonce_b64,
        &wrapped.ciphertext_b64,
    )
    .map(|key| ChannelKey::from_bytes(*key))
}

/// Encrypts a key under a new random nonce. Returns the nonce and the ciphertext as base64.
pub(crate) fn seal_key(
    cipher: &XChaCha20Poly1305,
    aad: &[u8],
    key: &[u8; 32],
) -> Result<(String, String), CryptoError> {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: key, aad })
        .map_err(|_| CryptoError::EncryptionFailed)?;
    Ok((B64.encode(nonce), B64.encode(ciphertext)))
}

pub(crate) fn open_key(
    cipher: &XChaCha20Poly1305,
    aad: &[u8],
    nonce_b64: &str,
    ciphertext_b64: &str,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let decode = |text: &str| {
        B64.decode(text)
            .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))
    };
    let nonce: [u8; 24] = as_array(&decode(nonce_b64)?)?;
    let ciphertext = decode(ciphertext_b64)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    as_array(&plaintext).map(Zeroizing::new)
}

fn as_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], CryptoError> {
    bytes.try_into().map_err(|_| CryptoError::InvalidKeyLength {
        expected: N,
        actual: bytes.len(),
    })
}

/// `purpose` keeps keys that are wrapped for different reasons apart.
pub(crate) fn root_cipher(
    root: &WorkspaceRootKey,
    workspace_id: &str,
    purpose: &[u8],
) -> Result<XChaCha20Poly1305, CryptoError> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(workspace_id.as_bytes()), root.as_bytes())
        .expand(purpose, key.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(XChaCha20Poly1305::new((&*key).into()))
}

fn encode_aad(context: &ChannelKeyContext<'_>) -> Vec<u8> {
    let mut aad = DOMAIN_WRAP_AAD.to_vec();
    aad.push(WRAP_VERSION);
    push_lp(&mut aad, context.workspace_id.as_bytes());
    push_lp(&mut aad, context.channel_id.as_bytes());
    aad.extend_from_slice(&context.key_epoch.to_be_bytes());
    aad.extend_from_slice(&context.generation.to_be_bytes());
    aad
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const CONTEXT: ChannelKeyContext<'_> = ChannelKeyContext {
        workspace_id: "ws",
        channel_id: "shared",
        key_epoch: 0,
        generation: 1,
    };

    #[test]
    fn a_wrapped_key_opens_with_the_same_root_key_only() {
        let (root, key) = (WorkspaceRootKey::generate(), ChannelKey::generate());
        let wrapped = wrap_channel_key(&root, &CONTEXT, &key).unwrap();
        let opened = unwrap_channel_key(&root, &CONTEXT, &wrapped).unwrap();
        assert_eq!(opened.as_bytes(), key.as_bytes());
        let other = WorkspaceRootKey::generate();
        assert_eq!(
            unwrap_channel_key(&other, &CONTEXT, &wrapped).err(),
            Some(CryptoError::DecryptionFailed)
        );
    }

    #[test]
    fn a_wrapped_key_cannot_be_moved() {
        let root = WorkspaceRootKey::generate();
        let wrapped = wrap_channel_key(&root, &CONTEXT, &ChannelKey::generate()).unwrap();
        let elsewhere = [
            ChannelKeyContext {
                workspace_id: "ws2",
                ..CONTEXT
            },
            ChannelKeyContext {
                channel_id: "general",
                ..CONTEXT
            },
            // The same bytes, split differently.
            ChannelKeyContext {
                workspace_id: "wss",
                channel_id: "hared",
                ..CONTEXT
            },
            ChannelKeyContext {
                key_epoch: 1,
                ..CONTEXT
            },
            ChannelKeyContext {
                generation: 2,
                ..CONTEXT
            },
        ];
        for context in elsewhere {
            assert_eq!(
                unwrap_channel_key(&root, &context, &wrapped).err(),
                Some(CryptoError::DecryptionFailed),
                "{context:?}"
            );
        }
    }

    #[test]
    fn a_changed_or_malformed_wrap_is_refused() {
        let root = WorkspaceRootKey::generate();
        let wrapped = wrap_channel_key(&root, &CONTEXT, &ChannelKey::generate()).unwrap();
        let flip = |text: &str| {
            let mut bytes = B64.decode(text).unwrap();
            bytes[0] ^= 1;
            B64.encode(bytes)
        };
        let bad = [
            (flip(&wrapped.nonce_b64), wrapped.ciphertext_b64.clone()),
            (wrapped.nonce_b64.clone(), flip(&wrapped.ciphertext_b64)),
            (String::new(), wrapped.ciphertext_b64.clone()),
            (wrapped.nonce_b64.clone(), String::new()),
            ("?".into(), "?".into()),
        ];
        for (nonce_b64, ciphertext_b64) in bad {
            let wrapped = WrappedChannelKey {
                nonce_b64,
                ciphertext_b64,
            };
            assert!(unwrap_channel_key(&root, &CONTEXT, &wrapped).is_err());
        }
    }

    #[test]
    fn wrapping_twice_never_repeats_the_nonce() {
        let (root, key) = (WorkspaceRootKey::generate(), ChannelKey::generate());
        let first = wrap_channel_key(&root, &CONTEXT, &key).unwrap();
        let second = wrap_channel_key(&root, &CONTEXT, &key).unwrap();
        assert_ne!(first.nonce_b64, second.nonce_b64);
        assert_ne!(first.ciphertext_b64, second.ciphertext_b64);
    }
}

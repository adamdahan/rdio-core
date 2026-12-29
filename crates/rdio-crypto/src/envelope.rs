use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

use crate::{
    error::CryptoError,
    keys::{
        hex_decode_32, hex_encode, AttachmentKey, ChannelKey, DeviceIdentity, DevicePublicIdentity,
    },
};

pub const PROTOCOL_VERSION: u8 = 1;
const DOMAIN_MSG_AAD: &[u8] = b"rdio.sh/v1/msg-aad";
const DOMAIN_MSG_SIG: &[u8] = b"rdio.sh/v1/msg-sig";
const DOMAIN_BLOB_AAD: &[u8] = b"rdio.sh/v1/blob-aad";
const DOMAIN_DEVICE_ATT_KEY: &[u8] = b"rdio.sh/v1/device-attachment-key";
const DOMAIN_DEVICE_ATT_AAD: &[u8] = b"rdio.sh/v1/device-attachment-aad";

/// Context metadata cryptographically bound to every encrypted message envelope via AEAD AAD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageContext<'a> {
    pub workspace_id: &'a str,
    pub channel_id: &'a str,
    pub message_id: &'a str,
    pub sender_device_id: &'a str,
    pub key_epoch: u32,
}

impl MessageContext<'_> {
    /// Canonical length-prefixed AAD encoding per `docs/CRYPTOGRAPHY.md`.
    pub fn encode_aad(&self, protocol_version: u8) -> Vec<u8> {
        let mut aad = Vec::with_capacity(
            DOMAIN_MSG_AAD.len()
                + 1
                + 16
                + self.workspace_id.len()
                + self.channel_id.len()
                + self.message_id.len()
                + self.sender_device_id.len()
                + 4,
        );
        aad.extend_from_slice(DOMAIN_MSG_AAD);
        aad.push(protocol_version);
        push_lp(&mut aad, self.workspace_id.as_bytes());
        push_lp(&mut aad, self.channel_id.as_bytes());
        push_lp(&mut aad, self.message_id.as_bytes());
        push_lp(&mut aad, self.sender_device_id.as_bytes());
        aad.extend_from_slice(&self.key_epoch.to_be_bytes());
        aad
    }
}

/// Wire format of an end-to-end encrypted, Ed25519-signed message envelope.
/// Stored verbatim by the zero-knowledge relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedMessageEnvelope {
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

/// Encrypts `plaintext` with `XChaCha20-Poly1305` under `channel_key`, binding `ctx` as AAD,
/// and signs the envelope with `sender`'s Ed25519 key.
pub fn encrypt_message(
    channel_key: &ChannelKey,
    sender: &DeviceIdentity,
    ctx: &MessageContext<'_>,
    plaintext: &[u8],
) -> Result<EncryptedMessageEnvelope, CryptoError> {
    if sender.device_id() != ctx.sender_device_id {
        return Err(CryptoError::DeviceIdMismatch);
    }

    let aad = ctx.encode_aad(PROTOCOL_VERSION);
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = XChaCha20Poly1305::new(channel_key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let sig_input = build_signature_input(&aad, &nonce_bytes, &ciphertext);
    let signature = sender.signing_key().sign(&sig_input);

    Ok(EncryptedMessageEnvelope {
        protocol_version: PROTOCOL_VERSION,
        workspace_id: ctx.workspace_id.to_owned(),
        channel_id: ctx.channel_id.to_owned(),
        message_id: ctx.message_id.to_owned(),
        sender_device_id: ctx.sender_device_id.to_owned(),
        key_epoch: ctx.key_epoch,
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(&ciphertext),
        signature_b64: B64.encode(signature.to_bytes()),
    })
}

/// Strictly verifies the Ed25519 signature BEFORE authenticating and decrypting `envelope`.
pub fn decrypt_message(
    channel_key: &ChannelKey,
    sender_verifying_key: &VerifyingKey,
    envelope: &EncryptedMessageEnvelope,
) -> Result<Vec<u8>, CryptoError> {
    if envelope.protocol_version != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedVersion(envelope.protocol_version));
    }

    let nonce_vec = B64
        .decode(&envelope.nonce_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    let nonce_bytes: [u8; 24] =
        nonce_vec
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
                expected: 24,
                actual: v.len(),
            })?;

    let ciphertext = B64
        .decode(&envelope.ciphertext_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;

    let sig_vec = B64
        .decode(&envelope.signature_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    let sig_bytes: [u8; 64] =
        sig_vec
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
                expected: 64,
                actual: v.len(),
            })?;
    let signature = Signature::from_bytes(&sig_bytes);

    let ctx = MessageContext {
        workspace_id: &envelope.workspace_id,
        channel_id: &envelope.channel_id,
        message_id: &envelope.message_id,
        sender_device_id: &envelope.sender_device_id,
        key_epoch: envelope.key_epoch,
    };
    let aad = ctx.encode_aad(envelope.protocol_version);

    // 1. Verify sender Ed25519 signature strictly BEFORE decrypting.
    let sig_input = build_signature_input(&aad, &nonce_bytes, &ciphertext);
    sender_verifying_key
        .verify_strict(&sig_input, &signature)
        .map_err(|_| CryptoError::SignatureVerificationFailed)?;

    // 2. Decrypt and authenticate ciphertext + AAD.
    let cipher = XChaCha20Poly1305::new(channel_key.as_bytes().into());
    cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// Cryptographic descriptor for an encrypted attachment blob (sealed inside the message plaintext).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedAttachmentDescriptor {
    pub blob_id: String,
    pub key_b64: String,
    pub nonce_b64: String,
    pub ciphertext_sha256_hex: String,
    pub size_bytes: usize,
}

/// Encrypts raw attachment/screenshot bytes with a fresh 256-bit key and binds `(workspace_id, blob_id)` as AAD.
pub fn encrypt_attachment(
    workspace_id: &str,
    blob_id: &str,
    plaintext: &[u8],
) -> Result<(Vec<u8>, EncryptedAttachmentDescriptor), CryptoError> {
    let key = AttachmentKey::generate();
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);

    let aad = encode_blob_aad(workspace_id, blob_id);
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let hash = Sha256::digest(&ciphertext);
    let descriptor = EncryptedAttachmentDescriptor {
        blob_id: blob_id.to_owned(),
        key_b64: B64.encode(key.as_bytes()),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_sha256_hex: hex_encode(&hash),
        size_bytes: plaintext.len(),
    };
    Ok((ciphertext, descriptor))
}

/// Verifies constant-time SHA-256 over the downloaded ciphertext blob, then decrypts it.
pub fn decrypt_attachment(
    workspace_id: &str,
    blob_id: &str,
    ciphertext: &[u8],
    descriptor: &EncryptedAttachmentDescriptor,
) -> Result<Vec<u8>, CryptoError> {
    let expected_hash = hex_decode_32(&descriptor.ciphertext_sha256_hex)?;
    let actual_hash = Sha256::digest(ciphertext);
    if !bool::from(actual_hash.as_slice().ct_eq(&expected_hash)) {
        return Err(CryptoError::IntegrityMismatch);
    }

    let key_vec = B64
        .decode(&descriptor.key_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    let key_bytes: [u8; 32] =
        key_vec
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
                expected: 32,
                actual: v.len(),
            })?;
    let key = AttachmentKey::from_bytes(key_bytes);

    let nonce_vec = B64
        .decode(&descriptor.nonce_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    let nonce_bytes: [u8; 24] =
        nonce_vec
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
                expected: 24,
                actual: v.len(),
            })?;

    let aad = encode_blob_aad(workspace_id, blob_id);
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// Ephemeral X25519 + HKDF-SHA256 + XChaCha20-Poly1305 wrapped 1:1 attachment key so only
/// `recipient_device_id` can unwrap and decrypt a device-only attachment even inside a multi-peer
/// channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedAttachmentKey {
    pub recipient_device_id: String,
    pub ephemeral_x25519_b64: String,
    pub nonce_b64: String,
    pub wrapped_key_b64: String,
}

/// Wraps a base64 32-byte attachment key strictly to `recipient`'s X25519 public key.
pub fn wrap_attachment_key_for_device(
    workspace_id: &str,
    blob_id: &str,
    attachment_key_b64: &str,
    recipient: &DevicePublicIdentity,
) -> Result<WrappedAttachmentKey, CryptoError> {
    let key_vec = B64
        .decode(attachment_key_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    let key_bytes: [u8; 32] =
        key_vec
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
                expected: 32,
                actual: v.len(),
            })?;

    let eph_secret = EphemeralSecret::random_from_rng(OsRng);
    let eph_public = X25519PublicKey::from(&eph_secret);
    let shared = eph_secret.diffie_hellman(&recipient.x25519_key());

    let mut wrap_key = [0u8; 32];
    let hkdf = Hkdf::<Sha256>::new(Some(DOMAIN_DEVICE_ATT_KEY), shared.as_bytes());
    let mut info = Vec::new();
    push_lp(&mut info, workspace_id.as_bytes());
    push_lp(&mut info, blob_id.as_bytes());
    push_lp(&mut info, recipient.device_id.as_bytes());
    push_lp(&mut info, eph_public.as_bytes());
    hkdf.expand(&info, &mut wrap_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = encode_device_att_aad(workspace_id, blob_id, &recipient.device_id);
    let cipher = XChaCha20Poly1305::new((&wrap_key).into());
    let wrapped = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &key_bytes,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(WrappedAttachmentKey {
        recipient_device_id: recipient.device_id.clone(),
        ephemeral_x25519_b64: B64.encode(eph_public.as_bytes()),
        nonce_b64: B64.encode(nonce_bytes),
        wrapped_key_b64: B64.encode(wrapped),
    })
}

/// Unwraps a 1:1 device-wrapped attachment key using `recipient_identity`'s X25519 private key.
/// Fails closed if `recipient_identity.device_id() != wrapped.recipient_device_id` or AEAD fails.
pub fn unwrap_attachment_key_for_device(
    workspace_id: &str,
    blob_id: &str,
    wrapped: &WrappedAttachmentKey,
    recipient_identity: &DeviceIdentity,
) -> Result<String, CryptoError> {
    if recipient_identity.device_id() != wrapped.recipient_device_id {
        return Err(CryptoError::DeviceIdMismatch);
    }
    let eph_vec = B64
        .decode(&wrapped.ephemeral_x25519_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    let eph_bytes: [u8; 32] =
        eph_vec
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
                expected: 32,
                actual: v.len(),
            })?;
    let eph_public = X25519PublicKey::from(eph_bytes);

    let nonce_vec = B64
        .decode(&wrapped.nonce_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    let nonce_bytes: [u8; 24] =
        nonce_vec
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
                expected: 24,
                actual: v.len(),
            })?;

    let wrapped_ct = B64
        .decode(&wrapped.wrapped_key_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;

    let shared = recipient_identity
        .x25519_secret()
        .diffie_hellman(&eph_public)
        .to_bytes();
    let mut wrap_key = [0u8; 32];
    let hkdf = Hkdf::<Sha256>::new(Some(DOMAIN_DEVICE_ATT_KEY), &shared);
    let mut info = Vec::new();
    push_lp(&mut info, workspace_id.as_bytes());
    push_lp(&mut info, blob_id.as_bytes());
    push_lp(&mut info, wrapped.recipient_device_id.as_bytes());
    push_lp(&mut info, eph_public.as_bytes());
    hkdf.expand(&info, &mut wrap_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let aad = encode_device_att_aad(workspace_id, blob_id, &wrapped.recipient_device_id);
    let cipher = XChaCha20Poly1305::new((&wrap_key).into());
    let unwrapped = cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &wrapped_ct,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let key_bytes: [u8; 32] =
        unwrapped
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
                expected: 32,
                actual: v.len(),
            })?;
    Ok(B64.encode(key_bytes))
}

fn encode_device_att_aad(workspace_id: &str, blob_id: &str, recipient_device_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        DOMAIN_DEVICE_ATT_AAD.len()
            + 12
            + workspace_id.len()
            + blob_id.len()
            + recipient_device_id.len(),
    );
    aad.extend_from_slice(DOMAIN_DEVICE_ATT_AAD);
    push_lp(&mut aad, workspace_id.as_bytes());
    push_lp(&mut aad, blob_id.as_bytes());
    push_lp(&mut aad, recipient_device_id.as_bytes());
    aad
}

fn build_signature_input(aad: &[u8], nonce: &[u8; 24], ciphertext: &[u8]) -> Vec<u8> {
    let aad_hash = Sha256::digest(aad);
    let ct_hash = Sha256::digest(ciphertext);
    let mut out = Vec::with_capacity(DOMAIN_MSG_SIG.len() + 32 + 24 + 32);
    out.extend_from_slice(DOMAIN_MSG_SIG);
    out.extend_from_slice(&aad_hash);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct_hash);
    out
}

fn encode_blob_aad(workspace_id: &str, blob_id: &str) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(DOMAIN_BLOB_AAD.len() + 8 + workspace_id.len() + blob_id.len());
    aad.extend_from_slice(DOMAIN_BLOB_AAD);
    push_lp(&mut aad, workspace_id.as_bytes());
    push_lp(&mut aad, blob_id.as_bytes());
    aad
}

pub(crate) fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

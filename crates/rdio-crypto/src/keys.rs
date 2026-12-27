use std::fmt;

use ed25519_dalek::{SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;

const DOMAIN_EPOCH_KEY: &[u8] = b"rdio.sh/v1/epoch-key";
const DOMAIN_CHANNEL_KEY: &[u8] = b"rdio.sh/v1/channel-key";

/// Public device identity safe to share with the relay and peer devices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePublicIdentity {
    pub device_id: String,
    pub ed25519_public: [u8; 32],
    pub x25519_public: [u8; 32],
}

impl DevicePublicIdentity {
    /// Parses and validates the Ed25519 verifying key and confirms `device_id` matches.
    pub fn verifying_key(&self) -> Result<VerifyingKey, CryptoError> {
        let expected_id = derive_device_id(&self.ed25519_public);
        if self.device_id != expected_id {
            return Err(CryptoError::DeviceIdMismatch);
        }
        VerifyingKey::from_bytes(&self.ed25519_public)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    pub fn x25519_key(&self) -> X25519PublicKey {
        X25519PublicKey::from(self.x25519_public)
    }
}

/// Derives canonical `device_id` as lowercase hex of the first 16 bytes of SHA-256(ed25519_pk).
pub fn derive_device_id(ed25519_public: &[u8; 32]) -> String {
    let digest = Sha256::digest(ed25519_public);
    hex_encode(&digest[..16])
}

/// Per-device secret identity (Ed25519 signing + X25519 static key exchange).
/// All secret bytes are zeroized on drop and redacted from `Debug`.
pub struct DeviceIdentity {
    signing_key: SigningKey,
    x25519_secret: X25519StaticSecret,
}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("device_id", &self.device_id())
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl DeviceIdentity {
    /// Generates a fresh device identity using the OS CSPRNG.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let x25519_secret = X25519StaticSecret::random_from_rng(OsRng);
        Self {
            signing_key,
            x25519_secret,
        }
    }

    /// Reconstructs a `DeviceIdentity` from raw 32-byte Ed25519 and X25519 secret seeds.
    pub fn from_raw_bytes(ed25519_secret: [u8; 32], x25519_secret: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&ed25519_secret),
            x25519_secret: X25519StaticSecret::from(x25519_secret),
        }
    }

    /// Exports raw secret seeds (for secure storage in OS Keychain only).
    pub fn export_secret_bytes(&self) -> ([u8; 32], [u8; 32]) {
        (self.signing_key.to_bytes(), self.x25519_secret.to_bytes())
    }

    pub fn device_id(&self) -> String {
        derive_device_id(&self.signing_key.verifying_key().to_bytes())
    }

    pub fn public_identity(&self) -> DevicePublicIdentity {
        let ed_pk = self.signing_key.verifying_key().to_bytes();
        let x_pk = X25519PublicKey::from(&self.x25519_secret).to_bytes();
        DevicePublicIdentity {
            device_id: derive_device_id(&ed_pk),
            ed25519_public: ed_pk,
            x25519_public: x_pk,
        }
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Produces a detached 64-byte Ed25519 signature over arbitrary domain-separated bytes.
    #[must_use]
    pub fn sign_detached(&self, bytes: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer as _;
        self.signing_key.sign(bytes).to_bytes()
    }

    pub(crate) fn x25519_secret(&self) -> &X25519StaticSecret {
        &self.x25519_secret
    }
}

/// 256-bit workspace root secret shared only among paired devices in a workspace.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WorkspaceRootKey([u8; 32]);

impl fmt::Debug for WorkspaceRootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WorkspaceRootKey([REDACTED])")
    }
}

impl WorkspaceRootKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives an epoch-scoped symmetric key for `(workspace_id, epoch)`.
    pub fn derive_epoch_key(
        &self,
        workspace_id: &str,
        epoch: u32,
    ) -> Result<EpochKey, CryptoError> {
        let hk = Hkdf::<Sha256>::new(Some(workspace_id.as_bytes()), &self.0);
        let mut info = Vec::with_capacity(DOMAIN_EPOCH_KEY.len() + 4);
        info.extend_from_slice(DOMAIN_EPOCH_KEY);
        info.extend_from_slice(&epoch.to_be_bytes());
        let mut okm = [0u8; 32];
        hk.expand(&info, &mut okm)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;
        Ok(EpochKey(okm))
    }

    /// Convenience helper deriving the `ChannelKey` for `(workspace_id, channel_id, epoch)`.
    pub fn derive_channel_key(
        &self,
        workspace_id: &str,
        channel_id: &str,
        epoch: u32,
    ) -> Result<ChannelKey, CryptoError> {
        let epoch_key = self.derive_epoch_key(workspace_id, epoch)?;
        epoch_key.derive_channel_key(channel_id)
    }
}

/// 256-bit epoch key derived from `WorkspaceRootKey`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EpochKey([u8; 32]);

impl fmt::Debug for EpochKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EpochKey([REDACTED])")
    }
}

impl EpochKey {
    pub fn derive_channel_key(&self, channel_id: &str) -> Result<ChannelKey, CryptoError> {
        let hk = Hkdf::<Sha256>::new(Some(channel_id.as_bytes()), &self.0);
        let mut okm = [0u8; 32];
        hk.expand(DOMAIN_CHANNEL_KEY, &mut okm)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;
        Ok(ChannelKey(okm))
    }
}

/// 256-bit channel AEAD key used to encrypt and decrypt message envelopes in one channel + epoch.
/// Personal channels may derive this from `EpochKey`; shared/cross-teammate channels generate an
/// independent random `ChannelKey` so inviting an external peer never exposes any other channel.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChannelKey([u8; 32]);

impl fmt::Debug for ChannelKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelKey([REDACTED])")
    }
}

impl ChannelKey {
    /// Generates an independent random 256-bit key for an isolated/shared channel.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Random 256-bit per-attachment AEAD key sealed inside encrypted message payloads.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AttachmentKey([u8; 32]);

impl fmt::Debug for AttachmentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AttachmentKey([REDACTED])")
    }
}

impl AttachmentKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

pub(crate) fn hex_decode_32(hex: &str) -> Result<[u8; 32], CryptoError> {
    if hex.len() != 64 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: hex.len() / 2,
        });
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, CryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CryptoError::InvalidEncoding("invalid hex character".into())),
    }
}

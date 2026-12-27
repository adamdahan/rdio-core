use thiserror::Error;

/// Typed cryptographic errors. Messages intentionally avoid leaking secret key material.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("invalid key material length (expected {expected}, got {actual})")]
    InvalidKeyLength { expected: usize, actual: usize },

    #[error("invalid signature format or verification failed")]
    SignatureVerificationFailed,

    #[error("authenticated encryption failed")]
    EncryptionFailed,

    #[error("authenticated decryption failed (wrong key, corrupted ciphertext, or AAD mismatch)")]
    DecryptionFailed,

    #[error("key derivation failed")]
    KeyDerivationFailed,

    #[error("attachment integrity check failed (SHA-256 mismatch)")]
    IntegrityMismatch,

    #[error("device ID does not match public key")]
    DeviceIdMismatch,

    #[error("invalid encoding: {0}")]
    InvalidEncoding(String),
}

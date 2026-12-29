use std::sync::OnceLock;

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

/// Stored instead of a hash for accounts that only sign in with Google or Apple.
pub(crate) const NO_PASSWORD: &str = "";

/// Hashes a user password with Argon2id and a fresh CSPRNG salt.
pub(crate) fn hash_password(password: &str) -> Result<String, String> {
    if password.len() < 12 {
        return Err("password must be at least 12 characters".into());
    }
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("password hashing failed: {e}"))
}

/// Verifies a plaintext password against an Argon2id PHC string.
pub(crate) fn verify_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Takes as long as [`verify_password`], so response times do not reveal which accounts exist.
pub(crate) fn spend_verification_time(password: &str) {
    static UNUSED_HASH: OnceLock<String> = OnceLock::new();
    let hash =
        UNUSED_HASH.get_or_init(|| hash_password("no account uses this").unwrap_or_default());
    let _ = verify_password(password, hash);
}

/// Generates a 256-bit random bearer token and returns `(raw_token, sha256_hex_for_db)`.
/// Only the SHA-256 hash is stored in the database so a DB dump cannot hijack active sessions.
pub(crate) fn generate_session_token() -> (String, String) {
    let token = format!("rdio_{}", random_secret());
    let hash = hash_token(&token);
    (token, hash)
}

/// 256 random bits, safe to use in a URL.
pub(crate) fn random_secret() -> String {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    URL_SAFE_NO_PAD.encode(raw)
}

/// The PKCE `S256` challenge for `verifier` (RFC 7636).
pub(crate) fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Generates the code in an invite link. Whoever knows it can ask to join, so it must not be
/// guessable: 128 random bits.
pub(crate) fn generate_invite_code() -> String {
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    format!("rdio-{}", URL_SAFE_NO_PAD.encode(raw))
}

pub(crate) fn hash_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn invite_codes_made_together_share_nothing() {
        let codes: Vec<String> = (0..1000).map(|_| generate_invite_code()).collect();
        assert!(codes.iter().all(|code| code.len() == 27));
        // A code based on the time would start the same way every time.
        let beginnings: HashSet<&str> = codes.iter().map(|code| &code[5..13]).collect();
        assert_eq!(beginnings.len(), codes.len());
    }
}

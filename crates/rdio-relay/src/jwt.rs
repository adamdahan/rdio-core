//! The signed tokens that identify this relay to Apple.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    pkcs8::DecodePrivateKey,
};
use serde_json::{json, Value};

/// Reads an Apple `.p8` key. Some hosts store its line breaks as a backslash and an n.
pub(crate) fn parse_apple_key(pem: &str) -> Option<SigningKey> {
    SigningKey::from_pkcs8_pem(pem.replace("\\n", "\n").trim()).ok()
}

pub(crate) fn sign_es256(key: &SigningKey, key_id: &str, claims: &Value) -> String {
    let encode = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let unsigned = format!(
        "{}.{}",
        encode(&json!({ "alg": "ES256", "kid": key_id })),
        encode(claims),
    );
    let signature: Signature = key.sign(unsigned.as_bytes());
    format!(
        "{unsigned}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

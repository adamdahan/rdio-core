use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroize;

use crate::{
    error::CryptoError,
    keys::{ChannelKey, DeviceIdentity, DevicePublicIdentity, WorkspaceRootKey},
};

const DOMAIN_PAIRING_REQ: &[u8] = b"rdio.sh/v1/pairing-req";
const DOMAIN_PAIRING_SAS: &[u8] = b"rdio.sh/v1/pairing-sas";
const DOMAIN_PAIRING_WRAP: &[u8] = b"rdio.sh/v1/pairing-wrap";
const DOMAIN_PAIRING_AAD: &[u8] = b"rdio.sh/v1/pairing-aad";
const DOMAIN_PAIRING_SIG: &[u8] = b"rdio.sh/v1/pairing-sig";
const DOMAIN_CHAN_GRANT_WRAP: &[u8] = b"rdio.sh/v1/channel-grant-wrap";
const DOMAIN_CHAN_GRANT_AAD: &[u8] = b"rdio.sh/v1/channel-grant-aad";
const DOMAIN_CHAN_GRANT_SIG: &[u8] = b"rdio.sh/v1/channel-grant-sig";

/// Signed request published by a new device wishing to join a workspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingRequest {
    pub public_identity: DevicePublicIdentity,
    pub device_label: String,
    pub signature_b64: String,
}

impl PairingRequest {
    pub fn create(identity: &DeviceIdentity, device_label: impl Into<String>) -> Self {
        let public_identity = identity.public_identity();
        let device_label = device_label.into();
        let msg = pairing_req_bytes(&public_identity, &device_label);
        let sig = identity.signing_key().sign(&msg);
        Self {
            public_identity,
            device_label,
            signature_b64: B64.encode(sig.to_bytes()),
        }
    }

    pub fn verify(&self) -> Result<(), CryptoError> {
        let vk = self.public_identity.verifying_key()?;
        let sig_vec = B64
            .decode(&self.signature_b64)
            .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
        let sig_bytes: [u8; 64] =
            sig_vec
                .try_into()
                .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
                    expected: 64,
                    actual: v.len(),
                })?;
        let sig = Signature::from_bytes(&sig_bytes);
        let msg = pairing_req_bytes(&self.public_identity, &self.device_label);
        vk.verify_strict(&msg, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }
}

/// Computes a symmetric, human-verifiable Short Authentication String (SAS)
/// formatted as 6 groups of 4 decimal digits (e.g. `4821-0934-7712-5501-2390-8841`).
/// Both devices display the exact same string so users can rule out a MITM attack.
pub fn compute_safety_number(pk_a: &[u8; 32], pk_b: &[u8; 32]) -> String {
    let (first, second) = if pk_a <= pk_b {
        (pk_a, pk_b)
    } else {
        (pk_b, pk_a)
    };
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_PAIRING_SAS);
    hasher.update(first);
    hasher.update(second);
    let digest = hasher.finalize();

    let mut groups = Vec::with_capacity(6);
    for i in 0..6 {
        let val = u32::from_be_bytes([
            digest[i * 4],
            digest[i * 4 + 1],
            digest[i * 4 + 2],
            digest[i * 4 + 3],
        ]) % 10_000;
        groups.push(format!("{val:04}"));
    }
    groups.join("-")
}

/// Encrypted, signed workspace key bundle sent from an approving device to a newly paired device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingBundle {
    pub workspace_id: String,
    pub key_epoch: u32,
    pub approver_device_id: String,
    pub requester_device_id: String,
    pub ephemeral_x25519_public: [u8; 32],
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub signature_b64: String,
}

#[derive(Serialize, Deserialize)]
struct PairingSecretPayload {
    workspace_id: String,
    key_epoch: u32,
    workspace_root_key: [u8; 32],
}

/// Approves a verified `PairingRequest` and wraps `workspace_key` via ephemeral X25519 ECDH + XChaCha20-Poly1305.
pub fn create_pairing_bundle(
    approver: &DeviceIdentity,
    request: &PairingRequest,
    workspace_id: &str,
    key_epoch: u32,
    workspace_key: &WorkspaceRootKey,
) -> Result<PairingBundle, CryptoError> {
    request.verify()?;

    let approver_id = approver.device_id();
    let requester_id = &request.public_identity.device_id;

    let eph_secret = EphemeralSecret::random_from_rng(OsRng);
    let eph_public = X25519PublicKey::from(&eph_secret);
    let shared = eph_secret.diffie_hellman(&request.public_identity.x25519_key());

    let mut wrap_key = derive_wrap_key(shared.as_bytes(), &approver_id, requester_id)?;

    let mut payload = PairingSecretPayload {
        workspace_id: workspace_id.to_owned(),
        key_epoch,
        workspace_root_key: *workspace_key.as_bytes(),
    };
    let mut plaintext =
        serde_json::to_vec(&payload).map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    payload.workspace_root_key.zeroize();

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = pairing_aad(
        workspace_id,
        key_epoch,
        &approver_id,
        requester_id,
        &eph_public.to_bytes(),
    );

    let cipher = XChaCha20Poly1305::new((&wrap_key).into());
    let enc_res = cipher.encrypt(
        XNonce::from_slice(&nonce_bytes),
        Payload {
            msg: &plaintext,
            aad: &aad,
        },
    );
    wrap_key.zeroize();
    plaintext.zeroize();
    let ciphertext = enc_res.map_err(|_| CryptoError::EncryptionFailed)?;

    let sig_input = pairing_sig_input(&aad, &nonce_bytes, &ciphertext);
    let signature = approver.signing_key().sign(&sig_input);

    Ok(PairingBundle {
        workspace_id: workspace_id.to_owned(),
        key_epoch,
        approver_device_id: approver_id,
        requester_device_id: requester_id.clone(),
        ephemeral_x25519_public: eph_public.to_bytes(),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(&ciphertext),
        signature_b64: B64.encode(signature.to_bytes()),
    })
}

/// Verifies `approver_public`'s signature and unwraps `(workspace_id, key_epoch, WorkspaceRootKey)`.
pub fn open_pairing_bundle(
    requester: &DeviceIdentity,
    approver_public: &DevicePublicIdentity,
    bundle: &PairingBundle,
) -> Result<(String, u32, WorkspaceRootKey), CryptoError> {
    let approver_vk = approver_public.verifying_key()?;
    if approver_public.device_id != bundle.approver_device_id
        || requester.device_id() != bundle.requester_device_id
    {
        return Err(CryptoError::DeviceIdMismatch);
    }

    let nonce_vec = B64
        .decode(&bundle.nonce_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    let nonce_bytes: [u8; 24] =
        nonce_vec
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
                expected: 24,
                actual: v.len(),
            })?;
    let ciphertext = B64
        .decode(&bundle.ciphertext_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    let sig_vec = B64
        .decode(&bundle.signature_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    let sig_bytes: [u8; 64] =
        sig_vec
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
                expected: 64,
                actual: v.len(),
            })?;
    let signature = Signature::from_bytes(&sig_bytes);

    let aad = pairing_aad(
        &bundle.workspace_id,
        bundle.key_epoch,
        &bundle.approver_device_id,
        &bundle.requester_device_id,
        &bundle.ephemeral_x25519_public,
    );
    let sig_input = pairing_sig_input(&aad, &nonce_bytes, &ciphertext);
    approver_vk
        .verify_strict(&sig_input, &signature)
        .map_err(|_| CryptoError::SignatureVerificationFailed)?;

    let eph_pk = X25519PublicKey::from(bundle.ephemeral_x25519_public);
    let shared = requester.x25519_secret().diffie_hellman(&eph_pk);
    let mut wrap_key = derive_wrap_key(
        shared.as_bytes(),
        &bundle.approver_device_id,
        &bundle.requester_device_id,
    )?;

    let cipher = XChaCha20Poly1305::new((&wrap_key).into());
    let dec_res = cipher.decrypt(
        XNonce::from_slice(&nonce_bytes),
        Payload {
            msg: &ciphertext,
            aad: &aad,
        },
    );
    wrap_key.zeroize();
    let mut plaintext = dec_res.map_err(|_| CryptoError::DecryptionFailed)?;

    let mut parsed: PairingSecretPayload = serde_json::from_slice(&plaintext)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    plaintext.zeroize();

    if parsed.workspace_id != bundle.workspace_id || parsed.key_epoch != bundle.key_epoch {
        parsed.workspace_root_key.zeroize();
        return Err(CryptoError::DecryptionFailed);
    }
    let root_key = WorkspaceRootKey::from_bytes(parsed.workspace_root_key);
    parsed.workspace_root_key.zeroize();
    Ok((parsed.workspace_id, parsed.key_epoch, root_key))
}

fn pairing_req_bytes(pub_id: &DevicePublicIdentity, label: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN_PAIRING_REQ.len() + 64 + label.len());
    out.extend_from_slice(DOMAIN_PAIRING_REQ);
    out.extend_from_slice(&pub_id.ed25519_public);
    out.extend_from_slice(&pub_id.x25519_public);
    out.extend_from_slice(label.as_bytes());
    out
}

fn derive_wrap_key(
    shared_secret: &[u8; 32],
    approver_id: &str,
    requester_id: &str,
) -> Result<[u8; 32], CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(DOMAIN_PAIRING_WRAP), shared_secret);
    let mut info = Vec::with_capacity(approver_id.len() + requester_id.len() + 1);
    info.extend_from_slice(approver_id.as_bytes());
    info.push(b':');
    info.extend_from_slice(requester_id.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(okm)
}

fn pairing_aad(
    workspace_id: &str,
    key_epoch: u32,
    approver_id: &str,
    requester_id: &str,
    eph_pk: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(DOMAIN_PAIRING_AAD);
    out.extend_from_slice(workspace_id.as_bytes());
    out.push(0);
    out.extend_from_slice(&key_epoch.to_be_bytes());
    out.extend_from_slice(approver_id.as_bytes());
    out.push(0);
    out.extend_from_slice(requester_id.as_bytes());
    out.push(0);
    out.extend_from_slice(eph_pk);
    out
}

fn pairing_sig_input(aad: &[u8], nonce: &[u8; 24], ciphertext: &[u8]) -> Vec<u8> {
    let aad_hash = Sha256::digest(aad);
    let ct_hash = Sha256::digest(ciphertext);
    let mut out = Vec::with_capacity(DOMAIN_PAIRING_SIG.len() + 32 + 24 + 32);
    out.extend_from_slice(DOMAIN_PAIRING_SIG);
    out.extend_from_slice(&aad_hash);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct_hash);
    out
}

/// Pairwise X25519-wrapped, Ed25519-signed grant of ONE independent `ChannelKey` to a teammate
/// or external agent device. Grants access ONLY to `(workspace_id, channel_id, key_epoch)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelKeyGrant {
    pub workspace_id: String,
    pub channel_id: String,
    pub key_epoch: u32,
    pub grantor_device_id: String,
    pub recipient_device_id: String,
    pub ephemeral_x25519_public: [u8; 32],
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub signature_b64: String,
}

#[derive(Serialize, Deserialize)]
struct ChannelGrantSecretPayload {
    workspace_id: String,
    channel_id: String,
    key_epoch: u32,
    channel_key: [u8; 32],
}

/// Wraps a single `ChannelKey` for `recipient` (e.g., a friend's Grokbot) using ephemeral X25519 ECDH.
/// The recipient mathematically cannot derive keys for any other channel in the workspace.
pub fn create_channel_key_grant(
    grantor: &DeviceIdentity,
    recipient: &DevicePublicIdentity,
    workspace_id: &str,
    channel_id: &str,
    key_epoch: u32,
    channel_key: &ChannelKey,
) -> Result<ChannelKeyGrant, CryptoError> {
    let _ = recipient.verifying_key()?;
    let grantor_id = grantor.device_id();
    let recipient_id = &recipient.device_id;

    let eph_secret = EphemeralSecret::random_from_rng(OsRng);
    let eph_public = X25519PublicKey::from(&eph_secret);
    let shared = eph_secret.diffie_hellman(&recipient.x25519_key());
    let mut wrap_key =
        derive_channel_grant_wrap_key(shared.as_bytes(), &grantor_id, recipient_id, channel_id)?;

    let mut payload = ChannelGrantSecretPayload {
        workspace_id: workspace_id.to_owned(),
        channel_id: channel_id.to_owned(),
        key_epoch,
        channel_key: *channel_key.as_bytes(),
    };
    let mut plaintext =
        serde_json::to_vec(&payload).map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    payload.channel_key.zeroize();

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = channel_grant_aad(
        workspace_id,
        channel_id,
        key_epoch,
        &grantor_id,
        recipient_id,
        &eph_public.to_bytes(),
    );

    let cipher = XChaCha20Poly1305::new((&wrap_key).into());
    let enc_res = cipher.encrypt(
        XNonce::from_slice(&nonce_bytes),
        Payload {
            msg: &plaintext,
            aad: &aad,
        },
    );
    wrap_key.zeroize();
    plaintext.zeroize();
    let ciphertext = enc_res.map_err(|_| CryptoError::EncryptionFailed)?;

    let sig_input = channel_grant_sig_input(&aad, &nonce_bytes, &ciphertext);
    let signature = grantor.signing_key().sign(&sig_input);

    Ok(ChannelKeyGrant {
        workspace_id: workspace_id.to_owned(),
        channel_id: channel_id.to_owned(),
        key_epoch,
        grantor_device_id: grantor_id,
        recipient_device_id: recipient_id.clone(),
        ephemeral_x25519_public: eph_public.to_bytes(),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(&ciphertext),
        signature_b64: B64.encode(signature.to_bytes()),
    })
}

/// Strictly verifies `grantor_public`'s Ed25519 signature and unwraps the single `ChannelKey`.
pub fn open_channel_key_grant(
    recipient: &DeviceIdentity,
    grantor_public: &DevicePublicIdentity,
    grant: &ChannelKeyGrant,
) -> Result<(String, String, u32, ChannelKey), CryptoError> {
    let grantor_vk = grantor_public.verifying_key()?;
    if grantor_public.device_id != grant.grantor_device_id
        || recipient.device_id() != grant.recipient_device_id
    {
        return Err(CryptoError::DeviceIdMismatch);
    }

    let nonce_vec = B64
        .decode(&grant.nonce_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    let nonce_bytes: [u8; 24] =
        nonce_vec
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
                expected: 24,
                actual: v.len(),
            })?;
    let ciphertext = B64
        .decode(&grant.ciphertext_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    let sig_vec = B64
        .decode(&grant.signature_b64)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    let sig_bytes: [u8; 64] =
        sig_vec
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength {
                expected: 64,
                actual: v.len(),
            })?;
    let signature = Signature::from_bytes(&sig_bytes);

    let aad = channel_grant_aad(
        &grant.workspace_id,
        &grant.channel_id,
        grant.key_epoch,
        &grant.grantor_device_id,
        &grant.recipient_device_id,
        &grant.ephemeral_x25519_public,
    );
    let sig_input = channel_grant_sig_input(&aad, &nonce_bytes, &ciphertext);
    grantor_vk
        .verify_strict(&sig_input, &signature)
        .map_err(|_| CryptoError::SignatureVerificationFailed)?;

    let eph_pk = X25519PublicKey::from(grant.ephemeral_x25519_public);
    let shared = recipient.x25519_secret().diffie_hellman(&eph_pk);
    let mut wrap_key = derive_channel_grant_wrap_key(
        shared.as_bytes(),
        &grant.grantor_device_id,
        &grant.recipient_device_id,
        &grant.channel_id,
    )?;

    let cipher = XChaCha20Poly1305::new((&wrap_key).into());
    let dec_res = cipher.decrypt(
        XNonce::from_slice(&nonce_bytes),
        Payload {
            msg: &ciphertext,
            aad: &aad,
        },
    );
    wrap_key.zeroize();
    let mut plaintext = dec_res.map_err(|_| CryptoError::DecryptionFailed)?;

    let mut parsed: ChannelGrantSecretPayload = serde_json::from_slice(&plaintext)
        .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
    plaintext.zeroize();

    if parsed.workspace_id != grant.workspace_id
        || parsed.channel_id != grant.channel_id
        || parsed.key_epoch != grant.key_epoch
    {
        parsed.channel_key.zeroize();
        return Err(CryptoError::DecryptionFailed);
    }
    let ch_key = ChannelKey::from_bytes(parsed.channel_key);
    parsed.channel_key.zeroize();
    Ok((
        parsed.workspace_id,
        parsed.channel_id,
        parsed.key_epoch,
        ch_key,
    ))
}

fn derive_channel_grant_wrap_key(
    shared_secret: &[u8; 32],
    grantor_id: &str,
    recipient_id: &str,
    channel_id: &str,
) -> Result<[u8; 32], CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(DOMAIN_CHAN_GRANT_WRAP), shared_secret);
    let mut info = Vec::with_capacity(grantor_id.len() + recipient_id.len() + channel_id.len() + 2);
    info.extend_from_slice(grantor_id.as_bytes());
    info.push(b':');
    info.extend_from_slice(recipient_id.as_bytes());
    info.push(b':');
    info.extend_from_slice(channel_id.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(okm)
}

fn channel_grant_aad(
    workspace_id: &str,
    channel_id: &str,
    key_epoch: u32,
    grantor_id: &str,
    recipient_id: &str,
    eph_pk: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(DOMAIN_CHAN_GRANT_AAD);
    out.extend_from_slice(workspace_id.as_bytes());
    out.push(0);
    out.extend_from_slice(channel_id.as_bytes());
    out.push(0);
    out.extend_from_slice(&key_epoch.to_be_bytes());
    out.extend_from_slice(grantor_id.as_bytes());
    out.push(0);
    out.extend_from_slice(recipient_id.as_bytes());
    out.push(0);
    out.extend_from_slice(eph_pk);
    out
}

fn channel_grant_sig_input(aad: &[u8], nonce: &[u8; 24], ciphertext: &[u8]) -> Vec<u8> {
    let aad_hash = Sha256::digest(aad);
    let ct_hash = Sha256::digest(ciphertext);
    let mut out = Vec::with_capacity(DOMAIN_CHAN_GRANT_SIG.len() + 32 + 24 + 32);
    out.extend_from_slice(DOMAIN_CHAN_GRANT_SIG);
    out.extend_from_slice(&aad_hash);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct_hash);
    out
}

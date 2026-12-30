//! Audited zero-knowledge E2EE primitives for `rdio` (`rdio.sh`).
//!
//! See `docs/CRYPTOGRAPHY.md` for the formal specification.

pub mod channel_wrap;
pub mod envelope;
pub mod error;
pub mod keys;
pub mod owner;
pub mod pairing;
pub mod rotation;
pub mod update;

pub use channel_wrap::{
    unwrap_channel_key, wrap_channel_key, ChannelKeyContext, WrappedChannelKey,
};
pub use envelope::{
    decrypt_attachment, decrypt_message, encrypt_attachment, encrypt_message,
    unwrap_attachment_key_for_device, wrap_attachment_key_for_device,
    EncryptedAttachmentDescriptor, EncryptedMessageEnvelope, MessageContext, WrappedAttachmentKey,
    PROTOCOL_VERSION,
};
pub use error::CryptoError;
pub use keys::{
    derive_device_id, AttachmentKey, ChannelKey, DeviceIdentity, DevicePublicIdentity, EpochKey,
    WorkspaceRootKey,
};
pub use owner::{
    approval_request_sha256_hex, decode_owner_pubkey, decode_sealed_owner_challenge,
    endorsed_key_proof_payload, grant_signing_payload, hardware_challenge_message,
    new_hardware_challenge, owner_approval_signing_payload, owner_endorsement_signing_payload,
    owner_key_fingerprint, owner_keys_safety_number, owner_signing_payload, seal_new_owner_key,
    sign_with_owner_seed, sign_with_sealed_owner_key, verify_owner_signature, SealedOwnerKey,
};
pub use pairing::{
    compute_safety_number, create_channel_key_grant, create_pairing_bundle,
    generate_enrollment_nonce, open_channel_key_grant, open_pairing_bundle, sign_invite_enrollment,
    verify_invite_enrollment, ChannelKeyGrant, PairingBundle, PairingRequest,
};
pub use rotation::{
    create_new_key_bundle, sign_device_keys, unwrap_former_root_key, verify_device_keys,
    wrap_former_root_key, FormerRootKeyContext, WrappedRootKey,
};
pub use update::{
    decode_release_pubkey, decode_sha256_hex, encode_sha256_hex, generate_release_signing_key,
    is_newer_version, parse_semver, release_key_fingerprint, sha256_bytes_hex,
    sign_update_manifest, update_manifest_signing_payload, verify_artifact_sha256,
    verify_update_manifest, verify_update_manifest_with_keys, ReleaseSigningKey,
    ReleaseVerifyingKey, SemVer, SignedUpdateManifest, UpdateManifest, UpdatePlatformArtifact,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn message_round_trip_and_aad_tamper_resistance() {
        let sender = DeviceIdentity::generate();
        let ws_key = WorkspaceRootKey::generate();
        let ch_key = ws_key.derive_channel_key("ws-1", "macs", 0).unwrap();

        let ctx = MessageContext {
            workspace_id: "ws-1",
            channel_id: "macs",
            message_id: "msg-001",
            sender_device_id: &sender.device_id(),
            key_epoch: 0,
        };

        let env = encrypt_message(&ch_key, &sender, &ctx, b"hello from mac-mini").unwrap();
        let vk = sender.public_identity().verifying_key().unwrap();
        let pt = decrypt_message(&ch_key, &vk, &env).unwrap();
        assert_eq!(pt, b"hello from mac-mini");

        // Transplanting ciphertext to another channel MUST fail
        let mut wrong_chan = env.clone();
        wrong_chan.channel_id = "general".into();
        assert!(decrypt_message(&ch_key, &vk, &wrong_chan).is_err());

        // Changing workspace_id MUST fail
        let mut wrong_ws = env.clone();
        wrong_ws.workspace_id = "ws-2".into();
        assert!(decrypt_message(&ch_key, &vk, &wrong_ws).is_err());

        // Changing message_id MUST fail
        let mut wrong_mid = env.clone();
        wrong_mid.message_id = "msg-999".into();
        assert!(decrypt_message(&ch_key, &vk, &wrong_mid).is_err());

        // Forging with a different sender key MUST fail
        let imposter = DeviceIdentity::generate();
        let imposter_vk = imposter.public_identity().verifying_key().unwrap();
        assert_eq!(
            decrypt_message(&ch_key, &imposter_vk, &env),
            Err(CryptoError::SignatureVerificationFailed)
        );

        // Wrong channel key MUST fail
        let other_ch_key = ws_key.derive_channel_key("ws-1", "overnight", 0).unwrap();
        assert_eq!(
            decrypt_message(&other_ch_key, &vk, &env),
            Err(CryptoError::DecryptionFailed)
        );
    }

    #[test]
    fn attachment_encryption_and_integrity_check() {
        let png = b"\x89PNG\r\n\x1a\nfake-screenshot-bytes";
        let (ct, desc) = encrypt_attachment("ws-1", "blob-42", png).unwrap();
        assert_ne!(ct.as_slice(), png.as_slice());

        let pt = decrypt_attachment("ws-1", "blob-42", &ct, &desc).unwrap();
        assert_eq!(pt, png);

        // Tampering with even 1 bit of ciphertext MUST fail SHA-256 check
        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert_eq!(
            decrypt_attachment("ws-1", "blob-42", &tampered, &desc),
            Err(CryptoError::IntegrityMismatch)
        );

        // Transplanting blob to a different blob_id MUST fail AAD check
        assert_eq!(
            decrypt_attachment("ws-1", "blob-99", &ct, &desc),
            Err(CryptoError::DecryptionFailed)
        );
    }

    #[test]
    fn device_wrapped_attachment_key_decrypts_only_on_intended_recipient_device() {
        let target = DeviceIdentity::generate();
        let bystander = DeviceIdentity::generate();
        let secret = b"provisioning-csr-or-1-to-1-secret";
        let (ct, mut desc) = encrypt_attachment("ws-1", "blob-secret", secret).unwrap();

        let wrapped = wrap_attachment_key_for_device(
            "ws-1",
            "blob-secret",
            &desc.key_b64,
            &target.public_identity(),
        )
        .unwrap();
        // Bystander cannot unwrap.
        assert_eq!(
            unwrap_attachment_key_for_device("ws-1", "blob-secret", &wrapped, &bystander),
            Err(CryptoError::DeviceIdMismatch)
        );
        // Even if bystander tampers recipient_device_id to its own id, AEAD/DH fails.
        let mut tampered = wrapped.clone();
        tampered.recipient_device_id = bystander.device_id();
        assert_eq!(
            unwrap_attachment_key_for_device("ws-1", "blob-secret", &tampered, &bystander),
            Err(CryptoError::DecryptionFailed)
        );
        // Wrong blob_id fails AAD.
        assert_eq!(
            unwrap_attachment_key_for_device("ws-1", "blob-other", &wrapped, &target),
            Err(CryptoError::DecryptionFailed)
        );
        // Intended recipient unwraps and decrypts cleanly.
        let recovered_key =
            unwrap_attachment_key_for_device("ws-1", "blob-secret", &wrapped, &target).unwrap();
        desc.key_b64 = recovered_key;
        assert_eq!(
            decrypt_attachment("ws-1", "blob-secret", &ct, &desc).unwrap(),
            secret
        );
    }

    #[test]
    fn device_pairing_ecdh_and_symmetric_sas() {
        let mbp = DeviceIdentity::generate();
        let mini = DeviceIdentity::generate();
        let ws_key = WorkspaceRootKey::generate();

        // Safety numbers are symmetric on both machines
        let sas_mbp = compute_safety_number(
            &mbp.public_identity().ed25519_public,
            &mini.public_identity().ed25519_public,
        );
        let sas_mini = compute_safety_number(
            &mini.public_identity().ed25519_public,
            &mbp.public_identity().ed25519_public,
        );
        assert_eq!(sas_mbp, sas_mini);
        assert_eq!(sas_mbp.len(), 29); // 6*4 + 5 hyphens

        let req = PairingRequest::create(&mini, "Mac mini");
        req.verify().unwrap();

        let bundle = create_pairing_bundle(&mbp, &req, "ws-alpha", 3, &ws_key).unwrap();
        let (ws_id, epoch, unwrapped) =
            open_pairing_bundle(&mini, &mbp.public_identity(), &bundle).unwrap();
        assert_eq!(ws_id, "ws-alpha");
        assert_eq!(epoch, 3);
        assert_eq!(unwrapped.as_bytes(), ws_key.as_bytes());

        // Third-party device cannot unwrap bundle
        let eavesdropper = DeviceIdentity::generate();
        assert!(open_pairing_bundle(&eavesdropper, &mbp.public_identity(), &bundle).is_err());
    }

    #[test]
    fn secrets_are_redacted_in_debug_output() {
        let id = DeviceIdentity::generate();
        let ws = WorkspaceRootKey::generate();
        assert!(format!("{id:?}").contains("REDACTED"));
        assert!(format!("{ws:?}").contains("REDACTED"));
    }

    #[test]
    fn cross_teammate_channel_key_grant_isolates_other_channels() {
        let adam = DeviceIdentity::generate();
        let alex_grokbot = DeviceIdentity::generate();

        // Private channel key vs independent shared channel key
        let private_key = ChannelKey::generate();
        let shared_key = ChannelKey::generate();

        let grant = create_channel_key_grant(
            &adam,
            &alex_grokbot.public_identity(),
            "ws-adam",
            "adam-x-alex",
            0,
            &shared_key,
        )
        .unwrap();

        let (ws_id, ch_id, epoch, unwrapped) =
            open_channel_key_grant(&alex_grokbot, &adam.public_identity(), &grant).unwrap();
        assert_eq!(ws_id, "ws-adam");
        assert_eq!(ch_id, "adam-x-alex");
        assert_eq!(epoch, 0);
        assert_eq!(unwrapped.as_bytes(), shared_key.as_bytes());

        // Alex's Grokbot can decrypt messages in #adam-x-alex
        let shared_ctx = MessageContext {
            workspace_id: "ws-adam",
            channel_id: "adam-x-alex",
            message_id: "m-1",
            sender_device_id: &adam.device_id(),
            key_epoch: 0,
        };
        let shared_env = encrypt_message(&shared_key, &adam, &shared_ctx, b"api spec v2").unwrap();
        let adam_vk = adam.public_identity().verifying_key().unwrap();
        assert_eq!(
            decrypt_message(&unwrapped, &adam_vk, &shared_env).unwrap(),
            b"api spec v2"
        );

        // Alex's Grokbot CANNOT decrypt Adam's private #macs channel
        let priv_ctx = MessageContext {
            workspace_id: "ws-adam",
            channel_id: "macs",
            message_id: "m-2",
            sender_device_id: &adam.device_id(),
            key_epoch: 0,
        };
        let priv_env = encrypt_message(&private_key, &adam, &priv_ctx, b"private note").unwrap();
        assert_eq!(
            decrypt_message(&unwrapped, &adam_vk, &priv_env),
            Err(CryptoError::DecryptionFailed)
        );
    }

    #[test]
    fn owner_attestation_signature_and_tamper_resistance() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        use ed25519_dalek::Signer as _;
        let owner = DeviceIdentity::generate();
        let pub_b64 = B64.encode(owner.public_identity().ed25519_public);
        let fp = owner_key_fingerprint(&owner.public_identity().ed25519_public);
        assert!(fp.starts_with("owner-"));
        assert_eq!(fp.len(), 20);

        let ts = "2026-12-27T16:30:00Z";
        let payload = owner_signing_payload(
            "ws-adam",
            "homebase",
            "adam",
            "@claude-mac-mini pull rdio-core and restart",
            None,
            ts,
        );
        let sig = owner.signing_key().sign(&payload);
        let sig_b64 = B64.encode(sig.to_bytes());

        assert!(verify_owner_signature(&pub_b64, &sig_b64, &payload).is_ok());

        // Transplanting signature to another channel MUST fail
        let wrong_chan = owner_signing_payload(
            "ws-adam",
            "other",
            "adam",
            "@claude-mac-mini pull rdio-core and restart",
            None,
            ts,
        );
        assert_eq!(
            verify_owner_signature(&pub_b64, &sig_b64, &wrong_chan),
            Err(CryptoError::SignatureVerificationFailed)
        );

        // Altering command body MUST fail
        let wrong_body = owner_signing_payload(
            "ws-adam",
            "homebase",
            "adam",
            "@claude-mac-mini rm -rf /",
            None,
            ts,
        );
        assert_eq!(
            verify_owner_signature(&pub_b64, &sig_b64, &wrong_body),
            Err(CryptoError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn owner_approval_binding_rejects_request_substitution_and_text_tampering() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        use ed25519_dalek::Signer as _;
        let owner = DeviceIdentity::generate();
        let pub_b64 = B64.encode(owner.public_identity().ed25519_public);
        let ts = "2026-12-28T01:25:00Z";

        let req_hash = approval_request_sha256_hex(
            "claude",
            Some("heroku deploy"),
            "Deploy rdio-web with $5/mo Postgres",
        );
        assert_eq!(req_hash.len(), 64);

        let payload = owner_approval_signing_payload(
            "ws-adam",
            "rdio.sh",
            "adam",
            "Approved command: heroku deploy",
            Some("heroku deploy"),
            "msg-req-42",
            &req_hash,
            ts,
        );
        let sig_b64 = B64.encode(owner.signing_key().sign(&payload).to_bytes());
        assert!(verify_owner_signature(&pub_b64, &sig_b64, &payload).is_ok());

        // Substituting a different request message_id MUST fail
        let wrong_id = owner_approval_signing_payload(
            "ws-adam",
            "rdio.sh",
            "adam",
            "Approved command: heroku deploy",
            Some("heroku deploy"),
            "msg-req-99",
            &req_hash,
            ts,
        );
        assert_eq!(
            verify_owner_signature(&pub_b64, &sig_b64, &wrong_id),
            Err(CryptoError::SignatureVerificationFailed)
        );

        // Altering even 1 character of the request text changes the hash and MUST fail
        let tampered_hash = approval_request_sha256_hex(
            "claude",
            Some("heroku deploy"),
            "Deploy rdio-web with $500/mo Postgres",
        );
        assert_ne!(tampered_hash, req_hash);
        let wrong_hash = owner_approval_signing_payload(
            "ws-adam",
            "rdio.sh",
            "adam",
            "Approved command: heroku deploy",
            Some("heroku deploy"),
            "msg-req-42",
            &tampered_hash,
            ts,
        );
        assert_eq!(
            verify_owner_signature(&pub_b64, &sig_b64, &wrong_hash),
            Err(CryptoError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn invite_enrollment_rejects_modified_keys_scope_and_noncontributory_x25519() {
        let joiner = DeviceIdentity::generate();
        let joiner_pub = joiner.public_identity();
        let attacker = DeviceIdentity::generate();
        let nonce = "0123456789abcdef0123456789abcdef";
        let exp = "2026-12-28T03:00:00Z";

        let sig = sign_invite_enrollment(
            &joiner,
            "rdio-inv-1",
            "ws-1",
            "shared-room",
            "alex-mac",
            nonce,
            exp,
        );

        // Valid signed enrollment verifies
        assert!(verify_invite_enrollment(
            &joiner_pub,
            "rdio-inv-1",
            "ws-1",
            "shared-room",
            "alex-mac",
            nonce,
            exp,
            &sig,
        )
        .is_ok());

        // Relay substituting X25519 key while keeping Ed25519 key (SAS bypass) MUST fail
        let mut swapped_x = joiner_pub.clone();
        swapped_x.x25519_public = attacker.public_identity().x25519_public;
        assert_eq!(
            verify_invite_enrollment(
                &swapped_x,
                "rdio-inv-1",
                "ws-1",
                "shared-room",
                "alex-mac",
                nonce,
                exp,
                &sig,
            ),
            Err(CryptoError::SignatureVerificationFailed)
        );

        // Substituting channel_id or workspace_id or invite_code MUST fail
        assert_eq!(
            verify_invite_enrollment(
                &joiner_pub,
                "rdio-inv-1",
                "ws-1",
                "other-room",
                "alex-mac",
                nonce,
                exp,
                &sig,
            ),
            Err(CryptoError::SignatureVerificationFailed)
        );

        // Non-contributory (low-order / all-zero) X25519 keys MUST be rejected in enrollment and grants
        let mut zero_x_pub = joiner_pub.clone();
        zero_x_pub.x25519_public = [0u8; 32];
        assert_eq!(
            verify_invite_enrollment(
                &zero_x_pub,
                "rdio-inv-1",
                "ws-1",
                "shared-room",
                "alex-mac",
                nonce,
                exp,
                &sig,
            ),
            Err(CryptoError::KeyDerivationFailed)
        );

        let inviter = DeviceIdentity::generate();
        let ch_key = WorkspaceRootKey::generate()
            .derive_channel_key("ws-1", "shared-room", 0)
            .unwrap();
        assert_eq!(
            create_channel_key_grant(&inviter, &zero_x_pub, "ws-1", "shared-room", 0, &ch_key),
            Err(CryptoError::KeyDerivationFailed)
        );

        // Low-order Curve25519 point [1, 0, ...] MUST also be rejected
        let mut low_order_pub = joiner_pub;
        let mut low_order = [0u8; 32];
        low_order[0] = 1;
        low_order_pub.x25519_public = low_order;
        assert_eq!(
            create_channel_key_grant(&inviter, &low_order_pub, "ws-1", "shared-room", 0, &ch_key),
            Err(CryptoError::KeyDerivationFailed)
        );
    }
}

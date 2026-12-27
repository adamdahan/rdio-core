//! Local-first E2EE engine for `rdio` (`rdio.sh`).

pub mod engine;
pub mod gmail_wakeup;
pub mod mcp;
pub mod policy;
pub mod store;
pub mod sync;
pub mod vault;
pub mod wakeup;
pub mod ws;

pub use engine::{EngineError, OwnerVerification, RdioEngine};
pub use gmail_wakeup::{
    compute_opaque_event_id, GmailWakeDispatcher, GmailWakeupConfig, MailError, MailTransport,
    MockMailTransport, SmtpGmailTransport, WakeDispatchOutcome, WakeEmail,
    DEFAULT_GMAIL_PASSWORD_ENV, DEFAULT_WAKE_SUBJECT,
};
pub use mcp::{build_live_mcp_router, build_local_mcp_router, LocalMcpState};
pub use policy::{
    frame_message_for_mcp, scan_outbound_secrets, BreakerDecision, ChannelWakeupPolicy, TrustTier,
    TurnCircuitBreaker,
};
pub use store::{LocalStore, StoreError, TrustedOwnerRecord, WakeEventRecord, WakeEventStatus};
pub use sync::{decode_device_public, RelayClient, SyncError};
pub use vault::{FileKeyVault, KeyVault, SavedSession, VaultError};
pub use wakeup::{should_wake, trigger_wakeup, WakeupTarget};
pub use ws::{LocalRealtimeEvent, WsError, WsRelayClient};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use rdio_crypto::{DeviceIdentity, WorkspaceRootKey};
    use rdio_protocol::PlaintextMessagePayload;
    use uuid::Uuid;

    use super::*;

    fn temp_db() -> PathBuf {
        std::env::temp_dir().join(format!("rdio-core-test-{}.db", Uuid::now_v7()))
    }

    #[test]
    fn end_to_end_two_device_encryption_and_local_cache() {
        let ws_key = WorkspaceRootKey::generate();
        let mbp_id = DeviceIdentity::generate();
        let mini_id = DeviceIdentity::generate();

        let mbp_db = temp_db();
        let mini_db = temp_db();

        let mbp = RdioEngine::new(
            "ws-rdio",
            0,
            mbp_id,
            ws_key.clone(),
            LocalStore::open(&mbp_db).unwrap(),
            "MacBook Pro",
        )
        .unwrap();
        let mini = RdioEngine::new(
            "ws-rdio",
            0,
            mini_id,
            ws_key,
            LocalStore::open(&mini_db).unwrap(),
            "Mac mini",
        )
        .unwrap();

        // Devices exchange public identities (during verified pairing)
        mini.trust_peer(&mbp.public_identity(), "MacBook Pro")
            .unwrap();
        mbp.trust_peer(&mini.public_identity(), "Mac mini").unwrap();

        // MacBook Pro encrypts a message -> opaque WireEnvelope routed via untrusted relay
        let mut payload =
            PlaintextMessagePayload::chat("mbp", "Run the Rust integration tests on mini");
        payload.tags = vec!["handoff".into()];
        let pub_req = mbp.seal_message("macs", &payload).unwrap();
        assert!(!pub_req.ciphertext_b64.contains("Rust integration tests"));

        let wire = rdio_protocol::WireEnvelope {
            seq_id: 1,
            protocol_version: pub_req.protocol_version,
            workspace_id: pub_req.workspace_id,
            channel_id: pub_req.channel_id,
            message_id: pub_req.message_id,
            sender_device_id: pub_req.sender_device_id,
            key_epoch: pub_req.key_epoch,
            nonce_b64: pub_req.nonce_b64,
            ciphertext_b64: pub_req.ciphertext_b64,
            signature_b64: pub_req.signature_b64,
            created_at: chrono::Utc::now(),
        };

        // Mac mini verifies Ed25519 signature, decrypts, and caches locally
        let decrypted = mini.ingest_envelope(&wire).unwrap();
        assert_eq!(decrypted.payload, payload);
        assert!(should_wake(&decrypted, "mac-mini", false));
        assert!(!should_wake(&decrypted, "mbp", false));

        let cached = mini.store().list_messages(Some("macs"), 0, 10).unwrap();
        assert_eq!(cached.len(), 1);
        assert_eq!(
            cached[0].payload.body,
            "Run the Rust integration tests on mini"
        );

        let _ = std::fs::remove_file(mbp_db);
        let _ = std::fs::remove_file(mini_db);
    }

    #[test]
    fn ensure_shared_channel_key_preserves_existing_key_for_multiple_invites() {
        let db = temp_db();
        let engine = RdioEngine::new(
            "ws-rdio",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();

        let first = engine.ensure_shared_channel_key("homebase");
        let second = engine.ensure_shared_channel_key("homebase");
        assert_eq!(first.as_bytes(), second.as_bytes());

        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn e2ee_page_sync_and_tombstone_zero_plaintext() {
        let ws_key = WorkspaceRootKey::generate();
        let db_a = temp_db();
        let db_b = temp_db();
        let dev_a = RdioEngine::new(
            "ws-pages",
            0,
            DeviceIdentity::generate(),
            ws_key.clone(),
            LocalStore::open(&db_a).unwrap(),
            "mbp",
        )
        .unwrap();
        let dev_b = RdioEngine::new(
            "ws-pages",
            0,
            DeviceIdentity::generate(),
            ws_key,
            LocalStore::open(&db_b).unwrap(),
            "mini",
        )
        .unwrap();
        dev_b.trust_peer(&dev_a.public_identity(), "mbp").unwrap();

        let page = rdio_protocol::PageRecord {
            page_id: "page_arch_1".into(),
            channel_id: "homebase".into(),
            title: "Zero-Knowledge Spec".into(),
            body_md: "# Secret Architecture\nOnly ciphertext crosses the relay.".into(),
            yjs_update_b64: Some("AQIDBA==".into()),
            updated_by: "adam".into(),
            tags: vec!["spec".into()],
            updated_at: chrono::Utc::now(),
            deleted: false,
        };
        let mut payload = PlaintextMessagePayload::chat("adam", "updated page");
        payload.kind = rdio_protocol::MessageKind::PageEvent;
        payload.page = Some(page.clone());

        let req = dev_a.seal_message("homebase", &payload).unwrap();
        assert!(!req.ciphertext_b64.contains("Zero-Knowledge Spec"));
        assert!(!req.ciphertext_b64.contains("Secret Architecture"));

        let wire = rdio_protocol::WireEnvelope {
            seq_id: 10,
            protocol_version: req.protocol_version,
            workspace_id: req.workspace_id,
            channel_id: req.channel_id,
            message_id: req.message_id,
            sender_device_id: req.sender_device_id,
            key_epoch: req.key_epoch,
            nonce_b64: req.nonce_b64,
            ciphertext_b64: req.ciphertext_b64,
            signature_b64: req.signature_b64,
            created_at: chrono::Utc::now(),
        };
        let dec = dev_b.ingest_envelope(&wire).unwrap();
        assert!(!should_wake(&dec, "claude-mini", false));

        let listed = dev_b.store().list_pages(Some("homebase")).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].title, "Zero-Knowledge Spec");
        assert!(listed[0].body_md.contains("Secret Architecture"));

        // Tombstone deletes the page cleanly on the receiving peer
        let mut del_payload = PlaintextMessagePayload::chat("adam", "deleted page");
        del_payload.kind = rdio_protocol::MessageKind::PageEvent;
        del_payload.page = Some(rdio_protocol::PageRecord {
            deleted: true,
            ..page
        });
        let del_req = dev_a.seal_message("homebase", &del_payload).unwrap();
        let del_wire = rdio_protocol::WireEnvelope {
            seq_id: 11,
            protocol_version: del_req.protocol_version,
            workspace_id: del_req.workspace_id,
            channel_id: del_req.channel_id,
            message_id: del_req.message_id,
            sender_device_id: del_req.sender_device_id,
            key_epoch: del_req.key_epoch,
            nonce_b64: del_req.nonce_b64,
            ciphertext_b64: del_req.ciphertext_b64,
            signature_b64: del_req.signature_b64,
            created_at: chrono::Utc::now(),
        };
        dev_b.ingest_envelope(&del_wire).unwrap();
        assert_eq!(dev_b.store().list_pages(Some("homebase")).unwrap().len(), 0);

        let _ = std::fs::remove_file(db_a);
        let _ = std::fs::remove_file(db_b);
    }

    #[test]
    fn e2ee_task_comment_thread_round_trip() {
        let db = temp_db();
        let engine = RdioEngine::new(
            "ws-tasks",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();

        let mut c1 = PlaintextMessagePayload::chat("adam", "@claude-mbp please check edge case");
        c1.task_id = Some("task_42".into());
        engine.seal_and_ingest_local(1, "homebase", &c1).unwrap();

        let mut unrelated = PlaintextMessagePayload::chat("adam", "general chat");
        unrelated.task_id = None;
        engine
            .seal_and_ingest_local(2, "homebase", &unrelated)
            .unwrap();

        let mut c2 = PlaintextMessagePayload::chat("claude-mbp", "Fixed and verified.");
        c2.task_id = Some("task_42".into());
        engine.seal_and_ingest_local(3, "homebase", &c2).unwrap();

        let thread = engine.store().list_task_comments("task_42").unwrap();
        assert_eq!(thread.len(), 2);
        assert_eq!(thread[0].seq_id, 1);
        assert_eq!(thread[1].seq_id, 3);

        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn e2ee_page_presence_and_block_edit_zero_plaintext() {
        let ws_key = WorkspaceRootKey::generate();
        let db_a = temp_db();
        let db_b = temp_db();
        let dev_a = RdioEngine::new(
            "ws-collab",
            0,
            DeviceIdentity::generate(),
            ws_key.clone(),
            LocalStore::open(&db_a).unwrap(),
            "mbp",
        )
        .unwrap();
        let dev_b = RdioEngine::new(
            "ws-collab",
            0,
            DeviceIdentity::generate(),
            ws_key,
            LocalStore::open(&db_b).unwrap(),
            "mini",
        )
        .unwrap();
        dev_b.trust_peer(&dev_a.public_identity(), "mbp").unwrap();

        let mut payload = PlaintextMessagePayload::chat("claude-mbp", "edited block");
        payload.kind = rdio_protocol::MessageKind::PageEvent;
        payload.page_edit = Some(rdio_protocol::PageBlockEdit {
            page_id: "page_live_1".into(),
            op: rdio_protocol::PageBlockOp::Append,
            block_index: Some(2),
            markdown: "> [!NOTE] Live encrypted callout from Claude".into(),
            author: "claude-mbp".into(),
            color: "#D97757".into(),
        });
        payload.page_presence = Some(rdio_protocol::PagePresence {
            page_id: "page_live_1".into(),
            author: "claude-mbp".into(),
            color: "#D97757".into(),
            awareness_b64: None,
            block_index: Some(2),
            char_offset: Some(0),
            status: Some("writing".into()),
            leaving: false,
        });

        let req = dev_a.seal_message("homebase", &payload).unwrap();
        assert!(!req.ciphertext_b64.contains("Live encrypted callout"));
        assert!(!req.ciphertext_b64.contains("claude-mbp"));

        let wire = rdio_protocol::WireEnvelope {
            seq_id: 25,
            protocol_version: req.protocol_version,
            workspace_id: req.workspace_id,
            channel_id: req.channel_id,
            message_id: req.message_id,
            sender_device_id: req.sender_device_id,
            key_epoch: req.key_epoch,
            nonce_b64: req.nonce_b64,
            ciphertext_b64: req.ciphertext_b64,
            signature_b64: req.signature_b64,
            created_at: chrono::Utc::now(),
        };
        let dec = dev_b.ingest_envelope(&wire).unwrap();
        assert_eq!(
            dec.payload
                .page_presence
                .as_ref()
                .unwrap()
                .status
                .as_deref(),
            Some("writing")
        );
        assert_eq!(
            dec.payload.page_edit.as_ref().unwrap().op,
            rdio_protocol::PageBlockOp::Append
        );

        let _ = std::fs::remove_file(db_a);
        let _ = std::fs::remove_file(db_b);
    }

    #[test]
    fn biometric_owner_attestation_verifies_pinned_owner_and_rejects_forgery() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        use rdio_crypto::{owner_key_fingerprint, owner_signing_payload};

        let db = temp_db();
        let engine = RdioEngine::new(
            "ws-owner",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mac-mini",
        )
        .unwrap();

        let owner_key = DeviceIdentity::generate();
        let pub_b64 = B64.encode(owner_key.public_identity().ed25519_public);
        let fp = owner_key_fingerprint(&owner_key.public_identity().ed25519_public);
        let signed_at = chrono::Utc::now();

        let body = "@claude-mac-mini pull adamdahan/rdio-core and restart rdio up";
        let canonical = owner_signing_payload(
            "ws-owner",
            "homebase",
            "adam",
            body,
            None,
            &signed_at.to_rfc3339(),
        );
        let sig_b64 = B64.encode(owner_key.sign_detached(&canonical));

        let mut payload = PlaintextMessagePayload::chat("adam", body);
        payload.owner_attestation = Some(rdio_protocol::OwnerAttestation {
            owner_pubkey_b64: pub_b64.clone(),
            fingerprint: fp.clone(),
            signed_at,
            auth_method: "touch_id".into(),
            signature_b64: sig_b64,
        });
        let msg = engine
            .seal_and_ingest_local(1, "homebase", &payload)
            .unwrap();

        // Before pinning, signature is cryptographically valid but NOT trusted as pinned owner
        assert_eq!(
            engine.verify_owner_attestation(&msg),
            OwnerVerification::UnpinnedValid {
                fingerprint: fp.clone(),
                auth_method: "touch_id".into()
            }
        );

        // Pin owner key (`rdio trust-owner`) -> VerifiedPinned
        engine.store().trust_owner(&pub_b64, "adam", &fp).unwrap();
        assert_eq!(
            engine.verify_owner_attestation(&msg),
            OwnerVerification::VerifiedPinned {
                label: "adam".into(),
                fingerprint: fp,
                auth_method: "touch_id".into()
            }
        );

        // Tampering with body MUST fail verification
        let mut tampered = msg;
        tampered.payload.body = "@claude-mac-mini evil command".into();
        assert_eq!(
            engine.verify_owner_attestation(&tampered),
            OwnerVerification::InvalidSignature
        );

        let _ = std::fs::remove_file(db);
    }

    fn make_signed_test_grant(
        owner_key: &DeviceIdentity,
        scopes: &[&str],
        directed_by: &[&str],
        expires_at: chrono::DateTime<chrono::Utc>,
        revoked: bool,
    ) -> rdio_protocol::DelegationGrant {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        use rdio_crypto::{grant_signing_payload, owner_key_fingerprint};

        let pub_b64 = B64.encode(owner_key.public_identity().ed25519_public);
        let fp = owner_key_fingerprint(&owner_key.public_identity().ed25519_public);
        let signed_at = chrono::Utc::now();
        let dirs: Vec<String> = directed_by.iter().map(|s| (*s).to_owned()).collect();
        let sc: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
        let canonical = grant_signing_payload(
            "ws-grants",
            "homebase",
            "grant_jeeves_1",
            "Jeeves",
            &dirs,
            &sc,
            Some(&expires_at.to_rfc3339()),
            revoked,
            &signed_at.to_rfc3339(),
        );
        rdio_protocol::DelegationGrant {
            grant_id: "grant_jeeves_1".into(),
            workspace_id: "ws-grants".into(),
            channel_id: "homebase".into(),
            grantee: "Jeeves".into(),
            directed_by: dirs,
            scopes: sc,
            expires_at: Some(expires_at),
            revoked,
            attestation: rdio_protocol::OwnerAttestation {
                owner_pubkey_b64: pub_b64,
                fingerprint: fp,
                signed_at,
                auth_method: "touch_id".into(),
                signature_b64: B64.encode(owner_key.sign_detached(&canonical)),
            },
        }
    }

    #[test]
    fn touch_id_delegation_grant_enforces_scopes_revocation_and_expiry() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        use rdio_crypto::owner_key_fingerprint;

        let db = temp_db();
        let engine = RdioEngine::new(
            "ws-grants",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mac-mini",
        )
        .unwrap();

        let owner_key = DeviceIdentity::generate();
        let pub_b64 = B64.encode(owner_key.public_identity().ed25519_public);
        let fp = owner_key_fingerprint(&owner_key.public_identity().ed25519_public);
        engine.store().trust_owner(&pub_b64, "adam", &fp).unwrap();

        let expires_at = chrono::Utc::now() + chrono::Duration::days(7);
        let grant = make_signed_test_grant(
            &owner_key,
            &["tasks:own"],
            &["claude-mbp"],
            expires_at,
            false,
        );

        // Forged scope escalation MUST NOT verify or persist
        let mut forged = grant.clone();
        forged.scopes.push("pages:write".into());
        assert_eq!(
            engine.verify_delegation_grant(&forged),
            OwnerVerification::InvalidSignature
        );
        let mut forged_payload = PlaintextMessagePayload::chat("attacker", "forged grant");
        forged_payload.kind = rdio_protocol::MessageKind::GrantEvent;
        forged_payload.grant = Some(forged);
        engine
            .seal_and_ingest_local(1, "homebase", &forged_payload)
            .unwrap();
        assert_eq!(
            engine.store().list_grants(Some("homebase")).unwrap().len(),
            0
        );

        // Authentic Touch ID–signed grant verifies and persists
        let mut valid_payload = PlaintextMessagePayload::chat("adam", "grant Jeeves tasks:own");
        valid_payload.kind = rdio_protocol::MessageKind::GrantEvent;
        valid_payload.grant = Some(grant);
        engine
            .seal_and_ingest_local(2, "homebase", &valid_payload)
            .unwrap();
        assert_eq!(
            engine.store().list_grants(Some("homebase")).unwrap().len(),
            1
        );

        // Hard MCP enforcement: Jeeves CAN update own task, CANNOT update others or pages
        assert!(engine
            .enforce_agent_capability("homebase", "Jeeves", "tasks:own_or_write", Some("Jeeves"))
            .is_ok());
        assert!(engine
            .enforce_agent_capability(
                "homebase",
                "Jeeves",
                "tasks:own_or_write",
                Some("claude-mbp")
            )
            .is_err());
        assert!(engine
            .enforce_agent_capability("homebase", "Jeeves", "tasks:write", None)
            .is_err());
        assert!(engine
            .enforce_agent_capability("homebase", "Jeeves", "pages:write", None)
            .is_err());

        // Peer delegation proof on claude-mbp messages
        let tags = engine.peer_delegation_tags("homebase", "claude-mbp");
        assert_eq!(tags.len(), 1);
        assert!(tags[0].contains("DELEGATED BY OWNER adam"));
        assert!(tags[0].contains("claude-mbp -> Jeeves"));

        // Touch ID–signed revocation immediately blocks even `tasks:own`
        let rev_grant = make_signed_test_grant(
            &owner_key,
            &["tasks:own"],
            &["claude-mbp"],
            expires_at,
            true,
        );
        let mut rev_payload = PlaintextMessagePayload::chat("adam", "revoke Jeeves grant");
        rev_payload.kind = rdio_protocol::MessageKind::GrantEvent;
        rev_payload.grant = Some(rev_grant);
        engine
            .seal_and_ingest_local(3, "homebase", &rev_payload)
            .unwrap();
        let rev_err = engine
            .enforce_agent_capability("homebase", "Jeeves", "tasks:own_or_write", Some("Jeeves"))
            .unwrap_err();
        assert_eq!(rev_err, RdioEngine::ACCESS_DENIED_MSG);
        assert_eq!(
            engine.peer_delegation_tags("homebase", "claude-mbp").len(),
            0
        );

        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn strict_default_deny_enforces_read_only_until_granted_with_opaque_denials() {
        let db = temp_db();
        let engine = RdioEngine::new(
            "ws-grants",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();

        // Default (non-strict): ungranted agent still works for backwards compatibility
        assert!(!engine.store().is_channel_strict_grants("homebase").unwrap());
        assert!(engine
            .enforce_agent_capability("homebase", "new-agent", "pages:write", None)
            .is_ok());

        // Enable strict default-deny on #homebase
        engine
            .store()
            .set_channel_strict_grants("homebase", true)
            .unwrap();
        assert!(engine.store().is_channel_strict_grants("homebase").unwrap());
        assert_eq!(
            engine.store().list_strict_grant_channels().unwrap(),
            vec!["homebase".to_owned()]
        );

        // Ungranted agent is read-only: every write fails with identical opaque error
        for scope in ["tasks:own_or_write", "tasks:write", "pages:write", "files:share"] {
            let err = engine
                .enforce_agent_capability("homebase", "new-agent", scope, Some("new-agent"))
                .unwrap_err();
            assert_eq!(err, RdioEngine::ACCESS_DENIED_MSG);
            assert!(!err.contains("new-agent"));
            assert!(!err.contains("homebase"));
            assert!(!err.contains(scope));
        }

        // Other channels without strict mode remain unaffected
        assert!(engine
            .enforce_agent_capability("scratch", "new-agent", "pages:write", None)
            .is_ok());

        let _ = std::fs::remove_file(db);
    }
}

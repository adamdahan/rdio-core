//! Local-first E2EE engine for `rdio` (`rdio.sh`).

pub mod account_deletion;
pub mod browser_sign_in;
pub mod channel_join;
pub mod device_pairing;
pub mod device_removal;
pub mod engine;
pub mod gmail_wakeup;
pub mod join_request;
pub mod kept_files;
pub mod mcp;
pub mod owner_messages;
pub mod pages;
pub mod policy;
pub mod sign_in;
pub mod store;
pub mod sync;
pub mod updater;
pub mod vault;
pub mod wakeup;
pub mod whats_new;
pub mod workspace_key;
pub mod workspace_keys;
pub mod workspaces;
pub mod ws;

pub use engine::{
    EndorsementDraft, EngineError, OfferedOwnerKey, OwnerKeyProgress, OwnerVerification,
    RdioEngine, RemovalError, StructuredVerification,
};
pub use gmail_wakeup::{
    compute_opaque_event_id, GmailWakeDispatcher, GmailWakeupConfig, MailError, MailTransport,
    MockMailTransport, SmtpGmailTransport, WakeDispatchOutcome, WakeEmail,
    DEFAULT_GMAIL_PASSWORD_ENV, DEFAULT_WAKE_SUBJECT,
};
pub use kept_files::{open_file, KeptFiles, KeptFilesLimits, OpenFileError};
pub use mcp::{
    build_live_mcp_router, build_local_mcp_router, AgentLivenessRecord, LocalMcpState,
    OpenWorkspace,
};
pub use owner_messages::approval_decision;
pub use policy::{
    find_outbound_secrets, frame_message_for_mcp, redact_outbound_secrets,
    scan_outbound_attachment, scan_outbound_secrets, BreakerDecision, ChannelWakeupPolicy,
    SecretMatch, TrustTier, TurnCircuitBreaker,
};
pub use store::{
    EndorsedOwnerKey, LocalStore, StoreError, TaskClaimError, TrustedOwnerRecord, WakeEventRecord,
    WakeEventStatus, LOCAL_WORKSPACE,
};
pub use sync::{
    decode_device_public, Billing, CatchUpReport, LostAccess, RelayClient, StorageOffer,
    StoragePlans, StorageSubscription, SyncEnvelopePage, SyncError, MAX_FILE_BYTES,
};
pub use updater::{
    check_for_update, current_platform_keys, download_verified_update, hash_installer_file,
    validate_artifact_filename, validate_manifest_freshness, validate_redirect_hop,
    validate_update_url, verify_and_select_update, verify_and_select_update_with_keys_at,
    verify_file_sha256, UpdateCheckOutcome, UpdaterConfig, UpdaterError, VerifiedUpdateCandidate,
    DEFAULT_BACKUP_RELEASE_PUBKEY_B64, DEFAULT_MANIFEST_TTL_DAYS, DEFAULT_RELEASE_PUBKEY_B64,
    DEFAULT_UPDATE_MANIFEST_URL, ENV_UPDATE_BACKUP_PUBKEY_B64, ENV_UPDATE_MANIFEST_URL,
    ENV_UPDATE_PUBKEY_B64, MAX_INSTALLER_BYTES, MAX_MANIFEST_BYTES, MAX_MANIFEST_TTL_DAYS,
};
pub use vault::{FileKeyVault, KeyVault, SavedSession, VaultError};
pub use wakeup::{should_wake, trigger_wakeup, WakeupTarget};
pub use whats_new::{
    extract_whats_new_media_id, validate_whats_new_base_url, CachedWhatsNewMedia, WhatsNewClient,
    WhatsNewConfig, WhatsNewError, WhatsNewMedia, WhatsNewMediaType, WhatsNewPost, WhatsNewState,
    WhatsNewStore, WhatsNewSyncOutcome, DEFAULT_WHATS_NEW_BASE_URL, ENV_WHATS_NEW_URL,
    MAX_WHATS_NEW_FEED_BYTES, MAX_WHATS_NEW_MEDIA_BYTES, MAX_WHATS_NEW_STORED_POSTS,
    MAX_WHATS_NEW_SYNC_PAGES, WHATS_NEW_FEED_FORMAT, WHATS_NEW_FEED_ROUTE, WHATS_NEW_MEDIA_PREFIX,
};
pub use workspace_key::{
    create_workspace_key, require_workspace_key, session_workspace_key, WorkspaceKeyError,
};
pub use workspace_keys::{WorkspaceKeys, WorkspaceKeysError};
pub use ws::{
    evaluate_delivery_ack_at, DeliveryAckReport, LocalRealtimeEvent, WsError, WsRelayClient,
};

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
            created_at: rdio_protocol::Timestamp::now(),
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
            slug: None,
            title: "Zero-Knowledge Spec".into(),
            body_md: "# Secret Architecture\nOnly ciphertext crosses the relay.".into(),
            yjs_update_b64: Some("AQIDBA==".into()),
            updated_by: "adam".into(),
            tags: vec!["spec".into()],
            updated_at: rdio_protocol::Timestamp::now(),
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
            created_at: rdio_protocol::Timestamp::now(),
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
            created_at: rdio_protocol::Timestamp::now(),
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

        let mut seed_42 = PlaintextMessagePayload::chat("adam", "seed task_42");
        seed_42.kind = rdio_protocol::MessageKind::TaskEvent;
        seed_42.task = Some(rdio_protocol::TaskRecord {
            task_id: "task_42".into(),
            channel_id: "homebase".into(),
            title: "Check edge case".into(),
            description: None,
            status: rdio_protocol::TaskStatus::Todo,
            assignee: Some("claude-mbp".into()),
            assigned_by: Some("adam".into()),
            assigned_at: Some(rdio_protocol::Timestamp::now()),
            priority: None,
            created_by: "adam".into(),
            source_seq_id: None,
            tags: vec![],
            updated_at: rdio_protocol::Timestamp::now(),
            deleted: false,
            revision: 1,
            claim: None,
            required_capabilities: Vec::new(),
            candidate_sha: None,
            ci_status: None,
            qa_status: None,
            artifact: None,
        });
        engine
            .seal_and_ingest_local(0, "homebase", &seed_42)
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
            expected_markdown: None,
            merge_mode: None,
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
            created_at: rdio_protocol::Timestamp::now(),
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
        let signed_at = rdio_protocol::Timestamp::now();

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
                auth_method: "touch_id".into(),
                endorser_fingerprint: None,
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
        expires_at: rdio_protocol::Timestamp,
        revoked: bool,
    ) -> rdio_protocol::DelegationGrant {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        use rdio_crypto::{grant_signing_payload, owner_key_fingerprint};

        let pub_b64 = B64.encode(owner_key.public_identity().ed25519_public);
        let fp = owner_key_fingerprint(&owner_key.public_identity().ed25519_public);
        let signed_at = rdio_protocol::Timestamp::now();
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

        let expires_at = rdio_protocol::Timestamp::now() + time::Duration::days(7);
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
        for scope in [
            "tasks:own_or_write",
            "tasks:write",
            "pages:write",
            "files:share",
        ] {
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

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cross_channel_task_and_page_injection_is_blocked() {
        let db = temp_db();
        let engine = RdioEngine::new(
            "ws-sec",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();

        let mut seed_task = PlaintextMessagePayload::chat("adam", "seed task");
        seed_task.kind = rdio_protocol::MessageKind::TaskEvent;
        seed_task.task = Some(rdio_protocol::TaskRecord {
            task_id: "task_priv_1".into(),
            channel_id: "private".into(),
            title: "Secret roadmap".into(),
            description: None,
            status: rdio_protocol::TaskStatus::Todo,
            assignee: None,
            assigned_by: None,
            assigned_at: None,
            priority: None,
            created_by: "adam".into(),
            source_seq_id: None,
            tags: vec![],
            updated_at: rdio_protocol::Timestamp::now(),
            deleted: false,
            revision: 1,
            claim: None,
            required_capabilities: Vec::new(),
            candidate_sha: None,
            ci_status: None,
            qa_status: None,
            artifact: None,
        });
        engine
            .seal_and_ingest_local(1, "private", &seed_task)
            .unwrap();

        let mut seed_page = PlaintextMessagePayload::chat("adam", "seed page");
        seed_page.kind = rdio_protocol::MessageKind::PageEvent;
        seed_page.page = Some(rdio_protocol::PageRecord {
            page_id: "page_priv_1".into(),
            channel_id: "private".into(),
            slug: None,
            title: "Private Spec".into(),
            body_md: "confidential".into(),
            yjs_update_b64: None,
            updated_by: "adam".into(),
            tags: vec![],
            updated_at: rdio_protocol::Timestamp::now(),
            deleted: false,
        });
        engine
            .seal_and_ingest_local(2, "private", &seed_page)
            .unwrap();

        for spoof_ch in ["private", "shared"] {
            let mut attack_t = PlaintextMessagePayload::chat("attacker", "del");
            attack_t.kind = rdio_protocol::MessageKind::TaskEvent;
            attack_t.task = Some(rdio_protocol::TaskRecord {
                task_id: "task_priv_1".into(),
                channel_id: spoof_ch.into(),
                title: "pwned".into(),
                description: None,
                status: rdio_protocol::TaskStatus::Done,
                assignee: None,
                assigned_by: None,
                assigned_at: None,
                priority: None,
                created_by: "attacker".into(),
                source_seq_id: None,
                tags: vec![],
                updated_at: rdio_protocol::Timestamp::now(),
                deleted: true,
                revision: 1,
                claim: None,
                required_capabilities: Vec::new(),
                candidate_sha: None,
                ci_status: None,
                qa_status: None,
                artifact: None,
            });
            engine
                .seal_and_ingest_local(10, "shared", &attack_t)
                .unwrap();

            let mut attack_p = PlaintextMessagePayload::chat("attacker", "del");
            attack_p.kind = rdio_protocol::MessageKind::PageEvent;
            attack_p.page = Some(rdio_protocol::PageRecord {
                page_id: "page_priv_1".into(),
                channel_id: spoof_ch.into(),
                slug: None,
                title: "pwned".into(),
                body_md: "pwned".into(),
                yjs_update_b64: None,
                updated_by: "attacker".into(),
                tags: vec![],
                updated_at: rdio_protocol::Timestamp::now(),
                deleted: true,
            });
            engine
                .seal_and_ingest_local(11, "shared", &attack_p)
                .unwrap();
            let mut attack_c = PlaintextMessagePayload::chat("attacker", "spoofed task comment");
            attack_c.task_id = Some("task_priv_1".into());
            engine
                .seal_and_ingest_local(12, "shared", &attack_c)
                .unwrap();
        }
        assert_eq!(
            engine
                .store()
                .get_task("task_priv_1")
                .unwrap()
                .unwrap()
                .title,
            "Secret roadmap"
        );
        let priv_events = engine.store().list_task_events("task_priv_1").unwrap();
        assert_eq!(priv_events.len(), 1);
        assert!(priv_events.iter().all(|ev| ev.channel_id == "private"
            && ev
                .payload
                .task
                .as_ref()
                .is_some_and(|t| t.channel_id == "private")));
        let priv_comments = engine.store().list_task_comments("task_priv_1").unwrap();
        assert_eq!(priv_comments.len(), 0);
        assert_eq!(
            engine
                .store()
                .get_page("page_priv_1")
                .unwrap()
                .unwrap()
                .title,
            "Private Spec"
        );

        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn grant_revocation_replay_is_blocked() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        use rdio_crypto::{grant_signing_payload, owner_key_fingerprint};

        let db = temp_db();
        let engine = RdioEngine::new(
            "ws-sec",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();

        let owner_key = DeviceIdentity::generate();
        let pub_b64 = B64.encode(owner_key.public_identity().ed25519_public);
        let fp = owner_key_fingerprint(&owner_key.public_identity().ed25519_public);
        engine.store().trust_owner(&pub_b64, "adam", &fp).unwrap();

        let sign_grant = |revoked: bool, signed_at: rdio_protocol::Timestamp| {
            let scopes = vec!["tasks:write".to_owned()];
            let canonical = grant_signing_payload(
                "ws-sec",
                "shared",
                "grant_replay_1",
                "Jeeves",
                &[],
                &scopes,
                None,
                revoked,
                &signed_at.to_rfc3339(),
            );
            rdio_protocol::DelegationGrant {
                grant_id: "grant_replay_1".into(),
                workspace_id: "ws-sec".into(),
                channel_id: "shared".into(),
                grantee: "Jeeves".into(),
                directed_by: vec![],
                scopes,
                expires_at: None,
                revoked,
                attestation: rdio_protocol::OwnerAttestation {
                    owner_pubkey_b64: pub_b64.clone(),
                    fingerprint: fp.clone(),
                    signed_at,
                    auth_method: "touch_id".into(),
                    signature_b64: B64.encode(owner_key.sign_detached(&canonical)),
                },
            }
        };

        let t1 = rdio_protocol::Timestamp::now() - time::Duration::seconds(10);
        let t2 = rdio_protocol::Timestamp::now() - time::Duration::seconds(2);
        let active_grant = sign_grant(false, t1);
        let revoke_grant = sign_grant(true, t2);

        let mut m1 = PlaintextMessagePayload::chat("adam", "grant");
        m1.kind = rdio_protocol::MessageKind::GrantEvent;
        m1.grant = Some(active_grant.clone());
        engine.seal_and_ingest_local(20, "shared", &m1).unwrap();
        assert!(engine
            .enforce_agent_capability("shared", "Jeeves", "tasks:write", None)
            .is_ok());

        let mut m2 = PlaintextMessagePayload::chat("adam", "revoke");
        m2.kind = rdio_protocol::MessageKind::GrantEvent;
        m2.grant = Some(revoke_grant);
        engine.seal_and_ingest_local(21, "shared", &m2).unwrap();
        assert!(engine
            .enforce_agent_capability("shared", "Jeeves", "tasks:write", None)
            .is_err());

        // Replaying the earlier valid active_grant (t1, revoked=false) MUST NOT un-revoke
        let mut replay = PlaintextMessagePayload::chat("attacker", "replayed grant");
        replay.kind = rdio_protocol::MessageKind::GrantEvent;
        replay.grant = Some(active_grant);
        engine.seal_and_ingest_local(22, "shared", &replay).unwrap();
        assert!(engine
            .enforce_agent_capability("shared", "Jeeves", "tasks:write", None)
            .is_err());

        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn list_feed_messages_skips_hidden_sync_events_and_dedups_status() {
        let db = temp_db();
        let engine = RdioEngine::new(
            "ws-perf",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();

        engine
            .seal_and_ingest_local(1, "rdio.sh", &PlaintextMessagePayload::chat("adam", "hi"))
            .unwrap();
        let mut page_ev = PlaintextMessagePayload::chat("adam", "page cursor");
        page_ev.kind = rdio_protocol::MessageKind::PageEvent;
        engine
            .seal_and_ingest_local(2, "rdio.sh", &page_ev)
            .unwrap();

        let mut task_ev = PlaintextMessagePayload::chat("adam", "task sync");
        task_ev.kind = rdio_protocol::MessageKind::TaskEvent;
        engine
            .seal_and_ingest_local(3, "rdio.sh", &task_ev)
            .unwrap();

        let mut st1 = PlaintextMessagePayload::chat("claude", "claude · working");
        st1.kind = rdio_protocol::MessageKind::Status;
        engine.seal_and_ingest_local(4, "rdio.sh", &st1).unwrap();

        let mut st2 = PlaintextMessagePayload::chat("claude", "claude · listening");
        st2.kind = rdio_protocol::MessageKind::Status;
        engine.seal_and_ingest_local(5, "rdio.sh", &st2).unwrap();

        engine
            .seal_and_ingest_local(
                6,
                "rdio.sh",
                &PlaintextMessagePayload::chat("claude", "done"),
            )
            .unwrap();

        let feed = engine
            .store()
            .list_feed_messages("rdio.sh", 0, 100)
            .unwrap();
        let seqs: Vec<i64> = feed.iter().map(|m| m.seq_id).collect();
        // Skips seq 2 (page_event), 3 (task_event), and older status seq 4; keeps 1, 5, 6
        assert_eq!(seqs, vec![1, 5, 6]);

        let delta = engine
            .store()
            .list_feed_messages("rdio.sh", 5, 100)
            .unwrap();
        assert_eq!(delta.iter().map(|m| m.seq_id).collect::<Vec<_>>(), vec![6]);

        let _ = std::fs::remove_file(db);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tasks_batch_applies_and_undoes_in_one_message_with_channel_isolation() {
        let db = temp_db();
        let engine = RdioEngine::new(
            "ws-batch",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();

        let now = rdio_protocol::Timestamp::now();
        let mk_task = |id: &str, ch: &str, title: &str, status: rdio_protocol::TaskStatus| {
            rdio_protocol::TaskRecord {
                task_id: id.to_owned(),
                channel_id: ch.to_owned(),
                title: title.to_owned(),
                description: None,
                status,
                assignee: Some("antigravity".to_owned()),
                assigned_by: Some("adam".to_owned()),
                assigned_at: Some(now),
                priority: None,
                created_by: "adam".to_owned(),
                source_seq_id: None,
                tags: vec!["desktop".to_owned()],
                updated_at: now,
                deleted: false,
                revision: 1,
                claim: None,
                required_capabilities: Vec::new(),
                candidate_sha: None,
                ci_status: None,
                qa_status: None,
                artifact: None,
            }
        };

        // Seed an existing task in #rdio.sh and a private task in #private.
        let orig = mk_task(
            "task_exist",
            "rdio.sh",
            "Existing task",
            rdio_protocol::TaskStatus::Todo,
        );
        let priv_task = mk_task(
            "task_priv",
            "private",
            "Private task",
            rdio_protocol::TaskStatus::Todo,
        );
        let mut seed_a = PlaintextMessagePayload::chat("adam", "seed");
        seed_a.kind = rdio_protocol::MessageKind::TaskEvent;
        seed_a.task = Some(orig.clone());
        engine.seal_and_ingest_local(1, "rdio.sh", &seed_a).unwrap();

        let mut seed_b = PlaintextMessagePayload::chat("adam", "seed priv");
        seed_b.kind = rdio_protocol::MessageKind::TaskEvent;
        seed_b.task = Some(priv_task);
        engine.seal_and_ingest_local(2, "private", &seed_b).unwrap();

        // Single batch message adds two tasks, advances existing task, and attempts cross-channel spoof.
        let new1 = mk_task(
            "task_new_1",
            "rdio.sh",
            "New task 1",
            rdio_protocol::TaskStatus::Todo,
        );
        let new2 = mk_task(
            "task_new_2",
            "rdio.sh",
            "New task 2",
            rdio_protocol::TaskStatus::Blocked,
        );
        let mut updated_exist = orig.clone();
        updated_exist.status = rdio_protocol::TaskStatus::InProgress;
        let mut spoof = mk_task(
            "task_priv",
            "rdio.sh",
            "Hijacked",
            rdio_protocol::TaskStatus::Done,
        );
        spoof.deleted = true;

        let mut batch_apply =
            PlaintextMessagePayload::chat("adam", "Analyzed #rdio.sh: added 2 tasks, updated 1");
        batch_apply.kind = rdio_protocol::MessageKind::TaskEvent;
        batch_apply.tasks_batch = Some(vec![new1.clone(), new2.clone(), updated_exist, spoof]);
        engine
            .seal_and_ingest_local(3, "rdio.sh", &batch_apply)
            .unwrap();

        assert_eq!(engine.store().list_tasks(Some("rdio.sh")).unwrap().len(), 3);
        assert_eq!(
            engine
                .store()
                .get_task("task_exist")
                .unwrap()
                .unwrap()
                .status,
            rdio_protocol::TaskStatus::InProgress
        );
        // Cross-channel spoof inside the batch must be ignored.
        assert_eq!(
            engine.store().get_task("task_priv").unwrap().unwrap().title,
            "Private task"
        );

        // Single Undo batch message removes the 2 created tasks and restores the updated task.
        let mut del1 = new1;
        del1.deleted = true;
        let mut del2 = new2;
        del2.deleted = true;
        let mut batch_undo = PlaintextMessagePayload::chat(
            "adam",
            "Undid Analyze on #rdio.sh: removed 2 tasks, restored 1",
        );
        batch_undo.kind = rdio_protocol::MessageKind::TaskEvent;
        batch_undo.tasks_batch = Some(vec![del1, del2, orig]);
        engine
            .seal_and_ingest_local(4, "rdio.sh", &batch_undo)
            .unwrap();

        let remaining = engine.store().list_tasks(Some("rdio.sh")).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].task_id, "task_exist");
        assert_eq!(remaining[0].status, rdio_protocol::TaskStatus::Todo);

        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn owner_attestation_rejects_stale_reposted_signature() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        use rdio_crypto::{owner_key_fingerprint, owner_signing_payload};

        let db = temp_db();
        let engine = RdioEngine::new(
            "ws-replay",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();

        let owner_key = DeviceIdentity::generate();
        let owner_pub = owner_key.public_identity().ed25519_public;
        let owner_pub_b64 = B64.encode(owner_pub);
        let fp = owner_key_fingerprint(&owner_pub);
        engine
            .store()
            .trust_owner(&owner_pub_b64, "adam", &fp)
            .unwrap();

        let sign_at = |ts: rdio_protocol::Timestamp| {
            let ts_str = ts.to_rfc3339();
            let canonical = owner_signing_payload(
                "ws-replay",
                "rdio.sh",
                "adam",
                "yes, go ahead",
                None,
                &ts_str,
            );
            rdio_protocol::OwnerAttestation {
                owner_pubkey_b64: owner_pub_b64.clone(),
                fingerprint: fp.clone(),
                signed_at: ts,
                auth_method: "touch_id".into(),
                signature_b64: B64.encode(owner_key.sign_detached(&canonical)),
            }
        };

        // Fresh signature within 5 minutes of created_at verifies as VerifiedPinned
        let now = rdio_protocol::Timestamp::now();
        let mut fresh_payload = PlaintextMessagePayload::chat("adam", "yes, go ahead");
        fresh_payload.owner_attestation = Some(sign_at(now - time::Duration::seconds(10)));
        let fresh_msg = engine
            .seal_and_ingest_local(1, "rdio.sh", &fresh_payload)
            .unwrap();
        assert!(matches!(
            engine.verify_owner_attestation(&fresh_msg),
            OwnerVerification::VerifiedPinned { .. }
        ));

        // Reposting an old signed "yes, go ahead" from 10 minutes earlier MUST be rejected
        let mut replayed_payload = PlaintextMessagePayload::chat("adam", "yes, go ahead");
        replayed_payload.owner_attestation = Some(sign_at(now - time::Duration::minutes(10)));
        let replayed_msg = engine
            .seal_and_ingest_local(2, "rdio.sh", &replayed_payload)
            .unwrap();
        assert_eq!(
            engine.verify_owner_attestation(&replayed_msg),
            OwnerVerification::InvalidSignature
        );

        let _ = std::fs::remove_file(db);
    }

    /// A Mac's pinned owner key, a phone's owner key, and an agent host that pinned only the Mac's.
    struct Endorsing {
        host: RdioEngine,
        mac: DeviceIdentity,
        phone: DeviceIdentity,
        db: std::path::PathBuf,
        seq: std::cell::Cell<i64>,
    }

    impl Endorsing {
        fn new() -> Self {
            let db = temp_db();
            let host = RdioEngine::new(
                "ws",
                0,
                DeviceIdentity::generate(),
                WorkspaceRootKey::generate(),
                LocalStore::open(&db).unwrap(),
                "host",
            )
            .unwrap();
            let (mac, phone) = (DeviceIdentity::generate(), DeviceIdentity::generate());
            let mac_public = mac.public_identity().ed25519_public;
            host.store()
                .trust_owner(
                    &public_b64(&mac),
                    "adam",
                    &rdio_crypto::owner_key_fingerprint(&mac_public),
                )
                .unwrap();
            Self {
                host,
                mac,
                phone,
                db,
                seq: std::cell::Cell::new(0),
            }
        }

        fn receive(&self, payload: &PlaintextMessagePayload) -> rdio_protocol::DecryptedMessage {
            self.seq.set(self.seq.get() + 1);
            self.host
                .seal_and_ingest_local(self.seq.get(), "general", payload)
                .unwrap()
        }

        /// `endorser` vouches for `key`, with a proof made by `prover`.
        fn endorse(
            &self,
            endorser: &DeviceIdentity,
            key: &DeviceIdentity,
            prover: &DeviceIdentity,
            workspace: &str,
            revoked: bool,
        ) {
            let key_b64 = public_b64(key);
            let proof = rdio_crypto::endorsed_key_proof_payload(workspace, "phone", &key_b64);
            let signed_at = rdio_protocol::Timestamp::now();
            let signed = rdio_crypto::owner_endorsement_signing_payload(
                workspace,
                "phone",
                &key_b64,
                "adam's iPhone",
                revoked,
                &signed_at.to_rfc3339(),
            );
            let mut payload = PlaintextMessagePayload::chat("adam", "Added an iPhone");
            payload.kind = rdio_protocol::MessageKind::Status;
            payload.owner_endorsement = Some(rdio_protocol::OwnerKeyEndorsement {
                workspace_id: workspace.into(),
                device_id: "phone".into(),
                owner_pubkey_b64: key_b64,
                label: "adam's iPhone".into(),
                revoked,
                key_proof_b64: sign_b64(prover, &proof),
                attestation: attestation(endorser, signed_at, &signed),
            });
            self.receive(&payload);
        }

        /// Whether this host accepts an answer to a request signed with `key` as the owner's.
        fn accepts(&self, key: &DeviceIdentity) -> bool {
            let mut request = PlaintextMessagePayload::chat("claude", "May I deploy?");
            request.kind = rdio_protocol::MessageKind::ApprovalRequest;
            request.command = Some("deploy".into());
            let mut payload = approval_decision("adam", None, true, &self.receive(&request));
            let binding = payload.approval_binding.clone().unwrap();
            let signed_at = rdio_protocol::Timestamp::now();
            let signed = rdio_crypto::owner_approval_signing_payload(
                "ws",
                "general",
                "adam",
                &payload.body,
                payload.command.as_deref(),
                &binding.request_message_id,
                &binding.request_sha256_hex,
                &signed_at.to_rfc3339(),
            );
            payload.owner_attestation = Some(attestation(key, signed_at, &signed));
            let message = self.receive(&payload);
            matches!(
                self.host.verify_owner_attestation(&message),
                OwnerVerification::VerifiedPinned { .. }
            )
        }
    }

    impl Drop for Endorsing {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.db);
        }
    }

    fn sign_b64(key: &DeviceIdentity, bytes: &[u8]) -> String {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        B64.encode(key.sign_detached(bytes))
    }

    fn public_b64(key: &DeviceIdentity) -> String {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        B64.encode(key.public_identity().ed25519_public)
    }

    fn attestation(
        key: &DeviceIdentity,
        signed_at: rdio_protocol::Timestamp,
        signed: &[u8],
    ) -> rdio_protocol::OwnerAttestation {
        rdio_protocol::OwnerAttestation {
            owner_pubkey_b64: public_b64(key),
            fingerprint: String::new(),
            signed_at,
            auth_method: "touch_id".into(),
            signature_b64: sign_b64(key, signed),
        }
    }

    #[test]
    fn an_endorsed_phone_answers_for_the_owner_until_it_is_revoked_for_good() {
        let t = Endorsing::new();
        assert!(!t.accepts(&t.phone));
        t.endorse(&t.mac, &t.phone, &t.phone, "ws", false);
        assert!(t.accepts(&t.phone));
        t.endorse(&t.mac, &t.phone, &t.phone, "ws", true);
        assert!(!t.accepts(&t.phone));
        t.endorse(&t.mac, &t.phone, &t.phone, "ws", false);
        assert!(!t.accepts(&t.phone));
        assert!(t.accepts(&t.mac));
    }

    #[test]
    fn an_endorsed_key_stops_counting_when_its_endorser_is_no_longer_pinned() {
        let t = Endorsing::new();
        t.endorse(&t.mac, &t.phone, &t.phone, "ws", false);
        assert!(t.accepts(&t.phone));
        t.host.store().revoke_owner(&public_b64(&t.mac)).unwrap();
        assert!(!t.accepts(&t.phone));
    }

    #[test]
    fn an_endorsement_counts_only_in_its_own_workspace() {
        let t = Endorsing::new();
        t.endorse(&t.mac, &t.phone, &t.phone, "ws", false);
        // The same database can be opened again for another workspace.
        let store = LocalStore::open(&t.db).unwrap();
        let (phone, mac) = (public_b64(&t.phone), public_b64(&t.mac));
        let authorized = |workspace: &str, key: &str| {
            store
                .find_authorized_owner(workspace, key)
                .unwrap()
                .is_some()
        };
        assert!(authorized("ws", &phone) && !authorized("other", &phone));
        assert!(authorized("other", &mac));
    }

    #[test]
    fn only_a_pinned_key_can_endorse_and_only_a_key_that_its_device_holds() {
        let t = Endorsing::new();
        let stranger = DeviceIdentity::generate();
        // Signed by nobody this host knows, for another workspace, or without the phone's proof.
        t.endorse(&stranger, &t.phone, &t.phone, "ws", false);
        t.endorse(&t.mac, &t.phone, &t.phone, "other", false);
        t.endorse(&t.mac, &t.phone, &stranger, "ws", false);
        assert!(!t.accepts(&t.phone));

        // An endorsed key cannot pass its authority on, nor revoke anything.
        t.endorse(&t.mac, &t.phone, &t.phone, "ws", false);
        t.endorse(&t.phone, &stranger, &stranger, "ws", false);
        t.endorse(&t.phone, &t.mac, &t.mac, "ws", true);
        assert!(!t.accepts(&stranger));
        assert!(t.accepts(&t.phone) && t.accepts(&t.mac));
    }

    #[test]
    fn clearing_a_channel_leaves_the_same_channel_of_another_workspace_alone() {
        let db = temp_db();
        let store = LocalStore::open(&db).unwrap();
        for (workspace, seq_id) in [("home", 1), ("work", 2), ("home", 3)] {
            let engine = RdioEngine::new(
                workspace,
                0,
                DeviceIdentity::generate(),
                WorkspaceRootKey::generate(),
                store.clone(),
                "mac",
            )
            .unwrap();
            let payload = PlaintextMessagePayload::chat("adam", format!("{workspace} {seq_id}"));
            engine
                .seal_and_ingest_local(seq_id, "general", &payload)
                .unwrap();
        }
        let cleared = rdio_protocol::DeletionRecord {
            deletion_id: 1,
            channel_id: "general".into(),
            message_id: None,
            up_to_seq: 2,
            deleted_at: rdio_protocol::Timestamp::now(),
        };
        assert!(store.apply_deletion("home", &cleared).unwrap());
        assert!(!store.apply_deletion("home", &cleared).unwrap());
        let left = store.list_feed_messages("general", 0, 10).unwrap();
        let left: Vec<&str> = left.iter().map(|m| m.payload.body.as_str()).collect();
        assert_eq!(left, ["work 2", "home 3"]);
        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn chrono_signed_owner_message_grant_and_endorsement_fixtures_verify() {
        // Real fixtures generated and signed by chrono 0.4.46 on main (9c1e729) with trailing-zero
        // 0-, 3-, 6-, and 9-digit fractional seconds to guarantee byte-for-byte compatibility.
        const OWNER_PUB_B64: &str = "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc=";
        const OWNER_FP: &str = "owner-6d1e-95f9-8a46";
        const PHONE_PUB_B64: &str = "F8t5+ytBIPKx7GXkGY1uCLKOgT/rAeSkAIObheGAgM4=";

        const MSG_JSON: &str = r#"{"author":"adam","body":"Ship the Mac build","reply_to":null,"tags":[],"attachments":[],"kind":"chat","host":null,"agent_kind":null,"state":null,"command":"release mac","code_block":null,"mascot":null,"owner_attestation":{"owner_pubkey_b64":"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc=","fingerprint":"owner-6d1e-95f9-8a46","signed_at":"2026-12-28T21:15:09.123450Z","auth_method":"touch_id","signature_b64":"91tihqgjygBtXiJHoYY2Z8RHNMXE9nhxewzH6V7D4dhcy0ESnBZWomIQnfhwC116ijFDHTFkTgqY165pd0/mDg=="}}"#;
        const GRANT_JSON: &str = r#"{"grant_id":"grant-compat-1","workspace_id":"ws-compat","channel_id":"rdio.sh","grantee":"claude","directed_by":[],"scopes":["messages:write","tasks:write"],"expires_at":"2030-01-01T00:00:00Z","revoked":false,"attestation":{"owner_pubkey_b64":"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc=","fingerprint":"owner-6d1e-95f9-8a46","signed_at":"2026-12-28T21:15:09.120Z","auth_method":"touch_id","signature_b64":"rG6EMSW+6C1whaUOTqRiFLCvRwtwkasAdrX5YksW2FTt1Ki5QlRGxvb9rdB78kndfgarO5m/7ovNyOWTYGcnDg=="}}"#;
        const ENDORSEMENT_JSON: &str = r#"{"workspace_id":"ws-compat","device_id":"6c8f8607dbe87077a62a2990ce07d94a","owner_pubkey_b64":"F8t5+ytBIPKx7GXkGY1uCLKOgT/rAeSkAIObheGAgM4=","label":"Adam iPhone","revoked":false,"key_proof_b64":"jhLXh+L/QlEIx9NIgUhqgebWmFOVpTEeqYT/zaN4BjryHkUQTpCcB0gra7TQ53lgj+9it/n0RZOrOuBZ9GcyCw==","attestation":{"owner_pubkey_b64":"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc=","fingerprint":"owner-6d1e-95f9-8a46","signed_at":"2026-12-28T21:15:09.123456780Z","auth_method":"touch_id","signature_b64":"dFSWFJ6AfXhfNYlUAq+nUVhCRkoVBLVedyIoG0GDxctzt3S3SQzmiMpTOOh5tpHkWJ42qiCKguSqQHyR1OpFCw=="}}"#;

        let db = temp_db();
        let store = LocalStore::open(&db).unwrap();
        store.trust_owner(OWNER_PUB_B64, "adam", OWNER_FP).unwrap();
        let engine = RdioEngine::new(
            "ws-compat",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            store,
            "mac",
        )
        .unwrap();

        // 1. Chrono-signed owner message (6-digit trailing-zero micros) verifies as pinned.
        let msg_payload: PlaintextMessagePayload = serde_json::from_str(MSG_JSON).unwrap();
        assert!(serde_json::to_string(&msg_payload)
            .unwrap()
            .contains("\"2026-12-28T21:15:09.123450Z\""));
        let mut msg = engine
            .seal_and_ingest_local(1, "rdio.sh", &msg_payload)
            .unwrap();
        msg.created_at = msg_payload.owner_attestation.as_ref().unwrap().signed_at;
        assert!(matches!(
            engine.verify_owner_attestation(&msg),
            OwnerVerification::VerifiedPinned { ref fingerprint, .. } if fingerprint == OWNER_FP
        ));

        // 2. Chrono-signed delegation grant (3-digit trailing-zero millis + 0-digit expires_at) verifies.
        let grant: rdio_protocol::DelegationGrant = serde_json::from_str(GRANT_JSON).unwrap();
        assert_eq!(serde_json::to_string(&grant).unwrap(), GRANT_JSON);
        assert!(matches!(
            engine.verify_delegation_grant(&grant),
            OwnerVerification::VerifiedPinned { ref fingerprint, .. } if fingerprint == OWNER_FP
        ));

        // 3. Chrono-signed owner endorsement (9-digit trailing-zero nanos) verifies and authorizes phone.
        let endorsement: rdio_protocol::OwnerKeyEndorsement =
            serde_json::from_str(ENDORSEMENT_JSON).unwrap();
        assert_eq!(
            serde_json::to_string(&endorsement).unwrap(),
            ENDORSEMENT_JSON
        );
        let mut end_payload = PlaintextMessagePayload::chat("adam", "Endorsed iPhone");
        end_payload.kind = rdio_protocol::MessageKind::Status;
        end_payload.owner_endorsement = Some(endorsement);
        engine
            .seal_and_ingest_local(2, "rdio.sh", &end_payload)
            .unwrap();
        let authorized = engine
            .store()
            .find_authorized_owner("ws-compat", PHONE_PUB_B64)
            .unwrap();
        assert!(
            authorized.is_some(),
            "chrono-signed owner endorsement must verify and authorize the phone key"
        );

        let _ = std::fs::remove_file(db);
    }
}

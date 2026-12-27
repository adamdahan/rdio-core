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

pub use engine::{EngineError, RdioEngine};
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
pub use store::{LocalStore, StoreError, WakeEventRecord, WakeEventStatus};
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
}

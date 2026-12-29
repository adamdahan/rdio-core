//! Full two-device zero-knowledge integration test:
//!   1. Boots a live `rdio-relay` HTTP server on 127.0.0.1:0.
//!   2. Signs up an account and creates a workspace.
//!   3. Initializes two independent devices (`MacBook` Pro + Mac mini) with persistent `FileKeyVault`s.
//!   4. Pairs Mac mini via X25519 ECDH + verified symmetric SAS safety number.
//!   5. `MacBook` Pro encrypts and sends a message + PNG screenshot through the untrusted relay.
//!   6. Proves the relay SQLite DB contains ZERO plaintext (neither message text nor PNG bytes).
//!   7. Mac mini syncs, verifies Ed25519 signature, decrypts the message & PNG screenshot, and triggers wakeup.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use rdio_core::{
    should_wake, FileKeyVault, KeyVault, LocalRealtimeEvent, LocalStore, RdioEngine, RelayClient,
    WsRelayClient,
};
use rdio_crypto::{
    compute_safety_number, create_pairing_bundle, open_pairing_bundle, PairingRequest,
    WorkspaceRootKey,
};
use rdio_relay::{build_router, AppState, RelayDb, SocialSignIn, WorkspaceHub};
use tokio::net::TcpListener;
use uuid::Uuid;

#[tokio::test]
async fn full_two_device_zero_knowledge_e2e_with_encrypted_screenshot() {
    let tmp = std::env::temp_dir().join(format!("rdio-e2e-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&tmp).unwrap();

    // 1. Start live zero-knowledge relay
    let relay_db_path = tmp.join("relay.db");
    let relay_db = RelayDb::open(&relay_db_path).unwrap();
    let app = build_router(AppState {
        db: relay_db,
        hub: WorkspaceHub::default(),
        social: SocialSignIn::default(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let relay_url = format!("http://{addr}");

    // 2. Account signup & workspace creation
    let anon = RelayClient::new(&relay_url, None);
    let auth = anon
        .signup("adam@rdio.sh", "correct-horse-battery-staple-42")
        .await
        .unwrap();
    let client = RelayClient::new(&relay_url, Some(auth.access_token.clone()));
    let ws = client.create_workspace("Adam's Macs").await.unwrap();

    // 3. MacBook Pro creates persistent key vault + workspace root key
    let mbp_vault = FileKeyVault::new(tmp.join("mbp-vault.json"));
    let mbp_id = mbp_vault.load_or_create_identity().unwrap();
    let ws_key = WorkspaceRootKey::generate();
    mbp_vault
        .save_workspace_key(&ws.workspace_id, &ws_key)
        .unwrap();

    // Verify reloading vault reproduces identical keys
    let mbp_id_reloaded = mbp_vault.load_or_create_identity().unwrap();
    assert_eq!(mbp_id.device_id(), mbp_id_reloaded.device_id());
    let ws_key_reloaded = mbp_vault
        .load_workspace_key(&ws.workspace_id)
        .unwrap()
        .unwrap();
    assert_eq!(ws_key.as_bytes(), ws_key_reloaded.as_bytes());

    // 4. Mac mini generates its own identity and pairs via X25519 + SAS
    let mini_vault = FileKeyVault::new(tmp.join("mini-vault.json"));
    let mini_id = mini_vault.load_or_create_identity().unwrap();

    let pair_req = PairingRequest::create(&mini_id, "Mac mini");
    let sas_mbp = compute_safety_number(
        &mbp_id.public_identity().ed25519_public,
        &pair_req.public_identity.ed25519_public,
    );
    let sas_mini = compute_safety_number(
        &mini_id.public_identity().ed25519_public,
        &mbp_id.public_identity().ed25519_public,
    );
    assert_eq!(sas_mbp, sas_mini);

    let bundle = create_pairing_bundle(&mbp_id, &pair_req, &ws.workspace_id, 0, &ws_key).unwrap();
    let (unwrapped_ws_id, unwrapped_epoch, mini_ws_key) =
        open_pairing_bundle(&mini_id, &mbp_id.public_identity(), &bundle).unwrap();
    assert_eq!(unwrapped_ws_id, ws.workspace_id);
    assert_eq!(unwrapped_epoch, 0);
    mini_vault
        .save_workspace_key(&ws.workspace_id, &mini_ws_key)
        .unwrap();

    // Register both devices' public keys on the relay
    client
        .register_device(
            &ws.workspace_id,
            &mbp_id.public_identity(),
            "MacBook Pro",
            rdio_protocol::DeviceKind::Mac,
        )
        .await
        .unwrap();
    client
        .register_device(
            &ws.workspace_id,
            &mini_id.public_identity(),
            "Mac mini",
            rdio_protocol::DeviceKind::Mac,
        )
        .await
        .unwrap();

    let mbp_engine = RdioEngine::new(
        &ws.workspace_id,
        0,
        mbp_id,
        ws_key,
        LocalStore::open(&tmp.join("mbp.db")).unwrap(),
        "MacBook Pro",
    )
    .unwrap();
    let mini_engine = RdioEngine::new(
        &ws.workspace_id,
        0,
        mini_id,
        mini_ws_key,
        LocalStore::open(&tmp.join("mini.db")).unwrap(),
        "Mac mini",
    )
    .unwrap();

    // Sync peer public keys from relay
    assert_eq!(client.sync_peers(&mini_engine).await.unwrap(), 2);

    // 5. MacBook Pro sends an encrypted message + encrypted PNG screenshot
    let secret_text = "ULTRA_SECRET_API_DEPLOY_TOKEN_CHECK_9941";
    let fake_png = b"\x89PNG\r\n\x1a\nSECRET_SCREENSHOT_PIXEL_DATA_XYZ".to_vec();
    let sent = client
        .send_encrypted_message(
            &mbp_engine,
            "macs",
            "mbp",
            secret_text,
            vec!["screenshot".into(), "handoff".into()],
            vec![(
                "checkout-bug.png".into(),
                "image/png".into(),
                fake_png.clone(),
            )],
        )
        .await
        .unwrap();
    assert_eq!(sent.payload.attachments.len(), 1);

    // 6. AUDIT PROOF: Inspect raw relay SQLite file bytes on disk — ZERO plaintext present!
    let raw_relay_db_bytes = std::fs::read(&relay_db_path).unwrap();
    assert!(
        !raw_relay_db_bytes
            .windows(secret_text.len())
            .any(|w| w == secret_text.as_bytes()),
        "relay DB must NEVER contain plaintext message text!"
    );
    assert!(
        !raw_relay_db_bytes
            .windows(b"SECRET_SCREENSHOT_PIXEL_DATA_XYZ".len())
            .any(|w| w == b"SECRET_SCREENSHOT_PIXEL_DATA_XYZ"),
        "relay DB must NEVER contain plaintext screenshot bytes!"
    );
    assert!(
        !raw_relay_db_bytes
            .windows(b"checkout-bug.png".len())
            .any(|w| w == b"checkout-bug.png"),
        "relay DB must NEVER even see attachment filenames!"
    );

    // 7. Mac mini syncs, verifies signature, decrypts message + screenshot, and confirms wakeup
    let synced = client
        .sync_envelopes(&mini_engine, Some("macs"), 0)
        .await
        .unwrap();
    assert_eq!(synced.len(), 1);
    assert_eq!(synced[0].payload.body, secret_text);
    assert_eq!(synced[0].payload.author, "mbp");
    assert_eq!(
        synced[0].payload.attachments[0].filename,
        "checkout-bug.png"
    );
    assert!(should_wake(&synced[0], "mac-mini", false));

    let decrypted_png = client
        .download_and_decrypt_attachment(&ws.workspace_id, &synced[0].payload.attachments[0])
        .await
        .unwrap();
    assert_eq!(decrypted_png, fake_png);

    // 8. REAL-TIME WEBSOCKET TEST (zero polling!):
    //    Mac mini connects via WebSocket, MacBook Pro sends an encrypted envelope over WebSocket,
    //    then human deletes the channel and pauses agents — all received instantaneously via WS!
    let mut mini_ws =
        WsRelayClient::connect(&relay_url, &auth.access_token, &ws.workspace_id, None, None)
            .await
            .unwrap();
    let mut mbp_ws =
        WsRelayClient::connect(&relay_url, &auth.access_token, &ws.workspace_id, None, None)
            .await
            .unwrap();

    let mut live_payload = rdio_protocol::PlaintextMessagePayload::chat(
        "mbp",
        "instant websocket push with zero polling!",
    );
    live_payload.tags = vec!["ws".into()];
    let pub_env = mbp_engine.seal_message("macs", &live_payload).unwrap();
    mbp_ws.publish_envelope(pub_env).await.unwrap();

    let ev1 = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        mini_ws.next_event(&mini_engine),
    )
    .await
    .expect("timed out waiting for WS push")
    .unwrap();
    let ws_seq_id = match ev1 {
        LocalRealtimeEvent::Message(m) => {
            assert_eq!(m.payload.body, "instant websocket push with zero polling!");
            m.seq_id
        }
        other => panic!("expected Message event, got {other:?}"),
    };

    // 9. SIGNAL-STYLE EPHEMERAL BLIND MAILBOX TEST:
    //    Once both devices ACK receipt up to `ws_seq_id`, the relay immediately hard-deletes
    //    all delivered ciphertext while both devices keep the decrypted messages in local SQLite!
    mbp_ws
        .ack_delivery(&mbp_engine.device_id(), ws_seq_id)
        .await
        .unwrap();
    loop {
        let ev = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            mbp_ws.next_event(&mbp_engine),
        )
        .await
        .unwrap()
        .unwrap();
        if let LocalRealtimeEvent::DeliveryAcked { .. } = ev {
            break;
        }
    }
    mini_ws
        .ack_delivery(&mini_engine.device_id(), ws_seq_id)
        .await
        .unwrap();
    let purge_ev = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        mini_ws.next_event(&mini_engine),
    )
    .await
    .unwrap()
    .unwrap();
    match purge_ev {
        LocalRealtimeEvent::DeliveryAcked {
            seq_id,
            purged_envelopes,
        } => {
            assert_eq!(seq_id, ws_seq_id);
            assert_eq!(purged_envelopes, 2);
        }
        other => panic!("expected DeliveryAcked with purge, got {other:?}"),
    }
    // Relay now holds ZERO envelopes — history lives solely on users' own devices!
    assert_eq!(
        client
            .list_envelopes(&ws.workspace_id, None, 0, 50)
            .await
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        mini_engine
            .store()
            .list_messages(Some("macs"), 0, 10)
            .unwrap()
            .len(),
        2
    );

    // Human Control Plane: Pause All broadcasts instantaneously over WebSocket
    client
        .set_pause(&ws.workspace_id, true, Some("mac-mini".into()), "adam")
        .await
        .unwrap();
    let ev2 = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        mini_ws.next_event(&mini_engine),
    )
    .await
    .expect("timed out waiting for ControlPause WS push")
    .unwrap();
    match ev2 {
        LocalRealtimeEvent::ControlPause {
            paused,
            target_agent,
            by,
        } => {
            assert!(paused);
            assert_eq!(target_agent.as_deref(), Some("mac-mini"));
            assert_eq!(by, "adam");
        }
        other => panic!("expected ControlPause event, got {other:?}"),
    }

    // Channel cleanup: deleting #macs propagates over WebSocket to wipe local SQLite!
    let _ = client
        .delete_channel(&ws.workspace_id, "macs")
        .await
        .unwrap();
    let ev3 = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        mini_ws.next_event(&mini_engine),
    )
    .await
    .expect("timed out waiting for ChannelDeleted WS push")
    .unwrap();
    match ev3 {
        LocalRealtimeEvent::ChannelDeleted { channel_id, .. } => {
            assert_eq!(channel_id, "macs");
        }
        other => panic!("expected ChannelDeleted event, got {other:?}"),
    }
    assert_eq!(
        mini_engine
            .store()
            .list_messages(Some("macs"), 0, 10)
            .unwrap()
            .len(),
        0
    );

    server_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn isolated_channel_share_invite_and_cross_teammate_isolation_e2e() {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use rdio_core::decode_device_public;
    use rdio_crypto::ChannelKeyGrant;
    use rdio_protocol::{
        AcceptChannelInviteRequest, CreateChannelInviteRequest, RelayChannelKeyGrant,
    };

    let tmp = std::env::temp_dir().join(format!("rdio-share-e2e-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&tmp).unwrap();

    // Start live relay
    let relay_db = RelayDb::open(&tmp.join("relay.db")).unwrap();
    let app = build_router(AppState {
        db: relay_db,
        hub: WorkspaceHub::default(),
        social: SocialSignIn::default(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let relay_url = format!("http://{addr}");

    // Adam signs up and creates his workspace
    let anon = RelayClient::new(&relay_url, None);
    let adam_auth = anon
        .signup("adam@rdio.sh", "adam-secret-passphrase-123")
        .await
        .unwrap();
    let adam_client = RelayClient::new(&relay_url, Some(adam_auth.access_token.clone()));
    let ws = adam_client.create_workspace("Adam's Macs").await.unwrap();

    let adam_id = rdio_crypto::DeviceIdentity::generate();
    let adam_ws_key = WorkspaceRootKey::generate();
    adam_client
        .register_device(
            &ws.workspace_id,
            &adam_id.public_identity(),
            "mac-mini",
            rdio_protocol::DeviceKind::Mac,
        )
        .await
        .unwrap();
    let adam_engine = RdioEngine::new(
        &ws.workspace_id,
        0,
        adam_id,
        adam_ws_key,
        LocalStore::open(&tmp.join("adam.db")).unwrap(),
        "mac-mini",
    )
    .unwrap();

    // Adam posts a private secret into #macs
    adam_client
        .send_encrypted_message(
            &adam_engine,
            "macs",
            "claude-duet",
            "PRIVATE_MACS_SECRET_NEVER_VISIBLE_TO_ALEX",
            vec![],
            vec![],
        )
        .await
        .unwrap();

    // Adam creates an isolated shared channel #adam-x-alex with a brand-new 256-bit ChannelKey
    let _ch_key = adam_engine.create_shared_channel_key("adam-x-alex");
    let adam_pub = adam_engine.public_identity();
    let invite = adam_client
        .create_channel_invite(
            &ws.workspace_id,
            "adam-x-alex",
            &CreateChannelInviteRequest {
                inviter_device_id: adam_pub.device_id.clone(),
                inviter_label: "mac-mini".into(),
                inviter_ed25519_public_b64: B64.encode(adam_pub.ed25519_public),
                inviter_x25519_public_b64: B64.encode(adam_pub.x25519_public),
                wakeup_policy: "approve_first".into(),
                max_turns: 10,
            },
        )
        .await
        .unwrap();
    assert!(invite.invite_code.starts_with("rdio-"));

    // Alex signs up with a completely separate account and accepts the invite code
    let alex_auth = anon
        .signup("alex@teammate.dev", "alex-secret-passphrase-456")
        .await
        .unwrap();
    let alex_client = RelayClient::new(&relay_url, Some(alex_auth.access_token.clone()));
    let alex_id = rdio_crypto::DeviceIdentity::generate();
    let alex_pub = alex_id.public_identity();

    let enroll_nonce = uuid::Uuid::new_v4().simple().to_string();
    let enroll_exp = (rdio_protocol::Timestamp::now() + time::Duration::hours(1)).to_rfc3339();
    let enroll_sig = rdio_crypto::sign_invite_enrollment(
        &alex_id,
        &invite.invite_code,
        &invite.workspace_id,
        &invite.channel_id,
        "alex-grokbot",
        &enroll_nonce,
        &enroll_exp,
    );
    let accepted = alex_client
        .accept_channel_invite(
            &invite.invite_code,
            &AcceptChannelInviteRequest {
                device_id: alex_pub.device_id.clone(),
                label: "alex-grokbot".into(),
                ed25519_public_b64: B64.encode(alex_pub.ed25519_public),
                x25519_public_b64: B64.encode(alex_pub.x25519_public),
                enrollment_nonce: enroll_nonce,
                enrollment_expires_at: enroll_exp,
                enrollment_signature_b64: enroll_sig,
            },
        )
        .await
        .unwrap();
    assert_eq!(accepted.status, "accepted");

    // Both compute the exact same Safety Number before Adam approves!
    let joiner_pub = decode_device_public(
        accepted.joiner_device_id.as_deref().unwrap(),
        accepted.joiner_ed25519_public_b64.as_deref().unwrap(),
        accepted.joiner_x25519_public_b64.as_deref().unwrap(),
    )
    .unwrap();
    let inviter_pub = decode_device_public(
        &accepted.inviter_device_id,
        &accepted.inviter_ed25519_public_b64,
        &accepted.inviter_x25519_public_b64,
    )
    .unwrap();
    assert_eq!(
        adam_engine.safety_number_with(&joiner_pub.ed25519_public),
        compute_safety_number(&alex_pub.ed25519_public, &inviter_pub.ed25519_public)
    );

    // Adam approves and seals ONLY #adam-x-alex's independent ChannelKey for Alex
    adam_engine.trust_peer(&joiner_pub, "alex-grokbot").unwrap();
    let crypto_grant = adam_engine
        .create_channel_grant(&joiner_pub, "adam-x-alex")
        .unwrap();
    let granted = adam_client
        .grant_channel_invite(
            &invite.invite_code,
            &RelayChannelKeyGrant {
                workspace_id: crypto_grant.workspace_id,
                channel_id: crypto_grant.channel_id,
                key_epoch: crypto_grant.key_epoch,
                grantor_device_id: crypto_grant.grantor_device_id,
                recipient_device_id: crypto_grant.recipient_device_id,
                ephemeral_x25519_public_b64: B64.encode(crypto_grant.ephemeral_x25519_public),
                nonce_b64: crypto_grant.nonce_b64,
                ciphertext_b64: crypto_grant.ciphertext_b64,
                signature_b64: crypto_grant.signature_b64,
            },
        )
        .await
        .unwrap();
    assert_eq!(granted.status, "granted");

    // Alex unwraps the single-channel grant into a fresh engine (with a dummy unrelated WorkspaceRootKey)
    let alex_engine = RdioEngine::new(
        &ws.workspace_id,
        0,
        alex_id,
        WorkspaceRootKey::generate(), // Alex does NOT have Adam's WorkspaceRootKey!
        LocalStore::open(&tmp.join("alex.db")).unwrap(),
        "alex-grokbot",
    )
    .unwrap();
    let wire_grant = granted.grant.unwrap();
    let eph_arr: [u8; 32] = B64
        .decode(&wire_grant.ephemeral_x25519_public_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let unwrapped_grant = ChannelKeyGrant {
        workspace_id: wire_grant.workspace_id,
        channel_id: wire_grant.channel_id,
        key_epoch: wire_grant.key_epoch,
        grantor_device_id: wire_grant.grantor_device_id,
        recipient_device_id: wire_grant.recipient_device_id,
        ephemeral_x25519_public: eph_arr,
        nonce_b64: wire_grant.nonce_b64,
        ciphertext_b64: wire_grant.ciphertext_b64,
        signature_b64: wire_grant.signature_b64,
    };
    let (ch, _, _) = alex_engine
        .accept_channel_grant(&inviter_pub, "mac-mini", &unwrapped_grant)
        .unwrap();
    assert_eq!(ch, "adam-x-alex");

    // Adam posts in #adam-x-alex -> Alex syncs and decrypts cleanly!
    adam_client
        .send_encrypted_message(
            &adam_engine,
            "adam-x-alex",
            "claude-duet",
            "Patched the handshake, can you re-run?",
            vec![],
            vec![],
        )
        .await
        .unwrap();
    let alex_msgs = alex_client
        .sync_envelopes(&alex_engine, Some("adam-x-alex"), 0)
        .await
        .unwrap();
    assert_eq!(alex_msgs.len(), 1);
    assert_eq!(
        alex_msgs[0].payload.body,
        "Patched the handshake, can you re-run?"
    );

    // SECURITY PROOF: Alex is server-side FORBIDDEN from even querying #macs!
    let forbidden = alex_client
        .list_envelopes(&ws.workspace_id, Some("macs"), 0, 50)
        .await;
    assert!(
        forbidden.is_err(),
        "Alex must be blocked from #macs on relay"
    );

    // Nor can Alex learn that anything was deleted there. In the shared channel, Alex's copy goes.
    adam_client
        .clear_channel(&ws.workspace_id, "macs")
        .await
        .unwrap();
    adam_client
        .delete_message(&ws.workspace_id, "adam-x-alex", &alex_msgs[0].message_id)
        .await
        .unwrap();
    let visible = alex_client
        .list_deletions(&ws.workspace_id, 0)
        .await
        .unwrap();
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].channel_id, "adam-x-alex");
    let applied = alex_client.catch_up_deletions(&alex_engine).await.unwrap();
    assert_eq!(applied, visible);
    let left = alex_engine.store().list_feed_messages("adam-x-alex", 0, 50);
    assert_eq!(left.unwrap(), []);

    server_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

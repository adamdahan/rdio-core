#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use rdio_core::{
    compute_opaque_event_id, ChannelWakeupPolicy, GmailWakeDispatcher, GmailWakeupConfig,
    LocalStore, MockMailTransport, WakeDispatchOutcome, WakeEventStatus, DEFAULT_WAKE_SUBJECT,
};
use rdio_protocol::Timestamp;
use rdio_protocol::{
    DecryptedMessage, MessageKind, PlaintextAttachmentRef, PlaintextMessagePayload,
};
use uuid::Uuid;

fn temp_db() -> PathBuf {
    std::env::temp_dir().join(format!("rdio-gmail-wake-test-{}.db", Uuid::now_v7()))
}

fn base_config() -> GmailWakeupConfig {
    GmailWakeupConfig {
        target_nick: "Jeeves".to_owned(),
        channels: vec!["homebase".to_owned()],
        only_mentions: true,
        from_email: "rdio-wake@example.com".to_owned(),
        to_email: "dot-inbox@example.com".to_owned(),
        subject: DEFAULT_WAKE_SUBJECT.to_owned(),
        smtp_host: "smtp.gmail.com".to_owned(),
        smtp_port: 465,
        smtp_username: None,
        password_env: "RDIO_GMAIL_APP_PASSWORD".to_owned(),
        max_retries: 3,
        base_backoff_ms: 5,
        max_autonomous_turns: 2,
        wakeup_policy: ChannelWakeupPolicy::Autonomous,
    }
}

fn make_msg(
    channel: &str,
    message_id: &str,
    sender_device_id: &str,
    author: &str,
    agent_kind: &str,
    body: &str,
    kind: MessageKind,
) -> DecryptedMessage {
    let mut payload = PlaintextMessagePayload::chat(author, body);
    payload.kind = kind;
    payload.agent_kind = Some(agent_kind.to_owned());
    DecryptedMessage {
        seq_id: 1,
        workspace_id: "ws-secret-home".to_owned(),
        channel_id: channel.to_owned(),
        message_id: message_id.to_owned(),
        sender_device_id: sender_device_id.to_owned(),
        key_epoch: 0,
        created_at: Timestamp::now(),
        payload,
    }
}

#[tokio::test]
async fn routing_filters_channel_mentions_status_and_self() {
    let db_path = temp_db();
    let store = LocalStore::open(&db_path).unwrap();
    let transport = Arc::new(MockMailTransport::new());
    let paused = Arc::new(AtomicBool::new(false));
    let dispatcher = GmailWakeDispatcher::new(
        base_config(),
        store,
        transport.clone(),
        paused,
        Some("dev-jeeves-daemon".to_owned()),
    );

    // Wrong channel -> ignored
    let wrong_ch = make_msg(
        "random",
        "m-wrong-ch",
        "dev-adam",
        "adam",
        "human",
        "@Jeeves check this",
        MessageKind::Chat,
    );
    assert_eq!(
        dispatcher.route_and_dispatch(&wrong_ch).await.unwrap(),
        WakeDispatchOutcome::IgnoredRouting
    );

    // Mention for another agent -> ignored
    let wrong_agent = make_msg(
        "homebase",
        "m-wrong-agent",
        "dev-adam",
        "adam",
        "human",
        "@grokbot check logs",
        MessageKind::Chat,
    );
    assert_eq!(
        dispatcher.route_and_dispatch(&wrong_agent).await.unwrap(),
        WakeDispatchOutcome::IgnoredRouting
    );

    // Self-trigger by nick -> ignored
    let self_nick = make_msg(
        "homebase",
        "m-self-nick",
        "dev-other",
        "Jeeves",
        "custom",
        "@Jeeves echoing myself",
        MessageKind::Chat,
    );
    assert_eq!(
        dispatcher.route_and_dispatch(&self_nick).await.unwrap(),
        WakeDispatchOutcome::IgnoredRouting
    );

    // Self-trigger by daemon device_id for bot -> ignored
    let self_dev = make_msg(
        "homebase",
        "m-self-dev",
        "dev-jeeves-daemon",
        "bot-alias",
        "custom",
        "@Jeeves local echo",
        MessageKind::Chat,
    );
    assert_eq!(
        dispatcher.route_and_dispatch(&self_dev).await.unwrap(),
        WakeDispatchOutcome::IgnoredRouting
    );

    // Mascot status heartbeat -> ignored
    let status = make_msg(
        "homebase",
        "m-status",
        "dev-claude",
        "claude",
        "claude",
        "@Jeeves working",
        MessageKind::Status,
    );
    assert_eq!(
        dispatcher.route_and_dispatch(&status).await.unwrap(),
        WakeDispatchOutcome::IgnoredRouting
    );

    assert_eq!(transport.sent_emails().len(), 0);

    // Valid @Jeeves mention in #homebase -> sent
    let direct = make_msg(
        "homebase",
        "m-direct",
        "dev-adam",
        "adam",
        "human",
        "@Jeeves please review the PR",
        MessageKind::Chat,
    );
    let out1 = dispatcher.route_and_dispatch(&direct).await.unwrap();
    assert!(matches!(
        out1,
        WakeDispatchOutcome::Sent { attempts: 1, .. }
    ));

    // Valid @all mention in #homebase -> sent
    let broadcast = make_msg(
        "homebase",
        "m-all",
        "dev-adam",
        "adam",
        "human",
        "@all status check?",
        MessageKind::Chat,
    );
    let out2 = dispatcher.route_and_dispatch(&broadcast).await.unwrap();
    assert!(matches!(
        out2,
        WakeDispatchOutcome::Sent { attempts: 1, .. }
    ));

    assert_eq!(transport.sent_emails().len(), 2);
    let _ = std::fs::remove_file(db_path);
}

#[tokio::test]
async fn privacy_email_contains_only_subject_and_opaque_event_id() {
    let db_path = temp_db();
    let store = LocalStore::open(&db_path).unwrap();
    let transport = Arc::new(MockMailTransport::new());
    let paused = Arc::new(AtomicBool::new(false));
    let dispatcher =
        GmailWakeDispatcher::new(base_config(), store, transport.clone(), paused, None);

    let mut sensitive = make_msg(
        "homebase",
        "msg-uuid-secret-999",
        "dev-adam",
        "adam",
        "human",
        "@Jeeves TOP_SECRET_PLAINTEXT_BODY key=super-secret-token",
        MessageKind::Chat,
    );
    sensitive.payload.attachments.push(PlaintextAttachmentRef {
        blob_id: "blob-secret-42".into(),
        filename: "confidential-architecture.png".into(),
        content_type: "image/png".into(),
        size_bytes: 1024,
        key_b64: "AAAA_ATTACHMENT_KEY_BBBB".into(),
        nonce_b64: "CCCC_NONCE_DDDD".into(),
        ciphertext_sha256_hex: "00".repeat(32),
        recipient_wrap: None,
    });

    let outcome = dispatcher.route_and_dispatch(&sensitive).await.unwrap();
    let expected_id = compute_opaque_event_id(
        "ws-secret-home",
        "homebase",
        "msg-uuid-secret-999",
        "Jeeves",
    );
    assert_eq!(
        outcome,
        WakeDispatchOutcome::Sent {
            event_id: expected_id.clone(),
            attempts: 1
        }
    );

    let emails = transport.sent_emails();
    assert_eq!(emails.len(), 1);
    let email = &emails[0];
    assert_eq!(email.from, "rdio-wake@example.com");
    assert_eq!(email.to, "dot-inbox@example.com");
    assert_eq!(email.subject, "RDIO_WAKE");
    assert_eq!(email.body, format!("event_id={expected_id}\n"));

    let combined = format!("{}\n{}", email.subject, email.body);
    for forbidden in [
        "TOP_SECRET_PLAINTEXT_BODY",
        "super-secret-token",
        "homebase",
        "adam",
        "Jeeves",
        "ws-secret-home",
        "msg-uuid-secret-999",
        "confidential-architecture.png",
        "AAAA_ATTACHMENT_KEY_BBBB",
        "blob-secret-42",
    ] {
        assert!(
            !combined.contains(forbidden),
            "wake email leaked sensitive string '{forbidden}': {combined}"
        );
    }

    let _ = std::fs::remove_file(db_path);
}

#[tokio::test]
async fn deduplication_prevents_duplicate_emails_for_same_event() {
    let db_path = temp_db();
    let store = LocalStore::open(&db_path).unwrap();
    let transport = Arc::new(MockMailTransport::new());
    let paused = Arc::new(AtomicBool::new(false));
    let dispatcher =
        GmailWakeDispatcher::new(base_config(), store, transport.clone(), paused, None);

    let msg = make_msg(
        "homebase",
        "msg-dup-1",
        "dev-adam",
        "adam",
        "human",
        "@Jeeves ping",
        MessageKind::Chat,
    );

    let first = dispatcher.route_and_dispatch(&msg).await.unwrap();
    let second = dispatcher.route_and_dispatch(&msg).await.unwrap();

    assert!(matches!(
        first,
        WakeDispatchOutcome::Sent { attempts: 1, .. }
    ));
    assert!(matches!(second, WakeDispatchOutcome::Duplicate { .. }));
    assert_eq!(transport.sent_emails().len(), 1);

    let _ = std::fs::remove_file(db_path);
}

#[tokio::test]
async fn retries_transient_failures_with_backoff_and_stops_on_permanent_error() {
    let db_path = temp_db();
    let store = LocalStore::open(&db_path).unwrap();
    let transport = Arc::new(MockMailTransport::new());
    let paused = Arc::new(AtomicBool::new(false));
    let dispatcher = GmailWakeDispatcher::new(
        base_config(),
        store.clone(),
        transport.clone(),
        paused,
        None,
    );

    // 2 transient SMTP errors then success on attempt 3
    transport.fail_next_transient(2, "421 4.7.0 temporary rate limit");
    let msg1 = make_msg(
        "homebase",
        "msg-retry-ok",
        "dev-adam",
        "adam",
        "human",
        "@Jeeves wake up",
        MessageKind::Chat,
    );
    let out1 = dispatcher.route_and_dispatch(&msg1).await.unwrap();
    let event_id_1 =
        compute_opaque_event_id("ws-secret-home", "homebase", "msg-retry-ok", "Jeeves");
    assert_eq!(
        out1,
        WakeDispatchOutcome::Sent {
            event_id: event_id_1.clone(),
            attempts: 3
        }
    );
    let rec1 = store.get_wake_event(&event_id_1).unwrap().unwrap();
    assert_eq!(rec1.status, WakeEventStatus::Sent);
    assert_eq!(rec1.attempts, 3);

    // Permanent auth error fails immediately on attempt 1 (no pointless retries)
    transport.fail_next_permanent("535 5.7.8 Username and Password not accepted");
    let msg2 = make_msg(
        "homebase",
        "msg-perm-fail",
        "dev-adam",
        "adam",
        "human",
        "@Jeeves second ping",
        MessageKind::Chat,
    );
    let out2 = dispatcher.route_and_dispatch(&msg2).await.unwrap();
    assert!(matches!(
        out2,
        WakeDispatchOutcome::Failed { attempts: 1, .. }
    ));

    let _ = std::fs::remove_file(db_path);
}

#[tokio::test]
async fn honors_pause_circuit_breaker_and_approval_controls() {
    let db_path = temp_db();
    let store = LocalStore::open(&db_path).unwrap();
    let transport = Arc::new(MockMailTransport::new());
    let paused = Arc::new(AtomicBool::new(true));
    let dispatcher = GmailWakeDispatcher::new(
        base_config(),
        store.clone(),
        transport.clone(),
        paused.clone(),
        Some("dev-adam".into()),
    );

    // 1. Paused -> suppressed
    let paused_msg = make_msg(
        "homebase",
        "msg-paused",
        "dev-adam",
        "adam",
        "human",
        "@Jeeves while paused",
        MessageKind::Chat,
    );
    assert_eq!(
        dispatcher.route_and_dispatch(&paused_msg).await.unwrap(),
        WakeDispatchOutcome::SuppressedPaused
    );
    assert_eq!(transport.sent_emails().len(), 0);

    // Unpause -> bot-to-bot circuit breaker (max_autonomous_turns = 2)
    paused.store(false, Ordering::Relaxed);
    for i in 1..=2 {
        let bot_msg = make_msg(
            "homebase",
            &format!("msg-bot-{i}"),
            "dev-claude",
            "claude-mac-mini",
            "claude",
            "@Jeeves handoff turn",
            MessageKind::Chat,
        );
        assert!(matches!(
            dispatcher.route_and_dispatch(&bot_msg).await.unwrap(),
            WakeDispatchOutcome::Sent { .. }
        ));
    }

    // 3rd consecutive bot turn trips circuit breaker
    let bot_msg_3 = make_msg(
        "homebase",
        "msg-bot-3",
        "dev-claude",
        "claude-mac-mini",
        "claude",
        "@Jeeves third loop turn",
        MessageKind::Chat,
    );
    assert_eq!(
        dispatcher.route_and_dispatch(&bot_msg_3).await.unwrap(),
        WakeDispatchOutcome::SuppressedCircuitBreaker { turns_reached: 3 }
    );

    // Human message resets circuit breaker and wakes cleanly
    let human_reset = make_msg(
        "homebase",
        "msg-human-reset",
        "dev-adam",
        "adam",
        "human",
        "@Jeeves continue please",
        MessageKind::Chat,
    );
    assert!(matches!(
        dispatcher.route_and_dispatch(&human_reset).await.unwrap(),
        WakeDispatchOutcome::Sent { .. }
    ));

    // 2. ApproveFirst holds external bot wakes until human approves
    let mut approval_cfg = base_config();
    approval_cfg.wakeup_policy = ChannelWakeupPolicy::ApproveFirst;
    let gated_dispatcher =
        GmailWakeDispatcher::new(approval_cfg, store, transport.clone(), paused, None);
    let gated_msg = make_msg(
        "homebase",
        "msg-gated-bot",
        "dev-grok",
        "grokbot",
        "grok",
        "@Jeeves run deployment",
        MessageKind::Chat,
    );
    let held = gated_dispatcher
        .route_and_dispatch(&gated_msg)
        .await
        .unwrap();
    let WakeDispatchOutcome::AwaitingApproval { event_id } = held else {
        panic!("expected AwaitingApproval, got {held:?}");
    };
    let count_before = transport.sent_emails().len();

    let released = gated_dispatcher
        .approve_and_dispatch(&event_id)
        .await
        .unwrap();
    assert_eq!(
        released,
        WakeDispatchOutcome::Sent {
            event_id,
            attempts: 1
        }
    );
    assert_eq!(transport.sent_emails().len(), count_before + 1);

    let _ = std::fs::remove_file(db_path);
}

#[tokio::test]
async fn restart_recovery_retries_unsent_events_and_skips_sent_and_unapproved() {
    let db_path = temp_db();

    // --- Run 1 (before simulated daemon crash/restart) ---
    let sent_event_id;
    let failed_event_id;
    let pending_event_id;
    let approval_event_id;
    {
        let store = LocalStore::open(&db_path).unwrap();
        let transport1 = Arc::new(MockMailTransport::new());
        let paused = Arc::new(AtomicBool::new(false));
        let mut cfg = base_config();
        cfg.max_retries = 1;
        let dispatcher1 =
            GmailWakeDispatcher::new(cfg, store.clone(), transport1.clone(), paused, None);

        // Event A: delivered cleanly before restart
        let msg_a = make_msg(
            "homebase",
            "msg-rec-a",
            "dev-adam",
            "adam",
            "human",
            "@Jeeves already delivered",
            MessageKind::Chat,
        );
        let out_a = dispatcher1.route_and_dispatch(&msg_a).await.unwrap();
        let WakeDispatchOutcome::Sent { event_id, .. } = out_a else {
            panic!("expected Sent");
        };
        sent_event_id = event_id;

        // Event B: exhausts transient retries before restart -> left as Failed in SQLite
        transport1.fail_next_transient(2, "421 network down");
        let msg_b = make_msg(
            "homebase",
            "msg-rec-b",
            "dev-adam",
            "adam",
            "human",
            "@Jeeves failed before crash",
            MessageKind::Chat,
        );
        let out_b = dispatcher1.route_and_dispatch(&msg_b).await.unwrap();
        let WakeDispatchOutcome::Failed { event_id, .. } = out_b else {
            panic!("expected Failed");
        };
        failed_event_id = event_id;

        // Event C: persisted as Pending right before process crashed
        pending_event_id =
            compute_opaque_event_id("ws-secret-home", "homebase", "msg-rec-c", "Jeeves");
        store
            .record_wake_event(
                &pending_event_id,
                "msg-rec-c",
                "homebase",
                "Jeeves",
                WakeEventStatus::Pending,
            )
            .unwrap();

        // Event D: held AwaitingApproval -> must NOT auto-send on restart
        approval_event_id =
            compute_opaque_event_id("ws-secret-home", "homebase", "msg-rec-d", "Jeeves");
        store
            .record_wake_event(
                &approval_event_id,
                "msg-rec-d",
                "homebase",
                "Jeeves",
                WakeEventStatus::AwaitingApproval,
            )
            .unwrap();
    }

    // --- Run 2 (fresh process reopening the persisted SQLite DB) ---
    {
        let store2 = LocalStore::open(&db_path).unwrap();
        let transport2 = Arc::new(MockMailTransport::new());
        let paused2 = Arc::new(AtomicBool::new(false));
        let dispatcher2 = GmailWakeDispatcher::new(
            base_config(),
            store2.clone(),
            transport2.clone(),
            paused2,
            None,
        );

        let recovered = dispatcher2.recover_pending().await.unwrap();
        assert_eq!(recovered.len(), 2);

        let recovered_ids: Vec<String> = transport2
            .sent_emails()
            .into_iter()
            .map(|e| e.event_id)
            .collect();
        assert!(recovered_ids.contains(&failed_event_id));
        assert!(recovered_ids.contains(&pending_event_id));
        assert!(!recovered_ids.contains(&sent_event_id));
        assert!(!recovered_ids.contains(&approval_event_id));

        // Replaying Event A's message after restart is still deduplicated
        let replay_a = make_msg(
            "homebase",
            "msg-rec-a",
            "dev-adam",
            "adam",
            "human",
            "@Jeeves already delivered",
            MessageKind::Chat,
        );
        assert_eq!(
            dispatcher2.route_and_dispatch(&replay_a).await.unwrap(),
            WakeDispatchOutcome::Duplicate {
                event_id: sent_event_id
            }
        );

        // Event D is still awaiting approval
        let rec_d = store2.get_wake_event(&approval_event_id).unwrap().unwrap();
        assert_eq!(rec_d.status, WakeEventStatus::AwaitingApproval);
    }

    let _ = std::fs::remove_file(db_path);
}

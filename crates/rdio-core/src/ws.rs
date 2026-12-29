use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use rdio_protocol::Timestamp;
use rdio_protocol::{
    ChannelInvite, DecryptedMessage, DeviceRegistration, PublishEnvelopeRequest, RelayEvent,
    RelayPairingBundle, RelayPairingRequest, WireEnvelope, WsClientFrame, WsServerFrame,
};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};

use crate::{
    engine::{EngineError, RdioEngine},
    LocalStore,
};

#[derive(Debug, Error)]
pub enum WsError {
    #[error("websocket error: {0}")]
    Tungstenite(#[from] tokio_tungstenite::tungstenite::Error),
    #[error("invalid header value: {0}")]
    Header(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("engine error: {0}")]
    Engine(#[from] EngineError),
    #[error("store error: {0}")]
    Store(#[from] crate::store::StoreError),
    #[error("websocket closed")]
    Closed,
    #[error("websocket connection timed out or became stale")]
    StaleConnection,
}

/// Decrypted real-time event yielded by `WsRelayClient::next_event`.
#[derive(Clone, Debug)]
pub enum LocalRealtimeEvent {
    Message(Box<DecryptedMessage>),
    DeviceRegistered(DeviceRegistration),
    PairingRequested(RelayPairingRequest),
    PairingApproved(RelayPairingBundle),
    ChannelInviteAccepted(Box<ChannelInvite>),
    ChannelKeyGranted(Box<ChannelInvite>),
    ChannelCleared {
        channel_id: String,
        deleted_messages: u64,
    },
    ChannelDeleted {
        channel_id: String,
        deleted_messages: u64,
    },
    MessageDeleted {
        channel_id: String,
        message_id: String,
    },
    ControlPause {
        paused: bool,
        target_agent: Option<String>,
        by: String,
    },
    Ack {
        message_id: String,
        seq_id: i64,
    },
    DeliveryAcked {
        seq_id: i64,
        purged_envelopes: u64,
    },
    RelayError(String),
}

const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_STALE_AFTER: Duration = Duration::from_secs(60);
/// Permanently unreadable envelopes stop holding back ephemeral workspace deletion after 24h.
pub const WS_GAP_EXPIRY_HOURS: i64 = 24;

/// Result of evaluating the highest contiguous sequence number safe to confirm to the relay.
#[derive(Clone, Debug, Default)]
pub struct DeliveryAckReport {
    /// The highest persisted sequence number safe to acknowledge, if any.
    pub acked_seq: Option<i64>,
    /// Local-only placeholder notices written for gaps that expired after 24 hours.
    pub expired_notices: Vec<DecryptedMessage>,
}

/// Evaluates the highest sequence number `<= up_to_seq` that is safe to confirm as delivered to
/// the relay, shared across WebSocket clients (Mac/CLI) and HTTP polling clients (iPhone):
///
/// - Refuses to confirm anything while `store.has_ws_storage_fault()` is latched.
/// - Expires any unpersisted gap older than `WS_GAP_EXPIRY_HOURS` by writing a local-only
///   placeholder notice into the channel feed.
/// - Holds the confirmed ceiling strictly below the earliest active unpersisted gap so the relay
///   never purges an unreadable envelope before retry or expiry.
/// - Confirms only a sequence number actually persisted in `messages` and `<= up_to_seq`.
pub fn evaluate_delivery_ack_at(
    workspace_id: &str,
    store: &LocalStore,
    up_to_seq: i64,
    now: Timestamp,
) -> Result<DeliveryAckReport, crate::store::StoreError> {
    if store.has_ws_storage_fault() || up_to_seq <= 0 {
        return Ok(DeliveryAckReport::default());
    }

    let expiry = time::Duration::hours(WS_GAP_EXPIRY_HOURS);
    let gaps = store.list_unpersisted_gaps()?;
    let mut expired_notices = Vec::new();
    let mut earliest_active_gap: Option<i64> = None;

    for gap in gaps {
        if store.get_message(gap.seq_id)?.is_some() {
            store.remove_unpersisted_gap_by_seq(gap.seq_id)?;
            continue;
        }
        if now.signed_duration_since(gap.recorded_at) >= expiry {
            eprintln!(
                "[rdio-ws] giving up on unreadable envelope #{} in #{} ({}) after 24h so ephemeral cleanup can resume",
                gap.seq_id, gap.channel_id, gap.message_id
            );
            if let Some(notice) = store.record_unreadable_message_notice(workspace_id, &gap)? {
                expired_notices.push(notice);
            }
            store.remove_unpersisted_gap_by_seq(gap.seq_id)?;
            continue;
        }
        earliest_active_gap = Some(gap.seq_id);
        break;
    }

    let ceiling = match earliest_active_gap {
        Some(gap_seq) => up_to_seq.min(gap_seq.saturating_sub(1)),
        None => up_to_seq,
    };
    let safe_seq = store.max_seq_id_at_most(workspace_id, ceiling)?;
    Ok(DeliveryAckReport {
        acked_seq: (safe_seq > 0).then_some(safe_seq),
        expired_notices,
    })
}

/// Tracks contiguous persisted delivery receipts so any failed decryption freezes the ACK
/// watermark below every unresolved gap (persisted in SQLite across reconnects), while
/// closing gaps on deletion/channel-clear or after `WS_GAP_EXPIRY_HOURS`.
#[derive(Debug, Default)]
struct WsAckTracker {
    last_acked_seq: i64,
}

impl WsAckTracker {
    fn record_received(workspace_id: &str, seq_id: i64, store: &LocalStore) {
        if seq_id <= 0 || store.has_ws_storage_fault() {
            return;
        }
        if let Err(err) = store.advance_ws_last_received_seq(workspace_id, seq_id) {
            eprintln!(
                "[rdio-ws] failed to advance ws_last_received_seq to #{seq_id}: {err}; halting delivery ACKs"
            );
            store.mark_ws_storage_fault();
        }
    }

    fn record_unpersisted(
        workspace_id: &str,
        wire: &WireEnvelope,
        store: &LocalStore,
        now: Timestamp,
    ) {
        if wire.seq_id <= 0 {
            return;
        }
        if let Err(err) =
            store.record_unpersisted_gap(wire.seq_id, &wire.channel_id, &wire.message_id, now)
        {
            eprintln!(
                "[rdio-ws] failed to persist unpersisted gap #{}: {err}; halting delivery ACKs",
                wire.seq_id
            );
            store.mark_ws_storage_fault();
            return;
        }
        // Only advance the received cursor after the gap is safely durably recorded; on a storage
        // fault the cursor stays frozen so catch-up replays the unsaved envelope on recovery.
        Self::record_received(workspace_id, wire.seq_id, store);
    }

    fn mark_persisted(seq_id: i64, store: &LocalStore) {
        if let Err(err) = store.remove_unpersisted_gap_by_seq(seq_id) {
            eprintln!("[rdio-ws] failed to clear resolved gap #{seq_id}: {err}");
        }
    }

    fn close_gap_for_message(channel_id: &str, message_id: &str, store: &LocalStore) {
        if let Err(err) = store.remove_unpersisted_gap_by_message(channel_id, message_id) {
            eprintln!(
                "[rdio-ws] failed to close deleted message gap #{channel_id}/{message_id}: {err}"
            );
        }
    }

    fn close_gaps_for_channel(channel_id: &str, store: &LocalStore) {
        if let Err(err) = store.remove_unpersisted_gaps_for_channel(channel_id) {
            eprintln!("[rdio-ws] failed to close channel gaps for #{channel_id}: {err}");
        }
    }

    /// Evaluates the next monotonic WS delivery ACK `<= min(seq_id, ws_last_received_seq)`.
    fn next_ack_candidate_at(
        &mut self,
        workspace_id: &str,
        store: &LocalStore,
        seq_id: i64,
        now: Timestamp,
    ) -> Result<DeliveryAckReport, WsError> {
        if store.has_ws_storage_fault() || seq_id <= 0 {
            return Ok(DeliveryAckReport::default());
        }
        let up_to = seq_id.min(store.ws_last_received_seq(workspace_id)?);
        let mut report = evaluate_delivery_ack_at(workspace_id, store, up_to, now)?;
        if report
            .acked_seq
            .is_some_and(|candidate| candidate <= self.last_acked_seq)
        {
            report.acked_seq = None;
        }
        Ok(report)
    }

    fn record_acked(&mut self, seq_id: i64) {
        if seq_id > self.last_acked_seq {
            self.last_acked_seq = seq_id;
        }
    }
}

/// Persistent bidirectional WebSocket client to `rdio-relay` (zero polling, sub-millisecond fanout).
pub struct WsRelayClient {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    last_rx_at: Instant,
    ack_tracker: WsAckTracker,
}

impl std::fmt::Debug for WsRelayClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WsRelayClient(..)")
    }
}

impl WsRelayClient {
    /// Connects to `ws://` or `wss://` `/v1/workspaces/{workspace_id}/ws` using Bearer auth.
    pub async fn connect(
        relay_base_url: &str,
        access_token: &str,
        workspace_id: &str,
        channel_id: Option<&str>,
        after_seq: Option<i64>,
    ) -> Result<Self, WsError> {
        let ws_base = relay_base_url
            .trim_end_matches('/')
            .replacen("https://", "wss://", 1)
            .replacen("http://", "ws://", 1);
        let mut url = format!("{ws_base}/v1/workspaces/{workspace_id}/ws");
        let mut qs = Vec::new();
        if let Some(ch) = channel_id {
            qs.push(format!("channel_id={ch}"));
        }
        if let Some(seq) = after_seq {
            qs.push(format!("after_seq={seq}"));
        }
        if !qs.is_empty() {
            url.push('?');
            url.push_str(&qs.join("&"));
        }

        let mut req = url.into_client_request()?;
        let auth_val = format!("Bearer {access_token}").parse().map_err(
            |e: tokio_tungstenite::tungstenite::http::header::InvalidHeaderValue| {
                WsError::Header(e.to_string())
            },
        )?;
        req.headers_mut().insert("Authorization", auth_val);

        let (socket, _) = tokio::time::timeout(WS_CONNECT_TIMEOUT, connect_async(req))
            .await
            .map_err(|_| WsError::StaleConnection)??;
        Ok(Self {
            socket,
            last_rx_at: Instant::now(),
            ack_tracker: WsAckTracker::default(),
        })
    }

    /// Returns `true` when no frame (`Pong`, `Ping`, or event) has arrived within `max_silence`.
    pub fn is_stale(&self, max_silence: Duration) -> bool {
        self.last_rx_at.elapsed() > max_silence
    }

    /// Sends an already-encrypted envelope directly over the open WebSocket (zero extra HTTP round-trip).
    pub async fn publish_envelope(&mut self, env: PublishEnvelopeRequest) -> Result<(), WsError> {
        let frame = WsClientFrame::Publish(env);
        let txt = serde_json::to_string(&frame)?;
        tokio::time::timeout(
            WS_WRITE_TIMEOUT,
            self.socket.send(Message::Text(txt.into())),
        )
        .await
        .map_err(|_| WsError::StaleConnection)??;
        Ok(())
    }

    /// Sends a delivery ACK confirming this device has decrypted and persisted `seq_id` locally.
    /// Enforces monotonic progression (`seq_id > last_acked_seq`).
    /// In `Ephemeral` mode, once all workspace devices ACK, the relay hard-deletes the ciphertext.
    pub async fn ack_delivery(&mut self, device_id: &str, seq_id: i64) -> Result<(), WsError> {
        if seq_id <= 0 || seq_id <= self.ack_tracker.last_acked_seq {
            return Ok(());
        }
        let frame = WsClientFrame::Ack {
            device_id: device_id.to_owned(),
            seq_id,
        };
        let txt = serde_json::to_string(&frame)?;
        tokio::time::timeout(
            WS_WRITE_TIMEOUT,
            self.socket.send(Message::Text(txt.into())),
        )
        .await
        .map_err(|_| WsError::StaleConnection)??;
        self.ack_tracker.record_acked(seq_id);
        Ok(())
    }

    /// Sends a delivery ACK only after confirming `seq_id` is decrypted & persisted in
    /// `engine.store()` AND no earlier active envelope gap remains unresolved.
    /// Returns any local-only unreadable-message notices created for 24h-expired gaps.
    pub async fn ack_persisted_delivery(
        &mut self,
        engine: &RdioEngine,
        seq_id: i64,
    ) -> Result<DeliveryAckReport, WsError> {
        let report = self.ack_tracker.next_ack_candidate_at(
            engine.workspace_id(),
            engine.store(),
            seq_id,
            Timestamp::now(),
        )?;
        if let Some(candidate) = report.acked_seq {
            self.ack_delivery(&engine.device_id(), candidate).await?;
        }
        Ok(report)
    }

    /// Checks server liveness and sends a lightweight JSON `Ping` keepalive frame.
    /// Returns `Err(WsError::StaleConnection)` immediately if no `Pong` or event arrived
    /// within the liveness window (60s), catching half-open TCP sockets after NAT/dyno drops.
    pub async fn send_ping(&mut self) -> Result<(), WsError> {
        if self.is_stale(WS_STALE_AFTER) {
            return Err(WsError::StaleConnection);
        }
        let txt = serde_json::to_string(&WsClientFrame::Ping)?;
        tokio::time::timeout(
            WS_WRITE_TIMEOUT,
            self.socket.send(Message::Text(txt.into())),
        )
        .await
        .map_err(|_| WsError::StaleConnection)??;
        Ok(())
    }

    /// Receives the next real-time event from `rdio-relay`, automatically decrypting envelopes
    /// and applying channel cleanup events to the local SQLite store.
    pub async fn next_event(&mut self, engine: &RdioEngine) -> Result<LocalRealtimeEvent, WsError> {
        loop {
            let Some(frame_res) = self.socket.next().await else {
                return Err(WsError::Closed);
            };
            let msg = frame_res?;
            self.last_rx_at = Instant::now();
            match msg {
                Message::Text(txt) => {
                    let parsed: WsServerFrame = serde_json::from_str(&txt)?;
                    match parsed {
                        WsServerFrame::Event { event } => {
                            return apply_relay_event(engine, *event, Timestamp::now());
                        }
                        WsServerFrame::Ack { message_id, seq_id } => {
                            return Ok(LocalRealtimeEvent::Ack { message_id, seq_id });
                        }
                        WsServerFrame::DeliveryAcked {
                            seq_id,
                            purged_envelopes,
                        } => {
                            return Ok(LocalRealtimeEvent::DeliveryAcked {
                                seq_id,
                                purged_envelopes,
                            });
                        }
                        WsServerFrame::Error { message } => {
                            return Ok(LocalRealtimeEvent::RelayError(message));
                        }
                        WsServerFrame::Pong => {}
                    }
                }
                Message::Ping(p) => {
                    tokio::time::timeout(WS_WRITE_TIMEOUT, self.socket.send(Message::Pong(p)))
                        .await
                        .map_err(|_| WsError::StaleConnection)??;
                }
                Message::Close(_) => return Err(WsError::Closed),
                _ => {}
            }
        }
    }
}

fn apply_relay_event(
    engine: &RdioEngine,
    event: RelayEvent,
    now: Timestamp,
) -> Result<LocalRealtimeEvent, WsError> {
    match event {
        RelayEvent::Envelope(wire) => {
            let seq = wire.seq_id;
            match engine.ingest_envelope(&wire) {
                Ok(dec) => {
                    WsAckTracker::mark_persisted(seq, engine.store());
                    WsAckTracker::record_received(engine.workspace_id(), seq, engine.store());
                    Ok(LocalRealtimeEvent::Message(Box::new(dec)))
                }
                Err(err) => {
                    WsAckTracker::record_unpersisted(
                        engine.workspace_id(),
                        &wire,
                        engine.store(),
                        now,
                    );
                    Err(WsError::Engine(err))
                }
            }
        }
        RelayEvent::DeviceRegistered(dev) => Ok(LocalRealtimeEvent::DeviceRegistered(dev)),
        RelayEvent::PairingRequested(req) => Ok(LocalRealtimeEvent::PairingRequested(req)),
        RelayEvent::PairingApproved(bundle) => Ok(LocalRealtimeEvent::PairingApproved(bundle)),
        RelayEvent::ChannelInviteAccepted(inv) => {
            Ok(LocalRealtimeEvent::ChannelInviteAccepted(inv))
        }
        RelayEvent::ChannelKeyGranted(inv) => Ok(LocalRealtimeEvent::ChannelKeyGranted(inv)),
        RelayEvent::ChannelDeleted {
            channel_id,
            deleted_messages,
            ..
        } => {
            engine.store().delete_channel(&channel_id)?;
            WsAckTracker::close_gaps_for_channel(&channel_id, engine.store());
            Ok(LocalRealtimeEvent::ChannelDeleted {
                channel_id,
                deleted_messages,
            })
        }
        RelayEvent::ChannelCleared {
            channel_id,
            deleted_messages,
            ..
        } => {
            engine.store().delete_channel(&channel_id)?;
            WsAckTracker::close_gaps_for_channel(&channel_id, engine.store());
            Ok(LocalRealtimeEvent::ChannelCleared {
                channel_id,
                deleted_messages,
            })
        }
        RelayEvent::MessageDeleted {
            channel_id,
            message_id,
            ..
        } => {
            engine.store().delete_message(&channel_id, &message_id)?;
            WsAckTracker::close_gap_for_message(&channel_id, &message_id, engine.store());
            Ok(LocalRealtimeEvent::MessageDeleted {
                channel_id,
                message_id,
            })
        }
        RelayEvent::ControlPause {
            paused,
            target_agent,
            by,
            ..
        } => Ok(LocalRealtimeEvent::ControlPause {
            paused,
            target_agent,
            by,
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rdio_crypto::{DeviceIdentity, WorkspaceRootKey};
    use rdio_protocol::PlaintextMessagePayload;

    use super::*;

    fn make_engine() -> (RdioEngine, std::path::PathBuf) {
        let db =
            std::env::temp_dir().join(format!("rdio-ws-ack-{}.db", uuid::Uuid::new_v4().simple()));
        let engine = RdioEngine::new(
            "ws-ack",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();
        (engine, db)
    }

    fn unreadable_wire(seq_id: i64, channel_id: &str, message_id: &str) -> WireEnvelope {
        WireEnvelope {
            seq_id,
            protocol_version: 1,
            workspace_id: "ws-ack".into(),
            channel_id: channel_id.into(),
            message_id: message_id.into(),
            sender_device_id: "unknown-peer".into(),
            key_epoch: 0,
            nonce_b64: "AAAA".into(),
            ciphertext_b64: "BBBB".into(),
            signature_b64: "CCCC".into(),
            created_at: Timestamp::now(),
        }
    }

    #[test]
    fn multiple_gaps_all_survive_reconnect_until_each_is_resolved() {
        let (engine, db) = make_engine();
        let t0 = Timestamp::now();

        // Both #8 and #12 fail decryption
        assert!(apply_relay_event(
            &engine,
            RelayEvent::Envelope(Box::new(unreadable_wire(8, "general", "msg-8"))),
            t0,
        )
        .is_err());
        assert!(apply_relay_event(
            &engine,
            RelayEvent::Envelope(Box::new(unreadable_wire(12, "general", "msg-12"))),
            t0,
        )
        .is_err());

        // Reconnect with a fresh tracker, then resolve ONLY #8
        let mut reconnected = WsAckTracker::default();
        let _ = engine
            .seal_and_ingest_local(
                8,
                "general",
                &PlaintextMessagePayload::chat("adam", "eight"),
            )
            .unwrap();
        let _ = engine
            .seal_and_ingest_local(
                13,
                "general",
                &PlaintextMessagePayload::chat("adam", "thirteen"),
            )
            .unwrap();
        engine
            .store()
            .advance_ws_last_received_seq(engine.workspace_id(), 13)
            .unwrap();

        // With #8 resolved and #12 still open, safe ACK advances ONLY to #8 (never #12 or #13).
        assert_eq!(
            reconnected
                .next_ack_candidate_at(engine.workspace_id(), engine.store(), 13, t0)
                .unwrap()
                .acked_seq,
            Some(8)
        );
        reconnected.record_acked(8);
        // Subsequent checks stay frozen below #12 until #12 is resolved.
        assert_eq!(
            reconnected
                .next_ack_candidate_at(engine.workspace_id(), engine.store(), 13, t0)
                .unwrap()
                .acked_seq,
            None
        );

        // Once #12 is resolved, #13 becomes ackable
        let _ = engine
            .seal_and_ingest_local(
                12,
                "general",
                &PlaintextMessagePayload::chat("adam", "twelve"),
            )
            .unwrap();
        assert_eq!(
            reconnected
                .next_ack_candidate_at(engine.workspace_id(), engine.store(), 13, t0)
                .unwrap()
                .acked_seq,
            Some(13)
        );
        assert_eq!(engine.store().list_unpersisted_gaps().unwrap().len(), 0);

        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn deleted_messages_and_cleared_channels_close_their_gaps_only() {
        let (engine, db) = make_engine();
        let mut tracker = WsAckTracker::default();
        let t0 = Timestamp::now();

        assert!(apply_relay_event(
            &engine,
            RelayEvent::Envelope(Box::new(unreadable_wire(8, "general", "msg-8"))),
            t0,
        )
        .is_err());
        let _ = engine
            .seal_and_ingest_local(9, "general", &PlaintextMessagePayload::chat("adam", "nine"))
            .unwrap();
        engine
            .store()
            .advance_ws_last_received_seq(engine.workspace_id(), 9)
            .unwrap();
        assert_eq!(
            tracker
                .next_ack_candidate_at(engine.workspace_id(), engine.store(), 9, t0)
                .unwrap()
                .acked_seq,
            None
        );

        // Deleting msg-8 closes gap #8 so #9 can be acknowledged
        apply_relay_event(
            &engine,
            RelayEvent::MessageDeleted {
                workspace_id: "ws-ack".into(),
                channel_id: "general".into(),
                message_id: "msg-8".into(),
            },
            t0,
        )
        .unwrap();
        assert_eq!(
            tracker
                .next_ack_candidate_at(engine.workspace_id(), engine.store(), 9, t0)
                .unwrap()
                .acked_seq,
            Some(9)
        );
        tracker.record_acked(9);

        // ChannelCleared closes gaps in #temp without closing gaps in #other
        assert!(apply_relay_event(
            &engine,
            RelayEvent::Envelope(Box::new(unreadable_wire(15, "temp", "msg-15"))),
            t0,
        )
        .is_err());
        assert!(apply_relay_event(
            &engine,
            RelayEvent::Envelope(Box::new(unreadable_wire(16, "other", "msg-16"))),
            t0,
        )
        .is_err());
        apply_relay_event(
            &engine,
            RelayEvent::ChannelCleared {
                workspace_id: "ws-ack".into(),
                channel_id: "temp".into(),
                deleted_messages: 1,
            },
            t0,
        )
        .unwrap();
        let remaining = engine.store().list_unpersisted_gaps().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].seq_id, 16);

        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn expired_gap_records_visible_notice_and_real_message_can_replace_it() {
        let (engine, db) = make_engine();
        let mut tracker = WsAckTracker::default();
        let t0 = Timestamp::now();

        assert!(apply_relay_event(
            &engine,
            RelayEvent::Envelope(Box::new(unreadable_wire(20, "shared", "msg-corrupt"))),
            t0,
        )
        .is_err());
        let _ = engine
            .seal_and_ingest_local(21, "shared", &PlaintextMessagePayload::chat("adam", "ok"))
            .unwrap();
        engine
            .store()
            .advance_ws_last_received_seq(engine.workspace_id(), 21)
            .unwrap();

        // Still blocked at +23h with no notice yet
        let at_23h = tracker
            .next_ack_candidate_at(
                engine.workspace_id(),
                engine.store(),
                21,
                t0 + time::Duration::hours(23),
            )
            .unwrap();
        assert_eq!(at_23h.acked_seq, None);
        assert_eq!(at_23h.expired_notices.len(), 0);

        // Store-level storage fault survives a brand-new WsAckTracker (WS reconnect) and DB reopen
        engine.store().mark_ws_storage_fault();
        let mut reconnected = WsAckTracker::default();
        assert_eq!(
            reconnected
                .next_ack_candidate_at(
                    engine.workspace_id(),
                    engine.store(),
                    21,
                    t0 + time::Duration::hours(25),
                )
                .unwrap()
                .acked_seq,
            None
        );
        let reopened_store = LocalStore::open(&db).unwrap();
        assert!(reopened_store.has_ws_storage_fault());
        assert_eq!(
            reconnected
                .next_ack_candidate_at(
                    engine.workspace_id(),
                    &reopened_store,
                    21,
                    t0 + time::Duration::hours(25),
                )
                .unwrap()
                .acked_seq,
            None
        );

        // Once the storage fault is cleared after catch-up, +24h expires the gap AND records a visible notice
        engine.store().clear_ws_storage_fault().unwrap();
        let at_24h = reconnected
            .next_ack_candidate_at(
                engine.workspace_id(),
                engine.store(),
                21,
                t0 + time::Duration::hours(24),
            )
            .unwrap();
        assert_eq!(at_24h.acked_seq, Some(21));
        assert_eq!(at_24h.expired_notices.len(), 1);
        assert_eq!(at_24h.expired_notices[0].seq_id, 20);
        assert_eq!(at_24h.expired_notices[0].channel_id, "shared");
        assert!(at_24h.expired_notices[0]
            .payload
            .body
            .contains("could not be decrypted"));
        assert!(at_24h.expired_notices[0]
            .payload
            .tags
            .iter()
            .any(|t| t == "unreadable-message"));
        // The placeholder notice is persisted in the channel feed
        let persisted = engine.store().get_message(20).unwrap().unwrap();
        assert_eq!(persisted.payload.author, "rdio");
        assert_eq!(engine.store().list_unpersisted_gaps().unwrap().len(), 0);

        // If the real message arrives later (once its key becomes available), it replaces the notice
        let _ = engine
            .seal_and_ingest_local(
                20,
                "shared",
                &PlaintextMessagePayload::chat("alice", "recovered real text"),
            )
            .unwrap();
        let replaced = engine.store().get_message(20).unwrap().unwrap();
        assert_eq!(replaced.payload.author, "alice");
        assert_eq!(replaced.payload.body, "recovered real text");

        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn local_send_never_advances_received_cursor_or_acks_unreceived_messages() {
        let (engine, db) = make_engine();
        let mut tracker = WsAckTracker::default();
        let t0 = Timestamp::now();

        // 5 arrives over the relay stream and is acknowledged.
        let pub_5 = engine
            .seal_message("general", &PlaintextMessagePayload::chat("adam", "five"))
            .unwrap();
        let wire_5 = WireEnvelope {
            seq_id: 5,
            protocol_version: pub_5.protocol_version,
            workspace_id: pub_5.workspace_id,
            channel_id: pub_5.channel_id,
            message_id: pub_5.message_id,
            sender_device_id: pub_5.sender_device_id,
            key_epoch: pub_5.key_epoch,
            nonce_b64: pub_5.nonce_b64,
            ciphertext_b64: pub_5.ciphertext_b64,
            signature_b64: pub_5.signature_b64,
            created_at: t0,
        };
        apply_relay_event(&engine, RelayEvent::Envelope(Box::new(wire_5)), t0).unwrap();
        assert_eq!(
            engine
                .store()
                .ws_last_received_seq(engine.workspace_id())
                .unwrap(),
            5
        );
        assert_eq!(
            tracker
                .next_ack_candidate_at(engine.workspace_id(), engine.store(), 5, t0)
                .unwrap()
                .acked_seq,
            Some(5)
        );
        tracker.record_acked(5);

        // 6 is someone else's message that has NOT arrived yet; 7 is our own message stored locally.
        let _ = engine
            .seal_and_ingest_local(
                7,
                "general",
                &PlaintextMessagePayload::chat("adam", "seven"),
            )
            .unwrap();
        assert_eq!(engine.store().max_seq_id().unwrap(), 7);
        // Reconnect cursor MUST remain at 5, and ACKs MUST NOT advance to 7!
        assert_eq!(
            engine
                .store()
                .ws_last_received_seq(engine.workspace_id())
                .unwrap(),
            5
        );
        assert_eq!(
            tracker
                .next_ack_candidate_at(engine.workspace_id(), engine.store(), 7, t0)
                .unwrap()
                .acked_seq,
            None
        );

        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn failed_gap_save_freezes_received_cursor_and_latches_fault_across_reconnect() {
        let (engine, db) = make_engine();
        let t0 = Timestamp::now();

        let _ = engine
            .seal_and_ingest_local(
                28,
                "general",
                &PlaintextMessagePayload::chat("adam", "clean"),
            )
            .unwrap();
        engine
            .store()
            .advance_ws_last_received_seq(engine.workspace_id(), 28)
            .unwrap();
        let _ = engine
            .seal_and_ingest_local(30, "general", &PlaintextMessagePayload::chat("adam", "ok"))
            .unwrap();

        // Force `record_unpersisted_gap` to fail by dropping the gap table on a separate handle.
        let breaker = rusqlite::Connection::open(&db).unwrap();
        breaker
            .execute("DROP TABLE ws_unpersisted_gaps", [])
            .unwrap();

        assert!(apply_relay_event(
            &engine,
            RelayEvent::Envelope(Box::new(unreadable_wire(29, "general", "msg-29"))),
            t0,
        )
        .is_err());
        assert!(engine.store().has_ws_storage_fault());
        // Cursor MUST stay frozen at 28 so recovery replays #29!
        assert_eq!(
            engine
                .store()
                .ws_last_received_seq(engine.workspace_id())
                .unwrap(),
            28
        );

        // Restore the table, then simulate a WebSocket reconnect with a brand-new WsAckTracker.
        breaker
            .execute(
                "CREATE TABLE ws_unpersisted_gaps (
                    seq_id INTEGER PRIMARY KEY,
                    channel_id TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                )",
                [],
            )
            .unwrap();

        let mut reconnected = WsAckTracker::default();
        assert_eq!(
            reconnected
                .next_ack_candidate_at(engine.workspace_id(), engine.store(), 30, t0)
                .unwrap()
                .acked_seq,
            None
        );

        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn ws_last_received_seq_is_isolated_per_workspace_on_shared_db() {
        let db = std::env::temp_dir().join(format!(
            "rdio-ws-multi-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let store = LocalStore::open(&db).unwrap();
        let ws_a = RdioEngine::new(
            "ws-a",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            store.clone(),
            "mbp",
        )
        .unwrap();
        let t0 = Timestamp::now();

        // Workspace A receives #500 over WS.
        let pub_500 = ws_a
            .seal_message("general", &PlaintextMessagePayload::chat("adam", "a500"))
            .unwrap();
        let wire_500 = WireEnvelope {
            seq_id: 500,
            protocol_version: pub_500.protocol_version,
            workspace_id: pub_500.workspace_id,
            channel_id: pub_500.channel_id,
            message_id: pub_500.message_id,
            sender_device_id: pub_500.sender_device_id,
            key_epoch: pub_500.key_epoch,
            nonce_b64: pub_500.nonce_b64,
            ciphertext_b64: pub_500.ciphertext_b64,
            signature_b64: pub_500.signature_b64,
            created_at: t0,
        };
        apply_relay_event(&ws_a, RelayEvent::Envelope(Box::new(wire_500)), t0).unwrap();
        assert_eq!(store.ws_last_received_seq("ws-a").unwrap(), 500);

        // Opening Workspace B on the exact same database must start at 0, not 500.
        let ws_b = RdioEngine::new(
            "ws-b",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            store.clone(),
            "mbp",
        )
        .unwrap();
        assert_eq!(store.ws_last_received_seq("ws-b").unwrap(), 0);
        // Local send in Workspace B must not move its cursor or acknowledge anything.
        let _ = ws_b
            .seal_and_ingest_local(50, "general", &PlaintextMessagePayload::chat("adam", "b50"))
            .unwrap();
        assert_eq!(store.ws_last_received_seq("ws-b").unwrap(), 0);
        assert_eq!(ws_b.evaluate_delivery_ack(50).unwrap().acked_seq, Some(50));
        // Wait: WS tracker clamps to ws_last_received_seq("ws-b") == 0, so WS never ACKs #50!
        let mut ws_b_tracker = WsAckTracker::default();
        assert_eq!(
            ws_b_tracker
                .next_ack_candidate_at("ws-b", &store, 50, t0)
                .unwrap()
                .acked_seq,
            None
        );

        // Receiving #10 in Workspace B advances only Workspace B, leaving Workspace A at 500.
        let pub_10 = ws_b
            .seal_message("general", &PlaintextMessagePayload::chat("adam", "b10"))
            .unwrap();
        let wire_10 = WireEnvelope {
            seq_id: 10,
            protocol_version: pub_10.protocol_version,
            workspace_id: pub_10.workspace_id,
            channel_id: pub_10.channel_id,
            message_id: pub_10.message_id,
            sender_device_id: pub_10.sender_device_id,
            key_epoch: pub_10.key_epoch,
            nonce_b64: pub_10.nonce_b64,
            ciphertext_b64: pub_10.ciphertext_b64,
            signature_b64: pub_10.signature_b64,
            created_at: t0,
        };
        apply_relay_event(&ws_b, RelayEvent::Envelope(Box::new(wire_10)), t0).unwrap();
        assert_eq!(store.ws_last_received_seq("ws-b").unwrap(), 10);
        assert_eq!(store.ws_last_received_seq("ws-a").unwrap(), 500);
        // Workspace B's safe ACK cannot leak Workspace A's seq 500 even if given a large cursor.
        assert_eq!(ws_b.evaluate_delivery_ack(600).unwrap().acked_seq, Some(50));

        let _ = std::fs::remove_file(db);
    }
}

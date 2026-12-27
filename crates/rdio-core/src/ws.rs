use futures_util::{SinkExt, StreamExt};
use rdio_protocol::{
    ChannelInvite, DecryptedMessage, DeviceRegistration, PublishEnvelopeRequest, RelayEvent,
    RelayPairingBundle, RelayPairingRequest, WsClientFrame, WsServerFrame,
};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};

use crate::engine::{EngineError, RdioEngine};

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
}

/// Real-time local event emitted by `WsRelayClient` after verifying and decrypting incoming frames.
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

/// Persistent bidirectional WebSocket client to `rdio-relay` (zero polling, sub-millisecond fanout).
pub struct WsRelayClient {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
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

        let (socket, _) = connect_async(req).await?;
        Ok(Self { socket })
    }

    /// Sends an already-encrypted envelope directly over the open WebSocket (zero extra HTTP round-trip).
    pub async fn publish_envelope(&mut self, env: PublishEnvelopeRequest) -> Result<(), WsError> {
        let frame = WsClientFrame::Publish(env);
        let txt = serde_json::to_string(&frame)?;
        self.socket.send(Message::Text(txt.into())).await?;
        Ok(())
    }

    /// Sends a delivery ACK confirming this device has decrypted and persisted `seq_id` locally.
    /// In `Ephemeral` mode, once all workspace devices ACK, the relay hard-deletes the ciphertext.
    pub async fn ack_delivery(&mut self, device_id: &str, seq_id: i64) -> Result<(), WsError> {
        let frame = WsClientFrame::Ack {
            device_id: device_id.to_owned(),
            seq_id,
        };
        let txt = serde_json::to_string(&frame)?;
        self.socket.send(Message::Text(txt.into())).await?;
        Ok(())
    }

    /// Sends a lightweight JSON `Ping` keepalive frame (prevents Heroku / proxy idle timeouts).
    pub async fn send_ping(&mut self) -> Result<(), WsError> {
        let txt = serde_json::to_string(&WsClientFrame::Ping)?;
        self.socket.send(Message::Text(txt.into())).await?;
        Ok(())
    }

    /// Receives the next real-time event from `rdio-relay`, automatically decrypting envelopes
    /// and applying channel cleanup events to the local SQLite store.
    pub async fn next_event(&mut self, engine: &RdioEngine) -> Result<LocalRealtimeEvent, WsError> {
        loop {
            let Some(frame_res) = self.socket.next().await else {
                return Err(WsError::Closed);
            };
            match frame_res? {
                Message::Text(txt) => {
                    let parsed: WsServerFrame = serde_json::from_str(&txt)?;
                    match parsed {
                        WsServerFrame::Event { event } => {
                            return apply_relay_event(engine, *event);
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
                    self.socket.send(Message::Pong(p)).await?;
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
) -> Result<LocalRealtimeEvent, WsError> {
    match event {
        RelayEvent::Envelope(wire) => {
            let dec = engine.ingest_envelope(&wire)?;
            Ok(LocalRealtimeEvent::Message(Box::new(dec)))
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

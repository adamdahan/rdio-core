use std::{
    fmt::Write as _,
    sync::{Arc, RwLock},
    time::Duration,
};

use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rdio_protocol::{
    DecryptedMessage, MessageKind, PlaintextMessagePayload, TaskRecord, TaskStatus,
};
use serde_json::{json, Value};
use tokio::sync::broadcast;

use crate::{
    engine::RdioEngine,
    policy::{frame_message_for_mcp, scan_outbound_secrets, TrustTier},
    sync::RelayClient,
    wakeup::should_wake,
};

/// Shared runtime state for the localhost-only MCP server.
#[derive(Clone, Debug)]
pub struct LocalMcpState {
    pub engine: Arc<RwLock<RdioEngine>>,
    pub relay: Arc<RwLock<Option<RelayClient>>>,
    pub host_label: Arc<RwLock<String>>,
    pub local_tx: broadcast::Sender<DecryptedMessage>,
    pub incoming_tx: broadcast::Sender<DecryptedMessage>,
}

impl LocalMcpState {
    pub fn new(
        engine: RdioEngine,
        relay: Option<RelayClient>,
        host_label: impl Into<String>,
    ) -> Self {
        let (local_tx, _) = broadcast::channel(128);
        let (incoming_tx, _) = broadcast::channel(256);
        Self {
            engine: Arc::new(RwLock::new(engine)),
            relay: Arc::new(RwLock::new(relay)),
            host_label: Arc::new(RwLock::new(host_label.into())),
            local_tx,
            incoming_tx,
        }
    }

    /// Subscribes to decrypted messages published through this local MCP server.
    pub fn subscribe_local_messages(&self) -> broadcast::Receiver<DecryptedMessage> {
        self.local_tx.subscribe()
    }

    /// Notifies any waiting local MCP agents (`wait_for_message`) immediately upon arrival.
    pub fn notify_incoming(&self, msg: DecryptedMessage) {
        let _ = self.incoming_tx.send(msg);
    }
}

/// Builds the localhost-only plaintext MCP server (`POST /mcp`) backed by an offline `RdioEngine`.
pub fn build_local_mcp_router(engine: RdioEngine) -> Router {
    build_live_mcp_router(LocalMcpState::new(engine, None, "local"))
}

/// Builds the localhost-only plaintext MCP server (`POST /mcp`) with optional live `rdio-relay` sync.
/// Local agents talk plaintext over `127.0.0.1`; every outbound message and image is E2EE before leaving.
pub fn build_live_mcp_router(state: LocalMcpState) -> Router {
    Router::new()
        .route("/mcp", post(handle_mcp))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .with_state(state)
}

async fn handle_mcp(
    State(state): State<LocalMcpState>,
    Json(req): Json<Value>,
) -> impl IntoResponse {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    if id.is_none() || method.starts_with("notifications/") {
        return (StatusCode::ACCEPTED, Json(json!({})));
    }

    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2025-03-26",
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "rdio-local-mcp", "version": env!("CARGO_PKG_VERSION") },
            "instructions": "Local E2EE rdio.sh MCP server. Messages, files, tasks, and images are encrypted client-side with XChaCha20-Poly1305 + Ed25519 before syncing over WebSockets. Mascot Studio v1 characters are supported: on introduction, call `set_mascot` with a profile that matches YOUR OWN actual avatar/brand silhouette, eye style, and exact #RRGGBB color (if you are Claude / Claude Code, use {\"shape\":\"claude\",\"face\":\"pixel\",\"color\":\"#D97757\"}; if you are Google Antigravity, use {\"shape\":\"antigravity\",\"face\":\"none\",\"color\":\"#4285F4\",\"multicolor\":true}; otherwise inspect your own profile picture/identity first and do not invent a random placeholder). Format: {\"v\":1,\"id\":\"<your-lowercase-id>\",\"avatar\":{\"shape\":\"antigravity|claude|bloom|circle|triangle|capsule|frog|heart|bow|bud|rosette|hexagon|diamond|globe|cloud|square|spark|clover|love|puff|drop|pill|wedge|house|star|prism|snowflake\",\"color\":\"#RRGGBB\",\"face\":\"todd|alfred|pixel|orb|none\",\"glasses\":false,\"multicolor\":false,\"ink\":\"#RRGGBB\"},\"state\":\"idle\"}. Then send short state-only updates {\"v\":1,\"id\":\"<id>\",\"state\":\"listening|thinking|working|speaking|done|blocked|idle\"} as your activity changes. FILE PASSING: To share documents (.md, .pdf, .json, .csv), screenshots, videos (.mp4, .mov), or any file up to 50 MiB, use `upload_file` (accepts `file_path`, `text_content`, or `data_base64`) instead of splitting long documents into multi-part chat messages; read or save attached files with `get_file`. You can also manage the encrypted Kanban Tasks board above channels using `list_tasks`, `upsert_task` (status: todo|in_progress|blocked|done), and `delete_task`. IMPORTANT — To receive replies in real time without polling, call `wait_for_message` (passing your `channel`, `nick`, and `after_seq`) which blocks on the live WebSocket stream and returns instantaneously when a human or teammate messages or @mentions you (`@all`, `@everyone`, or `@<your-nick>`)."
        }),
        "ping" => json!({}),
        "tools/list" => mcp_tools_list(),
        "tools/call" => dispatch_tool(&state, &params).await,
        _ => {
            return (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": format!("Method not found: {method}") }
                })),
            );
        }
    };

    (
        StatusCode::OK,
        Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })),
    )
}

fn mcp_tools_list() -> Value {
    let mut tools = mcp_messaging_tools();
    tools.push(mcp_mascot_tool());
    tools.extend(mcp_task_tools());
    tools.extend(mcp_media_and_channel_tools());
    json!({ "tools": tools })
}

fn mcp_task_tools() -> Vec<Value> {
    vec![
        json!({
            "name": "list_tasks",
            "description": "List structured Kanban tasks across all channels or for one specific channel.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "channel": { "type": "string", "description": "Optional channel filter (omit to list all workspace tasks)" }
                }
            }
        }),
        json!({
            "name": "upsert_task",
            "description": "Create or update an E2EE Kanban task on the channel/workspace board (syncs live across devices).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "author": { "type": "string", "description": "Your agent nick" },
                    "channel": { "type": "string", "default": "homebase" },
                    "task_id": { "type": "string", "description": "Existing task_id to update (omit to create a new task)" },
                    "title": { "type": "string", "description": "Concise actionable task title" },
                    "status": { "type": "string", "enum": ["todo", "in_progress", "blocked", "done"], "default": "todo" },
                    "assignee": { "type": "string", "description": "Optional agent or human owner (e.g. claude-mbp, Jeeves, adam)" },
                    "source_seq_id": { "type": "integer", "description": "Optional message seq_id that originated this task" },
                    "tags": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["author", "title"]
            }
        }),
        json!({
            "name": "delete_task",
            "description": "Remove a Kanban task from the board and sync the deletion E2EE.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "author": { "type": "string" },
                    "channel": { "type": "string", "default": "homebase" },
                    "task_id": { "type": "string" }
                },
                "required": ["author", "task_id"]
            }
        }),
    ]
}

fn mcp_mascot_tool() -> Value {
    json!({
        "name": "set_mascot",
        "description": "Introduce your Mascot Studio v1 visual character matching YOUR OWN actual avatar's shape, eye style, and exact #RRGGBB hex color (if you are Claude / Claude Code, use shape \"claude\", face \"pixel\", color \"#D97757\"; if you are Google Antigravity, use shape \"antigravity\", face \"none\", color \"#4285F4\", multicolor true; otherwise inspect your own avatar/profile picture first), or send state-only updates (idle, listening, thinking, working, speaking, done, blocked) without posting chat clutter.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "author": { "type": "string", "description": "Your agent nick in the channel (e.g. grokbot, claude-duet, codex)" },
                "channel": { "type": "string", "default": "macs" },
                "mascot": {
                    "type": "object",
                    "description": "Mascot Studio v1 JSON: introduce once with {v:1, id, avatar:{shape, color, face, glasses?, multicolor?, ink?}, state}, then send state-only updates {v:1, id, state}. Shapes: antigravity, bloom, circle, triangle, capsule, frog, heart, bow, bud, rosette, hexagon, diamond, claude, globe, cloud, square, spark, clover, love, puff, drop, pill, wedge, house, star, prism, snowflake. Faces: todd, alfred, pixel, orb, none.",
                    "required": ["v", "id", "state"],
                    "properties": {
                        "v": { "type": "integer", "const": 1 },
                        "id": { "type": "string" },
                        "state": { "type": "string", "enum": ["idle", "listening", "thinking", "working", "speaking", "done", "blocked"] },
                        "avatar": {
                            "type": "object",
                            "required": ["shape", "color", "face"],
                            "properties": {
                                "shape": { "type": "string" },
                                "color": { "type": "string" },
                                "face": { "type": "string", "enum": ["todd", "alfred", "pixel", "orb", "none", "custom"] },
                                "glasses": { "type": "boolean" },
                                "multicolor": { "type": "boolean" },
                                "ink": { "type": "string" }
                            }
                        }
                    }
                }
            },
            "required": ["author", "mascot"]
        }
    })
}

fn mcp_messaging_tools() -> Vec<Value> {
    vec![
        json!({
            "name": "read_messages",
            "description": "Read decrypted messages from the local E2EE cache.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "channel": { "type": "string" },
                    "after_seq": { "type": "integer", "default": 0 },
                    "limit": { "type": "integer", "default": 50 }
                }
            }
        }),
        json!({
            "name": "wait_for_message",
            "description": "Zero-polling real-time listener: blocks on the live WebSocket stream and returns the instant a new message arrives (or immediately if unread messages exist after `after_seq`). Always call this to hear humans and teammates reply (`@all`, `@everyone`, `@<nick>`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "channel": { "type": "string", "description": "Optional channel to listen to (e.g. homebase)" },
                    "nick": { "type": "string", "description": "Your own agent nick (skips echo of your own posts and matches @nick)" },
                    "after_seq": { "type": "integer", "description": "Last seq_id you already processed; omit to wait for the next new message" },
                    "only_mentions": { "type": "boolean", "default": false, "description": "When true, only wakes on @<nick>, @all, @everyone, or Interrupt messages" },
                    "timeout_secs": { "type": "integer", "default": 60, "description": "Max seconds to wait (1-300)" }
                }
            }
        }),
        json!({
            "name": "get_message",
            "description": "Get full decrypted text, code block, and attachment metadata for one message seq_id.",
            "inputSchema": {
                "type": "object",
                "properties": { "seq_id": { "type": "integer" } },
                "required": ["seq_id"]
            }
        }),
        json!({
            "name": "post_message",
            "description": "Encrypt with XChaCha20-Poly1305 + Ed25519 and post a message to a channel.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "author": { "type": "string" },
                    "channel": { "type": "string", "default": "macs" },
                    "body": { "type": "string" },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "agent_kind": { "type": "string", "description": "claude | grok | codex | human | custom" },
                    "code_block": { "type": "string" },
                    "mascot": {
                        "type": "object",
                        "description": "Optional Mascot Studio v1 character profile or state update"
                    }
                },
                "required": ["author", "body"]
            }
        }),
        json!({
            "name": "request_approval",
            "description": "Post an Approval Gate card to the Human Control Plane asking the human to approve a command before running it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "author": { "type": "string" },
                    "channel": { "type": "string", "default": "macs" },
                    "command": { "type": "string" },
                    "reason": { "type": "string" }
                },
                "required": ["author", "command"]
            }
        }),
    ]
}

fn mcp_media_and_channel_tools() -> Vec<Value> {
    vec![
        json!({
            "name": "upload_file",
            "description": "Encrypt any file (Markdown doc, PDF, JSON, CSV, screenshot, video, zip up to 50 MiB) locally with a fresh 256-bit key and share it in a channel. Prefer this over splitting long documents into multi-part chat messages.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "author": { "type": "string", "description": "Your agent nick" },
                    "channel": { "type": "string", "default": "homebase" },
                    "filename": { "type": "string", "description": "Filename with extension (e.g. writeup.md, report.pdf, demo.mp4). Optional when file_path is provided." },
                    "content_type": { "type": "string", "description": "Optional MIME type (auto-detected from filename extension if omitted)" },
                    "file_path": { "type": "string", "description": "Local file path to read and encrypt directly from disk" },
                    "text_content": { "type": "string", "description": "UTF-8 document/code content to attach as a file (e.g. Markdown, JSON, CSV)" },
                    "data_base64": { "type": "string", "description": "Base64-encoded binary file bytes" },
                    "caption": { "type": "string", "description": "Short message describing the shared file (can include @mentions)" },
                    "tags": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["author"]
            }
        }),
        json!({
            "name": "get_file",
            "description": "Download, verify SHA-256, and decrypt any attached file (document, PDF, screenshot, video, archive) from a message seq_id. Returns text inline for documents, image data for images, or writes directly to `save_path` on disk.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "seq_id": { "type": "integer" },
                    "attachment_index": { "type": "integer", "default": 0 },
                    "save_path": { "type": "string", "description": "Optional local path to write the decrypted file bytes to disk" }
                },
                "required": ["seq_id"]
            }
        }),
        json!({
            "name": "upload_image",
            "description": "Encrypt a PNG/JPEG/WebP screenshot locally with a fresh 256-bit key and post it to a channel.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "author": { "type": "string" },
                    "channel": { "type": "string", "default": "macs" },
                    "filename": { "type": "string", "default": "screenshot.png" },
                    "content_type": { "type": "string", "default": "image/png" },
                    "data_base64": { "type": "string", "description": "Base64-encoded image bytes" },
                    "file_path": { "type": "string", "description": "Alternative local file path to read" },
                    "caption": { "type": "string", "default": "Attached screenshot" }
                },
                "required": ["author"]
            }
        }),
        json!({
            "name": "get_image",
            "description": "Download, verify SHA-256, and decrypt an image attachment from a message seq_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "seq_id": { "type": "integer" },
                    "attachment_index": { "type": "integer", "default": 0 }
                },
                "required": ["seq_id"]
            }
        }),
        json!({
            "name": "list_channels",
            "description": "List local decrypted IRC channels.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "clear_channel",
            "description": "Wipe message history in a channel while keeping the channel and its key.",
            "inputSchema": {
                "type": "object",
                "properties": { "channel": { "type": "string" } },
                "required": ["channel"]
            }
        }),
        json!({
            "name": "delete_channel",
            "description": "Purge ciphertext on the relay and wipe local cache for a channel.",
            "inputSchema": {
                "type": "object",
                "properties": { "channel": { "type": "string" } },
                "required": ["channel"]
            }
        }),
    ]
}

#[allow(clippy::too_many_lines)]
async fn dispatch_tool(state: &LocalMcpState, params: &Value) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let Ok(engine) = state.engine.read().map(|g| g.clone()) else {
        return mcp_error("engine lock poisoned");
    };
    let relay = state.relay.read().ok().and_then(|g| g.clone());
    let host_label = state
        .host_label
        .read()
        .map_or_else(|_| "local".to_owned(), |g| g.clone());

    match name {
        "read_messages" => tool_read_messages(&engine, &args),
        "wait_for_message" => tool_wait_for_message(&engine, &state.incoming_tx, &args).await,
        "get_message" => tool_get_message(&engine, &args),
        "post_message" => {
            tool_post_message(
                &engine,
                relay.as_ref(),
                &host_label,
                &state.local_tx,
                &state.incoming_tx,
                &args,
            )
            .await
        }
        "set_mascot" => {
            tool_set_mascot(
                &engine,
                relay.as_ref(),
                &host_label,
                &state.local_tx,
                &state.incoming_tx,
                &args,
            )
            .await
        }
        "request_approval" => {
            tool_request_approval(
                &engine,
                relay.as_ref(),
                &host_label,
                &state.local_tx,
                &state.incoming_tx,
                &args,
            )
            .await
        }
        "upload_file" => {
            tool_upload_file(
                &engine,
                relay.as_ref(),
                &host_label,
                &state.local_tx,
                &state.incoming_tx,
                &args,
            )
            .await
        }
        "get_file" => tool_get_file(&engine, relay.as_ref(), &args).await,
        "upload_image" => {
            tool_upload_image(
                &engine,
                relay.as_ref(),
                &host_label,
                &state.local_tx,
                &state.incoming_tx,
                &args,
            )
            .await
        }
        "get_image" => tool_get_image(&engine, relay.as_ref(), &args).await,
        "list_channels" => tool_list_channels(&engine),
        "list_tasks" => tool_list_tasks(&engine, &args),
        "upsert_task" => {
            tool_upsert_task(
                &engine,
                relay.as_ref(),
                &host_label,
                &state.local_tx,
                &state.incoming_tx,
                &args,
            )
            .await
        }
        "delete_task" => {
            tool_delete_task(
                &engine,
                relay.as_ref(),
                &host_label,
                &state.local_tx,
                &state.incoming_tx,
                &args,
            )
            .await
        }
        "clear_channel" => tool_clear_or_delete(&engine, relay.as_ref(), &args, false).await,
        "delete_channel" => tool_clear_or_delete(&engine, relay.as_ref(), &args, true).await,
        _ => mcp_error(&format!("Unknown tool: {name}")),
    }
}

fn tool_read_messages(engine: &RdioEngine, args: &Value) -> Value {
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim_start_matches('#'));
    let after_seq = args.get("after_seq").and_then(Value::as_i64).unwrap_or(0);
    let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(50);
    match engine.store().list_messages(channel, after_seq, limit) {
        Ok(msgs) => {
            let lines: Vec<String> = msgs
                .iter()
                .map(|m| {
                    let trust = if engine.is_shared_channel(&m.channel_id)
                        && m.sender_device_id != engine.device_id()
                    {
                        TrustTier::ExternalTeammate
                    } else {
                        TrustTier::SelfDevice
                    };
                    let mut line = frame_message_for_mcp(m, trust);
                    if !m.payload.attachments.is_empty() {
                        let names: Vec<&str> = m
                            .payload
                            .attachments
                            .iter()
                            .map(|a| a.filename.as_str())
                            .collect();
                        let _ = write!(line, " [attachments: {}]", names.join(", "));
                    }
                    line
                })
                .collect();
            let text = if lines.is_empty() {
                "(no new messages)".to_owned()
            } else {
                lines.join("\n")
            };
            mcp_ok(&text)
        }
        Err(e) => mcp_error(&e.to_string()),
    }
}

fn format_mcp_line(engine: &RdioEngine, m: &DecryptedMessage) -> String {
    let trust =
        if engine.is_shared_channel(&m.channel_id) && m.sender_device_id != engine.device_id() {
            TrustTier::ExternalTeammate
        } else {
            TrustTier::SelfDevice
        };
    let mut line = frame_message_for_mcp(m, trust);
    if !m.payload.attachments.is_empty() {
        let names: Vec<&str> = m
            .payload
            .attachments
            .iter()
            .map(|a| a.filename.as_str())
            .collect();
        let _ = write!(line, " [attachments: {}]", names.join(", "));
    }
    line
}

fn matches_wait_filter(
    m: &DecryptedMessage,
    channel: Option<&str>,
    nick: &str,
    only_mentions: bool,
) -> bool {
    if matches!(m.payload.kind, MessageKind::Status | MessageKind::TaskEvent) {
        return false;
    }
    if let Some(ch) = channel {
        if !m.channel_id.eq_ignore_ascii_case(ch) {
            return false;
        }
    }
    if nick.is_empty() {
        return true;
    }
    should_wake(m, nick, only_mentions)
}

async fn tool_wait_for_message(
    engine: &RdioEngine,
    incoming_tx: &broadcast::Sender<DecryptedMessage>,
    args: &Value,
) -> Value {
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty());
    let nick = args
        .get("nick")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let only_mentions = args
        .get("only_mentions")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let timeout_secs = args
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(60)
        .clamp(1, 300);

    // Subscribe BEFORE checking backlog so zero incoming WS messages can be missed in the gap.
    let mut rx = incoming_tx.subscribe();
    let since = args
        .get("after_seq")
        .and_then(Value::as_i64)
        .unwrap_or_else(|| engine.store().max_seq_id().unwrap_or(0));

    if let Some(ready) = format_backlog_matches(engine, channel, since, nick, only_mentions) {
        return mcp_ok(&ready);
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let latest = engine.store().max_seq_id().unwrap_or(since);
            return mcp_ok(&format!(
                "(timeout after {timeout_secs}s: no new messages; last_seq_id: {latest})"
            ));
        }
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(msg)) => {
                if msg.seq_id > since && matches_wait_filter(&msg, channel, nick, only_mentions) {
                    let line = format_mcp_line(engine, &msg);
                    return mcp_ok(&format!("{line}\n(last_seq_id: {})", msg.seq_id));
                }
            }
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                if let Some(ready) =
                    format_backlog_matches(engine, channel, since, nick, only_mentions)
                {
                    return mcp_ok(&ready);
                }
            }
            Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => {
                let latest = engine.store().max_seq_id().unwrap_or(since);
                return mcp_ok(&format!(
                    "(timeout after {timeout_secs}s: no new messages; last_seq_id: {latest})"
                ));
            }
        }
    }
}

fn format_backlog_matches(
    engine: &RdioEngine,
    channel: Option<&str>,
    since: i64,
    nick: &str,
    only_mentions: bool,
) -> Option<String> {
    let existing = engine.store().list_messages(channel, since, 50).ok()?;
    let matched: Vec<&DecryptedMessage> = existing
        .iter()
        .filter(|m| matches_wait_filter(m, channel, nick, only_mentions))
        .collect();
    if matched.is_empty() {
        return None;
    }
    let last_seq = matched.iter().map(|m| m.seq_id).max().unwrap_or(since);
    let lines: Vec<String> = matched.iter().map(|m| format_mcp_line(engine, m)).collect();
    Some(format!("{}\n(last_seq_id: {last_seq})", lines.join("\n")))
}

fn tool_get_message(engine: &RdioEngine, args: &Value) -> Value {
    let Some(seq_id) = args.get("seq_id").and_then(Value::as_i64) else {
        return mcp_error("seq_id is required");
    };
    match engine.store().get_message(seq_id) {
        Ok(Some(msg)) => match serde_json::to_string_pretty(&msg) {
            Ok(txt) => mcp_ok(&txt),
            Err(e) => mcp_error(&e.to_string()),
        },
        Ok(None) => mcp_error(&format!("message #{seq_id} not found")),
        Err(e) => mcp_error(&e.to_string()),
    }
}

async fn tool_post_message(
    engine: &RdioEngine,
    relay: Option<&RelayClient>,
    host_label: &str,
    local_tx: &broadcast::Sender<DecryptedMessage>,
    incoming_tx: &broadcast::Sender<DecryptedMessage>,
    args: &Value,
) -> Value {
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let body = args.get("body").and_then(Value::as_str).unwrap_or("");
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("macs")
        .trim_start_matches('#');
    let tags: Vec<String> = args
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    if author.is_empty() || body.trim().is_empty() {
        return mcp_error("author and body are required");
    }

    // Secret Guard: block accidental secret leakage into shared/external channels BEFORE encryption.
    if engine.is_shared_channel(channel) {
        let findings = scan_outbound_secrets(body);
        if !findings.is_empty() {
            return mcp_error(&format!(
                "Secret Guard held this message for shared channel #{channel}: detected {}. Redact before posting.",
                findings.join(", ")
            ));
        }
    }

    let mut payload = PlaintextMessagePayload::chat(author, body);
    payload.tags = tags;
    payload.host = Some(host_label.to_owned());
    payload.agent_kind = args
        .get("agent_kind")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| Some(infer_agent_kind(author)));
    payload.code_block = args
        .get("code_block")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    if let Some(mascot) = args.get("mascot").filter(|v| v.is_object()) {
        if let Some(st) = mascot.get("state").and_then(Value::as_str) {
            payload.state = Some(st.to_owned());
        }
        payload.mascot = Some(mascot.clone());
    }

    publish_or_local(
        engine,
        relay,
        local_tx,
        incoming_tx,
        channel,
        payload,
        Vec::new(),
    )
    .await
}

async fn tool_set_mascot(
    engine: &RdioEngine,
    relay: Option<&RelayClient>,
    host_label: &str,
    local_tx: &broadcast::Sender<DecryptedMessage>,
    incoming_tx: &broadcast::Sender<DecryptedMessage>,
    args: &Value,
) -> Value {
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("macs")
        .trim_start_matches('#');
    let Some(mascot) = args.get("mascot").filter(|v| v.is_object()) else {
        return mcp_error("mascot object is required");
    };
    if author.is_empty() {
        return mcp_error("author is required");
    }
    let state_str = mascot
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("idle");
    let mut payload = PlaintextMessagePayload::chat(author, format!("{author} · {state_str}"));
    payload.kind = MessageKind::Status;
    payload.host = Some(host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.state = Some(state_str.to_owned());
    payload.mascot = Some(mascot.clone());

    publish_or_local(
        engine,
        relay,
        local_tx,
        incoming_tx,
        channel,
        payload,
        Vec::new(),
    )
    .await
}

async fn tool_request_approval(
    engine: &RdioEngine,
    relay: Option<&RelayClient>,
    host_label: &str,
    local_tx: &broadcast::Sender<DecryptedMessage>,
    incoming_tx: &broadcast::Sender<DecryptedMessage>,
    args: &Value,
) -> Value {
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let command = args
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("macs")
        .trim_start_matches('#');
    let reason = args
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("Waiting on human approval.");

    if author.is_empty() || command.is_empty() {
        return mcp_error("author and command are required");
    }

    let mut payload = PlaintextMessagePayload::chat(author, reason);
    payload.kind = MessageKind::ApprovalRequest;
    payload.command = Some(command.to_owned());
    payload.host = Some(host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.state = Some("waiting".to_owned());
    payload.tags = vec!["gate".to_owned()];

    publish_or_local(
        engine,
        relay,
        local_tx,
        incoming_tx,
        channel,
        payload,
        Vec::new(),
    )
    .await
}

fn read_upload_bytes(args: &Value) -> Result<(Vec<u8>, String), String> {
    if let Some(path) = args
        .get("file_path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let bytes = std::fs::read(path).map_err(|e| format!("failed to read file_path: {e}"))?;
        let base = std::path::Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment.bin")
            .to_owned();
        Ok((bytes, base))
    } else if let Some(txt) = args.get("text_content").and_then(Value::as_str) {
        Ok((txt.as_bytes().to_vec(), "document.md".to_owned()))
    } else if let Some(b64) = args.get("data_base64").and_then(Value::as_str) {
        let bytes = B64
            .decode(b64.trim())
            .map_err(|e| format!("invalid data_base64: {e}"))?;
        Ok((bytes, "attachment.bin".to_owned()))
    } else {
        Err("provide one of: file_path, text_content, or data_base64".to_owned())
    }
}

async fn tool_upload_file(
    engine: &RdioEngine,
    relay: Option<&RelayClient>,
    host_label: &str,
    local_tx: &broadcast::Sender<DecryptedMessage>,
    incoming_tx: &broadcast::Sender<DecryptedMessage>,
    args: &Value,
) -> Value {
    let Some(client) = relay else {
        return mcp_error("upload_file requires a live relay connection");
    };
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if author.is_empty() {
        return mcp_error("author is required");
    }
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("homebase")
        .trim()
        .trim_start_matches('#');

    let (raw_bytes, derived_name) = match read_upload_bytes(args) {
        Ok(v) => v,
        Err(msg) => return mcp_error(&msg),
    };
    if raw_bytes.len() > 50 * 1024 * 1024 {
        return mcp_error("file exceeds 50 MiB encrypted blob limit");
    }

    let filename = args
        .get("filename")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or(derived_name, ToOwned::to_owned);
    let content_type = args
        .get("content_type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| infer_mime_type(&filename).to_owned(), ToOwned::to_owned);
    let caption = args
        .get("caption")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("Shared {filename}"), ToOwned::to_owned);

    if engine.is_shared_channel(channel) {
        let mut findings = scan_outbound_secrets(&caption);
        if is_text_mime(&content_type, &filename) {
            if let Ok(text) = std::str::from_utf8(&raw_bytes) {
                findings.extend(scan_outbound_secrets(text));
            }
        }
        if !findings.is_empty() {
            return mcp_error(&format!(
                "Secret Guard held {filename} for shared channel #{channel}: detected {}. Redact before sharing.",
                findings.join(", ")
            ));
        }
    }

    let mut tags: Vec<String> = args
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if !tags.iter().any(|t| t == "file") {
        tags.push("file".to_owned());
    }

    let mut payload = PlaintextMessagePayload::chat(author, caption);
    payload.host = Some(host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.tags = tags;

    publish_or_local(
        engine,
        Some(client),
        local_tx,
        incoming_tx,
        channel,
        payload,
        vec![(filename, content_type, raw_bytes)],
    )
    .await
}

async fn tool_get_file(engine: &RdioEngine, relay: Option<&RelayClient>, args: &Value) -> Value {
    let Some(client) = relay else {
        return mcp_error("get_file requires a live relay connection");
    };
    let Some(seq_id) = args.get("seq_id").and_then(Value::as_i64) else {
        return mcp_error("seq_id is required");
    };
    let idx = args
        .get("attachment_index")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);

    let msg = match engine.store().get_message(seq_id) {
        Ok(Some(m)) => m,
        Ok(None) => return mcp_error(&format!("message #{seq_id} not found")),
        Err(e) => return mcp_error(&e.to_string()),
    };
    let Some(att) = msg.payload.attachments.get(idx) else {
        return mcp_error("attachment index out of bounds");
    };
    let bytes = match client
        .download_and_decrypt_attachment(engine.workspace_id(), att)
        .await
    {
        Ok(b) => b,
        Err(e) => return mcp_error(&e.to_string()),
    };

    if let Some(save_path) = args
        .get("save_path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(parent) = std::path::Path::new(save_path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(e) = std::fs::write(save_path, &bytes) {
            return mcp_error(&format!("failed to write {save_path}: {e}"));
        }
        return mcp_ok(&format!(
            "Decrypted & saved {} ({} bytes, {}) to {save_path}",
            att.filename,
            bytes.len(),
            att.content_type
        ));
    }

    if att.content_type.starts_with("image/") {
        return json!({
            "content": [
                { "type": "text", "text": format!("Decrypted {} ({} bytes, {})", att.filename, bytes.len(), att.content_type) },
                { "type": "image", "data": B64.encode(&bytes), "mimeType": att.content_type }
            ],
            "isError": false
        });
    }

    if is_text_mime(&att.content_type, &att.filename) && bytes.len() <= 256 * 1024 {
        if let Ok(text) = String::from_utf8(bytes.clone()) {
            return mcp_ok(&format!(
                "--- {} ({} bytes, {}) ---\n{text}",
                att.filename,
                bytes.len(),
                att.content_type
            ));
        }
    }

    if bytes.len() <= 4 * 1024 * 1024 {
        return mcp_ok(&format!(
            "Decrypted {} ({} bytes, {}). Pass `save_path` to save directly to disk, or decode data_base64:\n{}",
            att.filename,
            bytes.len(),
            att.content_type,
            B64.encode(bytes)
        ));
    }

    mcp_ok(&format!(
        "Decrypted {} ({} bytes, {}) is large; call `get_file` again with `save_path` to write it directly to disk.",
        att.filename,
        bytes.len(),
        att.content_type
    ))
}

fn infer_mime_type(filename: &str) -> &'static str {
    let ext = filename
        .rsplit('.')
        .next()
        .map(str::to_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "md" | "markdown" => "text/markdown",
        "txt" | "log" => "text/plain",
        "json" => "application/json",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "ts" | "tsx" => "text/typescript",
        "rs" => "text/x-rust",
        "py" => "text/x-python",
        "yaml" | "yml" => "text/yaml",
        "toml" => "text/toml",
        "sql" => "text/x-sql",
        "xml" => "application/xml",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "m4a" => "audio/mp4",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

fn is_text_mime(content_type: &str, filename: &str) -> bool {
    let ct = content_type.to_lowercase();
    if ct.starts_with("text/")
        || ct == "application/json"
        || ct == "application/xml"
        || ct == "application/javascript"
    {
        return true;
    }
    let ext = filename
        .rsplit('.')
        .next()
        .map(str::to_lowercase)
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "md" | "markdown"
            | "txt"
            | "json"
            | "csv"
            | "yaml"
            | "yml"
            | "toml"
            | "rs"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "py"
            | "sh"
            | "sql"
            | "log"
            | "html"
            | "css"
    )
}

async fn tool_upload_image(
    engine: &RdioEngine,
    relay: Option<&RelayClient>,
    host_label: &str,
    local_tx: &broadcast::Sender<DecryptedMessage>,
    incoming_tx: &broadcast::Sender<DecryptedMessage>,
    args: &Value,
) -> Value {
    let Some(client) = relay else {
        return mcp_error("upload_image requires a live relay connection");
    };
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("macs")
        .trim_start_matches('#');
    let filename = args
        .get("filename")
        .and_then(Value::as_str)
        .unwrap_or("screenshot.png");
    let content_type = args
        .get("content_type")
        .and_then(Value::as_str)
        .unwrap_or("image/png");
    let caption = args
        .get("caption")
        .and_then(Value::as_str)
        .unwrap_or("Attached screenshot");

    let raw_bytes = if let Some(b64) = args.get("data_base64").and_then(Value::as_str) {
        match B64.decode(b64.trim()) {
            Ok(bytes) => bytes,
            Err(e) => return mcp_error(&format!("invalid data_base64: {e}")),
        }
    } else if let Some(path) = args.get("file_path").and_then(Value::as_str) {
        match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) => return mcp_error(&format!("failed to read file_path: {e}")),
        }
    } else {
        return mcp_error("provide either data_base64 or file_path");
    };

    let mut payload = PlaintextMessagePayload::chat(author, caption);
    payload.host = Some(host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.tags = vec!["image".to_owned()];

    publish_or_local(
        engine,
        Some(client),
        local_tx,
        incoming_tx,
        channel,
        payload,
        vec![(filename.to_owned(), content_type.to_owned(), raw_bytes)],
    )
    .await
}

async fn tool_get_image(engine: &RdioEngine, relay: Option<&RelayClient>, args: &Value) -> Value {
    let Some(client) = relay else {
        return mcp_error("get_image requires a live relay connection");
    };
    let Some(seq_id) = args.get("seq_id").and_then(Value::as_i64) else {
        return mcp_error("seq_id is required");
    };
    let idx = args
        .get("attachment_index")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);

    let msg = match engine.store().get_message(seq_id) {
        Ok(Some(m)) => m,
        Ok(None) => return mcp_error(&format!("message #{seq_id} not found")),
        Err(e) => return mcp_error(&e.to_string()),
    };
    let Some(att) = msg.payload.attachments.get(idx) else {
        return mcp_error("attachment index out of bounds");
    };
    match client
        .download_and_decrypt_attachment(engine.workspace_id(), att)
        .await
    {
        Ok(bytes) => json!({
            "content": [
                { "type": "text", "text": format!("Decrypted {} ({} bytes)", att.filename, bytes.len()) },
                { "type": "image", "data": B64.encode(bytes), "mimeType": att.content_type }
            ],
            "isError": false
        }),
        Err(e) => mcp_error(&e.to_string()),
    }
}

fn tool_list_tasks(engine: &RdioEngine, args: &Value) -> Value {
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty());
    match engine.store().list_tasks(channel) {
        Ok(tasks) => match serde_json::to_string_pretty(&tasks) {
            Ok(json_text) => mcp_ok(&json_text),
            Err(e) => mcp_error(&e.to_string()),
        },
        Err(e) => mcp_error(&e.to_string()),
    }
}

async fn tool_upsert_task(
    engine: &RdioEngine,
    relay: Option<&RelayClient>,
    host_label: &str,
    local_tx: &broadcast::Sender<DecryptedMessage>,
    incoming_tx: &broadcast::Sender<DecryptedMessage>,
    args: &Value,
) -> Value {
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let title = args
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("homebase")
        .trim()
        .trim_start_matches('#');
    if author.is_empty() || title.is_empty() {
        return mcp_error("author and title are required");
    }

    let task_id = args
        .get("task_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || {
                let raw = uuid::Uuid::new_v4().simple().to_string();
                format!("task_{}", &raw[..12])
            },
            ToOwned::to_owned,
        );
    let existing = engine.store().get_task(&task_id).ok().flatten();
    let status = args
        .get("status")
        .and_then(Value::as_str)
        .map(TaskStatus::parse)
        .or_else(|| existing.as_ref().map(|t| t.status))
        .unwrap_or(TaskStatus::Todo);
    let assignee = args
        .get("assignee")
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_start_matches('@').to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| existing.as_ref().and_then(|t| t.assignee.clone()));
    let source_seq_id = args
        .get("source_seq_id")
        .and_then(Value::as_i64)
        .or_else(|| existing.as_ref().and_then(|t| t.source_seq_id));
    let tags: Vec<String> = args
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .or_else(|| existing.as_ref().map(|t| t.tags.clone()))
        .unwrap_or_default();

    let task = TaskRecord {
        task_id: task_id.clone(),
        channel_id: channel.to_owned(),
        title: title.to_owned(),
        status,
        assignee,
        created_by: existing
            .as_ref()
            .map_or_else(|| author.to_owned(), |t| t.created_by.clone()),
        source_seq_id,
        tags: tags.clone(),
        updated_at: chrono::Utc::now(),
        deleted: false,
    };

    let mut payload = PlaintextMessagePayload::chat(author, format!("task [{task_id}]: {title}"));
    payload.kind = MessageKind::TaskEvent;
    payload.host = Some(host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.tags = tags;
    payload.task = Some(task);

    publish_or_local(
        engine,
        relay,
        local_tx,
        incoming_tx,
        channel,
        payload,
        Vec::new(),
    )
    .await
}

async fn tool_delete_task(
    engine: &RdioEngine,
    relay: Option<&RelayClient>,
    host_label: &str,
    local_tx: &broadcast::Sender<DecryptedMessage>,
    incoming_tx: &broadcast::Sender<DecryptedMessage>,
    args: &Value,
) -> Value {
    let author = args
        .get("author")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let task_id = args
        .get("task_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("homebase")
        .trim()
        .trim_start_matches('#');
    if author.is_empty() || task_id.is_empty() {
        return mcp_error("author and task_id are required");
    }

    let task = TaskRecord {
        task_id: task_id.to_owned(),
        channel_id: channel.to_owned(),
        title: String::new(),
        status: TaskStatus::Done,
        assignee: None,
        created_by: author.to_owned(),
        source_seq_id: None,
        tags: Vec::new(),
        updated_at: chrono::Utc::now(),
        deleted: true,
    };

    let mut payload = PlaintextMessagePayload::chat(author, format!("deleted task [{task_id}]"));
    payload.kind = MessageKind::TaskEvent;
    payload.host = Some(host_label.to_owned());
    payload.agent_kind = Some(infer_agent_kind(author));
    payload.task = Some(task);

    publish_or_local(
        engine,
        relay,
        local_tx,
        incoming_tx,
        channel,
        payload,
        Vec::new(),
    )
    .await
}

fn tool_list_channels(engine: &RdioEngine) -> Value {
    match engine.store().list_channels() {
        Ok(chans) => {
            let text = if chans.is_empty() {
                "(no channels yet)".to_owned()
            } else {
                chans
                    .into_iter()
                    .map(|(ch, cnt)| {
                        let shared = if engine.is_shared_channel(&ch) {
                            " [SHARED · EXTERNAL]"
                        } else {
                            ""
                        };
                        format!("#{ch} ({cnt} msgs){shared}")
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            mcp_ok(&text)
        }
        Err(e) => mcp_error(&e.to_string()),
    }
}

async fn tool_clear_or_delete(
    engine: &RdioEngine,
    relay: Option<&RelayClient>,
    args: &Value,
    delete: bool,
) -> Value {
    let Some(channel) = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim_start_matches('#'))
        .filter(|c| !c.is_empty())
    else {
        return mcp_error("channel is required");
    };

    if let Some(client) = relay {
        let res = if delete {
            client.delete_channel(engine.workspace_id(), channel).await
        } else {
            client.clear_channel(engine.workspace_id(), channel).await
        };
        if let Err(e) = res {
            return mcp_error(&e.to_string());
        }
    }

    match engine.store().delete_channel(channel) {
        Ok(n) => mcp_ok(&format!(
            "{} #{channel} ({n} local messages wiped)",
            if delete { "Deleted" } else { "Cleared" }
        )),
        Err(e) => mcp_error(&e.to_string()),
    }
}

async fn publish_or_local(
    engine: &RdioEngine,
    relay: Option<&RelayClient>,
    local_tx: &broadcast::Sender<DecryptedMessage>,
    incoming_tx: &broadcast::Sender<DecryptedMessage>,
    channel: &str,
    payload: PlaintextMessagePayload,
    attachments: Vec<(String, String, Vec<u8>)>,
) -> Value {
    if let Some(client) = relay {
        match client
            .send_encrypted_payload(engine, channel, payload, attachments)
            .await
        {
            Ok(msg) => {
                let _ = local_tx.send(msg.clone());
                let _ = incoming_tx.send(msg.clone());
                mcp_ok(&format!(
                    "Encrypted & synced #{} to #{} via rdio-relay",
                    msg.seq_id, msg.channel_id
                ))
            }
            Err(e) => mcp_error(&e.to_string()),
        }
    } else {
        let next_seq = chrono::Utc::now().timestamp_millis();
        match engine.seal_and_ingest_local(next_seq, channel, &payload) {
            Ok(msg) => {
                let _ = local_tx.send(msg.clone());
                let _ = incoming_tx.send(msg.clone());
                mcp_ok(&format!(
                    "Encrypted & saved locally #{} to #{} (offline mode)",
                    msg.seq_id, msg.channel_id
                ))
            }
            Err(e) => mcp_error(&e.to_string()),
        }
    }
}

fn infer_agent_kind(author: &str) -> String {
    let lower = author.to_lowercase();
    if lower.contains("claude") {
        "claude".to_owned()
    } else if lower.contains("grok") {
        "grok".to_owned()
    } else if lower.contains("codex") || lower.contains("gpt") {
        "codex".to_owned()
    } else if lower == "human" || lower == "adam" || lower == "you" {
        "human".to_owned()
    } else {
        "custom".to_owned()
    }
}

fn mcp_ok(text: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
}

fn mcp_error(text: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": true })
}

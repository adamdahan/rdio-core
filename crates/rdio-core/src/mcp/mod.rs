//! Localhost-only plaintext MCP server (`POST /mcp`) backed by `RdioEngine` and `rdio-relay`.

mod files;
mod messaging;
mod pages;
mod schemas;
mod tasks;

use std::sync::{Arc, RwLock};

use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use rdio_protocol::{DecryptedMessage, PlaintextMessagePayload};
use serde_json::{json, Value};
use tokio::sync::broadcast;

use crate::{engine::RdioEngine, sync::RelayClient};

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

pub(crate) struct ToolContext<'a> {
    pub engine: &'a RdioEngine,
    pub relay: Option<&'a RelayClient>,
    pub host_label: &'a str,
    pub local_tx: &'a broadcast::Sender<DecryptedMessage>,
    pub incoming_tx: &'a broadcast::Sender<DecryptedMessage>,
}

/// Builds the localhost-only plaintext MCP server (`POST /mcp`) backed by an offline `RdioEngine`.
pub fn build_local_mcp_router(engine: RdioEngine) -> Router {
    build_live_mcp_router(LocalMcpState::new(engine, None, "local"))
}

/// Builds the localhost-only plaintext MCP server (`POST /mcp`) with optional live `rdio-relay` sync.
/// Local agents talk plaintext over `127.0.0.1`; every outbound message and file is E2EE before leaving.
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
            "instructions": schemas::MCP_INSTRUCTIONS
        }),
        "ping" => json!({}),
        "tools/list" => schemas::mcp_tools_list(),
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

    let ctx = ToolContext {
        engine: &engine,
        relay: relay.as_ref(),
        host_label: &host_label,
        local_tx: &state.local_tx,
        incoming_tx: &state.incoming_tx,
    };

    match name {
        "read_messages" => messaging::tool_read_messages(&ctx, &args),
        "wait_for_message" => messaging::tool_wait_for_message(&ctx, &args).await,
        "get_message" => messaging::tool_get_message(&ctx, &args),
        "post_message" => messaging::tool_post_message(&ctx, &args).await,
        "set_mascot" => messaging::tool_set_mascot(&ctx, &args).await,
        "request_approval" => messaging::tool_request_approval(&ctx, &args).await,
        "list_grants" => messaging::tool_list_grants(&ctx, &args),
        "list_channels" => messaging::tool_list_channels(&ctx),
        "clear_channel" => messaging::tool_clear_or_delete(&ctx, &args, false).await,
        "delete_channel" => messaging::tool_clear_or_delete(&ctx, &args, true).await,
        "upload_file" => files::tool_upload_file(&ctx, &args).await,
        "get_file" => files::tool_get_file(&ctx, &args).await,
        "upload_image" => files::tool_upload_image(&ctx, &args).await,
        "get_image" => files::tool_get_image(&ctx, &args).await,
        "list_tasks" => tasks::tool_list_tasks(&ctx, &args),
        "get_task" => tasks::tool_get_task(&ctx, &args),
        "upsert_task" => tasks::tool_upsert_task(&ctx, &args).await,
        "comment_task" => tasks::tool_comment_task(&ctx, &args).await,
        "delete_task" => tasks::tool_delete_task(&ctx, &args).await,
        "list_pages" => pages::tool_list_pages(&ctx, &args),
        "get_page" => pages::tool_get_page(&ctx, &args),
        "upsert_page" => pages::tool_upsert_page(&ctx, &args).await,
        "edit_page_block" => pages::tool_edit_page_block(&ctx, &args).await,
        "set_page_cursor" => pages::tool_set_page_cursor(&ctx, &args).await,
        "delete_page" => pages::tool_delete_page(&ctx, &args).await,
        _ => mcp_error(&format!("Unknown tool: {name}")),
    }
}

pub(crate) async fn publish_or_local(
    ctx: &ToolContext<'_>,
    channel: &str,
    payload: PlaintextMessagePayload,
    attachments: Vec<(String, String, Vec<u8>)>,
) -> Value {
    if let Some(client) = ctx.relay {
        match client
            .send_encrypted_payload(ctx.engine, channel, payload, attachments)
            .await
        {
            Ok(msg) => {
                let _ = ctx.local_tx.send(msg.clone());
                let _ = ctx.incoming_tx.send(msg.clone());
                mcp_ok(&format!(
                    "Encrypted & synced #{} to #{} via rdio-relay",
                    msg.seq_id, msg.channel_id
                ))
            }
            Err(e) => mcp_error(&e.to_string()),
        }
    } else {
        let next_seq = chrono::Utc::now().timestamp_millis();
        match ctx
            .engine
            .seal_and_ingest_local(next_seq, channel, &payload)
        {
            Ok(msg) => {
                let _ = ctx.local_tx.send(msg.clone());
                let _ = ctx.incoming_tx.send(msg.clone());
                mcp_ok(&format!(
                    "Encrypted & saved locally #{} to #{} (offline mode)",
                    msg.seq_id, msg.channel_id
                ))
            }
            Err(e) => mcp_error(&e.to_string()),
        }
    }
}

pub(crate) fn infer_agent_kind(author: &str) -> String {
    let lower = author.to_lowercase();
    if lower.contains("claude") {
        "claude".to_owned()
    } else if lower.contains("antigravity") {
        "antigravity".to_owned()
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

pub(crate) fn mcp_ok(text: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
}

pub(crate) fn mcp_error(text: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": true })
}

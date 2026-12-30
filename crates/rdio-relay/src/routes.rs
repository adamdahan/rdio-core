use std::{convert::Infallible, time::Duration};

use axum::{
    body::Bytes,
    extract::{
        ws::{close_code, CloseFrame, Message, WebSocket, WebSocketUpgrade},
        DefaultBodyLimit, Path, Query, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, patch, post},
    Extension, Json, Router,
};
use futures_util::{
    stream::{SplitSink, Stream},
    SinkExt, StreamExt as FuturesStreamExt,
};
use rdio_protocol::{
    AcceptChannelInviteRequest, ControlPauseRequest, CreateChannelInviteRequest,
    CreateWorkspaceRequest, DeliveryReceiptRequest, PublishEnvelopeRequest, RegisterDeviceRequest,
    RelayChannelKeyGrant, RelayEvent, UpdateRetentionRequest, WsClientFrame, WsServerFrame,
};
use serde::Deserialize;
use serde_json::json;
use tower_http::{cors::CorsLayer, limit::RequestBodyLimitLayer, trace::TraceLayer};

use crate::{
    account_routes, auth, blob_routes, channel_key_routes,
    client_ip::ClientIpSource,
    db::{MemberScope, RelayDb},
    device_ownership::{ReceiptError, RegisterDeviceError},
    device_removal,
    hub::WorkspaceHub,
    live_feed::{Access, FeedEnd, LiveFeed, Logouts, RECHECK_INTERVAL},
    pairing_routes,
    publish::PublishError,
    push_routes,
    social::SocialSignIn,
    storage::CreateWorkspaceError,
};

pub(crate) const MAX_JSON_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB max JSON API body
const MAX_ENVELOPE_CIPHERTEXT_B64: usize = 1024 * 1024; // 1 MiB max E2EE message envelope
const MAX_WS_MESSAGE_BYTES: usize = 1_572_864; // 1.5 MiB max inbound WS frame/message
const MAX_LIST_ENVELOPES_LIMIT: i64 = 500;
const STORED_MESSAGES_PAGE: i64 = 200;
const DELETIONS_PAGE: i64 = 200;
pub(crate) const MAX_CHANNEL_ID_BYTES: usize = 64;
const MAX_MESSAGE_ID_BYTES: usize = 128;
/// For a request that was let in just before its account was deleted.
pub(crate) const ACCOUNT_DELETED: &str = "this account was deleted";

fn validate_publish_envelope(
    req: &PublishEnvelopeRequest,
    workspace_id: &str,
) -> Result<(), &'static str> {
    if req.workspace_id != workspace_id {
        return Err("workspace_id mismatch");
    }
    if req.channel_id.is_empty()
        || req.channel_id.len() > MAX_CHANNEL_ID_BYTES
        || req.channel_id.chars().any(char::is_control)
    {
        return Err("invalid channel_id");
    }
    if req.message_id.is_empty()
        || req.message_id.len() > MAX_MESSAGE_ID_BYTES
        || req.message_id.chars().any(char::is_control)
    {
        return Err("invalid message_id");
    }
    if req.sender_device_id.is_empty()
        || req.sender_device_id.len() > 128
        || req.sender_device_id.chars().any(char::is_control)
    {
        return Err("invalid sender_device_id");
    }
    if req.nonce_b64.is_empty() || req.nonce_b64.len() > 128 {
        return Err("invalid nonce_b64");
    }
    if req.signature_b64.is_empty() || req.signature_b64.len() > 256 {
        return Err("invalid signature_b64");
    }
    if req.ciphertext_b64.is_empty() || req.ciphertext_b64.len() > MAX_ENVELOPE_CIPHERTEXT_B64 {
        return Err("ciphertext exceeds 1 MiB envelope limit");
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct AppState {
    pub db: RelayDb,
    pub hub: WorkspaceHub,
    pub social: SocialSignIn,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListEnvelopesQuery {
    pub(crate) channel_id: Option<String>,
    #[serde(default)]
    pub(crate) after_seq: i64,
    #[serde(default = "default_limit")]
    pub(crate) limit: i64,
}

fn default_limit() -> i64 {
    100
}

#[derive(Debug, Deserialize)]
struct ListDeletionsQuery {
    #[serde(default)]
    after_id: i64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct WsQuery {
    pub(crate) token: Option<String>,
    #[serde(default)]
    pub(crate) after_seq: Option<i64>,
    pub(crate) channel_id: Option<String>,
}

/// Builds the relay for clients that connect to it directly.
pub fn build_router(state: AppState) -> Router {
    build_router_behind(state, ClientIpSource::default())
}

/// Builds the relay, reading client addresses from `client_ip_source`.
pub fn build_router_behind(state: AppState, client_ip_source: ClientIpSource) -> Router {
    let json_routes = Router::new()
        .merge(account_routes::router())
        .merge(push_routes::router())
        .merge(channel_key_routes::router())
        .merge(pairing_routes::router())
        .merge(device_removal::router())
        .route("/health", get(health))
        .route(
            "/v1/workspaces",
            get(list_workspaces).post(create_workspace),
        )
        .route(
            "/v1/workspaces/{workspace_id}/retention",
            patch(update_retention),
        )
        .route(
            "/v1/workspaces/{workspace_id}/devices",
            get(list_devices).post(register_device),
        )
        .route(
            "/v1/workspaces/{workspace_id}/devices/{device_id}/receipts",
            post(confirm_delivery),
        )
        .route("/v1/workspaces/{workspace_id}/channels", get(list_channels))
        .route(
            "/v1/workspaces/{workspace_id}/channels/{channel_id}",
            delete(delete_channel),
        )
        .route(
            "/v1/workspaces/{workspace_id}/channels/{channel_id}/clear",
            post(clear_channel),
        )
        .route(
            "/v1/workspaces/{workspace_id}/channels/{channel_id}/messages/{message_id}",
            delete(delete_message),
        )
        .route(
            "/v1/workspaces/{workspace_id}/channels/{channel_id}/invites",
            post(create_channel_invite),
        )
        .route(
            "/v1/workspaces/{workspace_id}/invites",
            get(list_channel_invites),
        )
        .route("/v1/invites/{invite_code}", get(get_channel_invite))
        .route(
            "/v1/invites/{invite_code}/accept",
            post(accept_channel_invite),
        )
        .route(
            "/v1/invites/{invite_code}/grant",
            post(grant_channel_invite),
        )
        .route(
            "/v1/workspaces/{workspace_id}/control/pause",
            post(control_pause),
        )
        .route(
            "/v1/workspaces/{workspace_id}/envelopes",
            get(list_envelopes).post(publish_envelope),
        )
        .route(
            "/v1/workspaces/{workspace_id}/deletions",
            get(list_deletions),
        )
        .route("/v1/workspaces/{workspace_id}/ws", get(ws_upgrade))
        .route("/v1/workspaces/{workspace_id}/stream", get(stream_events))
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
        .layer(RequestBodyLimitLayer::new(MAX_JSON_BODY_BYTES));

    json_routes
        .merge(blob_routes::router())
        .layer(CorsLayer::permissive())
        .layer(Extension(client_ip_source))
        .layer(TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<axum::body::Body>| {
                tracing::info_span!(
                    "http_request",
                    method = %request.method(),
                    path = %redacted_trace_path(request.uri()),
                )
            },
        ))
        .with_state(state)
}

/// Keeps capability secrets (such as push notification tickets and query tokens) out of logs.
fn redacted_trace_path(uri: &axum::http::Uri) -> std::borrow::Cow<'_, str> {
    let path = uri.path();
    if path.starts_with("/v1/push/tickets/") {
        return std::borrow::Cow::Borrowed("/v1/push/tickets/<redacted>");
    }
    std::borrow::Cow::Borrowed(path)
}

async fn health(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "service": "rdio-relay",
        "storage": state.db.backend_name()
    }))
}

async fn list_workspaces(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let workspaces = state
        .db
        .list_workspaces(&account_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "list workspaces failed"))?;
    Ok(Json(json!({ "workspaces": workspaces })))
}

async fn create_workspace(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateWorkspaceRequest>,
) -> Result<
    (StatusCode, Json<rdio_protocol::WorkspaceSummary>),
    (StatusCode, Json<serde_json::Value>),
> {
    let account_id = require_account(&state, &headers).await?;
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "workspace name must be 1..=64 chars",
        ));
    }
    let ws = state
        .db
        .create_workspace(&account_id, name)
        .await
        .map_err(|e| match e {
            CreateWorkspaceError::TooMany => err_json(
                StatusCode::FORBIDDEN,
                "this account has as many workspaces as it can own",
            ),
            CreateWorkspaceError::Database(_) => {
                err_json(StatusCode::INTERNAL_SERVER_ERROR, "create workspace failed")
            }
        })?;
    Ok((StatusCode::CREATED, Json(ws)))
}

async fn update_retention(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Json(req): Json<UpdateRetentionRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.is_full() {
        return Err(err_json(StatusCode::FORBIDDEN, "full membership required"));
    }
    state
        .db
        .set_retention_policy(&workspace_id, req.policy)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "update retention failed"))?;
    Ok(Json(
        json!({ "workspace_id": workspace_id, "policy": req.policy }),
    ))
}

async fn register_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Json(req): Json<RegisterDeviceRequest>,
) -> Result<
    (StatusCode, Json<rdio_protocol::DeviceRegistration>),
    (StatusCode, Json<serde_json::Value>),
> {
    let account_id = require_account(&state, &headers).await?;
    let _scope = require_membership(&state, &workspace_id, &account_id).await?;
    if req
        .keys_signature_b64
        .as_deref()
        .is_some_and(|sig| sig.len() > device_removal::MAX_FIELD_BYTES)
    {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "keys_signature_b64 too large",
        ));
    }
    let dev = state
        .db
        .register_device(&workspace_id, &account_id, &req)
        .await
        .map_err(|e| match e {
            RegisterDeviceError::OwnedByAnotherAccount => err_json(
                StatusCode::FORBIDDEN,
                "device_id already registered to another account",
            ),
            RegisterDeviceError::Removed => {
                err_json(StatusCode::FORBIDDEN, device_removal::DEVICE_WAS_REMOVED)
            }
            RegisterDeviceError::AccountDeleted => {
                err_json(StatusCode::UNAUTHORIZED, ACCOUNT_DELETED)
            }
            RegisterDeviceError::Database(_) => {
                err_json(StatusCode::INTERNAL_SERVER_ERROR, "register device failed")
            }
        })?;
    state
        .db
        .note_session_device(&bearer_token_hash(&headers, None)?, &dev.device_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "register device failed"))?;
    state
        .hub
        .publish(&workspace_id, RelayEvent::DeviceRegistered(dev.clone()));
    Ok((StatusCode::CREATED, Json(dev)))
}

async fn list_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let _scope = require_membership(&state, &workspace_id, &account_id).await?;
    let devices = state
        .db
        .list_devices(&workspace_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "list devices failed"))?;
    Ok(Json(json!({ "devices": devices })))
}

/// Lets a device without a live connection, such as an iPhone, confirm what it has saved.
async fn confirm_delivery(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((workspace_id, device_id)): Path<(String, String)>,
    Json(req): Json<DeliveryReceiptRequest>,
) -> Result<StatusCode, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.is_full() {
        return Err(err_json(StatusCode::FORBIDDEN, "full membership required"));
    }
    state
        .db
        .ack_device_delivery(&workspace_id, &account_id, &device_id, req.seq_id)
        .await
        .map_err(|e| {
            let status = match e {
                ReceiptError::InvalidNumber => StatusCode::BAD_REQUEST,
                ReceiptError::NotYourDevice => StatusCode::FORBIDDEN,
                ReceiptError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
            };
            err_json(status, receipt_error_message(&e))
        })?;
    Ok(StatusCode::NO_CONTENT)
}

fn receipt_error_message(error: &ReceiptError) -> &'static str {
    match error {
        ReceiptError::InvalidNumber => "seq_id must be positive",
        ReceiptError::NotYourDevice => {
            "device not registered or not owned by authenticated account"
        }
        ReceiptError::Database(_) => "receipt could not be saved",
    }
}

async fn create_channel_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((workspace_id, channel_id)): Path<(String, String)>,
    Json(req): Json<CreateChannelInviteRequest>,
) -> Result<(StatusCode, Json<rdio_protocol::ChannelInvite>), (StatusCode, Json<serde_json::Value>)>
{
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.is_full() {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "only workspace owners can invite teammates",
        ));
    }
    let clean_ch = channel_id.trim_start_matches('#');
    if clean_ch.is_empty() || clean_ch.len() > 64 {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid channel_id"));
    }
    let invite = state
        .db
        .create_channel_invite(&workspace_id, clean_ch, &req)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "create invite failed"))?;
    Ok((StatusCode::CREATED, Json(invite)))
}

async fn list_channel_invites(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.is_full() {
        return Err(err_json(StatusCode::FORBIDDEN, "full membership required"));
    }
    let invites = state
        .db
        .list_channel_invites(&workspace_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "list invites failed"))?;
    Ok(Json(json!({ "invites": invites })))
}

async fn get_channel_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(invite_code): Path<String>,
) -> Result<Json<rdio_protocol::ChannelInvite>, (StatusCode, Json<serde_json::Value>)> {
    let _account_id = require_account(&state, &headers).await?;
    let Some(invite) = state
        .db
        .get_channel_invite(&invite_code)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "get invite failed"))?
    else {
        return Err(err_json(StatusCode::NOT_FOUND, "invite not found"));
    };
    Ok(Json(invite))
}

async fn accept_channel_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(invite_code): Path<String>,
    Json(req): Json<AcceptChannelInviteRequest>,
) -> Result<Json<rdio_protocol::ChannelInvite>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    if req.enrollment_nonce.trim().len() < 16
        || req.enrollment_expires_at.trim().is_empty()
        || req.enrollment_signature_b64.trim().is_empty()
    {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "signed enrollment_nonce, enrollment_expires_at, and enrollment_signature_b64 are required",
        ));
    }
    let exp = rdio_protocol::Timestamp::parse_rfc3339(req.enrollment_expires_at.trim())
        .map_err(|_| err_json(StatusCode::BAD_REQUEST, "invalid enrollment_expires_at"))?;
    let now = rdio_protocol::Timestamp::now();
    if exp <= now || exp > now + time::Duration::hours(24) {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "enrollment_expires_at must be in the future and within 24 hours",
        ));
    }
    let Some(existing) = state
        .db
        .get_channel_invite(&invite_code)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "get invite failed"))?
    else {
        return Err(err_json(StatusCode::NOT_FOUND, "invite not found"));
    };
    if existing.created_at + time::Duration::hours(24) < now {
        return Err(err_json(StatusCode::GONE, "invite has expired"));
    }
    let invite = state
        .db
        .accept_channel_invite(&invite_code, &account_id, &req)
        .await
        .map_err(|msg| err_json(StatusCode::CONFLICT, &msg))?;
    state.hub.publish(
        &invite.workspace_id,
        RelayEvent::ChannelInviteAccepted(Box::new(invite.clone())),
    );
    Ok(Json(invite))
}

async fn grant_channel_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(invite_code): Path<String>,
    Json(grant): Json<RelayChannelKeyGrant>,
) -> Result<Json<rdio_protocol::ChannelInvite>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let Some(existing) = state
        .db
        .get_channel_invite(&invite_code)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "get invite failed"))?
    else {
        return Err(err_json(StatusCode::NOT_FOUND, "invite not found"));
    };
    let scope = require_membership(&state, &existing.workspace_id, &account_id).await?;
    if !scope.is_full() {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "only workspace owners can approve channel grants",
        ));
    }
    if let Some(ref exp_str) = existing.joiner_enrollment_expires_at {
        let valid_exp = rdio_protocol::Timestamp::parse_rfc3339(exp_str.trim())
            .is_ok_and(|dt| dt > rdio_protocol::Timestamp::now());
        if !valid_exp {
            return Err(err_json(
                StatusCode::GONE,
                "joiner enrollment has expired; generate a fresh invite",
            ));
        }
    }
    let invite = state
        .db
        .grant_channel_invite(&invite_code, &grant)
        .await
        .map_err(|msg| err_json(StatusCode::BAD_REQUEST, &msg))?;
    state.hub.publish(
        &invite.workspace_id,
        RelayEvent::ChannelKeyGranted(Box::new(invite.clone())),
    );
    Ok(Json(invite))
}

async fn publish_envelope(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Json(req): Json<PublishEnvelopeRequest>,
) -> Result<(StatusCode, Json<rdio_protocol::WireEnvelope>), (StatusCode, Json<serde_json::Value>)>
{
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.allows_channel(&req.channel_id) {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "channel outside external invite scope",
        ));
    }
    if let Err(msg) = validate_publish_envelope(&req, &workspace_id) {
        return Err(err_json(StatusCode::BAD_REQUEST, msg));
    }
    let env = state
        .db
        .insert_envelope(&req, &account_id)
        .await
        .map_err(PublishError::into_rejection)?;
    state
        .hub
        .publish(&workspace_id, RelayEvent::Envelope(Box::new(env.clone())));
    Ok((StatusCode::CREATED, Json(env)))
}

async fn list_envelopes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Query(query): Query<ListEnvelopesQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    let effective_channel = match &scope {
        MemberScope::Full => query.channel_id.as_deref(),
        MemberScope::ChannelOnly(allowed) => {
            if let Some(requested) = query.channel_id.as_deref() {
                if requested != allowed {
                    return Err(err_json(
                        StatusCode::FORBIDDEN,
                        "channel outside external invite scope",
                    ));
                }
            }
            Some(allowed.as_str())
        }
    };
    let clamped_limit = query.limit.clamp(1, MAX_LIST_ENVELOPES_LIMIT);
    let envelopes = state
        .db
        .list_envelopes(
            &workspace_id,
            effective_channel,
            query.after_seq,
            clamped_limit,
        )
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "list envelopes failed"))?;
    Ok(Json(json!({ "envelopes": envelopes })))
}

async fn list_deletions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Query(query): Query<ListDeletionsQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let only_channel = match require_membership(&state, &workspace_id, &account_id).await? {
        MemberScope::Full => None,
        MemberScope::ChannelOnly(allowed) => Some(allowed),
    };
    let deletions = state
        .db
        .list_deletions(
            &workspace_id,
            only_channel.as_deref(),
            query.after_id,
            DELETIONS_PAGE,
        )
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "list deletions failed"))?;
    Ok(Json(json!({ "deletions": deletions })))
}

async fn list_channels(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    let channels = state
        .db
        .list_channels(&workspace_id, &scope)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "list channels failed"))?;
    Ok(Json(json!({ "channels": channels })))
}

async fn delete_channel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((workspace_id, channel_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.is_full() {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "only full workspace members can delete channels",
        ));
    }
    if channel_id.len() > MAX_CHANNEL_ID_BYTES {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid channel_id"));
    }
    let deleted_messages = state
        .db
        .delete_channel(&workspace_id, &channel_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "delete channel failed"))?;
    state.hub.publish(
        &workspace_id,
        RelayEvent::ChannelDeleted {
            workspace_id: workspace_id.clone(),
            channel_id: channel_id.clone(),
            deleted_messages,
        },
    );
    Ok(Json(json!({
        "channel_id": channel_id,
        "deleted_messages": deleted_messages
    })))
}

async fn clear_channel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((workspace_id, channel_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.is_full() {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "only full workspace members can clear channels",
        ));
    }
    if channel_id.len() > MAX_CHANNEL_ID_BYTES {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid channel_id"));
    }
    let deleted_messages = state
        .db
        .delete_channel_envelopes(&workspace_id, &channel_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "clear channel failed"))?;
    state.hub.publish(
        &workspace_id,
        RelayEvent::ChannelCleared {
            workspace_id: workspace_id.clone(),
            channel_id: channel_id.clone(),
            deleted_messages,
        },
    );
    Ok(Json(json!({
        "channel_id": channel_id,
        "deleted_messages": deleted_messages
    })))
}

async fn delete_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((workspace_id, channel_id, message_id)): Path<(String, String, String)>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.allows_channel(&channel_id) {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "channel outside external invite scope",
        ));
    }
    // Stored in the list of deletions, even if there is no such message.
    if channel_id.len() > MAX_CHANNEL_ID_BYTES || message_id.len() > MAX_MESSAGE_ID_BYTES {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid message"));
    }
    let deleted_from_relay = state
        .db
        .delete_envelope(
            &workspace_id,
            &channel_id,
            &message_id,
            &account_id,
            scope.is_full(),
        )
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "delete message failed"))?;
    // The relay may have purged the message while other devices still hold a copy, so members are
    // always believed. A guest is believed only while the relay can check whose message it was.
    if deleted_from_relay || scope.is_full() {
        state.hub.publish(
            &workspace_id,
            RelayEvent::MessageDeleted {
                workspace_id: workspace_id.clone(),
                channel_id: channel_id.clone(),
                message_id: message_id.clone(),
            },
        );
    }
    Ok(Json(json!({
        "channel_id": channel_id,
        "message_id": message_id,
        "deleted_from_relay": deleted_from_relay
    })))
}

async fn control_pause(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Json(req): Json<ControlPauseRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.is_full() {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "only full workspace members can pause workspace agents",
        ));
    }
    state.hub.publish(
        &workspace_id,
        RelayEvent::ControlPause {
            workspace_id: workspace_id.clone(),
            paused: req.paused,
            target_agent: req.target_agent.clone(),
            by: req.by,
        },
    );
    Ok(Json(json!({
        "paused": req.paused,
        "target_agent": req.target_agent
    })))
}

async fn ws_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Query(query): Query<WsQuery>,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let logouts = Logouts::watch(&state.hub);
    let access = authorize(&state, &headers, query.token.as_deref(), workspace_id).await?;
    let channel_filter = match &access.scope {
        MemberScope::Full => query.channel_id,
        MemberScope::ChannelOnly(allowed) => Some(allowed.clone()),
    };
    Ok(ws
        .max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| {
            handle_ws_socket(
                socket,
                state,
                access,
                logouts,
                query.after_seq,
                channel_filter,
            )
        }))
}

async fn handle_ws_socket(
    socket: WebSocket,
    state: AppState,
    access: Access,
    logouts: Logouts,
    after_seq: Option<i64>,
    channel_filter: Option<String>,
) {
    // Subscribe BEFORE optional backlog query so zero events are lost in the gap
    let mut feed = LiveFeed::new(
        state.db.clone(),
        &state.hub,
        access,
        logouts,
        channel_filter.clone(),
        RECHECK_INTERVAL,
    );
    let access = feed.access().clone();
    let (mut sender, mut receiver) = FuturesStreamExt::split(socket);

    if let Some(since) = after_seq {
        let filter = channel_filter.as_deref();
        if let Err(close) =
            send_stored_messages(&mut sender, &state.db, &mut feed, filter, since).await
        {
            let _ = sender.send(close).await;
            return;
        }
    }

    let mut ping_interval = tokio::time::interval(Duration::from_secs(20));
    ping_interval.tick().await;

    loop {
        tokio::select! {
            _ = ping_interval.tick() => {
                if sender.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
            }
            event = feed.next() => {
                let event = match event {
                    Ok(event) => event,
                    Err(end) => {
                        let _ = sender.send(close_message(end)).await;
                        break;
                    }
                };
                let frame = WsServerFrame::Event {
                    event: Box::new(event),
                };
                if let Ok(txt) = serde_json::to_string(&frame) {
                    if sender.send(Message::Text(txt.into())).await.is_err() {
                        break;
                    }
                }
            }
            inbound = FuturesStreamExt::next(&mut receiver) => {
                let Some(Ok(msg)) = inbound else { break };
                match msg {
                    Message::Text(txt) => {
                        if !access.is_current(&state.db).await {
                            let _ = sender.send(close_message(FeedEnd::AccessEnded)).await;
                            break;
                        }
                        let reply = handle_ws_client_text(&state, &access, &txt).await;
                        if let Ok(out) = serde_json::to_string(&reply) {
                            if sender.send(Message::Text(out.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Message::Close(_) => break,
                    Message::Ping(p) => {
                        if sender.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Sends everything stored after `since`, or returns how to close the connection.
///
/// Must not stop early: the device would take the next live message as proof that it has
/// everything before it, and confirm messages that it never received.
async fn send_stored_messages(
    sender: &mut SplitSink<WebSocket, Message>,
    db: &RelayDb,
    feed: &mut LiveFeed,
    channel_filter: Option<&str>,
    mut since: i64,
) -> Result<(), Message> {
    let workspace_id = feed.access().workspace_id.clone();
    loop {
        let page = db
            .list_envelopes(&workspace_id, channel_filter, since, STORED_MESSAGES_PAGE)
            .await
            .map_err(|_| close_message(FeedEnd::MissedEvents))?;
        let Some(last) = page.last() else {
            return Ok(());
        };
        since = last.seq_id;
        for envelope in page {
            if feed.has_logged_out() {
                return Err(close_message(FeedEnd::AccessEnded));
            }
            let frame = WsServerFrame::Event {
                event: Box::new(RelayEvent::Envelope(Box::new(envelope))),
            };
            let Ok(text) = serde_json::to_string(&frame) else {
                return Err(close_message(FeedEnd::MissedEvents));
            };
            if sender.send(Message::Text(text.into())).await.is_err() {
                return Err(close_message(FeedEnd::MissedEvents));
            }
        }
    }
}

fn close_message(end: FeedEnd) -> Message {
    let (code, reason) = match end {
        FeedEnd::AccessEnded => (close_code::POLICY, "session ended"),
        FeedEnd::MissedEvents => (close_code::AGAIN, "connect again to get missed messages"),
    };
    Message::Close(Some(CloseFrame {
        code,
        reason: reason.into(),
    }))
}

async fn handle_ws_client_text(state: &AppState, access: &Access, txt: &str) -> WsServerFrame {
    let Access {
        token_hash,
        account_id,
        workspace_id,
        scope,
    } = access;
    if txt.len() > MAX_WS_MESSAGE_BYTES {
        return WsServerFrame::Error {
            message: "frame exceeds maximum allowed size".into(),
        };
    }
    match serde_json::from_str::<WsClientFrame>(txt) {
        Ok(WsClientFrame::Ping) => WsServerFrame::Pong,
        Ok(WsClientFrame::Ack { device_id, seq_id }) => {
            if !scope.is_full() {
                return WsServerFrame::Error {
                    message: "external invitees cannot ack workspace ephemeral purges".into(),
                };
            }
            match state
                .db
                .ack_device_delivery(workspace_id, account_id, &device_id, seq_id)
                .await
            {
                Ok(purged_envelopes) => WsServerFrame::DeliveryAcked {
                    seq_id,
                    purged_envelopes,
                },
                Err(e) => WsServerFrame::Error {
                    message: receipt_error_message(&e).into(),
                },
            }
        }
        Ok(WsClientFrame::Publish(pub_req)) => {
            if let Err(msg) = validate_publish_envelope(&pub_req, workspace_id) {
                return WsServerFrame::Error {
                    message: msg.into(),
                };
            }
            if !scope.allows_channel(&pub_req.channel_id) {
                return WsServerFrame::Error {
                    message: "channel outside external invite scope".into(),
                };
            }
            // Sending is use of the session. Pings and receipts are automatic, so they are not.
            if let Err(e) = state.db.authenticate_token(token_hash).await {
                return WsServerFrame::Error { message: e };
            }
            match state.db.insert_envelope(&pub_req, account_id).await {
                Ok(env) => {
                    let ack = WsServerFrame::Ack {
                        message_id: env.message_id.clone(),
                        seq_id: env.seq_id,
                    };
                    state
                        .hub
                        .publish(workspace_id, RelayEvent::Envelope(Box::new(env)));
                    ack
                }
                Err(PublishError::AlreadySent(env)) => WsServerFrame::Ack {
                    message_id: env.message_id,
                    seq_id: env.seq_id,
                },
                Err(e) => WsServerFrame::Error {
                    message: e.message().into(),
                },
            }
        }
        Err(e) => WsServerFrame::Error {
            message: format!("invalid frame: {e}"),
        },
    }
}

async fn stream_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, (StatusCode, Json<serde_json::Value>)>
{
    let logouts = Logouts::watch(&state.hub);
    let access = authorize(&state, &headers, None, workspace_id).await?;
    let feed = LiveFeed::new(
        state.db.clone(),
        &state.hub,
        access,
        logouts,
        None,
        RECHECK_INTERVAL,
    );
    let stream = futures_util::stream::unfold(feed, |mut feed| async move {
        loop {
            let event = feed.next().await.ok()?;
            if let Ok(payload) = serde_json::to_string(&event) {
                let event = Event::default().event("relay").data(payload);
                return Some((Ok(event), feed));
            }
        }
    });
    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(20))
            .text("keepalive"),
    ))
}

pub(crate) async fn require_account(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<String, (StatusCode, Json<serde_json::Value>)> {
    require_account_or_query(state, headers, None).await
}

async fn require_account_or_query(
    state: &AppState,
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> Result<String, (StatusCode, Json<serde_json::Value>)> {
    let hash = bearer_token_hash(headers, query_token)?;
    state
        .db
        .authenticate_token(&hash)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "auth lookup error"))?
        .ok_or_else(|| err_json(StatusCode::UNAUTHORIZED, "invalid session token"))
}

/// Hashes the request's session token, preferring the `Authorization` header.
pub(crate) fn bearer_token_hash(
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> Result<String, (StatusCode, Json<serde_json::Value>)> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .or_else(|| query_token.map(str::trim).filter(|s| !s.is_empty()))
        .map(auth::hash_token)
        .ok_or_else(|| err_json(StatusCode::UNAUTHORIZED, "missing bearer token"))
}

/// Authenticates a connection that stays open, keeping what is needed to check it again.
async fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    query_token: Option<&str>,
    workspace_id: String,
) -> Result<Access, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account_or_query(state, headers, query_token).await?;
    let scope = require_membership(state, &workspace_id, &account_id).await?;
    Ok(Access {
        token_hash: bearer_token_hash(headers, query_token)?,
        account_id,
        workspace_id,
        scope,
    })
}

pub(crate) async fn require_membership(
    state: &AppState,
    workspace_id: &str,
    account_id: &str,
) -> Result<MemberScope, (StatusCode, Json<serde_json::Value>)> {
    state
        .db
        .member_scope(workspace_id, account_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "membership error"))?
        .ok_or_else(|| err_json(StatusCode::FORBIDDEN, "not a workspace member"))
}

pub(crate) fn err_json(status: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(json!({ "error": msg })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_req() -> PublishEnvelopeRequest {
        PublishEnvelopeRequest {
            protocol_version: 1,
            workspace_id: "ws-1".into(),
            channel_id: "rdio.sh".into(),
            message_id: "msg-1".into(),
            sender_device_id: "dev-1".into(),
            key_epoch: 0,
            nonce_b64: "AAAA".into(),
            ciphertext_b64: "BBBB".into(),
            signature_b64: "CCCC".into(),
        }
    }

    #[test]
    fn publish_envelope_caps_oversized_and_malformed_fields() {
        assert!(validate_publish_envelope(&sample_req(), "ws-1").is_ok());

        let mut big = sample_req();
        big.ciphertext_b64 = "A".repeat(MAX_ENVELOPE_CIPHERTEXT_B64 + 1);
        assert!(validate_publish_envelope(&big, "ws-1").is_err());

        let mut bad_ch = sample_req();
        bad_ch.channel_id = "bad\nchan".into();
        assert!(validate_publish_envelope(&bad_ch, "ws-1").is_err());

        assert!(validate_publish_envelope(&sample_req(), "ws-other").is_err());
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn trace_path_redacts_push_tickets_and_query_tokens() {
        let ticket_uri: axum::http::Uri =
            "/v1/push/tickets/0123456789abcdef0123456789abcdef0123456789a?foo=bar"
                .parse()
                .unwrap();
        assert_eq!(
            redacted_trace_path(&ticket_uri),
            "/v1/push/tickets/<redacted>"
        );
        let ws_uri: axum::http::Uri = "/v1/workspaces/ws-1/ws?token=rdio_secret".parse().unwrap();
        assert_eq!(redacted_trace_path(&ws_uri), "/v1/workspaces/ws-1/ws");
    }
}

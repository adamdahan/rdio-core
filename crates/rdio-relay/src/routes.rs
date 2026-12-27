use std::{convert::Infallible, time::Duration};

use axum::{
    body::Bytes,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        DefaultBodyLimit, Path, Query, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, patch, post},
    Json, Router,
};
use futures_util::{stream::Stream, SinkExt, StreamExt as FuturesStreamExt};
use rdio_protocol::{
    AcceptChannelInviteRequest, AuthRequest, AuthResponse, BlobUploadResponse, ControlPauseRequest,
    CreateChannelInviteRequest, CreateWorkspaceRequest, PublishEnvelopeRequest,
    RegisterDeviceRequest, RelayChannelKeyGrant, RelayEvent, SubmitPairingBundle,
    SubmitPairingRequest, UpdateRetentionRequest, WsClientFrame, WsServerFrame,
};
use serde::Deserialize;
use serde_json::json;
use tokio_stream::wrappers::BroadcastStream;
use tower_http::{cors::CorsLayer, limit::RequestBodyLimitLayer, trace::TraceLayer};

use crate::{
    auth,
    db::{MemberScope, RelayDb},
    hub::WorkspaceHub,
};

const MAX_BLOB_BYTES: usize = 50 * 1024 * 1024; // 50 MiB max encrypted blob

#[derive(Clone, Debug)]
pub struct AppState {
    pub db: RelayDb,
    pub hub: WorkspaceHub,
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
pub(crate) struct WsQuery {
    pub(crate) token: Option<String>,
    #[serde(default)]
    pub(crate) after_seq: Option<i64>,
    pub(crate) channel_id: Option<String>,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/auth/signup", post(signup))
        .route("/v1/auth/login", post(login))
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
            "/v1/workspaces/{workspace_id}/pairing/requests",
            get(list_pairing_requests).post(submit_pairing_request),
        )
        .route(
            "/v1/workspaces/{workspace_id}/pairing/bundles",
            post(submit_pairing_bundle),
        )
        .route(
            "/v1/workspaces/{workspace_id}/pairing/bundles/{requester_device_id}",
            get(get_pairing_bundle),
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
        .route("/v1/workspaces/{workspace_id}/ws", get(ws_upgrade))
        .route("/v1/workspaces/{workspace_id}/stream", get(stream_events))
        .route("/v1/workspaces/{workspace_id}/blobs", post(upload_blob))
        .route(
            "/v1/workspaces/{workspace_id}/blobs/{blob_id}",
            get(download_blob),
        )
        .layer(DefaultBodyLimit::max(MAX_BLOB_BYTES))
        .layer(RequestBodyLimitLayer::new(MAX_BLOB_BYTES))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "service": "rdio-relay",
        "storage": state.db.backend_name()
    }))
}

async fn signup(
    State(state): State<AppState>,
    Json(req): Json<AuthRequest>,
) -> Result<(StatusCode, Json<AuthResponse>), (StatusCode, Json<serde_json::Value>)> {
    let email = req.email.trim().to_lowercase();
    if !email.contains('@') || email.len() > 254 {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid email address"));
    }
    let pw_hash = auth::hash_password(&req.password)
        .map_err(|msg| err_json(StatusCode::BAD_REQUEST, &msg))?;
    let (token, token_hash) = auth::generate_session_token();
    let account_id = state
        .db
        .create_account(&email, &pw_hash, &token_hash)
        .await
        .map_err(|_| err_json(StatusCode::CONFLICT, "account already exists"))?;
    Ok((
        StatusCode::CREATED,
        Json(AuthResponse {
            account_id,
            email,
            access_token: token,
        }),
    ))
}

async fn login(
    State(state): State<AppState>,
    Json(req): Json<AuthRequest>,
) -> Result<Json<AuthResponse>, (StatusCode, Json<serde_json::Value>)> {
    let email = req.email.trim().to_lowercase();
    let Some((account_id, pw_hash)) = state
        .db
        .find_account_by_email(&email)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lookup error"))?
    else {
        return Err(err_json(StatusCode::UNAUTHORIZED, "invalid credentials"));
    };
    if !auth::verify_password(&req.password, &pw_hash) {
        return Err(err_json(StatusCode::UNAUTHORIZED, "invalid credentials"));
    }
    let (token, token_hash) = auth::generate_session_token();
    state
        .db
        .create_session(&account_id, &token_hash)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "session error"))?;
    Ok(Json(AuthResponse {
        account_id,
        email,
        access_token: token,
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
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "create workspace failed"))?;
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
    let dev = state
        .db
        .register_device(&workspace_id, &req)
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

async fn submit_pairing_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Json(req): Json<SubmitPairingRequest>,
) -> Result<
    (StatusCode, Json<rdio_protocol::RelayPairingRequest>),
    (StatusCode, Json<serde_json::Value>),
> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.is_full() {
        return Err(err_json(StatusCode::FORBIDDEN, "full membership required"));
    }
    let saved = state
        .db
        .save_pairing_request(&workspace_id, &req)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "save pairing request"))?;
    state
        .hub
        .publish(&workspace_id, RelayEvent::PairingRequested(saved.clone()));
    Ok((StatusCode::CREATED, Json(saved)))
}

async fn list_pairing_requests(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.is_full() {
        return Err(err_json(StatusCode::FORBIDDEN, "full membership required"));
    }
    let requests = state
        .db
        .list_pairing_requests(&workspace_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "list pairing requests"))?;
    Ok(Json(json!({ "requests": requests })))
}

async fn submit_pairing_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Json(req): Json<SubmitPairingBundle>,
) -> Result<
    (StatusCode, Json<rdio_protocol::RelayPairingBundle>),
    (StatusCode, Json<serde_json::Value>),
> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.is_full() {
        return Err(err_json(StatusCode::FORBIDDEN, "full membership required"));
    }
    let saved = state
        .db
        .save_pairing_bundle(&workspace_id, &req)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "save pairing bundle"))?;
    state
        .hub
        .publish(&workspace_id, RelayEvent::PairingApproved(saved.clone()));
    Ok((StatusCode::CREATED, Json(saved)))
}

async fn get_pairing_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((workspace_id, requester_device_id)): Path<(String, String)>,
) -> Result<Json<rdio_protocol::RelayPairingBundle>, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.is_full() {
        return Err(err_json(StatusCode::FORBIDDEN, "full membership required"));
    }
    let Some(bundle) = state
        .db
        .get_pairing_bundle(&workspace_id, &requester_device_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "get pairing bundle"))?
    else {
        return Err(err_json(
            StatusCode::NOT_FOUND,
            "pairing bundle not ready yet",
        ));
    };
    Ok(Json(bundle))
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
    let invite = state
        .db
        .accept_channel_invite(&invite_code, &account_id, &req)
        .await
        .map_err(|msg| err_json(StatusCode::BAD_REQUEST, &msg))?;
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
    if req.workspace_id != workspace_id {
        return Err(err_json(StatusCode::BAD_REQUEST, "workspace_id mismatch"));
    }
    let env = state
        .db
        .insert_envelope(&req)
        .await
        .map_err(|_| err_json(StatusCode::CONFLICT, "duplicate or invalid envelope"))?;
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
    let envelopes = state
        .db
        .list_envelopes(
            &workspace_id,
            effective_channel,
            query.after_seq,
            query.limit,
        )
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "list envelopes failed"))?;
    Ok(Json(json!({ "envelopes": envelopes })))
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
    if !scope.allows_channel(&channel_id) {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "channel outside external invite scope",
        ));
    }
    let deleted_messages = state
        .db
        .delete_channel_envelopes(&workspace_id, &channel_id)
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
    if !scope.allows_channel(&channel_id) {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "channel outside external invite scope",
        ));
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
    let deleted_from_relay = state
        .db
        .delete_envelope(&workspace_id, &channel_id, &message_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "delete message failed"))?;
    state.hub.publish(
        &workspace_id,
        RelayEvent::MessageDeleted {
            workspace_id: workspace_id.clone(),
            channel_id: channel_id.clone(),
            message_id: message_id.clone(),
        },
    );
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
    let _scope = require_membership(&state, &workspace_id, &account_id).await?;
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
    let account_id = require_account_or_query(&state, &headers, query.token.as_deref()).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    let effective_filter = match &scope {
        MemberScope::Full => query.channel_id,
        MemberScope::ChannelOnly(allowed) => Some(allowed.clone()),
    };
    Ok(ws.on_upgrade(move |socket| {
        handle_ws_socket(
            socket,
            state,
            workspace_id,
            scope,
            query.after_seq,
            effective_filter,
        )
    }))
}

async fn handle_ws_socket(
    socket: WebSocket,
    state: AppState,
    workspace_id: String,
    scope: MemberScope,
    after_seq: Option<i64>,
    channel_filter: Option<String>,
) {
    // Subscribe BEFORE optional backlog query so zero events are lost in the gap
    let mut rx = state.hub.subscribe(&workspace_id);
    let (mut sender, mut receiver) = FuturesStreamExt::split(socket);

    if let Some(since) = after_seq {
        if let Ok(backlog) = state
            .db
            .list_envelopes(&workspace_id, channel_filter.as_deref(), since, 200)
            .await
        {
            for env in backlog {
                let frame = WsServerFrame::Event {
                    event: Box::new(RelayEvent::Envelope(Box::new(env))),
                };
                if let Ok(txt) = serde_json::to_string(&frame) {
                    if sender.send(Message::Text(txt.into())).await.is_err() {
                        return;
                    }
                }
            }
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
            ev = rx.recv() => {
                match ev {
                    Ok(event) => {
                        if !event_visible_to_scope(&event, &scope, channel_filter.as_deref()) {
                            continue;
                        }
                        let frame = WsServerFrame::Event {
                            event: Box::new(event),
                        };
                        if let Ok(txt) = serde_json::to_string(&frame) {
                            if sender.send(Message::Text(txt.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            inbound = FuturesStreamExt::next(&mut receiver) => {
                let Some(Ok(msg)) = inbound else { break };
                match msg {
                    Message::Text(txt) => {
                        let reply = handle_ws_client_text(&state, &workspace_id, &scope, &txt).await;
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

fn event_visible_to_scope(
    event: &RelayEvent,
    scope: &MemberScope,
    channel_filter: Option<&str>,
) -> bool {
    match event {
        RelayEvent::Envelope(env) => {
            scope.allows_channel(&env.channel_id)
                && channel_filter.is_none_or(|ch| ch == env.channel_id)
        }
        RelayEvent::ChannelCleared { channel_id, .. }
        | RelayEvent::ChannelDeleted { channel_id, .. }
        | RelayEvent::MessageDeleted { channel_id, .. } => {
            scope.allows_channel(channel_id) && channel_filter.is_none_or(|ch| ch == channel_id)
        }
        RelayEvent::PairingRequested(_) | RelayEvent::PairingApproved(_) => scope.is_full(),
        RelayEvent::ChannelInviteAccepted(inv) | RelayEvent::ChannelKeyGranted(inv) => {
            scope.allows_channel(&inv.channel_id)
        }
        RelayEvent::DeviceRegistered(_) | RelayEvent::ControlPause { .. } => true,
    }
}

async fn handle_ws_client_text(
    state: &AppState,
    workspace_id: &str,
    scope: &MemberScope,
    txt: &str,
) -> WsServerFrame {
    match serde_json::from_str::<WsClientFrame>(txt) {
        Ok(WsClientFrame::Ping) => WsServerFrame::Pong,
        Ok(WsClientFrame::Ack { device_id, seq_id }) => {
            match state
                .db
                .ack_device_delivery(workspace_id, &device_id, seq_id)
                .await
            {
                Ok(purged_envelopes) => WsServerFrame::DeliveryAcked {
                    seq_id,
                    purged_envelopes,
                },
                Err(e) => WsServerFrame::Error { message: e },
            }
        }
        Ok(WsClientFrame::Publish(pub_req)) => {
            if pub_req.workspace_id != workspace_id {
                return WsServerFrame::Error {
                    message: "workspace_id mismatch".into(),
                };
            }
            if !scope.allows_channel(&pub_req.channel_id) {
                return WsServerFrame::Error {
                    message: "channel outside external invite scope".into(),
                };
            }
            match state.db.insert_envelope(&pub_req).await {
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
                Err(e) => WsServerFrame::Error { message: e },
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
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    let rx = state.hub.subscribe(&workspace_id);
    let stream =
        tokio_stream::StreamExt::filter_map(BroadcastStream::new(rx), move |item| match item {
            Ok(event) => {
                if !event_visible_to_scope(&event, &scope, None) {
                    return None;
                }
                let payload = serde_json::to_string(&event).ok()?;
                Some(Ok(Event::default().event("relay").data(payload)))
            }
            Err(_) => None,
        });
    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(20))
            .text("keepalive"),
    ))
}

async fn upload_blob(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<BlobUploadResponse>), (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let _scope = require_membership(&state, &workspace_id, &account_id).await?;
    if body.is_empty() {
        return Err(err_json(StatusCode::BAD_REQUEST, "empty ciphertext blob"));
    }
    let size_bytes = body.len();
    let blob_id = state
        .db
        .save_blob(&workspace_id, &body)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "save blob failed"))?;
    Ok((
        StatusCode::CREATED,
        Json(BlobUploadResponse {
            blob_id,
            size_bytes,
        }),
    ))
}

async fn download_blob(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((workspace_id, blob_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    let account_id = require_account(&state, &headers).await?;
    let _scope = require_membership(&state, &workspace_id, &account_id).await?;
    let Some(bytes) = state
        .db
        .get_blob(&workspace_id, &blob_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "get blob failed"))?
    else {
        return Err(err_json(StatusCode::NOT_FOUND, "blob not found"));
    };
    Ok((
        [(header::CONTENT_TYPE, "application/octet-stream")],
        Bytes::from(bytes),
    ))
}

async fn require_account(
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
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .or_else(|| query_token.map(str::trim).filter(|s| !s.is_empty()))
        .ok_or_else(|| err_json(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
    let hash = auth::hash_token(raw);
    state
        .db
        .authenticate_token(&hash)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "auth lookup error"))?
        .ok_or_else(|| err_json(StatusCode::UNAUTHORIZED, "invalid session token"))
}

async fn require_membership(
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

fn err_json(status: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(json!({ "error": msg })))
}

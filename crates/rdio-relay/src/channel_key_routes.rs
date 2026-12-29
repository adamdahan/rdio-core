//! Lets the devices of a workspace exchange the keys of shared channels, which the relay cannot
//! read. Guests are refused access to workspace-wrapped keys; after a workspace key rotation,
//! their original inviter delivers rotated single-channel grants addressed to them here.

#[cfg(test)]
mod tests;

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::get,
    Json, Router,
};
use rdio_protocol::{ChannelKeyList, RelayChannelKey, RelayChannelKeyGrant};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    channel_keys::{SaveChannelKeyError, SaveChannelKeyGrantError},
    db::MemberScope,
    device_removal::MAX_FIELD_BYTES as MAX_GRANT_FIELD_BYTES,
    routes::{err_json, require_account, require_membership, AppState, MAX_CHANNEL_ID_BYTES},
};

/// More than a wrapped 32-byte key and its nonce need.
const MAX_FIELD_BYTES: usize = 128;

type Rejection = (StatusCode, Json<Value>);

#[derive(Deserialize)]
struct GrantsQuery {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    after_epoch: u32,
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/workspaces/{workspace_id}/channel-keys",
            get(list).put(save),
        )
        .route(
            "/v1/workspaces/{workspace_id}/channel-key-grants",
            get(list_grants).put(save_grant),
        )
}

async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
) -> Result<Json<ChannelKeyList>, Rejection> {
    require_full_member(&state, &headers, &workspace_id).await?;
    state
        .db
        .list_channel_keys(&workspace_id)
        .await
        .map(Json)
        .map_err(|_| {
            err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "list channel keys failed",
            )
        })
}

/// Stores a key unless the channel has one, and answers with the one that is stored now.
async fn save(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Json(offered): Json<RelayChannelKey>,
) -> Result<Json<RelayChannelKey>, Rejection> {
    require_full_member(&state, &headers, &workspace_id).await?;
    if !is_valid(&offered) {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid channel key"));
    }
    state
        .db
        .save_channel_key(&workspace_id, &offered)
        .await
        .map(Json)
        .map_err(|error| match error {
            SaveChannelKeyError::TooMany => err_json(
                StatusCode::UNPROCESSABLE_ENTITY,
                "this workspace has too many shared channels",
            ),
            SaveChannelKeyError::Database(_) => {
                err_json(StatusCode::INTERNAL_SERVER_ERROR, "save channel key failed")
            }
        })
}

/// Stores an opaque X25519-sealed rotated channel key grant for an existing guest device.
async fn save_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Json(grant): Json<RelayChannelKeyGrant>,
) -> Result<StatusCode, Rejection> {
    let account_id = require_full_member(&state, &headers, &workspace_id).await?;
    if !is_valid_grant(&workspace_id, &grant) {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "invalid channel key grant",
        ));
    }
    state
        .db
        .save_channel_key_grant(&workspace_id, &account_id, &grant)
        .await
        .map(|()| StatusCode::NO_CONTENT)
        .map_err(|error| match error {
            SaveChannelKeyGrantError::NotYourDevice => err_json(
                StatusCode::FORBIDDEN,
                "grantor device does not belong to this account",
            ),
            SaveChannelKeyGrantError::TooMany => err_json(
                StatusCode::UNPROCESSABLE_ENTITY,
                "this workspace has too many channel key grants",
            ),
            SaveChannelKeyGrantError::Database(_) => err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "save channel key grant failed",
            ),
        })
}

/// Lists rotated channel key grants. Guests only receive grants addressed to their own active
/// devices on their exact invited channel.
async fn list_grants(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Query(query): Query<GrantsQuery>,
) -> Result<Json<Vec<RelayChannelKeyGrant>>, Rejection> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    let channel_scope = match &scope {
        MemberScope::Full => None,
        MemberScope::ChannelOnly(allowed) => Some(allowed.as_str()),
    };
    let device_id = query
        .device_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty());
    state
        .db
        .list_channel_key_grants(
            &workspace_id,
            &account_id,
            channel_scope,
            device_id,
            query.after_epoch,
        )
        .await
        .map(Json)
        .map_err(|_| {
            err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "list channel key grants failed",
            )
        })
}

async fn require_full_member(
    state: &AppState,
    headers: &HeaderMap,
    workspace_id: &str,
) -> Result<String, Rejection> {
    let account_id = require_account(state, headers).await?;
    let scope = require_membership(state, workspace_id, &account_id).await?;
    if scope.is_full() {
        Ok(account_id)
    } else {
        Err(err_json(StatusCode::FORBIDDEN, "full membership required"))
    }
}

fn is_valid_channel_id(channel_id: &str) -> bool {
    !channel_id.is_empty()
        && channel_id.len() <= MAX_CHANNEL_ID_BYTES
        && !channel_id.chars().any(char::is_control)
}

fn is_valid(key: &RelayChannelKey) -> bool {
    let is_field = |text: &str| !text.is_empty() && text.len() <= MAX_FIELD_BYTES;
    is_valid_channel_id(&key.channel_id)
        && key.generation > 0
        && key
            .sealed
            .as_ref()
            .is_some_and(|key| is_field(&key.nonce_b64) && is_field(&key.ciphertext_b64))
}

fn is_valid_grant(workspace_id: &str, grant: &RelayChannelKeyGrant) -> bool {
    let is_field = |text: &str| !text.is_empty() && text.len() <= MAX_GRANT_FIELD_BYTES;
    grant.workspace_id == workspace_id
        && grant.key_epoch > 0
        && is_valid_channel_id(&grant.channel_id)
        && is_field(&grant.grantor_device_id)
        && is_field(&grant.recipient_device_id)
        && is_field(&grant.ephemeral_x25519_public_b64)
        && is_field(&grant.nonce_b64)
        && is_field(&grant.ciphertext_b64)
        && is_field(&grant.signature_b64)
}

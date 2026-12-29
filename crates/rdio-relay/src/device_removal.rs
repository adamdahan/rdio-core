//! Removing a lost or old device from a workspace.
//!
//! The relay stops serving the device, but cannot take back what it already has. Only new keys keep
//! it from reading later messages if it gets hold of them some other way.
//!
//! A removed device stays listed, marked as removed, because its public key is needed to check the
//! signatures of its earlier messages. Its ID can never be registered in the workspace again.

#[cfg(test)]
mod tests;

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rdio_protocol::{
    removal_keys_bytes, KeyChange, RemoveDeviceRequest, MAX_SEQ_AHEAD, REMOVAL_OUTDATED,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{
    owner_signature::is_signed_by,
    ownership::refuse,
    pairing_routes::require_full_member,
    routes::{bearer_token_hash, err_json, AppState},
};

/// How many devices can get the new key.
const MAX_KEY_BUNDLES: usize = 200;
/// More than any field of a removal needs.
pub(crate) const MAX_FIELD_BYTES: usize = 1_024;

/// Every key change of a workspace, for devices that were not connected. Its row for an epoch also
/// tells a repeated request from another one.
pub(crate) const CREATE_KEY_CHANGES: &str = "CREATE TABLE IF NOT EXISTS key_changes (
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    epoch BIGINT NOT NULL,
    signature_b64 TEXT NOT NULL,
    change_json TEXT NOT NULL,
    PRIMARY KEY (workspace_id, epoch)
)";

/// `$1` is the workspace, `$2` the epoch and `$3` the signature.
pub(crate) const IS_REPEATED: &str = "SELECT EXISTS (SELECT 1 FROM key_changes
     WHERE workspace_id = $1 AND epoch = $2 AND signature_b64 = $3)";

/// `$1` is the account and `$2` the key.
pub(crate) const IS_OWNER_KEY: &str = "SELECT EXISTS (SELECT 1 FROM owner_keys
     WHERE account_id = $1 AND owner_pubkey_b64 = $2 AND withdrawn_at IS NULL)";

/// `$1` is the workspace.
pub(crate) const LAST_SEQ_ID: &str =
    "SELECT COALESCE(MAX(seq_id), 0) FROM envelopes WHERE workspace_id = $1";

/// `$1` is the time, `$2` the account and `$3` the key.
pub(crate) const WITHDRAW_OWNER_KEY: &str = "UPDATE owner_keys SET withdrawn_at = $1
     WHERE account_id = $2 AND owner_pubkey_b64 = $3 AND withdrawn_at IS NULL";

/// `$1` is the new epoch and `$2` the workspace.
pub(crate) const SET_KEY_EPOCH: &str =
    "UPDATE workspaces SET key_epoch = $1 WHERE workspace_id = $2";

/// `$1` is the workspace, `$2` the epoch, `$3` the signature and `$4` the change.
pub(crate) const SAVE_KEY_CHANGE: &str =
    "INSERT INTO key_changes (workspace_id, epoch, signature_b64, change_json)
     VALUES ($1, $2, $3, $4)";

/// `$1` is the workspace, and `$2` the epoch that the device has.
pub(crate) const LIST_KEY_CHANGES: &str = "SELECT change_json FROM key_changes
     WHERE workspace_id = $1 AND epoch > $2 ORDER BY epoch";

/// Which devices each session has registered. Sessions from before this was recorded have none.
pub(crate) const CREATE_SESSION_DEVICES: &str = "CREATE TABLE IF NOT EXISTS session_devices (
    token_hash TEXT NOT NULL REFERENCES sessions(token_hash) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    PRIMARY KEY (token_hash, device_id)
)";

/// `$1` is the session and `$2` the device. Does nothing if the session has ended meanwhile.
pub(crate) const NOTE_SESSION_DEVICE: &str = "INSERT INTO session_devices (token_hash, device_id)
     SELECT token_hash, $2 FROM sessions WHERE token_hash = $1
     ON CONFLICT (token_hash, device_id) DO NOTHING";

/// `$1` is the time, `$2` the workspace, `$3` the device and `$4` its account. The receipt is as
/// high as possible, so that nothing waits for the device any more.
pub(crate) const MARK_REMOVED: &str = "UPDATE devices SET
         removed_at = COALESCE(removed_at, $1), acked_seq_id = 9223372036854775807
     WHERE workspace_id = $2 AND device_id = $3 AND account_id = $4";

/// `$1` is the workspace and `$2` the device.
pub(crate) const FORGET_PAIRING: &[&str] = &[
    "DELETE FROM pairing_requests WHERE workspace_id = $1 AND device_id = $2",
    "DELETE FROM pairing_bundles WHERE workspace_id = $1 AND requester_device_id = $2",
];

/// `$1` is the account, `$2` the session that asked, which stays, and `$3` the device.
///
/// A session that never said which device it is on could be the lost one, so it ends too.
pub(crate) const END_SESSIONS: &str = "DELETE FROM sessions
     WHERE account_id = $1 AND token_hash <> $2 AND (
         EXISTS (SELECT 1 FROM session_devices d
                 WHERE d.token_hash = sessions.token_hash AND d.device_id = $3)
         OR NOT EXISTS (SELECT 1 FROM session_devices d
                        WHERE d.token_hash = sessions.token_hash))
     RETURNING token_hash";

/// `$1` is the workspace. The number of its current key.
pub(crate) const KEY_EPOCH: &str = "SELECT key_epoch FROM workspaces WHERE workspace_id = $1";

/// `$1` is the workspace and `$2` the device.
pub(crate) const IS_REMOVED: &str = "SELECT EXISTS (SELECT 1 FROM devices
     WHERE workspace_id = $1 AND device_id = $2 AND removed_at IS NOT NULL)";

pub(crate) const DEVICE_WAS_REMOVED: &str = "this device was removed from the workspace";

/// Who removes which device. The signature is checked already, but not whose key made it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DeviceRemoval<'a> {
    pub(crate) workspace_id: &'a str,
    pub(crate) account_id: &'a str,
    pub(crate) device_id: &'a str,
    /// The session that asked. It stays signed in.
    pub(crate) token_hash: &'a str,
    pub(crate) request: &'a RemoveDeviceRequest,
    pub(crate) change_json: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RemovalError {
    /// The key that signed is not one of the account's.
    NotTheOwner,
    /// The key was replaced, or too much was sent, since the owner signed.
    Outdated,
    NoSuchDevice,
    Database(String),
}

impl From<String> for RemovalError {
    fn from(error: String) -> Self {
        Self::Database(error)
    }
}

/// Whether the owner signed this for the workspace as it is now.
pub(crate) fn is_up_to_date(
    request: &RemoveDeviceRequest,
    current_epoch: i64,
    last_seq_id: i64,
) -> bool {
    i64::from(request.new_epoch) == current_epoch + 1
        && (last_seq_id..=last_seq_id.saturating_add(MAX_SEQ_AHEAD)).contains(&request.last_seq_id)
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/workspaces/{workspace_id}/devices/{device_id}/removal",
            post(remove_device),
        )
        .route(
            "/v1/workspaces/{workspace_id}/key-changes",
            get(list_key_changes),
        )
}

/// Removes one of the account's own devices, which takes the owner's signature: whoever has a lost
/// device is signed in too, and could remove all the others.
///
/// Repeating the same request succeeds, in case its answer was lost.
async fn remove_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((workspace_id, device_id)): Path<(String, String)>,
    Json(request): Json<RemoveDeviceRequest>,
) -> Result<StatusCode, Response> {
    let account_id = require_full_member(&state, &headers, &workspace_id)
        .await
        .map_err(IntoResponse::into_response)?;
    let token_hash = bearer_token_hash(&headers, None).map_err(IntoResponse::into_response)?;
    if !is_valid(&request) {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid removal").into_response());
    }
    let keys = removal_keys_bytes(&request.key_bundles, &request.former_key);
    let keys_hash: [u8; 32] = Sha256::digest(keys).into();
    let signed = request
        .statement(&workspace_id, &device_id, &keys_hash)
        .signing_payload();
    if !is_signed_by(&request.owner_pubkey_b64, &request.signature_b64, &signed) {
        return Err(rejection(&RemovalError::NotTheOwner));
    }
    let change = KeyChange {
        removed_device_id: device_id.clone(),
        removal: request,
    };
    let change_json = serde_json::to_string(&change)
        .map_err(|e| rejection(&RemovalError::Database(e.to_string())))?;
    let ended = state
        .db
        .remove_device(&DeviceRemoval {
            workspace_id: &workspace_id,
            account_id: &account_id,
            device_id: &device_id,
            token_hash: &token_hash,
            request: &change.removal,
            change_json: &change_json,
        })
        .await
        .map_err(|error| rejection(&error))?;
    for session in ended {
        state.hub.announce_logout(&session);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct KeyChangesQuery {
    #[serde(default)]
    after_epoch: u32,
}

/// The changes that a device missed. It checks every signature itself.
async fn list_key_changes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Query(query): Query<KeyChangesQuery>,
) -> Result<Json<Vec<KeyChange>>, Response> {
    require_full_member(&state, &headers, &workspace_id)
        .await
        .map_err(IntoResponse::into_response)?;
    let changes = state
        .db
        .list_key_changes(&workspace_id, query.after_epoch)
        .await;
    changes
        .map(Json)
        .map_err(|error| rejection(&RemovalError::Database(error)))
}

fn is_valid(request: &RemoveDeviceRequest) -> bool {
    let fits = |field: &str| field.len() <= MAX_FIELD_BYTES;
    // Withdrawing the key that signs would leave an account that nobody can sign for.
    request.withdrawn_owner_pubkey_b64.as_deref().map(str::trim)
        != Some(request.owner_pubkey_b64.trim())
        && request.key_bundles.len() <= MAX_KEY_BUNDLES
        && request.key_bundles.iter().all(|bundle| {
            bundle.key_epoch == request.new_epoch
                && fits(&bundle.approver_device_id)
                && fits(&bundle.requester_device_id)
                && fits(&bundle.ephemeral_x25519_public_b64)
                && fits(&bundle.nonce_b64)
                && fits(&bundle.ciphertext_b64)
                && fits(&bundle.signature_b64)
        })
        && fits(&request.former_key.nonce_b64)
        && fits(&request.former_key.ciphertext_b64)
        && fits(&request.signed_at)
        && request
            .withdrawn_owner_pubkey_b64
            .as_deref()
            .is_none_or(fits)
}

fn rejection(error: &RemovalError) -> Response {
    let (status, message) = match error {
        RemovalError::NotTheOwner => (
            StatusCode::FORBIDDEN,
            "the owner of this account did not sign this removal",
        ),
        RemovalError::Outdated => {
            return refuse(
                StatusCode::CONFLICT,
                REMOVAL_OUTDATED,
                "this workspace changed since the removal was signed; try again",
            )
        }
        RemovalError::NoSuchDevice => (StatusCode::NOT_FOUND, "you have no such device here"),
        RemovalError::Database(error) => {
            tracing::warn!(%error, "could not remove a device or list key changes");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not remove the device; try again",
            )
        }
    };
    err_json(status, message).into_response()
}

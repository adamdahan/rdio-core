//! Carries a new device's request for the workspace key to the devices that have it, and their
//! answer back. The relay cannot read the key. Guests are refused.
//!
//! A relay that lies here can only keep a device out: letting one in takes a bundle that another
//! device sealed, after its owner compared the Safety Number.

#[cfg(test)]
mod tests;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, post},
    Json, Router,
};
use rdio_protocol::{
    PairingStatus, RelayEvent, RelayPairingBundle, RelayPairingRequest, SubmitPairingBundle,
    SubmitPairingRequest,
};
use serde_json::{json, Value};

use crate::{
    device_removal::DEVICE_WAS_REMOVED,
    pairing::{ApprovePairingError, PairingAnswer},
    routes::{err_json, require_account, require_membership, AppState},
};

type Rejection = (StatusCode, Json<Value>);

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/workspaces/{workspace_id}/pairing/requests",
            get(list_requests).post(submit_request),
        )
        .route(
            "/v1/workspaces/{workspace_id}/pairing/requests/{device_id}",
            delete(cancel_request),
        )
        .route(
            "/v1/workspaces/{workspace_id}/pairing/requests/{device_id}/decline",
            post(decline_request),
        )
        .route(
            "/v1/workspaces/{workspace_id}/pairing/bundles",
            post(submit_bundle),
        )
        .route(
            "/v1/workspaces/{workspace_id}/pairing/bundles/{requester_device_id}",
            get(get_bundle),
        )
}

async fn submit_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Json(req): Json<SubmitPairingRequest>,
) -> Result<(StatusCode, Json<RelayPairingRequest>), Rejection> {
    let account_id = require_full_member(&state, &headers, &workspace_id).await?;
    let saved = state
        .db
        .save_pairing_request(&workspace_id, &account_id, &req)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "save pairing request"))?
        .ok_or_else(|| err_json(StatusCode::FORBIDDEN, DEVICE_WAS_REMOVED))?;
    state
        .hub
        .publish(&workspace_id, RelayEvent::PairingRequested(saved.clone()));
    Ok((StatusCode::CREATED, Json(saved)))
}

async fn list_requests(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
) -> Result<Json<Value>, Rejection> {
    require_full_member(&state, &headers, &workspace_id).await?;
    let requests = state
        .db
        .list_pairing_requests(&workspace_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "list pairing requests"))?;
    Ok(Json(json!({ "requests": requests })))
}

/// The new device stops asking. Answers 404 if this account has no such request.
async fn cancel_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((workspace_id, device_id)): Path<(String, String)>,
) -> Result<StatusCode, Rejection> {
    let account_id = require_full_member(&state, &headers, &workspace_id).await?;
    let was_open = state
        .db
        .cancel_pairing_request(&workspace_id, &account_id, &device_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "cancel pairing request"))?;
    if was_open {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(err_json(StatusCode::NOT_FOUND, "no pairing request"))
    }
}

/// Another device refuses. Answers how the request stands now, which is "approved" if somebody was
/// faster. Never 404, which is how a relay without this answers.
async fn decline_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((workspace_id, device_id)): Path<(String, String)>,
) -> Result<Json<PairingStatus>, Rejection> {
    require_full_member(&state, &headers, &workspace_id).await?;
    let answer = state
        .db
        .decline_pairing_request(&workspace_id, &device_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "decline pairing request"))?;
    Ok(Json(PairingStatus {
        state: answer.state(),
    }))
}

async fn submit_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Json(req): Json<SubmitPairingBundle>,
) -> Result<(StatusCode, Json<RelayPairingBundle>), Rejection> {
    require_full_member(&state, &headers, &workspace_id).await?;
    let saved = state
        .db
        .approve_pairing_request(&workspace_id, &req)
        .await
        .map_err(|error| match error {
            ApprovePairingError::NotOpen => err_json(
                StatusCode::GONE,
                "this device is no longer asking to be paired",
            ),
            ApprovePairingError::Database(_) => {
                err_json(StatusCode::INTERNAL_SERVER_ERROR, "save pairing bundle")
            }
        })?;
    state
        .hub
        .publish(&workspace_id, RelayEvent::PairingApproved(saved.clone()));
    Ok((StatusCode::CREATED, Json(saved)))
}

/// The new device asks for its answer: the bundle, 404 while waiting, or 410 once it has to ask
/// again. Older apps show 410 as an error, instead of waiting for good.
async fn get_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((workspace_id, requester_device_id)): Path<(String, String)>,
) -> Result<Json<RelayPairingBundle>, Rejection> {
    require_full_member(&state, &headers, &workspace_id).await?;
    let answer = state
        .db
        .pairing_answer(&workspace_id, &requester_device_id)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "get pairing bundle"))?;
    let state = answer.state();
    let ended = |error: &str| {
        (
            StatusCode::GONE,
            Json(json!({ "error": error, "state": state })),
        )
    };
    match answer {
        PairingAnswer::Approved(bundle) => Ok(Json(*bundle)),
        PairingAnswer::Waiting => Err(err_json(
            StatusCode::NOT_FOUND,
            "pairing bundle not ready yet",
        )),
        PairingAnswer::Declined => Err(ended("pairing was declined, start again to ask once more")),
        PairingAnswer::Expired => Err(ended("the pairing request expired, start again")),
    }
}

/// Returns the account that is asking.
pub(crate) async fn require_full_member(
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

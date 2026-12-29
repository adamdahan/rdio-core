//! Encrypted files: uploading, downloading, deleting, and how much storage they use.

#[cfg(test)]
pub(crate) mod tests;

use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, FromRequest, Path, Request, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use futures_util::StreamExt as _;
use rdio_protocol::Timestamp;
use rdio_protocol::{
    BlobUploadResponse, DeleteBlobsRequest, StorageUsage, MAX_BLOBS_PER_DELETION, STORAGE_FULL,
};
use serde_json::{json, Value};
use tower_http::limit::RequestBodyLimitLayer;
use tracing::warn;

use crate::{
    db::MemberScope,
    routes::{
        err_json, require_account, require_membership, AppState, ACCOUNT_DELETED,
        MAX_JSON_BODY_BYTES,
    },
    storage::{SaveBlobError, Storage, Transfer},
    RelayDb,
};

const MAX_BLOB_BYTES: usize = 50 * 1024 * 1024; // 50 MiB max encrypted blob

type Rejection = (StatusCode, Json<Value>);

pub(crate) fn router() -> Router<AppState> {
    let files = Router::new()
        .route("/v1/workspaces/{workspace_id}/blobs", post(upload))
        .route(
            "/v1/workspaces/{workspace_id}/blobs/{blob_id}",
            get(download),
        )
        .layer(DefaultBodyLimit::max(MAX_BLOB_BYTES))
        .layer(RequestBodyLimitLayer::new(MAX_BLOB_BYTES));
    let management = Router::new()
        .route(
            "/v1/workspaces/{workspace_id}/blobs/delete",
            post(delete_blobs),
        )
        .route("/v1/workspaces/{workspace_id}/storage", get(storage_usage))
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
        .layer(RequestBodyLimitLayer::new(MAX_JSON_BODY_BYTES));
    files.merge(management)
}

async fn upload(
    State(state): State<AppState>,
    Path(workspace_id): Path<String>,
    request: Request,
) -> Result<(StatusCode, Json<BlobUploadResponse>), Response> {
    let account_id = require_account(&state, request.headers())
        .await
        .map_err(IntoResponse::into_response)?;
    let scope = require_membership(&state, &workspace_id, &account_id)
        .await
        .map_err(IntoResponse::into_response)?;
    let storage = read_storage(&state, &workspace_id)
        .await
        .map_err(IntoResponse::into_response)?;
    if !storage.has_room_for(declared_size(request.headers())) {
        discard(request.into_body()).await;
        return Err(storage_full(storage, &scope).into_response());
    }
    let body = Bytes::from_request(request, &state)
        .await
        .map_err(IntoResponse::into_response)?;
    if body.is_empty() {
        return Err(err_json(StatusCode::BAD_REQUEST, "empty ciphertext blob").into_response());
    }
    let size_bytes = body.len();
    let blob_id = state
        .db
        .save_blob(&workspace_id, &account_id, &body)
        .await
        .map_err(|e| match e {
            SaveBlobError::Full(storage) => storage_full(storage, &scope),
            SaveBlobError::AccountDeleted => err_json(StatusCode::UNAUTHORIZED, ACCOUNT_DELETED),
            SaveBlobError::Database(_) => {
                err_json(StatusCode::INTERNAL_SERVER_ERROR, "save blob failed")
            }
        })
        .map_err(IntoResponse::into_response)?;
    count_transfer(&state.db, workspace_id, Transfer::upload(size_bytes));
    Ok((
        StatusCode::CREATED,
        Json(BlobUploadResponse {
            blob_id,
            size_bytes,
        }),
    ))
}

/// An upload that does not say how large it is may start if there is any room;
/// [`RelayDb::save_blob`] has the final say.
fn declared_size(headers: &HeaderMap) -> usize {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok()?.parse().ok())
        .unwrap_or(1)
}

/// Reads the rest of a member's refused upload without keeping it. Closing the connection early
/// instead can make the sender miss why.
async fn discard(body: Body) {
    let mut chunks = body.into_data_stream();
    while let Some(Ok(_)) = chunks.next().await {}
}

/// Guests of one channel are not told how much the whole workspace uses.
fn storage_full(storage: Storage, scope: &MemberScope) -> Rejection {
    let mut body = json!({
        "error": "this workspace has no room for this file",
        "code": STORAGE_FULL,
    });
    if scope.is_full() {
        body["used_bytes"] = storage.used_bytes.into();
        body["limit_bytes"] = storage.limit_bytes.into();
    }
    (StatusCode::INSUFFICIENT_STORAGE, Json(body))
}

async fn download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((workspace_id, blob_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, Rejection> {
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
    count_transfer(&state.db, workspace_id, Transfer::download(bytes.len()));
    Ok((
        [(header::CONTENT_TYPE, "application/octet-stream")],
        Bytes::from(bytes),
    ))
}

async fn delete_blobs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
    Json(req): Json<DeleteBlobsRequest>,
) -> Result<Json<Value>, Rejection> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if req.blob_ids.len() > MAX_BLOBS_PER_DELETION {
        return Err(err_json(StatusCode::BAD_REQUEST, "too many blob_ids"));
    }
    let uploaded_by = (!scope.is_full()).then_some(account_id.as_str());
    let deleted = state
        .db
        .delete_blobs(&workspace_id, &req.blob_ids, uploaded_by)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "delete blobs failed"))?;
    Ok(Json(json!({ "deleted_blobs": deleted })))
}

async fn storage_usage(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
) -> Result<Json<StorageUsage>, Rejection> {
    let account_id = require_account(&state, &headers).await?;
    let scope = require_membership(&state, &workspace_id, &account_id).await?;
    if !scope.is_full() {
        return Err(err_json(StatusCode::FORBIDDEN, "full membership required"));
    }
    let storage = read_storage(&state, &workspace_id).await?;
    let transfer = state
        .db
        .transfer(&workspace_id, &this_month())
        .await
        .map_err(|_| storage_unavailable())?;
    Ok(Json(StorageUsage {
        used_bytes: storage.used_bytes,
        limit_bytes: storage.limit_bytes,
        near_limit: storage.is_near_limit(),
        uploaded_this_month_bytes: transfer.uploaded_bytes,
        downloaded_this_month_bytes: transfer.downloaded_bytes,
    }))
}

async fn read_storage(state: &AppState, workspace_id: &str) -> Result<Storage, Rejection> {
    state
        .db
        .storage(workspace_id)
        .await
        .map_err(|_| storage_unavailable())
}

fn storage_unavailable() -> Rejection {
    err_json(StatusCode::INTERNAL_SERVER_ERROR, "storage lookup failed")
}

/// Counts in the background, so that it can neither delay nor fail the request.
fn count_transfer(db: &RelayDb, workspace_id: String, transfer: Transfer) {
    let db = db.clone();
    tokio::spawn(async move {
        if let Err(error) = db
            .add_transfer(&workspace_id, &this_month(), transfer)
            .await
        {
            warn!(%error, "could not count transferred bytes");
        }
    });
}

fn this_month() -> String {
    Timestamp::now().format_ym()
}

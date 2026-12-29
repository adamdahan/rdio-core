//! Lets a signed-in phone turn its alerts on and off.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::put,
    Json, Router,
};
use serde::Deserialize;

use crate::{
    push::{PushEnvironment, PushTarget},
    routes::{bearer_token_hash, err_json, require_account, AppState},
};

type Rejection = (StatusCode, Json<serde_json::Value>);

#[derive(Debug, Deserialize)]
struct PushSubscriptionRequest {
    /// Hex, as issued by Apple.
    push_token: String,
    environment: PushEnvironment,
    /// Messages sent from this device do not alert it.
    device_id: String,
}

pub(crate) fn router() -> Router<AppState> {
    Router::new().route("/v1/push/subscription", put(subscribe).delete(unsubscribe))
}

async fn subscribe(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PushSubscriptionRequest>,
) -> Result<StatusCode, Rejection> {
    require_account(&state, &headers).await?;
    if !is_push_token(&req.push_token) {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid push_token"));
    }
    if req.device_id.is_empty()
        || req.device_id.len() > 128
        || req.device_id.chars().any(char::is_control)
    {
        return Err(err_json(StatusCode::BAD_REQUEST, "invalid device_id"));
    }
    let target = PushTarget {
        token: req.push_token.to_ascii_lowercase(),
        environment: req.environment,
    };
    state
        .db
        .save_push_subscription(&bearer_token_hash(&headers, None)?, &req.device_id, &target)
        .await
        .map_err(|_| {
            err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "push subscription failed",
            )
        })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn unsubscribe(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, Rejection> {
    require_account(&state, &headers).await?;
    state
        .db
        .delete_push_subscription(&bearer_token_hash(&headers, None)?)
        .await
        .map_err(|_| {
            err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "push subscription failed",
            )
        })?;
    Ok(StatusCode::NO_CONTENT)
}

/// The token becomes part of a URL path, so nothing but hex may pass. Apple does not promise a
/// fixed length.
fn is_push_token(token: &str) -> bool {
    (64..=200).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::is_push_token;

    #[test]
    fn push_tokens_are_plain_hex() {
        assert!(is_push_token(&"aB3".repeat(22)));
        assert!(!is_push_token("ab"));
        assert!(!is_push_token(&"a".repeat(201)));
        assert!(!is_push_token(&format!("{}/../x", "a".repeat(64))));
    }
}

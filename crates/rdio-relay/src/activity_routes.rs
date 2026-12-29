//! Tells the admin portal how much the relay is used. The answer has totals only.

use std::sync::Arc;

use axum::{
    extract::{rejection::QueryRejection, Query, State},
    handler::Handler,
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
use rdio_protocol::Timestamp;
use serde::Deserialize;
use serde_json::json;
use tower_http::{cors::CorsLayer, trace::TraceLayer};

use crate::{activity::Period, auth::hash_token, db::RelayDb, routes::err_json};

/// A token that a person made up could be guessed.
const MIN_TOKEN_BYTES: usize = 32;

/// The secret that the admin portal sends. No account can read the totals without it.
#[derive(Clone)]
pub struct MetricsToken {
    hash: Arc<str>,
}

impl MetricsToken {
    /// Reads `RDIO_METRICS_TOKEN`. Returns `None` if it is not set, and an error if it is too short.
    pub fn from_env() -> Result<Option<Self>, String> {
        match std::env::var("RDIO_METRICS_TOKEN") {
            Ok(token) if !token.is_empty() => Self::new(&token).map(Some),
            _ => Ok(None),
        }
    }

    pub fn new(token: &str) -> Result<Self, String> {
        if token.len() < MIN_TOKEN_BYTES {
            return Err(format!(
                "RDIO_METRICS_TOKEN must have at least {MIN_TOKEN_BYTES} characters"
            ));
        }
        Ok(Self {
            hash: hash_token(token).into(),
        })
    }

    /// Compares hashes, so the time it takes says nothing about the token.
    fn is_in(&self, headers: &HeaderMap) -> bool {
        headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .is_some_and(|token| hash_token(token) == *self.hash)
    }
}

impl std::fmt::Debug for MetricsToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MetricsToken(..)")
    }
}

#[derive(Clone)]
struct MetricsState {
    db: RelayDb,
    token: MetricsToken,
}

/// The daily totals. Add this to the relay's router only if there is a token.
///
/// Without the right token, every request gets the same answer as for an unknown address.
pub fn metrics_router(db: RelayDb, token: MetricsToken) -> Router {
    Router::new()
        .route_service(
            "/v1/metrics/daily",
            daily.with_state(MetricsState { db, token }),
        )
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
}

#[derive(Debug, Deserialize)]
struct DailyQuery {
    from: String,
    through: String,
}

async fn daily(
    State(state): State<MetricsState>,
    method: Method,
    headers: HeaderMap,
    query: Result<Query<DailyQuery>, QueryRejection>,
) -> Response {
    if method != Method::GET || !state.token.is_in(&headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let period = query
        .ok()
        .and_then(|Query(query)| Period::parse(&query.from, &query.through));
    let Some(period) = period else {
        return err_json(StatusCode::BAD_REQUEST, "invalid period").into_response();
    };
    match state.db.daily_activity(&period, Timestamp::now()).await {
        Ok(days) => (
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "days": days })),
        )
            .into_response(),
        Err(error) => {
            tracing::warn!(%error, "reading daily totals failed");
            err_json(StatusCode::INTERNAL_SERVER_ERROR, "daily totals failed").into_response()
        }
    }
}

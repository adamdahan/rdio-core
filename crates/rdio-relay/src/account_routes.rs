//! Signup, login and logout.

use std::{net::IpAddr, time::Instant};

use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Extension, Json, Router,
};
use rdio_protocol::{AuthRequest, AuthResponse};

use crate::{
    account_deletion_routes,
    auth::{self, NO_PASSWORD},
    client_ip::ClientIp,
    login_limiter::{LoginLimiter, TooManyAttempts},
    owner_key_routes,
    routes::{bearer_token_hash, err_json, AppState},
    social_routes,
};

const MAX_EMAIL_BYTES: usize = 254;
const MAX_AUTH_BODY_BYTES: usize = 16 * 1024;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/auth/signup", post(signup))
        .route("/v1/auth/login", post(login))
        .route("/v1/auth/logout", post(logout))
        .merge(social_routes::router())
        .merge(account_deletion_routes::router())
        .merge(owner_key_routes::router())
        .layer(DefaultBodyLimit::max(MAX_AUTH_BODY_BYTES))
        .layer(Extension(LoginLimiter::default()))
}

async fn signup(
    State(state): State<AppState>,
    Extension(limiter): Extension<LoginLimiter>,
    ClientIp(client): ClientIp,
    Json(req): Json<AuthRequest>,
) -> Result<(StatusCode, Json<AuthResponse>), Response> {
    let email = normalize_email(&req.email)
        .ok_or_else(|| reject(StatusCode::BAD_REQUEST, "invalid email address"))?;
    limiter
        .count_signup(client, Instant::now())
        .map_err(|e| too_many_attempts(&e))?;
    let pw_hash =
        auth::hash_password(&req.password).map_err(|msg| reject(StatusCode::BAD_REQUEST, &msg))?;
    let (access_token, token_hash) = auth::generate_session_token();
    let account_id = state
        .db
        .create_account(&email, &pw_hash, &token_hash)
        .await
        .map_err(|_| reject(StatusCode::CONFLICT, "account already exists"))?;
    Ok((
        StatusCode::CREATED,
        Json(AuthResponse {
            account_id,
            email,
            access_token,
        }),
    ))
}

async fn login(
    State(state): State<AppState>,
    Extension(limiter): Extension<LoginLimiter>,
    ClientIp(client): ClientIp,
    Json(req): Json<AuthRequest>,
) -> Result<Json<AuthResponse>, Response> {
    let email = normalize_email(&req.email).ok_or_else(invalid_credentials)?;
    let account_id = check_password(&state, &limiter, client, &email, &req.password).await?;
    let (access_token, token_hash) = auth::generate_session_token();
    state
        .db
        .create_session(&account_id, &token_hash)
        .await
        .map_err(|_| reject(StatusCode::INTERNAL_SERVER_ERROR, "session error"))?;
    Ok(Json(AuthResponse {
        account_id,
        email,
        access_token,
    }))
}

/// Ends the session that made the request and closes its open connections.
async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<StatusCode, Response> {
    let token_hash = bearer_token_hash(&headers, None).map_err(IntoResponse::into_response)?;
    state
        .db
        .delete_session(&token_hash)
        .await
        .map_err(|_| reject(StatusCode::INTERNAL_SERVER_ERROR, "session error"))?;
    state.hub.announce_logout(&token_hash);
    Ok(StatusCode::NO_CONTENT)
}

/// Returns the account ID if the password is right, counting the attempt if it is wrong.
pub(crate) async fn check_password(
    state: &AppState,
    limiter: &LoginLimiter,
    client: IpAddr,
    email: &str,
    password: &str,
) -> Result<String, Response> {
    let attempt = limiter
        .count_login(client, email, Instant::now())
        .map_err(|e| too_many_attempts(&e))?;
    let account = state
        .db
        .find_account_by_email(email)
        .await
        .map_err(|_| reject(StatusCode::INTERNAL_SERVER_ERROR, "lookup error"))?;
    let Some((account_id, pw_hash)) = account else {
        auth::spend_verification_time(password);
        return Err(invalid_credentials());
    };
    if pw_hash == NO_PASSWORD {
        auth::spend_verification_time(password);
        return Err(invalid_credentials());
    }
    if !auth::verify_password(password, &pw_hash) {
        return Err(invalid_credentials());
    }
    limiter.refund(&attempt);
    Ok(account_id)
}

pub(crate) fn normalize_email(raw: &str) -> Option<String> {
    let email = raw.trim().to_lowercase();
    (email.contains('@') && email.len() <= MAX_EMAIL_BYTES).then_some(email)
}

fn invalid_credentials() -> Response {
    reject(StatusCode::UNAUTHORIZED, "invalid credentials")
}

pub(crate) fn too_many_attempts(blocked: &TooManyAttempts) -> Response {
    let seconds = blocked.retry_after.as_secs().max(1);
    (
        [(header::RETRY_AFTER, seconds.to_string())],
        err_json(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts; try again later",
        ),
    )
        .into_response()
}

pub(crate) fn reject(status: StatusCode, message: &str) -> Response {
    err_json(status, message).into_response()
}

//! Signing in with Google or Apple through the browser.

use std::{net::IpAddr, time::Instant};

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Extension, Form, Json, Router,
};
use rdio_protocol::Timestamp;
use rdio_protocol::{
    AuthResponse, FinishSocialSignInRequest, SocialProvider, SocialProvidersResponse,
    StartSocialSignInRequest, StartSocialSignInResponse, PASSWORD_REQUIRED,
};
use serde::Deserialize;
use serde_json::json;
use tracing::warn;

use crate::{
    account_routes::{check_password, reject, too_many_attempts},
    auth::{self, NO_PASSWORD},
    client_ip::ClientIp,
    login_limiter::LoginLimiter,
    routes::AppState,
    social::{Purpose, ReturnTo, StartError},
    social_provider::Identity,
};

/// Apps never listen below this, but system services do.
const FIRST_UNPRIVILEGED_PORT: u16 = 1024;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/auth/social/providers", get(providers))
        .route("/v1/auth/social/start", post(start))
        .route(
            "/v1/auth/social/callback/{provider}",
            // Google sends the browser back with a link, and Apple with a form.
            get(callback_link).post(callback_form),
        )
        .route("/v1/auth/social/finish", post(finish))
}

async fn providers(State(state): State<AppState>) -> Json<SocialProvidersResponse> {
    Json(SocialProvidersResponse {
        providers: state.social.providers(),
    })
}

async fn start(
    State(state): State<AppState>,
    Extension(limiter): Extension<LoginLimiter>,
    ClientIp(client): ClientIp,
    Json(req): Json<StartSocialSignInRequest>,
) -> Result<Json<StartSocialSignInResponse>, Response> {
    begin(&state, &limiter, client, &req, Purpose::SignIn).map(Json)
}

/// Prepares a sign-in and returns the page to open in the browser.
pub(crate) fn begin(
    state: &AppState,
    limiter: &LoginLimiter,
    client: IpAddr,
    req: &StartSocialSignInRequest,
    purpose: Purpose,
) -> Result<StartSocialSignInResponse, Response> {
    let now = Instant::now();
    limiter
        .count_signup(client, now)
        .map_err(|e| too_many_attempts(&e))?;
    let return_to = match req.loopback_port {
        Some(port) if port < FIRST_UNPRIVILEGED_PORT => {
            return Err(reject(StatusCode::BAD_REQUEST, "invalid loopback_port"));
        }
        Some(port) => ReturnTo::Loopback(port),
        None => ReturnTo::App,
    };
    let authorize_url = state
        .social
        .start(req.provider, purpose, &req.code_challenge, return_to, now)
        .map_err(|e| match e {
            StartError::NotOffered => {
                reject(StatusCode::NOT_FOUND, "this sign-in is not available")
            }
            StartError::BadChallenge => reject(StatusCode::BAD_REQUEST, "invalid code_challenge"),
            StartError::Busy => reject(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many sign-ins; try again later",
            ),
            StartError::Failed(error) => {
                warn!(%error, "could not start a sign-in");
                internal_error()
            }
        })?;
    Ok(StartSocialSignInResponse { authorize_url })
}

#[derive(Deserialize)]
struct Callback {
    state: String,
    code: Option<String>,
}

async fn callback_link(
    state: State<AppState>,
    provider: Path<SocialProvider>,
    Query(callback): Query<Callback>,
) -> Response {
    finish_in_browser(state, provider, callback).await
}

async fn callback_form(
    state: State<AppState>,
    provider: Path<SocialProvider>,
    Form(callback): Form<Callback>,
) -> Response {
    finish_in_browser(state, provider, callback).await
}

/// Sends the browser back to the app, with a one-time code if the provider vouched for the person.
async fn finish_in_browser(
    State(state): State<AppState>,
    Path(provider): Path<SocialProvider>,
    callback: Callback,
) -> Response {
    let Some(attempt) = state
        .social
        .take_attempt(provider, &callback.state, Instant::now())
    else {
        return (
            StatusCode::BAD_REQUEST,
            "This sign-in has expired. Go back to rdio and try again.",
        )
            .into_response();
    };
    // Without a code, the person cancelled.
    let Some(code) = callback.code else {
        return Redirect::to(&attempt.return_url(Err("cancelled"))).into_response();
    };
    let identified = attempt
        .provider
        .identify(&code, &attempt.challenge, Timestamp::now().timestamp())
        .await;
    let url = match identified {
        Ok((identity, token)) => {
            let code = state
                .social
                .verified(attempt.clone(), identity, token, Instant::now());
            attempt.return_url(Ok(&code))
        }
        Err(error) => {
            warn!(%error, provider = provider.as_str(), "sign-in failed");
            attempt.return_url(Err("failed"))
        }
    };
    Redirect::to(&url).into_response()
}

async fn finish(
    State(state): State<AppState>,
    Extension(limiter): Extension<LoginLimiter>,
    ClientIp(client): ClientIp,
    Json(req): Json<FinishSocialSignInRequest>,
) -> Result<Json<AuthResponse>, Response> {
    let verified = state
        .social
        .take_verified(
            &req.code,
            &req.code_verifier,
            &Purpose::SignIn,
            Instant::now(),
        )
        .ok_or_else(expired)?;
    let password = req.password.as_deref();
    let session = open_session(&state, &limiter, client, &verified.identity, password).await;
    if session.is_err() {
        state.social.put_back(&req.code, verified, Instant::now());
    }
    session.map(Json)
}

async fn open_session(
    state: &AppState,
    limiter: &LoginLimiter,
    client: IpAddr,
    identity: &Identity,
    password: Option<&str>,
) -> Result<AuthResponse, Response> {
    let (provider, subject) = (identity.provider.as_str(), identity.subject.as_str());
    let known = state
        .db
        .find_account_by_identity(provider, subject)
        .await
        .map_err(|_| internal_error())?;
    let (account_id, email) = match (known, password) {
        (Some(account), _) => account,
        (None, None) => create_account(state, identity).await?,
        (None, Some(password)) => {
            let email = verified_email(identity)?;
            let account_id = check_password(state, limiter, client, &email, password).await?;
            state
                .db
                .link_identity(provider, subject, &account_id)
                .await
                .map_err(|_| internal_error())?;
            (account_id, email)
        }
    };
    let (access_token, token_hash) = auth::generate_session_token();
    state
        .db
        .create_session(&account_id, &token_hash)
        .await
        .map_err(|_| internal_error())?;
    Ok(AuthResponse {
        account_id,
        email,
        access_token,
    })
}

/// An account that already uses this email is never connected without its password. Emails are not
/// verified at signup, so somebody else may have registered it and would keep access.
async fn create_account(
    state: &AppState,
    identity: &Identity,
) -> Result<(String, String), Response> {
    let email = verified_email(identity)?;
    let created = state
        .db
        .create_account_with_identity(identity.provider.as_str(), &identity.subject, &email)
        .await
        .map_err(|_| internal_error())?;
    if let Some(account_id) = created {
        return Ok((account_id, email));
    }
    let existing = state
        .db
        .find_account_by_email(&email)
        .await
        .map_err(|_| internal_error())?;
    if existing.is_some_and(|(_, password_hash)| password_hash == NO_PASSWORD) {
        return Err(reject(
            StatusCode::CONFLICT,
            "this email already signs in another way; use the button you used before",
        ));
    }
    let body = json!({
        "error": "this email already has an account; enter its password to connect them",
        "code": PASSWORD_REQUIRED,
        "email": email,
    });
    Err((StatusCode::CONFLICT, Json(body)).into_response())
}

fn verified_email(identity: &Identity) -> Result<String, Response> {
    identity.email.clone().ok_or_else(|| {
        reject(
            StatusCode::BAD_REQUEST,
            "this sign-in did not share a verified email address",
        )
    })
}

fn expired() -> Response {
    reject(
        StatusCode::UNAUTHORIZED,
        "this sign-in has expired; try again",
    )
}

fn internal_error() -> Response {
    reject(StatusCode::INTERNAL_SERVER_ERROR, "sign-in error")
}

//! Fresh proof that the account belongs to whoever is asking, for what a session is not enough for.

use std::{net::IpAddr, time::Instant};

use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use rdio_protocol::{
    AccountDeletionOptions, SocialProvider, StartSocialSignInRequest, StartSocialSignInResponse,
    NOT_THE_OWNER, NO_PASSWORD_SET, SIGN_IN_EXPIRED, WRONG_PASSWORD,
};
use serde_json::json;

use crate::{
    account_deletion::AccountOwner,
    account_routes::{reject, too_many_attempts},
    auth::{self, NO_PASSWORD},
    login_limiter::LoginLimiter,
    routes::{require_account, AppState, ACCOUNT_DELETED},
    social::{Purpose, Verified},
    social_provider::Identity,
    social_routes,
};

/// Starts a sign-in that can only be used for `purpose`.
pub(crate) fn begin_sign_in(
    state: &AppState,
    limiter: &LoginLimiter,
    client: IpAddr,
    owner: &AccountOwner,
    req: &StartSocialSignInRequest,
    purpose: Purpose,
) -> Result<StartSocialSignInResponse, Response> {
    if !options_for(state, owner).providers.contains(&req.provider) {
        return Err(reject(
            StatusCode::CONFLICT,
            "this sign-in is not connected to your account",
        ));
    }
    social_routes::begin(state, limiter, client, req, purpose)
}

/// Wrong guesses count together with failed logins.
pub(crate) fn check_password(
    limiter: &LoginLimiter,
    client: IpAddr,
    owner: &AccountOwner,
    password: &str,
) -> Result<(), Response> {
    if owner.password_hash == NO_PASSWORD {
        return Err(refuse(
            StatusCode::CONFLICT,
            NO_PASSWORD_SET,
            "this account has no password; sign in the way you usually do",
        ));
    }
    let attempt = limiter
        .count_login(client, &owner.email, Instant::now())
        .map_err(|e| too_many_attempts(&e))?;
    if !auth::verify_password(password, &owner.password_hash) {
        return Err(refuse(
            StatusCode::FORBIDDEN,
            WRONG_PASSWORD,
            "wrong password",
        ));
    }
    limiter.refund(&attempt);
    Ok(())
}

/// Takes a finished sign-in that was started for `purpose`, if the owner is who signed in.
/// It can be put back if what it was for fails.
pub(crate) fn take_sign_in(
    state: &AppState,
    owner: &AccountOwner,
    purpose: &Purpose,
    code: &str,
    code_verifier: &str,
) -> Result<Verified, Response> {
    let verified = state
        .social
        .take_verified(code, code_verifier, purpose, Instant::now())
        .ok_or_else(|| {
            refuse(
                StatusCode::CONFLICT,
                SIGN_IN_EXPIRED,
                "this sign-in has expired; try again",
            )
        })?;
    if !owner.has(&verified.identity) {
        return Err(refuse(
            StatusCode::FORBIDDEN,
            NOT_THE_OWNER,
            "somebody else signed in, who does not own this account",
        ));
    }
    Ok(verified)
}

impl AccountOwner {
    fn has(&self, identity: &Identity) -> bool {
        self.identities
            .iter()
            .any(|(provider, subject)| is_same(identity, provider, subject))
    }
}

pub(crate) fn is_same(identity: &Identity, provider: &str, subject: &str) -> bool {
    identity.provider.as_str() == provider && identity.subject == subject
}

pub(crate) fn options_for(state: &AppState, owner: &AccountOwner) -> AccountDeletionOptions {
    let is_connected = |offered: &SocialProvider| {
        owner
            .identities
            .iter()
            .any(|(provider, _)| provider == offered.as_str())
    };
    AccountDeletionOptions {
        has_password: owner.password_hash != NO_PASSWORD,
        providers: state
            .social
            .providers()
            .into_iter()
            .filter(is_connected)
            .collect(),
    }
}

/// `failed` is what to say if the database does not answer.
pub(crate) async fn signed_in_owner(
    state: &AppState,
    headers: &HeaderMap,
    failed: fn() -> Response,
) -> Result<(String, AccountOwner), Response> {
    let account_id = require_account(state, headers)
        .await
        .map_err(IntoResponse::into_response)?;
    let owner = state
        .db
        .account_owner(&account_id)
        .await
        .map_err(|_| failed())?
        .ok_or_else(account_deleted)?;
    Ok((account_id, owner))
}

/// `code` tells the app what to do next, and `message` is for people.
pub(crate) fn refuse(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "error": message, "code": code }))).into_response()
}

pub(crate) fn account_deleted() -> Response {
    reject(StatusCode::UNAUTHORIZED, ACCOUNT_DELETED)
}

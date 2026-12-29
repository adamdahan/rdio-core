//! Registering the owner key of the signed-in account.
//!
//! A session is not enough for the first one. Otherwise whoever finds an unlocked device could name
//! their own key, and then sign for the owner.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
    Extension, Json, Router,
};
use rdio_protocol::{
    endorsed_key_proof_payload, owner_endorsement_signing_payload, OwnerKeyEndorsement,
    OwnerKeyStatus, OwnershipProof, RegisterOwnerKeyRequest, StartSocialSignInRequest,
    StartSocialSignInResponse, OWNER_KEY_EXISTS,
};
use tracing::{info, warn};

use crate::{
    account_routes::reject,
    client_ip::ClientIp,
    db::MemberScope,
    device_removal::MAX_FIELD_BYTES,
    login_limiter::LoginLimiter,
    owner_keys::EndorseOwnerKeyOutcome,
    owner_signature::{is_signed_by, normalize_key},
    ownership::{
        begin_sign_in, check_password, options_for, refuse, signed_in_owner, take_sign_in,
    },
    routes::AppState,
    social::Purpose,
};

/// The account routes include these, so that wrong guesses count together with failed logins.
pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/account/owner-key", get(status).post(register))
        .route("/v1/account/owner-key/endorse", post(endorse))
        .route("/v1/account/owner-key/sign-in", post(start_sign_in))
}

async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<OwnerKeyStatus>, Response> {
    let (account_id, owner) = signed_in_owner(&state, &headers, internal_error).await?;
    let keys = state.db.owner_keys(&account_id).await;
    Ok(Json(OwnerKeyStatus {
        owner_pubkeys_b64: keys.map_err(|_| internal_error())?,
        proof: options_for(&state, &owner),
    }))
}

/// Starts a sign-in that can only be used to register this account's owner key.
async fn start_sign_in(
    State(state): State<AppState>,
    Extension(limiter): Extension<LoginLimiter>,
    ClientIp(client): ClientIp,
    headers: HeaderMap,
    Json(req): Json<StartSocialSignInRequest>,
) -> Result<Json<StartSocialSignInResponse>, Response> {
    let (account_id, owner) = signed_in_owner(&state, &headers, internal_error).await?;
    let purpose = Purpose::RegisterOwnerKey(account_id);
    begin_sign_in(&state, &limiter, client, &owner, &req, purpose).map(Json)
}

async fn register(
    State(state): State<AppState>,
    Extension(limiter): Extension<LoginLimiter>,
    ClientIp(client): ClientIp,
    headers: HeaderMap,
    Json(req): Json<RegisterOwnerKeyRequest>,
) -> Result<StatusCode, Response> {
    let (account_id, owner) = signed_in_owner(&state, &headers, internal_error).await?;
    let key = normalize_key(&req.owner_pubkey_b64)
        .ok_or_else(|| reject(StatusCode::BAD_REQUEST, "invalid owner_pubkey_b64"))?;
    match req.proof {
        OwnershipProof::Password { password } => {
            check_password(&limiter, client, &owner, &password)?;
        }
        OwnershipProof::SignIn {
            code,
            code_verifier,
        } => {
            let purpose = Purpose::RegisterOwnerKey(account_id.clone());
            take_sign_in(&state, &owner, &purpose, &code, &code_verifier)?;
        }
    }
    let added = state.db.add_first_owner_key(&account_id, &key).await;
    if added.map_err(|error| failed(&error))? {
        info!("registered an account's first owner key");
        return Ok(StatusCode::CREATED);
    }
    // The answer to the first attempt may have been lost.
    let keys = state.db.owner_keys(&account_id).await;
    if keys.map_err(|error| failed(&error))?.contains(&key) {
        return Ok(StatusCode::OK);
    }
    Err(refuse(
        StatusCode::CONFLICT,
        OWNER_KEY_EXISTS,
        "this account has another owner key already, which has to approve this one",
    ))
}

/// Registers an additional Touch ID / Face ID owner key endorsed by an already-registered key.
async fn endorse(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OwnerKeyEndorsement>,
) -> Result<StatusCode, Response> {
    let (account_id, _owner) = signed_in_owner(&state, &headers, internal_error).await?;
    let fits = |field: &str| field.len() <= MAX_FIELD_BYTES;
    if req.revoked
        || !fits(&req.workspace_id)
        || !fits(&req.device_id)
        || !fits(&req.label)
        || !fits(&req.key_proof_b64)
        || !fits(&req.attestation.signature_b64)
    {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "invalid owner key endorsement",
        ));
    }
    let new_key = normalize_key(&req.owner_pubkey_b64)
        .filter(|canonical| *canonical == req.owner_pubkey_b64)
        .ok_or_else(|| reject(StatusCode::BAD_REQUEST, "invalid owner_pubkey_b64"))?;
    let endorser_key = normalize_key(&req.attestation.owner_pubkey_b64)
        .filter(|canonical| *canonical == req.attestation.owner_pubkey_b64)
        .ok_or_else(|| reject(StatusCode::BAD_REQUEST, "invalid endorser owner_pubkey_b64"))?;
    if new_key == endorser_key {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "an owner key cannot endorse itself",
        ));
    }
    let scope = state
        .db
        .member_scope(&req.workspace_id, &account_id)
        .await
        .map_err(|error| failed(&error))?;
    if scope != Some(MemberScope::Full) {
        return Err(reject(
            StatusCode::FORBIDDEN,
            "only full members of the workspace may endorse an owner key for it",
        ));
    }
    // Proof of possession: the new key itself signs its own device + workspace binding.
    let proof_payload =
        endorsed_key_proof_payload(&req.workspace_id, &req.device_id, &req.owner_pubkey_b64);
    if !is_signed_by(&new_key, &req.key_proof_b64, &proof_payload) {
        return Err(reject(
            StatusCode::FORBIDDEN,
            "the new owner key did not prove possession",
        ));
    }
    // Endorsement signature: an already-registered owner key signs the canonical statement.
    let signed_at = req.attestation.signed_at.to_rfc3339();
    let endorsement_payload = owner_endorsement_signing_payload(
        &req.workspace_id,
        &req.device_id,
        &req.owner_pubkey_b64,
        &req.label,
        req.revoked,
        &signed_at,
    );
    if !is_signed_by(
        &endorser_key,
        &req.attestation.signature_b64,
        &endorsement_payload,
    ) {
        return Err(reject(
            StatusCode::FORBIDDEN,
            "the endorsing owner key did not sign this endorsement",
        ));
    }

    let outcome = state
        .db
        .add_endorsed_owner_key(&account_id, &endorser_key, &new_key)
        .await
        .map_err(|error| failed(&error))?;
    match outcome {
        EndorseOwnerKeyOutcome::Added => {
            info!("registered an endorsed owner key");
            Ok(StatusCode::CREATED)
        }
        EndorseOwnerKeyOutcome::AlreadyActive => Ok(StatusCode::OK),
        EndorseOwnerKeyOutcome::EndorserNotRegistered => Err(reject(
            StatusCode::FORBIDDEN,
            "the endorsing key is not registered on this account",
        )),
        EndorseOwnerKeyOutcome::KeyWithdrawn => Err(reject(
            StatusCode::FORBIDDEN,
            "a withdrawn owner key cannot be registered again",
        )),
    }
}

fn failed(error: &str) -> Response {
    warn!(%error, "could not register an owner key");
    internal_error()
}

fn internal_error() -> Response {
    reject(
        StatusCode::INTERNAL_SERVER_ERROR,
        "could not read or register the owner key; try again",
    )
}

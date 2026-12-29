//! Deleting the signed-in account, after fresh proof that it belongs to whoever is asking.

use std::{net::IpAddr, time::Instant};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
    Extension, Json, Router,
};
use rdio_protocol::{
    AccountDeleted, AccountDeletionOptions, DeleteAccountRequest, OwnershipProof, SocialProvider,
    StartSocialSignInRequest, StartSocialSignInResponse, Timestamp, APPLE_NOT_DISCONNECTED,
};
use tracing::{info, warn};

use crate::{
    account_deletion::AccountOwner,
    account_routes::reject,
    client_ip::ClientIp,
    login_limiter::LoginLimiter,
    ownership::{
        account_deleted, begin_sign_in, check_password, is_same, options_for, refuse,
        signed_in_owner, take_sign_in,
    },
    routes::AppState,
    social::{Purpose, Verified},
    social_provider::Identity,
};

/// The account routes include these, so that wrong guesses count together with failed logins.
pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/account/deletion", get(options).post(delete_account))
        .route("/v1/account/deletion/sign-in", post(start_sign_in))
}

async fn options(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AccountDeletionOptions>, Response> {
    let (_, owner) = signed_in_owner(&state, &headers, internal_error).await?;
    Ok(Json(options_for(&state, &owner)))
}

/// Starts a sign-in that can only be used to delete this account.
async fn start_sign_in(
    State(state): State<AppState>,
    Extension(limiter): Extension<LoginLimiter>,
    ClientIp(client): ClientIp,
    headers: HeaderMap,
    Json(req): Json<StartSocialSignInRequest>,
) -> Result<Json<StartSocialSignInResponse>, Response> {
    let (account_id, owner) = signed_in_owner(&state, &headers, internal_error).await?;
    let purpose = Purpose::DeleteAccount(account_id);
    begin_sign_in(&state, &limiter, client, &owner, &req, purpose).map(Json)
}

async fn delete_account(
    State(state): State<AppState>,
    Extension(limiter): Extension<LoginLimiter>,
    ClientIp(client): ClientIp,
    headers: HeaderMap,
    Json(req): Json<DeleteAccountRequest>,
) -> Result<Json<AccountDeleted>, Response> {
    let (account_id, owner) = signed_in_owner(&state, &headers, internal_error).await?;
    let deletion = Deletion {
        state,
        account_id,
        owner,
    };
    // Runs on its own, because a request stops wherever it is when the app hangs up.
    tokio::spawn(async move {
        match req.proof {
            OwnershipProof::Password { password } => {
                deletion.with_password(&limiter, client, &password).await
            }
            OwnershipProof::SignIn {
                code,
                code_verifier,
            } => deletion.with_sign_in(&code, &code_verifier).await,
        }
    })
    .await
    .map_err(|_| internal_error())?
    .map(Json)
}

struct Deletion {
    state: AppState,
    account_id: String,
    owner: AccountOwner,
}

impl Deletion {
    async fn with_password(
        self,
        limiter: &LoginLimiter,
        client: IpAddr,
        password: &str,
    ) -> Result<AccountDeleted, Response> {
        check_password(limiter, client, &self.owner, password)?;
        self.delete(None).await
    }

    async fn with_sign_in(
        self,
        code: &str,
        code_verifier: &str,
    ) -> Result<AccountDeleted, Response> {
        let purpose = Purpose::DeleteAccount(self.account_id.clone());
        let social = self.state.social.clone();
        let mut verified = take_sign_in(&self.state, &self.owner, &purpose, code, code_verifier)?;
        let result = self.disconnect_and_delete(&mut verified).await;
        if result.is_err() {
            social.put_back(code, verified, Instant::now());
        }
        result
    }

    /// Disconnects first. Afterwards there would be no account left to try again with.
    async fn disconnect_and_delete(
        self,
        verified: &mut Verified,
    ) -> Result<AccountDeleted, Response> {
        if let Err(error) = verified.disconnect(Timestamp::now().timestamp()).await {
            warn!(%error, "could not disconnect a sign-in, so its account was not deleted");
            return Err(refuse(
                StatusCode::BAD_GATEWAY,
                APPLE_NOT_DISCONNECTED,
                "Apple did not confirm that rdio was disconnected; nothing was deleted",
            ));
        }
        self.delete(Some(&verified.identity)).await
    }

    async fn delete(self, disconnected: Option<&Identity>) -> Result<AccountDeleted, Response> {
        let deleted = self
            .state
            .db
            .delete_account(&self.account_id)
            .await
            .map_err(|error| {
                warn!(%error, "could not delete an account");
                internal_error()
            })?
            .ok_or_else(account_deleted)?;
        for token_hash in &deleted.session_hashes {
            self.state.hub.announce_logout(token_hash);
        }
        for workspace_id in &deleted.workspace_ids {
            self.state.hub.close_workspace(workspace_id);
        }
        info!("deleted an account");
        Ok(AccountDeleted {
            apple_still_connected: self.owner.identities.iter().any(|(provider, subject)| {
                provider == SocialProvider::Apple.as_str()
                    && !disconnected.is_some_and(|identity| is_same(identity, provider, subject))
            }),
        })
    }
}

fn internal_error() -> Response {
    reject(
        StatusCode::INTERNAL_SERVER_ERROR,
        "could not delete the account; try again",
    )
}

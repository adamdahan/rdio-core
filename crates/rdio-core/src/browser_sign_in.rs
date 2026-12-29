//! Signs in with Google or Apple through this computer's browser.
//!
//! The relay talks to the provider. The browser then returns to a port on this computer with a
//! one-time code, which only works together with a secret that never leaves this process.

use std::{future::Future, net::Ipv4Addr, time::Duration};

use axum::{
    extract::{Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand_core::{OsRng, RngCore};
use rdio_protocol::{
    AuthResponse, OwnershipProof, SocialProvider, StartSocialSignInRequest,
    StartSocialSignInResponse, PASSWORD_REQUIRED,
};
use reqwest::Url;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
};

use crate::sync::{RelayClient, SyncError};

/// As long as the relay remembers a sign-in.
const TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Error)]
pub enum BrowserSignInError {
    #[error("the sign-in was cancelled")]
    Cancelled,
    #[error("the sign-in did not finish in the browser")]
    Failed,
    #[error("the sign-in took too long")]
    TimedOut,
    #[error("the relay sent an address that is not a secure web page")]
    UnsafeAddress,
    #[error("{email} already has an account; its password is needed to connect them")]
    PasswordRequired { email: String },
    #[error("could not wait for the browser: {0}")]
    Listen(#[from] std::io::Error),
    #[error(transparent)]
    Sync(#[from] SyncError),
}

/// What the browser brings back.
#[derive(Deserialize)]
struct Answer {
    state: String,
    code: Option<String>,
    error: Option<String>,
}

#[derive(Clone)]
struct Waiting {
    challenge: String,
    answers: mpsc::Sender<Answer>,
}

/// A sign-in that is waiting for the person to finish in their browser.
pub struct BrowserSignIn {
    relay: RelayClient,
    verifier: String,
    authorize_url: String,
    answers: mpsc::Receiver<Answer>,
    /// Dropping this stops listening.
    _listening: oneshot::Sender<()>,
}

impl std::fmt::Debug for BrowserSignIn {
    /// Leaves out the secrets that finish the sign-in.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserSignIn").finish_non_exhaustive()
    }
}

impl BrowserSignIn {
    pub async fn start(
        relay_url: &str,
        provider: SocialProvider,
    ) -> Result<Self, BrowserSignInError> {
        let relay = RelayClient::new(relay_url, None);
        Self::open(relay.clone(), provider, |request| async move {
            relay.start_social_sign_in(&request).await
        })
        .await
    }

    /// Starts a sign-in that only proves whose account `relay` is signed in to, to delete it.
    pub async fn start_deletion(
        relay: &RelayClient,
        provider: SocialProvider,
    ) -> Result<Self, BrowserSignInError> {
        Self::open(relay.clone(), provider, |request| async move {
            relay.start_deletion_sign_in(&request).await
        })
        .await
    }

    async fn open<F>(
        relay: RelayClient,
        provider: SocialProvider,
        ask_relay: impl FnOnce(StartSocialSignInRequest) -> F,
    ) -> Result<Self, BrowserSignInError>
    where
        F: Future<Output = Result<StartSocialSignInResponse, SyncError>>,
    {
        let verifier = random_verifier();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();

        let started = ask_relay(StartSocialSignInRequest {
            provider,
            code_challenge: challenge.clone(),
            loopback_port: Some(port),
        })
        .await?;
        let authorize_url = secure_web_page(&started.authorize_url)?;

        let (sender, answers) = mpsc::channel(1);
        let (listening, stopped) = oneshot::channel::<()>();
        let app = Router::new()
            .route("/signed-in", get(receive_answer))
            .with_state(Waiting {
                challenge,
                answers: sender,
            });
        let server = axum::serve(listener, app).with_graceful_shutdown(async {
            let _ = stopped.await;
        });
        tokio::spawn(async move { server.await });
        Ok(Self {
            relay,
            verifier,
            authorize_url,
            answers,
            _listening: listening,
        })
    }

    /// The page to open in the browser.
    pub fn authorize_url(&self) -> &str {
        &self.authorize_url
    }

    /// Waits until the person is done in the browser. Dropping this gives up.
    pub async fn wait(mut self) -> Result<VerifiedSignIn, BrowserSignInError> {
        let answer = tokio::time::timeout(TIMEOUT, self.answers.recv())
            .await
            .map_err(|_| BrowserSignInError::TimedOut)?
            .ok_or(BrowserSignInError::Failed)?;
        match (answer.code, answer.error.as_deref()) {
            (Some(code), _) => Ok(VerifiedSignIn {
                relay: self.relay,
                verifier: self.verifier,
                code,
            }),
            (None, Some("cancelled")) => Err(BrowserSignInError::Cancelled),
            (None, _) => Err(BrowserSignInError::Failed),
        }
    }
}

/// The provider has vouched for the person, and the relay does what they signed in for.
pub struct VerifiedSignIn {
    relay: RelayClient,
    verifier: String,
    code: String,
}

impl std::fmt::Debug for VerifiedSignIn {
    /// Leaves out the secrets that finish the sign-in.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedSignIn").finish_non_exhaustive()
    }
}

impl VerifiedSignIn {
    pub fn relay_url(&self) -> &str {
        self.relay.base_url()
    }

    /// Uses a sign-in that [`BrowserSignIn::start_deletion`] began.
    pub fn into_ownership_proof(self) -> OwnershipProof {
        OwnershipProof::SignIn {
            code: self.code,
            code_verifier: self.verifier,
        }
    }

    /// Collects the session. After [`BrowserSignInError::PasswordRequired`], call this again with
    /// the password of the account that already uses this email.
    pub async fn finish(&self, password: Option<&str>) -> Result<AuthResponse, BrowserSignInError> {
        self.relay
            .finish_social_sign_in(&self.code, &self.verifier, password)
            .await
            .map_err(|error| password_required(&error).unwrap_or(BrowserSignInError::Sync(error)))
    }
}

fn password_required(error: &SyncError) -> Option<BrowserSignInError> {
    #[derive(Deserialize)]
    struct Body {
        code: String,
        email: String,
    }
    let SyncError::RelayStatus { body, .. } = error else {
        return None;
    };
    let body: Body = serde_json::from_str(body).ok()?;
    (body.code == PASSWORD_REQUIRED)
        .then_some(BrowserSignInError::PasswordRequired { email: body.email })
}

/// Other pages in the browser can reach this port too, but do not know the challenge.
async fn receive_answer(State(waiting): State<Waiting>, Query(answer): Query<Answer>) -> Response {
    if answer.state != waiting.challenge {
        return StatusCode::NOT_FOUND.into_response();
    }
    let page = if answer.code.is_some() {
        Html(include_str!("browser_sign_in/done.html"))
    } else {
        Html(include_str!("browser_sign_in/not_done.html"))
    };
    let _ = waiting.answers.try_send(answer);
    // The code has done its job; keep it out of caches and other sites' logs.
    let headers = [
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CONNECTION, "close"),
    ];
    (headers, page).into_response()
}

/// The address is handed to the operating system, which would open files and apps too. Parsing also
/// escapes anything that another program could misread.
fn secure_web_page(address: &str) -> Result<String, BrowserSignInError> {
    Url::parse(address)
        .ok()
        .filter(|url| url.scheme() == "https" && url.has_host())
        .map(Into::into)
        .ok_or(BrowserSignInError::UnsafeAddress)
}

fn random_verifier() -> String {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    URL_SAFE_NO_PAD.encode(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_secure_addresses_reach_the_browser() {
        for address in [
            "https://",
            "http://accounts.example",
            "file:///Applications/Calculator.app",
            "not an address",
        ] {
            assert!(secure_web_page(address).is_err(), "accepted {address}");
        }
        let page = secure_web_page("https://accounts.example/a b\n\"c").unwrap_or_default();
        assert_eq!(page, "https://accounts.example/a%20b%22c");
    }
}

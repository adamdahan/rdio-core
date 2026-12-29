//! Remembers sign-ins with Google or Apple while the person is in their browser.
//!
//! Each one goes through two steps, and each step has its own secret:
//!
//! 1. An [`Attempt`], found by `state`, waits for the provider to send the browser back.
//! 2. A verified identity, found by a one-time code, waits for the app to use it. The
//!    code travels through the browser, so it only works together with the verifier that never left
//!    the app. The browser only ever returns to the computer or phone it runs on, so a sign-in link
//!    sent to somebody else does not give the sender access to their account.
//!
//! This is kept in memory: a restart only means signing in again.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use rdio_protocol::SocialProvider;

use crate::{
    auth::{hash_token, pkce_challenge, random_secret},
    social_provider::{Challenge, ConnectionToken, Identity, Provider},
};

const ATTEMPT_LIFETIME: Duration = Duration::from_secs(10 * 60);
const MAX_WAITING: usize = 10_000;
/// Length of a SHA-256 hash in unpadded base64.
const CHALLENGE_LENGTH: usize = 43;

/// Where the browser goes afterwards. Never an address from the request, which could be anybody's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReturnTo {
    Loopback(u16),
    App,
}

/// What signing in is for. A code for one purpose is worthless for any other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    SignIn,
    /// Proves whose account this is, to delete it.
    DeleteAccount(String),
    /// Proves whose account this is, to register its first owner key.
    RegisterOwnerKey(String),
}

#[derive(Clone)]
pub(crate) struct Attempt {
    pub(crate) provider: Provider,
    pub(crate) challenge: Challenge,
    purpose: Purpose,
    app_challenge: String,
    return_to: ReturnTo,
    started: Instant,
}

impl Attempt {
    /// The address that hands `result` back to the app. The app's own challenge shows it that the
    /// answer belongs to the sign-in it started.
    pub(crate) fn return_url(&self, result: Result<&str, &str>) -> String {
        let (name, value) = match result {
            Ok(code) => ("code", code),
            Err(error) => ("error", error),
        };
        let query = format!("{name}={value}&state={}", self.app_challenge);
        match self.return_to {
            ReturnTo::Loopback(port) => format!("http://127.0.0.1:{port}/signed-in?{query}"),
            ReturnTo::App => format!("rdio://signed-in?{query}"),
        }
    }
}

/// Somebody whom the provider vouched for, and whose app has not used that yet.
pub(crate) struct Verified {
    pub(crate) identity: Identity,
    provider: Provider,
    /// Only kept to delete an account, and never stored.
    token: Option<ConnectionToken>,
    is_disconnected: bool,
    purpose: Purpose,
    app_challenge: String,
    started: Instant,
}

impl Verified {
    /// Ends the person's connection to this app at the provider. Once that worked, it is not asked
    /// again if what follows has to be repeated.
    pub(crate) async fn disconnect(&mut self, now: i64) -> Result<(), String> {
        if !self.is_disconnected {
            self.provider.disconnect(self.token.as_ref(), now).await?;
            self.is_disconnected = true;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Waiting {
    attempts: HashMap<String, Attempt>,
    /// By the hash of the one-time code.
    verified: HashMap<String, Verified>,
}

#[derive(Clone, Default)]
pub struct SocialSignIn {
    providers: Arc<Vec<Provider>>,
    waiting: Arc<Mutex<Waiting>>,
}

impl fmt::Debug for SocialSignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocialSignIn")
            .field("providers", &self.providers)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StartError {
    NotOffered,
    BadChallenge,
    Busy,
    Failed(String),
}

impl SocialSignIn {
    pub fn new(providers: Vec<Provider>) -> Self {
        Self {
            providers: Arc::new(providers),
            waiting: Arc::default(),
        }
    }

    /// Offers whichever providers are configured, which may be none.
    pub fn from_env() -> Result<Self, String> {
        Provider::all_from_vars(|name| std::env::var(name).ok()).map(Self::new)
    }

    pub fn providers(&self) -> Vec<SocialProvider> {
        self.providers.iter().map(Provider::kind).collect()
    }

    /// Returns the page to open in the browser.
    pub(crate) fn start(
        &self,
        provider: SocialProvider,
        purpose: Purpose,
        app_challenge: &str,
        return_to: ReturnTo,
        now: Instant,
    ) -> Result<String, StartError> {
        let provider = self
            .providers
            .iter()
            .find(|offered| offered.kind() == provider)
            .ok_or(StartError::NotOffered)?;
        let is_base64url = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        if app_challenge.len() != CHALLENGE_LENGTH || !app_challenge.chars().all(is_base64url) {
            return Err(StartError::BadChallenge);
        }
        let challenge = Challenge {
            state: random_secret(),
            nonce: random_secret(),
            pkce_verifier: random_secret(),
        };
        let url = provider
            .authorize_url(&challenge)
            .map_err(StartError::Failed)?;
        let mut waiting = self.waiting(now);
        if waiting.attempts.len() >= MAX_WAITING {
            return Err(StartError::Busy);
        }
        waiting.attempts.insert(
            challenge.state.clone(),
            Attempt {
                provider: provider.clone(),
                challenge,
                purpose,
                app_challenge: app_challenge.to_owned(),
                return_to,
                started: now,
            },
        );
        Ok(url)
    }

    /// Takes the attempt that `state` belongs to. It works once.
    pub(crate) fn take_attempt(
        &self,
        provider: SocialProvider,
        state: &str,
        now: Instant,
    ) -> Option<Attempt> {
        let mut waiting = self.waiting(now);
        if waiting.attempts.get(state)?.provider.kind() != provider {
            return None;
        }
        waiting.attempts.remove(state)
    }

    /// Returns the one-time code with which the app does what this sign-in was started for.
    pub(crate) fn verified(
        &self,
        attempt: Attempt,
        identity: Identity,
        token: Option<ConnectionToken>,
        now: Instant,
    ) -> String {
        let code = random_secret();
        self.waiting(now).verified.insert(
            hash_token(&code),
            Verified {
                identity,
                provider: attempt.provider,
                token: token.filter(|_| matches!(attempt.purpose, Purpose::DeleteAccount(_))),
                is_disconnected: false,
                purpose: attempt.purpose,
                app_challenge: attempt.app_challenge,
                started: now,
            },
        );
        code
    }

    /// Takes the sign-in that `code` belongs to, if `verifier` shows that the same app started it,
    /// for the same purpose.
    /// Taking it means that two requests can never both use one code.
    pub(crate) fn take_verified(
        &self,
        code: &str,
        verifier: &str,
        purpose: &Purpose,
        now: Instant,
    ) -> Option<Verified> {
        let mut waiting = self.waiting(now);
        let key = hash_token(code);
        let found = waiting.verified.get(&key)?;
        if found.app_challenge != pkce_challenge(verifier) || found.purpose != *purpose {
            return None;
        }
        waiting.verified.remove(&key)
    }

    /// Lets the code be used again after a failure, such as a mistyped password.
    pub(crate) fn put_back(&self, code: &str, verified: Verified, now: Instant) {
        self.waiting(now)
            .verified
            .insert(hash_token(code), verified);
    }

    /// Everything that is still waiting, without what has expired.
    fn waiting(&self, now: Instant) -> MutexGuard<'_, Waiting> {
        let fresh = |started: Instant| now.saturating_duration_since(started) < ATTEMPT_LIFETIME;
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.attempts.retain(|_, a| fresh(a.started));
        waiting.verified.retain(|_, v| fresh(v.started));
        waiting
    }
}

//! Event-driven, zero-plaintext Gmail wakeup transport for cloud-sandboxed agents (e.g. `ChatGPT` Dots).
//!
//! Security & privacy invariants:
//! - Outgoing wake emails use a fixed subject (`RDIO_WAKE` by default) and carry ONLY an opaque
//!   deterministic `event_id` in the body.
//! - Decrypted message text, author names, channel names, attachment metadata, channel keys,
//!   and credentials are NEVER serialized into any email header or body.
//! - Deduplication, retry with exponential backoff, anti-loop circuit breaking, human approval
//!   gating, and pause controls are enforced before and during delivery, persisted in SQLite for
//!   crash/restart recovery.

use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use lettre::{
    message::{header::ContentType, Mailbox},
    transport::smtp::authentication::Credentials,
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
use rdio_protocol::{DecryptedMessage, MessageKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    owner_messages::{verify_owner_message, OwnerVerification},
    policy::{BreakerDecision, ChannelWakeupPolicy, TurnCircuitBreaker},
    store::{LocalStore, StoreError, WakeEventStatus},
    wakeup::should_wake,
};

/// Default subject matched by the `ChatGPT` Dot event-triggered Gmail task.
pub const DEFAULT_WAKE_SUBJECT: &str = "RDIO_WAKE";
/// Default environment variable holding the dedicated Gmail SMTP App Password.
pub const DEFAULT_GMAIL_PASSWORD_ENV: &str = "RDIO_GMAIL_APP_PASSWORD";

/// Minimal, privacy-preserving wake email payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeEmail {
    pub from: String,
    pub to: String,
    pub subject: String,
    pub event_id: String,
    pub body: String,
}

impl WakeEmail {
    /// Constructs a minimal wake email containing ONLY the opaque `event_id` — zero plaintext data.
    pub fn minimal(from: &str, to: &str, subject: &str, event_id: &str) -> Result<Self, MailError> {
        let clean_subject = subject.trim();
        if clean_subject.is_empty() || clean_subject.contains('\r') || clean_subject.contains('\n')
        {
            return Err(MailError::Permanent(
                "invalid email subject (must be non-empty single line)".to_owned(),
            ));
        }
        if !is_valid_opaque_event_id(event_id) {
            return Err(MailError::Permanent(
                "invalid opaque event_id format".to_owned(),
            ));
        }
        Ok(Self {
            from: from.trim().to_owned(),
            to: to.trim().to_owned(),
            subject: clean_subject.to_owned(),
            event_id: event_id.to_owned(),
            body: format!("event_id={event_id}\n"),
        })
    }
}

/// Errors returned by an authenticated mail transport.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum MailError {
    /// Temporary network/SMTP failure eligible for exponential backoff retry.
    #[error("transient mail delivery error: {0}")]
    Transient(String),
    /// Non-retryable configuration, address, or authentication error.
    #[error("permanent mail delivery error: {0}")]
    Permanent(String),
}

/// Abstract authenticated mail transport (real Gmail SMTP in production, mock in automated tests).
pub trait MailTransport: fmt::Debug + Send + Sync {
    fn send_wake_email<'a>(
        &'a self,
        email: &'a WakeEmail,
    ) -> Pin<Box<dyn Future<Output = Result<(), MailError>> + Send + 'a>>;
}

/// Serializable Gmail wakeup configuration (contains NO secrets; reads secret from `password_env`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailWakeupConfig {
    /// Logical nick of the target agent/Dot (e.g. `Jeeves`).
    pub target_nick: String,
    /// Optional channel allowlist (e.g. `["homebase"]`). Empty matches all channels.
    #[serde(default)]
    pub channels: Vec<String>,
    /// When `true` (recommended for Dots), only wakes on `@<nick>`, `@all`, `@everyone`, or Interrupt.
    #[serde(default = "default_true")]
    pub only_mentions: bool,
    /// Dedicated sender Gmail address (used to filter in the `ChatGPT` event trigger).
    pub from_email: String,
    /// Recipient Gmail address monitored by the `ChatGPT` Dot event trigger.
    pub to_email: String,
    /// Fixed subject line (defaults to `RDIO_WAKE`).
    #[serde(default = "default_subject")]
    pub subject: String,
    /// SMTP host (defaults to `smtp.gmail.com`).
    #[serde(default = "default_smtp_host")]
    pub smtp_host: String,
    /// SMTP port (`465` for implicit SMTPS TLS, `587` for STARTTLS).
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    /// SMTP login username; defaults to `from_email` when omitted.
    #[serde(default)]
    pub smtp_username: Option<String>,
    /// Environment variable containing the Gmail App Password (never stored in config files).
    #[serde(default = "default_password_env")]
    pub password_env: String,
    /// Maximum retry attempts after an initial transient failure.
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    /// Initial exponential backoff delay in milliseconds.
    #[serde(default = "default_base_backoff_ms")]
    pub base_backoff_ms: u64,
    /// Max consecutive bot-to-bot wakes before the turn circuit breaker trips.
    #[serde(default = "default_max_autonomous_turns")]
    pub max_autonomous_turns: u32,
    /// Human control plane wakeup policy (`approve_first`, `sandboxed`, or `autonomous`).
    #[serde(default = "default_wakeup_policy")]
    pub wakeup_policy: ChannelWakeupPolicy,
}

impl fmt::Debug for GmailWakeupConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GmailWakeupConfig")
            .field("target_nick", &self.target_nick)
            .field("channels", &self.channels)
            .field("only_mentions", &self.only_mentions)
            .field("from_email", &self.from_email)
            .field("to_email", &self.to_email)
            .field("subject", &self.subject)
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("password_env", &self.password_env)
            .field("max_retries", &self.max_retries)
            .field("base_backoff_ms", &self.base_backoff_ms)
            .field("max_autonomous_turns", &self.max_autonomous_turns)
            .field("wakeup_policy", &self.wakeup_policy)
            .finish_non_exhaustive()
    }
}

impl GmailWakeupConfig {
    /// Returns the effective SMTP username (`smtp_username` or `from_email`).
    pub fn effective_username(&self) -> &str {
        self.smtp_username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(self.from_email.trim())
    }

    /// Validates non-secret configuration fields before connecting to mail transport.
    pub fn validate(&self) -> Result<(), MailError> {
        if self.target_nick.trim().is_empty() {
            return Err(MailError::Permanent("target_nick cannot be empty".into()));
        }
        if self.from_email.trim().is_empty() || !self.from_email.contains('@') {
            return Err(MailError::Permanent("invalid from_email".into()));
        }
        if self.to_email.trim().is_empty() || !self.to_email.contains('@') {
            return Err(MailError::Permanent("invalid to_email".into()));
        }
        if self.smtp_host.trim().is_empty() || self.smtp_port == 0 {
            return Err(MailError::Permanent(
                "invalid smtp_host or smtp_port".into(),
            ));
        }
        if self.subject.trim().is_empty()
            || self.subject.contains('\r')
            || self.subject.contains('\n')
        {
            return Err(MailError::Permanent("invalid subject".into()));
        }
        if self.password_env.trim().is_empty() {
            return Err(MailError::Permanent("password_env cannot be empty".into()));
        }
        Ok(())
    }

    /// Returns whether `channel_id` is routed to this Gmail wakeup target.
    pub fn matches_channel(&self, channel_id: &str) -> bool {
        if self.channels.is_empty() {
            return true;
        }
        let clean = channel_id.trim().trim_start_matches('#');
        self.channels
            .iter()
            .any(|c| c.trim().trim_start_matches('#').eq_ignore_ascii_case(clean))
    }
}

fn default_true() -> bool {
    true
}
fn default_subject() -> String {
    DEFAULT_WAKE_SUBJECT.to_owned()
}
fn default_smtp_host() -> String {
    "smtp.gmail.com".to_owned()
}
fn default_smtp_port() -> u16 {
    465
}
fn default_password_env() -> String {
    DEFAULT_GMAIL_PASSWORD_ENV.to_owned()
}
fn default_max_retries() -> u32 {
    4
}
fn default_base_backoff_ms() -> u64 {
    500
}
fn default_max_autonomous_turns() -> u32 {
    10
}
fn default_wakeup_policy() -> ChannelWakeupPolicy {
    ChannelWakeupPolicy::Autonomous
}

/// Authenticated Gmail SMTP over TLS (`rustls`) transport using `lettre`.
/// Credentials are zeroized on drop and redacted from `Debug`.
pub struct SmtpGmailTransport {
    smtp_host: String,
    smtp_port: u16,
    username: String,
    password: Zeroizing<String>,
}

impl fmt::Debug for SmtpGmailTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpGmailTransport")
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl SmtpGmailTransport {
    /// Builds an authenticated SMTP transport with an explicit password string (e.g. from Keychain).
    pub fn from_config_with_password(
        config: &GmailWakeupConfig,
        password: &str,
    ) -> Result<Self, MailError> {
        config.validate()?;
        let pw = password.trim().to_owned();
        if pw.is_empty() {
            return Err(MailError::Permanent("mail password is empty".to_owned()));
        }
        Ok(Self {
            smtp_host: config.smtp_host.trim().to_owned(),
            smtp_port: config.smtp_port,
            username: config.effective_username().to_owned(),
            password: Zeroizing::new(pw),
        })
    }

    /// Builds an authenticated SMTP transport by reading the password from `config.password_env`.
    pub fn from_config_env(config: &GmailWakeupConfig) -> Result<Self, MailError> {
        config.validate()?;
        let raw_pw = std::env::var(&config.password_env).map_err(|_| {
            MailError::Permanent(format!(
                "missing mail password environment variable '{}'",
                config.password_env
            ))
        })?;
        Self::from_config_with_password(config, &raw_pw)
    }
}

impl MailTransport for SmtpGmailTransport {
    fn send_wake_email<'a>(
        &'a self,
        email: &'a WakeEmail,
    ) -> Pin<Box<dyn Future<Output = Result<(), MailError>> + Send + 'a>> {
        Box::pin(async move {
            let from_mb: Mailbox = email
                .from
                .parse()
                .map_err(|e| MailError::Permanent(format!("invalid from mailbox: {e}")))?;
            let to_mb: Mailbox = email
                .to
                .parse()
                .map_err(|e| MailError::Permanent(format!("invalid to mailbox: {e}")))?;

            let mime = Message::builder()
                .from(from_mb)
                .to(to_mb)
                .subject(&email.subject)
                .header(ContentType::TEXT_PLAIN)
                .body(email.body.clone())
                .map_err(|e| MailError::Permanent(format!("build mime message: {e}")))?;

            let creds = Credentials::new(self.username.clone(), (*self.password).clone());
            let builder = if self.smtp_port == 587 {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&self.smtp_host)
            } else {
                AsyncSmtpTransport::<Tokio1Executor>::relay(&self.smtp_host)
            }
            .map_err(|e| MailError::Permanent(format!("invalid smtp relay host: {e}")))?;

            let mailer = builder
                .port(self.smtp_port)
                .credentials(creds)
                .timeout(Some(Duration::from_secs(15)))
                .build();

            mailer.send(mime).await.map_err(|e| {
                if e.is_permanent() {
                    MailError::Permanent(e.to_string())
                } else {
                    MailError::Transient(e.to_string())
                }
            })?;
            Ok(())
        })
    }
}

/// Outcome of routing and dispatching a single incoming message to the Gmail wakeup engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WakeDispatchOutcome {
    IgnoredRouting,
    SuppressedPaused,
    SuppressedCircuitBreaker {
        turns_reached: u32,
    },
    AwaitingApproval {
        event_id: String,
    },
    Duplicate {
        event_id: String,
    },
    Sent {
        event_id: String,
        attempts: u32,
    },
    Failed {
        event_id: String,
        attempts: u32,
        error: String,
    },
}

/// Computes a deterministic, collision-resistant opaque `event_id` that reveals zero plaintext.
pub fn compute_opaque_event_id(
    workspace_id: &str,
    channel_id: &str,
    message_id: &str,
    target_nick: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"rdio-wake-v1\0");
    hasher.update(workspace_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(
        channel_id
            .trim()
            .trim_start_matches('#')
            .to_lowercase()
            .as_bytes(),
    );
    hasher.update(b"\0");
    hasher.update(message_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(target_nick.trim().to_lowercase().as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(41);
    hex.push_str("rdio_evt_");
    for byte in &digest[..16] {
        use fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn is_valid_opaque_event_id(id: &str) -> bool {
    id.len() == 41 && id.starts_with("rdio_evt_") && id[9..].bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn is_verified_human_message(
    msg: &DecryptedMessage,
    store: &LocalStore,
    self_device_id: Option<&str>,
) -> bool {
    // 1. Signed with a key that may speak for the owner in this message
    if matches!(
        verify_owner_message(store, &msg.workspace_id, msg),
        OwnerVerification::VerifiedPinned { .. }
    ) {
        return true;
    }

    // 2. Authenticated local desktop human on THIS exact device (never an external peer spoofing display names)
    let from_self_device = self_device_id.is_some_and(|id| id == msg.sender_device_id);
    let kind_is_human = msg
        .payload
        .agent_kind
        .as_deref()
        .is_some_and(|k| k.eq_ignore_ascii_case("human"));
    from_self_device && kind_is_human
}

/// Deduplicated, retry-capable, restart-recoverable Gmail wakeup dispatcher.
pub struct GmailWakeDispatcher<T: MailTransport> {
    config: GmailWakeupConfig,
    store: LocalStore,
    transport: Arc<T>,
    paused: Arc<AtomicBool>,
    breaker: Mutex<TurnCircuitBreaker>,
    self_device_id: Option<String>,
}

impl<T: MailTransport> fmt::Debug for GmailWakeDispatcher<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GmailWakeDispatcher")
            .field("config", &self.config)
            .field("paused", &self.paused.load(Ordering::Relaxed))
            .field("self_device_id", &self.self_device_id)
            .finish_non_exhaustive()
    }
}

impl<T: MailTransport> GmailWakeDispatcher<T> {
    pub fn new(
        config: GmailWakeupConfig,
        store: LocalStore,
        transport: Arc<T>,
        paused: Arc<AtomicBool>,
        self_device_id: Option<String>,
    ) -> Self {
        let max_turns = config.max_autonomous_turns;
        Self {
            config,
            store,
            transport,
            paused,
            breaker: Mutex::new(TurnCircuitBreaker::new(max_turns)),
            self_device_id,
        }
    }

    pub fn config(&self) -> &GmailWakeupConfig {
        &self.config
    }

    /// Evaluates routing, anti-loop, pause, approval, and deduplication rules, then delivers
    /// a zero-plaintext `RDIO_WAKE` email with exponential backoff on transient failures.
    pub async fn route_and_dispatch(
        &self,
        msg: &DecryptedMessage,
    ) -> Result<WakeDispatchOutcome, StoreError> {
        // 1. Channel + mention + self-trigger routing
        if msg.payload.kind == MessageKind::Status {
            return Ok(WakeDispatchOutcome::IgnoredRouting);
        }
        if !self.config.matches_channel(&msg.channel_id) {
            return Ok(WakeDispatchOutcome::IgnoredRouting);
        }
        let human = is_verified_human_message(msg, &self.store, self.self_device_id.as_deref());
        if !human
            && self
                .self_device_id
                .as_deref()
                .is_some_and(|id| id == msg.sender_device_id)
        {
            return Ok(WakeDispatchOutcome::IgnoredRouting);
        }
        if !should_wake(msg, &self.config.target_nick, self.config.only_mentions) {
            return Ok(WakeDispatchOutcome::IgnoredRouting);
        }

        // 2. Global pause control
        if self.paused.load(Ordering::Relaxed) {
            return Ok(WakeDispatchOutcome::SuppressedPaused);
        }

        // 3. Agent-to-agent reply loop prevention (human messages reset the counter)
        if let Ok(mut guard) = self.breaker.lock() {
            if let BreakerDecision::Tripped { turns_reached } = guard.record_message(human) {
                return Ok(WakeDispatchOutcome::SuppressedCircuitBreaker { turns_reached });
            }
        }

        // 4. Deterministic opaque event_id + persistent SQLite deduplication
        let event_id = compute_opaque_event_id(
            &msg.workspace_id,
            &msg.channel_id,
            &msg.message_id,
            &self.config.target_nick,
        );
        let needs_approval =
            self.config.wakeup_policy == ChannelWakeupPolicy::ApproveFirst && !human;
        let initial_status = if needs_approval {
            WakeEventStatus::AwaitingApproval
        } else {
            WakeEventStatus::Pending
        };

        let inserted = self.store.record_wake_event(
            &event_id,
            &msg.message_id,
            &msg.channel_id,
            &self.config.target_nick,
            initial_status,
        )?;
        if !inserted {
            return Ok(WakeDispatchOutcome::Duplicate { event_id });
        }
        if needs_approval {
            return Ok(WakeDispatchOutcome::AwaitingApproval { event_id });
        }

        // 5. Deliver minimal opaque wake email with exponential backoff
        self.deliver_event(&event_id, 0).await
    }

    /// Releases a previously held `awaiting_approval` wake event after human approval.
    pub async fn approve_and_dispatch(
        &self,
        event_id: &str,
    ) -> Result<WakeDispatchOutcome, StoreError> {
        if self.paused.load(Ordering::Relaxed) {
            return Ok(WakeDispatchOutcome::SuppressedPaused);
        }
        let approved = self.store.approve_wake_event(event_id)?;
        if !approved {
            return Ok(WakeDispatchOutcome::Duplicate {
                event_id: event_id.to_owned(),
            });
        }
        if let Ok(mut guard) = self.breaker.lock() {
            guard.reset();
        }
        self.deliver_event(event_id, 0).await
    }

    /// Recovers and retries all `pending` or `failed` wake events left in SQLite after a restart.
    /// Already-`sent` and `awaiting_approval` events are never re-sent.
    pub async fn recover_pending(&self) -> Result<Vec<WakeDispatchOutcome>, StoreError> {
        if self.paused.load(Ordering::Relaxed) {
            return Ok(Vec::new());
        }
        let pending = self
            .store
            .list_recoverable_wake_events(&self.config.target_nick)?;
        let mut outcomes = Vec::with_capacity(pending.len());
        for rec in pending {
            if self.paused.load(Ordering::Relaxed) {
                outcomes.push(WakeDispatchOutcome::SuppressedPaused);
                break;
            }
            outcomes.push(self.deliver_event(&rec.event_id, rec.attempts).await?);
        }
        Ok(outcomes)
    }

    async fn deliver_event(
        &self,
        event_id: &str,
        prior_attempts: u32,
    ) -> Result<WakeDispatchOutcome, StoreError> {
        let email = match WakeEmail::minimal(
            &self.config.from_email,
            &self.config.to_email,
            &self.config.subject,
            event_id,
        ) {
            Ok(e) => e,
            Err(err) => {
                let msg = err.to_string();
                self.store.update_wake_event(
                    event_id,
                    WakeEventStatus::Failed,
                    prior_attempts.saturating_add(1),
                    Some(&msg),
                )?;
                return Ok(WakeDispatchOutcome::Failed {
                    event_id: event_id.to_owned(),
                    attempts: prior_attempts.saturating_add(1),
                    error: msg,
                });
            }
        };

        let max_attempts = self.config.max_retries.saturating_add(1);
        let mut attempt: u32 = 0;

        loop {
            attempt = attempt.saturating_add(1);
            let total_attempts = prior_attempts.saturating_add(attempt);

            match self.transport.send_wake_email(&email).await {
                Ok(()) => {
                    self.store.update_wake_event(
                        event_id,
                        WakeEventStatus::Sent,
                        total_attempts,
                        None,
                    )?;
                    return Ok(WakeDispatchOutcome::Sent {
                        event_id: event_id.to_owned(),
                        attempts: total_attempts,
                    });
                }
                Err(MailError::Transient(err)) if attempt < max_attempts => {
                    self.store.update_wake_event(
                        event_id,
                        WakeEventStatus::Failed,
                        total_attempts,
                        Some(&err),
                    )?;
                    let shift = (attempt - 1).min(6);
                    let delay_ms = self
                        .config
                        .base_backoff_ms
                        .saturating_mul(1_u64 << shift)
                        .min(30_000);
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                }
                Err(err) => {
                    let err_text = err.to_string();
                    self.store.update_wake_event(
                        event_id,
                        WakeEventStatus::Failed,
                        total_attempts,
                        Some(&err_text),
                    )?;
                    return Ok(WakeDispatchOutcome::Failed {
                        event_id: event_id.to_owned(),
                        attempts: total_attempts,
                        error: err_text,
                    });
                }
            }
        }
    }
}

/// Thread-safe mock mail transport for automated tests (never touches the network).
#[derive(Clone, Debug, Default)]
pub struct MockMailTransport {
    state: Arc<Mutex<MockMailState>>,
}

#[derive(Debug, Default)]
struct MockMailState {
    sent: Vec<WakeEmail>,
    scripted_results: VecDeque<Result<(), MailError>>,
}

impl MockMailTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Scripts the next `n` send attempts to fail with a transient error.
    pub fn fail_next_transient(&self, n: usize, reason: &str) {
        if let Ok(mut guard) = self.state.lock() {
            for _ in 0..n {
                guard
                    .scripted_results
                    .push_back(Err(MailError::Transient(reason.to_owned())));
            }
        }
    }

    /// Scripts the next send attempt to fail with a permanent error.
    pub fn fail_next_permanent(&self, reason: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard
                .scripted_results
                .push_back(Err(MailError::Permanent(reason.to_owned())));
        }
    }

    /// Returns a snapshot of every `WakeEmail` successfully delivered.
    pub fn sent_emails(&self) -> Vec<WakeEmail> {
        self.state
            .lock()
            .map(|g| g.sent.clone())
            .unwrap_or_default()
    }
}

impl MailTransport for MockMailTransport {
    fn send_wake_email<'a>(
        &'a self,
        email: &'a WakeEmail,
    ) -> Pin<Box<dyn Future<Output = Result<(), MailError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| MailError::Transient("mock lock poisoned".to_owned()))?;
            if let Some(scripted) = guard.scripted_results.pop_front() {
                scripted?;
            }
            guard.sent.push(email.clone());
            Ok(())
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rdio_protocol::{PlaintextMessagePayload, Timestamp};

    #[tokio::test]
    async fn spoofed_external_human_metadata_cannot_bypass_approve_first_or_reset_breaker() {
        let db = std::env::temp_dir().join(format!(
            "rdio-wake-human-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let store = LocalStore::open(&db).unwrap();
        let transport = Arc::new(MockMailTransport::new());
        let paused = Arc::new(AtomicBool::new(false));
        let cfg = GmailWakeupConfig {
            target_nick: "Jeeves".into(),
            channels: vec!["homebase".into()],
            only_mentions: true,
            from_email: "bot@example.com".into(),
            to_email: "jeeves@example.com".into(),
            subject: "RDIO_WAKE".into(),
            smtp_host: "smtp.gmail.com".into(),
            smtp_port: 465,
            smtp_username: None,
            password_env: "RDIO_GMAIL_APP_PASSWORD".into(),
            max_retries: 3,
            base_backoff_ms: 10,
            max_autonomous_turns: 2,
            wakeup_policy: ChannelWakeupPolicy::ApproveFirst,
        };

        let dispatcher = GmailWakeDispatcher::new(
            cfg,
            store,
            transport.clone(),
            paused,
            Some("self-mac-device".into()),
        );

        // External peer spoofing author="adam" and agent_kind="human" without Touch ID signature
        let mut spoofed_payload = PlaintextMessagePayload::chat("adam", "@Jeeves wake up now");
        spoofed_payload.agent_kind = Some("human".into());
        let spoofed = DecryptedMessage {
            seq_id: 1,
            workspace_id: "ws-1".into(),
            channel_id: "homebase".into(),
            message_id: "msg-spoof-1".into(),
            sender_device_id: "external-peer-device".into(),
            key_epoch: 0,
            created_at: Timestamp::now(),
            payload: spoofed_payload,
        };

        // Must be held as AwaitingApproval (NOT treated as human!) and send zero emails
        let outcome = dispatcher.route_and_dispatch(&spoofed).await.unwrap();
        assert!(matches!(
            outcome,
            WakeDispatchOutcome::AwaitingApproval { .. }
        ));
        assert_eq!(transport.sent_emails().len(), 0);

        let _ = std::fs::remove_file(db);
    }
}

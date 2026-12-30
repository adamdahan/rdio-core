//! Signed desktop update checker and streaming SHA-256 verified installer downloader.
//!
//! Security invariants:
//! - Out of the box, no live update URL is configured (`manifest_url: None`), so zero outbound
//!   update requests are made until an official release endpoint is explicitly approved.
//! - Environment variable overrides (`RDIO_UPDATE_MANIFEST_URL`, `RDIO_UPDATE_PUBKEY_B64`) are
//!   honored ONLY in debug builds (`cfg!(debug_assertions)`). Release builds ignore them so an
//!   external environment variable can never turn updates on or swap the signing key.
//! - Every update manifest MUST verify strictly under a pinned Ed25519 release public key before
//!   any version comparison or installer download occurs.
//! - Downgrades and equal versions are rejected via strict `SemVer` 2.0.0 comparison.
//! - Non-HTTPS URLs are rejected except loopback (`127.0.0.1`, `::1`, `localhost`) for local
//!   testing; EVERY redirect hop is validated and public hosts can never redirect to loopback.
//! - Installers stream into a temporary `.part` file with a stalled-read timeout, hard byte-length
//!   cap, and streaming SHA-256 check, verified in constant time before atomic rename.

use std::{
    io::Read as _,
    path::{Path, PathBuf},
    time::Duration,
};

use futures_util::StreamExt as _;
use rdio_crypto::{
    decode_release_pubkey, decode_sha256_hex, encode_sha256_hex, is_newer_version,
    verify_artifact_sha256, verify_update_manifest_with_keys, CryptoError, ReleaseVerifyingKey,
    SignedUpdateManifest, UpdateManifest, UpdatePlatformArtifact,
};
use rdio_protocol::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::Duration as TimeDuration;
use tokio::io::AsyncWriteExt as _;
use uuid::Uuid;

/// Debug-only environment variable to override the update manifest URL for local testing.
pub const ENV_UPDATE_MANIFEST_URL: &str = "RDIO_UPDATE_MANIFEST_URL";
/// Debug-only environment variable to provide a local test active Ed25519 release public key (base64).
pub const ENV_UPDATE_PUBKEY_B64: &str = "RDIO_UPDATE_PUBKEY_B64";
/// Debug-only environment variable to provide a local test backup Ed25519 release public key (base64).
pub const ENV_UPDATE_BACKUP_PUBKEY_B64: &str = "RDIO_UPDATE_BACKUP_PUBKEY_B64";

/// Compiled-in live update manifest URL, approved by Adam (#7970).
pub const DEFAULT_UPDATE_MANIFEST_URL: Option<&str> = Some("https://downloads.rdio.sh/latest.json");

/// Compiled-in active Ed25519 release signing public key (base64), `release-27d5-6ceb-7bbe`. See
/// `docs/RELEASE-UPDATER-POLICY.md` before changing it: installed apps trust only what they shipped
/// with.
pub const DEFAULT_RELEASE_PUBKEY_B64: Option<&str> =
    Some("hJ9ot8gMBGHOl7KyTYINk7OhwV+R5F9Y762qPuUq1lg=");

/// Compiled-in backup Ed25519 release signing public key (base64), `release-4921-2990-309c`, for
/// seamless key rotation and emergency recovery without stranding existing installs.
pub const DEFAULT_BACKUP_RELEASE_PUBKEY_B64: Option<&str> =
    Some("/gPrGN9wXUTBL4QnW0J4dBl3M0+uEahcRHRmOxmPpOM=");

/// Recommended signed manifest lifetime (30 days from `published_at`).
pub const DEFAULT_MANIFEST_TTL_DAYS: i64 = 30;
/// Maximum manifest lifetime accepted by the client (45 days), blocking accidentally or
/// maliciously over-long manifest validity windows.
pub const MAX_MANIFEST_TTL_DAYS: i64 = 45;
/// Maximum tolerated forward clock skew on `published_at` (15 minutes).
const MAX_FUTURE_CLOCK_SKEW_MINS: i64 = 15;

/// Maximum accepted signed manifest JSON size (256 KiB).
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
/// Maximum accepted installer binary size (512 MiB).
pub const MAX_INSTALLER_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum number of HTTP redirects followed while checking/downloading updates.
const MAX_UPDATE_REDIRECTS: usize = 5;
/// Per-read stall timeout so slow steady downloads succeed while hung connections fail cleanly.
const STALL_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Typed errors produced during update checking, verification, or download.
#[derive(Debug, Error)]
pub enum UpdaterError {
    #[error("update feed URL is configured without a pinned Ed25519 release public key")]
    MissingReleasePubkey,

    #[error("unsafe or invalid update URL: {0}")]
    InvalidUrl(String),

    #[error("unsafe or invalid installer filename: {0}")]
    InvalidFilename(String),

    #[error("manifest cryptographic verification failed: {0}")]
    Crypto(#[from] CryptoError),

    #[error("invalid update manifest timestamp: {0}")]
    InvalidManifestTimestamp(String),

    #[error("update manifest expired at {expired_at}")]
    ManifestExpired { expired_at: String },

    #[error("no verified installer artifact published for this platform ({0})")]
    UnsupportedPlatform(String),

    #[error(
        "installer size invalid or mismatched (expected {expected} bytes, got {actual} bytes)"
    )]
    SizeMismatch { expected: u64, actual: u64 },

    #[error("update manifest exceeds maximum allowed size ({MAX_MANIFEST_BYTES} bytes)")]
    ManifestTooLarge,

    #[error("HTTP request failed: {0}")]
    Http(String),

    #[error("invalid manifest JSON: {0}")]
    InvalidManifestJson(String),

    #[error("local filesystem error: {0}")]
    Io(#[from] std::io::Error),
}

/// Configuration for the desktop signed updater.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdaterConfig {
    pub current_version: String,
    pub manifest_url: Option<String>,
    pub release_pubkey_b64: Option<String>,
    pub backup_release_pubkey_b64: Option<String>,
    pub platform_candidates: Vec<String>,
}

impl UpdaterConfig {
    /// Builds an `UpdaterConfig` from compiled defaults.
    ///
    /// Security rule: `RDIO_UPDATE_MANIFEST_URL`, `RDIO_UPDATE_PUBKEY_B64`, and
    /// `RDIO_UPDATE_BACKUP_PUBKEY_B64` are read ONLY in debug builds (`cfg!(debug_assertions)`).
    /// Release builds always use the compiled-in defaults so external environment variables can
    /// never enable updates or swap the signing keys.
    pub fn from_env(current_version: impl Into<String>) -> Self {
        let (env_url, env_key, env_backup_key) = if cfg!(debug_assertions) {
            (
                std::env::var(ENV_UPDATE_MANIFEST_URL).ok(),
                std::env::var(ENV_UPDATE_PUBKEY_B64).ok(),
                std::env::var(ENV_UPDATE_BACKUP_PUBKEY_B64).ok(),
            )
        } else {
            (None, None, None)
        };
        Self::from_sources_with_backup(
            current_version,
            cfg!(debug_assertions),
            env_url.as_deref(),
            env_key.as_deref(),
            env_backup_key.as_deref(),
        )
    }

    /// Deterministic constructor used by unit tests (single active env key override).
    pub fn from_sources(
        current_version: impl Into<String>,
        allow_env_override: bool,
        env_url: Option<&str>,
        env_key: Option<&str>,
    ) -> Self {
        Self::from_sources_with_backup(current_version, allow_env_override, env_url, env_key, None)
    }

    /// Deterministic constructor supporting both active and backup release public keys.
    pub fn from_sources_with_backup(
        current_version: impl Into<String>,
        allow_env_override: bool,
        env_url: Option<&str>,
        env_key: Option<&str>,
        env_backup_key: Option<&str>,
    ) -> Self {
        if !allow_env_override {
            return Self {
                current_version: current_version.into(),
                manifest_url: DEFAULT_UPDATE_MANIFEST_URL.map(str::to_owned),
                release_pubkey_b64: DEFAULT_RELEASE_PUBKEY_B64.map(str::to_owned),
                backup_release_pubkey_b64: DEFAULT_BACKUP_RELEASE_PUBKEY_B64.map(str::to_owned),
                platform_candidates: current_platform_keys(),
            };
        }

        let clean_url = env_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let manifest_url = clean_url.or_else(|| DEFAULT_UPDATE_MANIFEST_URL.map(str::to_owned));

        let clean_key = env_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let clean_backup = env_backup_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let is_loopback_target = manifest_url
            .as_deref()
            .and_then(|u| reqwest::Url::parse(u).ok())
            .is_some_and(|u| is_loopback_host(u.host_str()));

        let release_pubkey_b64 = match DEFAULT_RELEASE_PUBKEY_B64 {
            Some(compiled) if !is_loopback_target => Some(compiled.to_owned()),
            Some(compiled) => clean_key.or_else(|| Some(compiled.to_owned())),
            None => clean_key,
        };
        let backup_release_pubkey_b64 = match DEFAULT_BACKUP_RELEASE_PUBKEY_B64 {
            Some(compiled) if !is_loopback_target => Some(compiled.to_owned()),
            Some(compiled) => clean_backup.or_else(|| Some(compiled.to_owned())),
            None => clean_backup,
        };

        Self {
            current_version: current_version.into(),
            manifest_url,
            release_pubkey_b64,
            backup_release_pubkey_b64,
            platform_candidates: current_platform_keys(),
        }
    }

    /// Returns `true` when an update manifest URL has been configured.
    pub fn is_configured(&self) -> bool {
        self.manifest_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
    }

    /// Returns `true` when at least one release verifying key (active or backup) is configured.
    pub fn has_trusted_pubkey(&self) -> bool {
        self.release_pubkey_b64
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty())
            || self
                .backup_release_pubkey_b64
                .as_deref()
                .is_some_and(|k| !k.trim().is_empty())
    }

    /// Decodes all configured trusted release verifying keys (active + optional backup).
    /// Fails closed with `MissingReleasePubkey` when neither key is present.
    pub fn trusted_pubkeys(&self) -> Result<Vec<ReleaseVerifyingKey>, UpdaterError> {
        let mut keys = Vec::new();
        for raw in [
            self.release_pubkey_b64.as_deref(),
            self.backup_release_pubkey_b64.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let vk = decode_release_pubkey(trimmed)?;
            if !keys.contains(&vk) {
                keys.push(vk);
            }
        }
        if keys.is_empty() {
            return Err(UpdaterError::MissingReleasePubkey);
        }
        Ok(keys)
    }
}

/// Verified update candidate selected for the current OS and CPU architecture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedUpdateCandidate {
    pub version: String,
    pub published_at: String,
    pub expires_at: String,
    pub notes: String,
    pub key_id: String,
    pub platform: String,
    pub url: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub filename: String,
}

/// Result of checking for a signed desktop update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum UpdateCheckOutcome {
    /// No live update URL is configured (default until public release endpoint is approved).
    Disabled {
        current_version: String,
        reason: String,
    },
    /// Manifest verified cleanly; running version is already equal to or newer than published.
    UpToDate {
        current_version: String,
        latest_version: String,
        key_id: String,
    },
    /// A cryptographically verified newer release is available for this platform.
    Available {
        current_version: String,
        candidate: VerifiedUpdateCandidate,
    },
}

/// Ordered platform keys preferred for the host OS & CPU architecture.
pub fn current_platform_keys() -> Vec<String> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        vec!["macos-aarch64".to_owned(), "macos-universal".to_owned()]
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        vec!["macos-x86_64".to_owned(), "macos-universal".to_owned()]
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        vec!["windows-x86_64".to_owned()]
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        vec!["windows-aarch64".to_owned(), "windows-x86_64".to_owned()]
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        vec!["linux-x86_64".to_owned()]
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        vec!["linux-aarch64".to_owned(), "linux-x86_64".to_owned()]
    }
    #[cfg(not(any(
        all(
            target_os = "macos",
            any(target_arch = "aarch64", target_arch = "x86_64")
        ),
        all(
            target_os = "windows",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
    )))]
    {
        vec![format!(
            "{}-{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )]
    }
}

fn is_loopback_host(host: Option<&str>) -> bool {
    let Some(raw) = host else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    if matches!(lower.as_str(), "localhost" | "[::1]" | "::1") {
        return true;
    }
    let stripped = lower
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&lower);
    stripped
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Validates that an update manifest or installer URL uses HTTPS (or loopback HTTP for local tests)
/// and contains no embedded credentials or URL fragments.
pub fn validate_update_url(raw: &str) -> Result<reqwest::Url, UpdaterError> {
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|e| UpdaterError::InvalidUrl(format!("malformed URL: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(UpdaterError::InvalidUrl(
            "embedded credentials are not allowed".into(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(UpdaterError::InvalidUrl(
            "URL fragments are not allowed".into(),
        ));
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| UpdaterError::InvalidUrl("missing host".into()))?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if is_loopback_host(Some(host)) => Ok(parsed),
        "http" => Err(UpdaterError::InvalidUrl(
            "plain HTTP is only allowed for loopback local testing".into(),
        )),
        other => Err(UpdaterError::InvalidUrl(format!(
            "unsupported URL scheme: {other}"
        ))),
    }
}

/// Validates a single HTTP redirect hop: the destination must pass `validate_update_url`, and a
/// public (non-loopback) host is NEVER allowed to redirect to a loopback address on this computer.
pub fn validate_redirect_hop(
    previous: &reqwest::Url,
    next: &reqwest::Url,
) -> Result<(), UpdaterError> {
    let validated = validate_update_url(next.as_str())?;
    if !is_loopback_host(previous.host_str()) && is_loopback_host(validated.host_str()) {
        return Err(UpdaterError::InvalidUrl(
            "redirect from public host to loopback address is not allowed".into(),
        ));
    }
    Ok(())
}

/// Validates that an installer filename is a single safe path segment with an expected extension
/// for the target platform.
pub fn validate_artifact_filename(platform: &str, filename: &str) -> Result<(), UpdaterError> {
    let trimmed = filename.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(UpdaterError::InvalidFilename(
            "filename must be 1..=128 characters".into(),
        ));
    }
    if trimmed != filename
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(UpdaterError::InvalidFilename(format!(
            "disallowed characters in filename: {filename}"
        )));
    }

    let ext = Path::new(trimmed)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let ext_ok = if platform.starts_with("macos-") {
        matches!(ext.as_deref(), Some("dmg"))
    } else if platform.starts_with("windows-") {
        matches!(ext.as_deref(), Some("msi" | "exe"))
    } else {
        platform.starts_with("linux-") && matches!(ext.as_deref(), Some("appimage" | "deb"))
    };

    if !ext_ok {
        return Err(UpdaterError::InvalidFilename(format!(
            "extension not allowed for platform {platform}: {filename}"
        )));
    }
    Ok(())
}

/// Validates manifest `published_at` and `expires_at` against `now` to prevent indefinite replay
/// of stale update manifests and block over-long validity windows (> `MAX_MANIFEST_TTL_DAYS`).
pub fn validate_manifest_freshness(
    manifest: &UpdateManifest,
    now: Timestamp,
) -> Result<(), UpdaterError> {
    let published_at = Timestamp::parse_rfc3339(manifest.published_at.trim()).map_err(|e| {
        UpdaterError::InvalidManifestTimestamp(format!("invalid published_at: {e}"))
    })?;
    let expires_at = Timestamp::parse_rfc3339(manifest.expires_at.trim())
        .map_err(|e| UpdaterError::InvalidManifestTimestamp(format!("invalid expires_at: {e}")))?;

    if expires_at <= published_at {
        return Err(UpdaterError::InvalidManifestTimestamp(
            "expires_at must be strictly after published_at".into(),
        ));
    }
    if expires_at - published_at > TimeDuration::days(MAX_MANIFEST_TTL_DAYS) {
        return Err(UpdaterError::InvalidManifestTimestamp(format!(
            "manifest lifetime exceeds maximum allowed {MAX_MANIFEST_TTL_DAYS} days"
        )));
    }
    if published_at > now + TimeDuration::minutes(MAX_FUTURE_CLOCK_SKEW_MINS) {
        return Err(UpdaterError::InvalidManifestTimestamp(
            "published_at is too far in the future".into(),
        ));
    }
    if now >= expires_at {
        return Err(UpdaterError::ManifestExpired {
            expired_at: manifest.expires_at.clone(),
        });
    }
    Ok(())
}

/// Pure cryptographic verification, expiry enforcement, and platform selection over a
/// `SignedUpdateManifest` using one or more pinned release verifying keys (active + backup) at an
/// explicit `now` timestamp.
pub fn verify_and_select_update_with_keys_at(
    signed: &SignedUpdateManifest,
    trusted_pubkeys: &[ReleaseVerifyingKey],
    current_version: &str,
    platform_candidates: &[String],
    now: Timestamp,
) -> Result<UpdateCheckOutcome, UpdaterError> {
    let _ = verify_update_manifest_with_keys(signed, trusted_pubkeys)?;
    validate_manifest_freshness(&signed.manifest, now)?;

    if !is_newer_version(current_version, &signed.manifest.version)? {
        return Ok(UpdateCheckOutcome::UpToDate {
            current_version: current_version.to_owned(),
            latest_version: signed.manifest.version.clone(),
            key_id: signed.key_id.clone(),
        });
    }

    let selected: Option<(&str, &UpdatePlatformArtifact)> =
        platform_candidates.iter().find_map(|key| {
            signed
                .manifest
                .platforms
                .get(key)
                .map(|a| (key.as_str(), a))
        });

    let Some((platform, artifact)) = selected else {
        return Err(UpdaterError::UnsupportedPlatform(
            platform_candidates.join(", "),
        ));
    };

    validate_update_url(&artifact.url)?;
    validate_artifact_filename(platform, &artifact.filename)?;
    if artifact.size_bytes == 0 || artifact.size_bytes > MAX_INSTALLER_BYTES {
        return Err(UpdaterError::SizeMismatch {
            expected: artifact.size_bytes,
            actual: 0,
        });
    }
    let _ = decode_sha256_hex(&artifact.sha256_hex)?;

    Ok(UpdateCheckOutcome::Available {
        current_version: current_version.to_owned(),
        candidate: VerifiedUpdateCandidate {
            version: signed.manifest.version.clone(),
            published_at: signed.manifest.published_at.clone(),
            expires_at: signed.manifest.expires_at.clone(),
            notes: signed.manifest.notes.clone(),
            key_id: signed.key_id.clone(),
            platform: platform.to_owned(),
            url: artifact.url.clone(),
            sha256_hex: artifact.sha256_hex.to_ascii_lowercase(),
            size_bytes: artifact.size_bytes,
            filename: artifact.filename.clone(),
        },
    })
}

/// Pure cryptographic verification and platform selection over a `SignedUpdateManifest` against a
/// single pinned release verifying key at the current UTC time.
pub fn verify_and_select_update(
    signed: &SignedUpdateManifest,
    trusted_pubkey: &ReleaseVerifyingKey,
    current_version: &str,
    platform_candidates: &[String],
) -> Result<UpdateCheckOutcome, UpdaterError> {
    verify_and_select_update_with_keys_at(
        signed,
        &[*trusted_pubkey],
        current_version,
        platform_candidates,
        Timestamp::now(),
    )
}

/// Streams a local file from disk and verifies both exact byte size and constant-time SHA-256.
/// Used both after download and immediately before launching an installer to prevent TOCTOU.
pub fn verify_file_sha256(
    path: &Path,
    expected_size: u64,
    expected_sha256_hex: &str,
) -> Result<String, UpdaterError> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024].into_boxed_slice();
    let mut total: u64 = 0;

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > expected_size || total > MAX_INSTALLER_BYTES {
            return Err(UpdaterError::SizeMismatch {
                expected: expected_size,
                actual: total,
            });
        }
        hasher.update(&buf[..n]);
    }

    if total != expected_size {
        return Err(UpdaterError::SizeMismatch {
            expected: expected_size,
            actual: total,
        });
    }
    let digest: [u8; 32] = hasher.finalize().into();
    verify_artifact_sha256(&digest, expected_sha256_hex)?;
    Ok(encode_sha256_hex(&digest))
}

/// Streams a local installer file from disk, computing its lowercase 64-character SHA-256 hex
/// digest and exact byte length while enforcing `1..=MAX_INSTALLER_BYTES`.
pub fn hash_installer_file(path: &Path) -> Result<(String, u64), UpdaterError> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024].into_boxed_slice();
    let mut total: u64 = 0;

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_INSTALLER_BYTES {
            return Err(UpdaterError::SizeMismatch {
                expected: MAX_INSTALLER_BYTES,
                actual: total,
            });
        }
        hasher.update(&buf[..n]);
    }
    if total == 0 {
        return Err(UpdaterError::SizeMismatch {
            expected: 1,
            actual: 0,
        });
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((encode_sha256_hex(&digest), total))
}

fn build_http_client() -> Result<reqwest::Client, UpdaterError> {
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_UPDATE_REDIRECTS {
            return attempt.error(UpdaterError::InvalidUrl("too many update redirects".into()));
        }
        if let Some(prev) = attempt.previous().last() {
            if let Err(err) = validate_redirect_hop(prev, attempt.url()) {
                return attempt.error(err);
            }
        } else if let Err(err) = validate_update_url(attempt.url().as_str()) {
            return attempt.error(err);
        }
        attempt.follow()
    });

    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(STALL_READ_TIMEOUT)
        .redirect(redirect_policy)
        .user_agent(concat!("rdio-desktop/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| UpdaterError::Http(e.to_string()))
}

/// Fetches and cryptographically verifies the signed desktop update manifest.
///
/// When `config.manifest_url` is `None`, returns `UpdateCheckOutcome::Disabled` immediately
/// without making any network request.
pub async fn check_for_update(config: &UpdaterConfig) -> Result<UpdateCheckOutcome, UpdaterError> {
    let Some(raw_url) = config
        .manifest_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(UpdateCheckOutcome::Disabled {
            current_version: config.current_version.clone(),
            reason: "Updates are turned off for now.".to_owned(),
        });
    };

    let trusted_pubkeys = config.trusted_pubkeys()?;
    let url = validate_update_url(raw_url)?;

    let client = build_http_client()?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| UpdaterError::Http(e.to_string()))?;

    validate_update_url(resp.url().as_str())?;

    if !resp.status().is_success() {
        return Err(UpdaterError::Http(format!(
            "manifest endpoint returned HTTP {}",
            resp.status()
        )));
    }

    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| UpdaterError::Http(e.to_string()))?;
        if body.len().saturating_add(bytes.len()) > MAX_MANIFEST_BYTES {
            return Err(UpdaterError::ManifestTooLarge);
        }
        body.extend_from_slice(&bytes);
    }

    let signed: SignedUpdateManifest = serde_json::from_slice(&body)
        .map_err(|e| UpdaterError::InvalidManifestJson(e.to_string()))?;

    verify_and_select_update_with_keys_at(
        &signed,
        &trusted_pubkeys,
        &config.current_version,
        &config.platform_candidates,
        Timestamp::now(),
    )
}

/// Downloads a previously Ed25519-verified update candidate into `updates_dir/<filename>`,
/// streaming SHA-256 verification and exact byte-length enforcement before atomic rename.
///
/// `on_progress` receives the bytes written so far after each chunk. It is not called when a
/// verified copy is already on disk.
pub async fn download_verified_update(
    candidate: &VerifiedUpdateCandidate,
    updates_dir: &Path,
    mut on_progress: impl FnMut(u64) + Send,
) -> Result<PathBuf, UpdaterError> {
    let url = validate_update_url(&candidate.url)?;
    validate_artifact_filename(&candidate.platform, &candidate.filename)?;
    if candidate.size_bytes == 0 || candidate.size_bytes > MAX_INSTALLER_BYTES {
        return Err(UpdaterError::SizeMismatch {
            expected: candidate.size_bytes,
            actual: 0,
        });
    }
    let _ = decode_sha256_hex(&candidate.sha256_hex)?;

    tokio::fs::create_dir_all(updates_dir).await?;
    let final_path = updates_dir.join(&candidate.filename);

    // Re-check any existing file on a blocking worker thread so large files never block the runtime.
    if tokio::fs::metadata(&final_path)
        .await
        .is_ok_and(|m| m.is_file())
    {
        let check_path = final_path.clone();
        let expected_size = candidate.size_bytes;
        let expected_sha = candidate.sha256_hex.clone();
        let already_valid = tokio::task::spawn_blocking(move || {
            verify_file_sha256(&check_path, expected_size, &expected_sha).is_ok()
        })
        .await
        .unwrap_or(false);
        if already_valid {
            return Ok(final_path);
        }
    }

    let part_path = updates_dir.join(format!("{}.part.{}", candidate.filename, Uuid::now_v7()));
    let client = build_http_client()?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| UpdaterError::Http(e.to_string()))?;

    validate_update_url(resp.url().as_str())?;

    if !resp.status().is_success() {
        return Err(UpdaterError::Http(format!(
            "installer download returned HTTP {}",
            resp.status()
        )));
    }

    let write_res: Result<[u8; 32], UpdaterError> = async {
        let mut file = tokio::fs::File::create(&part_path).await?;
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        let mut stream = resp.bytes_stream();

        while let Some(chunk) = stream.next().await {
            let bytes = chunk.map_err(|e| UpdaterError::Http(e.to_string()))?;
            total = total.saturating_add(bytes.len() as u64);
            if total > candidate.size_bytes || total > MAX_INSTALLER_BYTES {
                return Err(UpdaterError::SizeMismatch {
                    expected: candidate.size_bytes,
                    actual: total,
                });
            }
            hasher.update(&bytes);
            file.write_all(&bytes).await?;
            on_progress(total);
        }
        file.flush().await?;
        file.sync_all().await?;

        if total != candidate.size_bytes {
            return Err(UpdaterError::SizeMismatch {
                expected: candidate.size_bytes,
                actual: total,
            });
        }
        Ok(hasher.finalize().into())
    }
    .await;

    let digest = match write_res {
        Ok(d) => d,
        Err(err) => {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(err);
        }
    };

    if let Err(err) = verify_artifact_sha256(&digest, &candidate.sha256_hex) {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(UpdaterError::Crypto(err));
    }

    if let Err(err) = tokio::fs::rename(&part_path, &final_path).await {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(UpdaterError::Io(err));
    }

    Ok(final_path)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;

    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use rdio_crypto::{
        generate_release_signing_key, sign_update_manifest, ReleaseSigningKey, UpdateManifest,
    };

    use super::*;

    fn signed_sample_at(
        sk: &ReleaseSigningKey,
        version: &str,
        installer_bytes: &[u8],
        published_at: Timestamp,
        expires_at: Timestamp,
    ) -> SignedUpdateManifest {
        let digest: [u8; 32] = Sha256::digest(installer_bytes).into();
        let sha = encode_sha256_hex(&digest);
        let mut platforms = BTreeMap::new();
        platforms.insert(
            "macos-universal".into(),
            UpdatePlatformArtifact {
                url: "https://downloads.rdio.sh/v0.2.0/rdio_0.2.0_universal.dmg".into(),
                sha256_hex: sha.clone(),
                size_bytes: installer_bytes.len() as u64,
                filename: "rdio_0.2.0_universal.dmg".into(),
            },
        );
        platforms.insert(
            "windows-x86_64".into(),
            UpdatePlatformArtifact {
                url: "https://downloads.rdio.sh/v0.2.0/rdio_0.2.0_x64-setup.exe".into(),
                sha256_hex: sha,
                size_bytes: installer_bytes.len() as u64,
                filename: "rdio_0.2.0_x64-setup.exe".into(),
            },
        );
        sign_update_manifest(
            UpdateManifest {
                version: version.into(),
                published_at: published_at.to_rfc3339(),
                expires_at: expires_at.to_rfc3339(),
                notes: "Signed updater & approval notifications".into(),
                platforms,
            },
            sk,
        )
    }

    fn signed_sample(
        sk: &ReleaseSigningKey,
        version: &str,
        installer_bytes: &[u8],
    ) -> SignedUpdateManifest {
        let now = Timestamp::now();
        signed_sample_at(
            sk,
            version,
            installer_bytes,
            now - TimeDuration::minutes(5),
            now + TimeDuration::days(DEFAULT_MANIFEST_TTL_DAYS),
        )
    }

    #[test]
    fn release_mode_ignores_env_overrides() {
        let sk = generate_release_signing_key();
        let backup_sk = generate_release_signing_key();
        let key_b64 = B64.encode(sk.verifying_key().to_bytes());
        let backup_b64 = B64.encode(backup_sk.verifying_key().to_bytes());
        // Release mode (allow_env_override = false) MUST ignore external env URL and both keys.
        let release_cfg = UpdaterConfig::from_sources_with_backup(
            "0.1.0",
            false,
            Some("https://attacker.example/latest.json"),
            Some(&key_b64),
            Some(&backup_b64),
        );
        assert_eq!(
            release_cfg.manifest_url.as_deref(),
            DEFAULT_UPDATE_MANIFEST_URL
        );
        assert_eq!(
            release_cfg.release_pubkey_b64.as_deref(),
            DEFAULT_RELEASE_PUBKEY_B64
        );
        assert_eq!(
            release_cfg.backup_release_pubkey_b64.as_deref(),
            DEFAULT_BACKUP_RELEASE_PUBKEY_B64
        );

        // Debug mode (allow_env_override = true) allows local test overrides for active + backup keys.
        let debug_cfg = UpdaterConfig::from_sources_with_backup(
            "0.1.0",
            true,
            Some("http://127.0.0.1:8080/latest.json"),
            Some(&key_b64),
            Some(&backup_b64),
        );
        assert!(debug_cfg.is_configured());
        assert!(debug_cfg.has_trusted_pubkey());
        assert_eq!(
            debug_cfg.release_pubkey_b64.as_deref(),
            Some(key_b64.as_str())
        );
        assert_eq!(
            debug_cfg.backup_release_pubkey_b64.as_deref(),
            Some(backup_b64.as_str())
        );
        assert_eq!(debug_cfg.trusted_pubkeys().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn disabled_config_makes_zero_network_calls() {
        let cfg = UpdaterConfig {
            current_version: "0.1.0".into(),
            manifest_url: None,
            release_pubkey_b64: None,
            backup_release_pubkey_b64: None,
            platform_candidates: vec!["macos-universal".into()],
        };
        let out = check_for_update(&cfg).await.unwrap();
        assert!(matches!(out, UpdateCheckOutcome::Disabled { .. }));
    }

    #[tokio::test]
    async fn configured_url_without_pinned_pubkey_fails_closed() {
        let cfg = UpdaterConfig {
            current_version: "0.1.0".into(),
            manifest_url: Some("https://downloads.rdio.sh/latest.json".into()),
            release_pubkey_b64: None,
            backup_release_pubkey_b64: None,
            platform_candidates: vec!["macos-universal".into()],
        };
        let err = check_for_update(&cfg).await.unwrap_err();
        assert!(matches!(err, UpdaterError::MissingReleasePubkey));
    }

    #[test]
    fn url_validation_and_redirect_hops_block_http_downgrade_and_public_to_loopback() {
        assert!(validate_update_url("https://downloads.rdio.sh/latest.json").is_ok());
        assert!(validate_update_url("http://127.0.0.1:8080/latest.json").is_ok());
        assert!(validate_update_url("http://localhost:8080/latest.json").is_ok());
        assert!(validate_update_url("http://[::1]:8080/latest.json").is_ok());

        assert!(validate_update_url("http://downloads.rdio.sh/latest.json").is_err());
        assert!(validate_update_url("file:///etc/passwd").is_err());
        assert!(validate_update_url("https://user:pass@downloads.rdio.sh/latest.json").is_err());
        assert!(validate_update_url("https://downloads.rdio.sh/latest.json#frag").is_err());

        let pub_a = reqwest::Url::parse("https://downloads.rdio.sh/latest.json").unwrap();
        let pub_b = reqwest::Url::parse("https://cdn.rdio.sh/v0.2.0/rdio.dmg").unwrap();
        let http_pub = reqwest::Url::parse("http://cdn.rdio.sh/v0.2.0/rdio.dmg").unwrap();
        let local_ip = reqwest::Url::parse("https://127.0.0.1:4190/mcp").unwrap();
        let local_name = reqwest::Url::parse("http://localhost:4190/mcp").unwrap();
        let local_v6 = reqwest::Url::parse("https://[::1]:4190/mcp").unwrap();
        let local_alt = reqwest::Url::parse("http://127.0.0.2:8080/rdio.dmg").unwrap();

        assert!(validate_redirect_hop(&pub_a, &pub_b).is_ok());
        assert!(validate_redirect_hop(&pub_a, &http_pub).is_err());
        assert!(validate_redirect_hop(&pub_a, &local_ip).is_err());
        assert!(validate_redirect_hop(&pub_a, &local_name).is_err());
        assert!(validate_redirect_hop(&pub_a, &local_v6).is_err());
        assert!(validate_redirect_hop(&pub_a, &local_alt).is_err());
        // Local-to-local redirect in debug tests remains allowed.
        assert!(validate_redirect_hop(&local_name, &local_alt).is_ok());
    }

    #[test]
    fn filename_validation_blocks_traversal_and_wrong_os_extensions() {
        assert!(validate_artifact_filename("macos-universal", "rdio_0.2.0_universal.dmg").is_ok());
        assert!(validate_artifact_filename("windows-x86_64", "rdio_0.2.0_x64-setup.exe").is_ok());
        assert!(validate_artifact_filename("windows-x86_64", "rdio_0.2.0_x64_en-US.msi").is_ok());

        assert!(validate_artifact_filename("macos-universal", "../evil.dmg").is_err());
        assert!(validate_artifact_filename("macos-universal", "rdio.exe").is_err());
        assert!(validate_artifact_filename("windows-x86_64", "rdio.dmg").is_err());
        assert!(validate_artifact_filename("windows-x86_64", "rdio.ps1").is_err());
        assert!(validate_artifact_filename("macos-aarch64", ".hidden.dmg").is_err());
    }

    #[test]
    fn verify_and_select_accepts_signed_upgrade_and_blocks_tamper_or_downgrade() {
        let sk = generate_release_signing_key();
        let vk = sk.verifying_key();
        let signed = signed_sample(&sk, "0.2.0", b"fake-dmg-bytes");

        let out = verify_and_select_update(
            &signed,
            &vk,
            "0.1.0",
            &["macos-aarch64".into(), "macos-universal".into()],
        )
        .unwrap();
        let UpdateCheckOutcome::Available { candidate, .. } = out else {
            unreachable!("expected Available outcome");
        };
        assert_eq!(candidate.version, "0.2.0");
        assert_eq!(candidate.platform, "macos-universal");
        assert_eq!(candidate.filename, "rdio_0.2.0_universal.dmg");

        assert!(matches!(
            verify_and_select_update(&signed, &vk, "0.2.0", &["macos-universal".into()]).unwrap(),
            UpdateCheckOutcome::UpToDate { .. }
        ));
        assert!(matches!(
            verify_and_select_update(&signed, &vk, "0.3.0", &["macos-universal".into()]).unwrap(),
            UpdateCheckOutcome::UpToDate { .. }
        ));

        let mut tampered = signed;
        tampered
            .manifest
            .platforms
            .get_mut("macos-universal")
            .unwrap()
            .url = "https://attacker.example/rdio.dmg".into();
        let err = verify_and_select_update(&tampered, &vk, "0.1.0", &["macos-universal".into()])
            .unwrap_err();
        assert!(matches!(
            err,
            UpdaterError::Crypto(CryptoError::SignatureVerificationFailed)
        ));

        let b64 = B64.encode(vk.to_bytes());
        assert_eq!(decode_release_pubkey(&b64).unwrap(), vk);
    }

    #[test]
    fn manifest_expiry_and_dual_key_rotation_enforced() {
        let active_sk = generate_release_signing_key();
        let backup_sk = generate_release_signing_key();
        let attacker_sk = generate_release_signing_key();
        let keyring = [active_sk.verifying_key(), backup_sk.verifying_key()];
        let platforms = vec!["macos-universal".into()];

        let published = Timestamp::parse_rfc3339("2026-12-01T00:00:00Z").unwrap();
        let expires = published + TimeDuration::days(DEFAULT_MANIFEST_TTL_DAYS);

        // Signed with backup key -> accepted within the 30-day window.
        let backup_signed = signed_sample_at(&backup_sk, "0.2.0", b"dmg", published, expires);
        let within_window = published + TimeDuration::days(29);
        assert!(matches!(
            verify_and_select_update_with_keys_at(
                &backup_signed,
                &keyring,
                "0.1.0",
                &platforms,
                within_window,
            )
            .unwrap(),
            UpdateCheckOutcome::Available { .. }
        ));

        // Same valid signature rejected once the 30-day expiry passes (replay defense).
        let after_expiry = expires + TimeDuration::seconds(1);
        assert!(matches!(
            verify_and_select_update_with_keys_at(
                &backup_signed,
                &keyring,
                "0.1.0",
                &platforms,
                after_expiry,
            )
            .unwrap_err(),
            UpdaterError::ManifestExpired { .. }
        ));

        // Manifest with over-long TTL (> 45 days) rejected.
        let too_long = signed_sample_at(
            &active_sk,
            "0.2.0",
            b"dmg",
            published,
            published + TimeDuration::days(MAX_MANIFEST_TTL_DAYS + 1),
        );
        assert!(matches!(
            verify_and_select_update_with_keys_at(
                &too_long,
                &keyring,
                "0.1.0",
                &platforms,
                within_window,
            )
            .unwrap_err(),
            UpdaterError::InvalidManifestTimestamp(_)
        ));

        // Far-future published_at rejected.
        let future_pub = signed_sample_at(
            &active_sk,
            "0.2.0",
            b"dmg",
            within_window + TimeDuration::hours(2),
            within_window + TimeDuration::days(10),
        );
        assert!(matches!(
            verify_and_select_update_with_keys_at(
                &future_pub,
                &keyring,
                "0.1.0",
                &platforms,
                within_window,
            )
            .unwrap_err(),
            UpdaterError::InvalidManifestTimestamp(_)
        ));

        // Untrusted third key fails with Crypto error before freshness checks.
        let untrusted = signed_sample_at(&attacker_sk, "0.2.0", b"dmg", published, expires);
        assert!(matches!(
            verify_and_select_update_with_keys_at(
                &untrusted,
                &keyring,
                "0.1.0",
                &platforms,
                after_expiry,
            )
            .unwrap_err(),
            UpdaterError::Crypto(CryptoError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn verify_file_sha256_detects_tampering_and_size_mismatch() {
        let dir = std::env::temp_dir().join(format!("rdio-updater-test-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("rdio_0.2.0_universal.dmg");
        let bytes = b"signed-rdio-dmg-payload-bytes";
        std::fs::write(&file, bytes).unwrap();

        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let hex = encode_sha256_hex(&digest);

        assert_eq!(
            verify_file_sha256(&file, bytes.len() as u64, &hex).unwrap(),
            hex
        );

        assert!(matches!(
            verify_file_sha256(&file, bytes.len() as u64 + 1, &hex),
            Err(UpdaterError::SizeMismatch { .. })
        ));

        let mut tampered = bytes.to_vec();
        tampered[0] ^= 0x01;
        std::fs::write(&file, &tampered).unwrap();
        assert!(matches!(
            verify_file_sha256(&file, tampered.len() as u64, &hex),
            Err(UpdaterError::Crypto(CryptoError::IntegrityMismatch))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn download_reports_progress_up_to_the_full_size() {
        use tokio::io::AsyncReadExt as _;

        let body = vec![7u8; 200_000];
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let served = body.clone();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 2048];
            let _ = socket.read(&mut request).await.unwrap();
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                served.len()
            );
            socket.write_all(head.as_bytes()).await.unwrap();
            socket.write_all(&served).await.unwrap();
        });

        let digest: [u8; 32] = Sha256::digest(&body).into();
        let candidate = VerifiedUpdateCandidate {
            version: "0.2.0".into(),
            published_at: "2026-12-28T19:00:00Z".into(),
            expires_at: "2027-01-27T19:00:00Z".into(),
            notes: String::new(),
            key_id: "release-test".into(),
            platform: "macos-universal".into(),
            url: format!("http://{addr}/rdio.dmg"),
            sha256_hex: encode_sha256_hex(&digest),
            size_bytes: body.len() as u64,
            filename: "rdio.dmg".into(),
        };
        let dir = std::env::temp_dir().join(format!("rdio-progress-{}", Uuid::now_v7()));

        let mut seen = Vec::new();
        let path = download_verified_update(&candidate, &dir, |bytes| seen.push(bytes))
            .await
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert_eq!(seen.last(), Some(&candidate.size_bytes));
        assert!(seen.windows(2).all(|w| w[0] < w[1]));

        // The verified copy on disk is reused, so nothing is downloaded again.
        let mut again = 0;
        download_verified_update(&candidate, &dir, |_| again += 1)
            .await
            .unwrap();
        assert_eq!(again, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

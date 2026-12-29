//! Public "What's New" feed client, local disk cache, and media validator for the Mac app.
//!
//! Security invariants:
//! - Out of the box, `DEFAULT_WHATS_NEW_BASE_URL` is `None` so release builds make zero outbound
//!   requests until the owner explicitly approves enabling the live feed endpoint.
//! - Environment override (`RDIO_WHATS_NEW_URL`) is honored ONLY in debug builds
//!   (`cfg!(debug_assertions)`). Release builds ignore it.
//! - Requests use a dedicated ephemeral HTTP client with redirects refused, cookies disabled,
//!   strict timeouts, and zero auth/account/workspace/device headers.
//! - Public base URLs must use HTTPS (`http://` is allowed only for loopback in local tests).
//! - Media URLs must match `^/api/whats-new/media/<canonical-uuid>$`, are resolved strictly
//!   against the pinned base origin, are capped at 10 MB, and are validated by both Content-Type
//!   and magic bytes before atomic persistence under UUID-only filenames.
//! - All text fields (`title`, `text`, `media.description`) are plain text only.
//! - On HTTP `410`, all cached posts, cursor, `ETag`, and media files are purged before resyncing.
//!   On HTTP `404` (portal off) or any other error, existing cached posts are preserved silently.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    time::Duration,
};

use futures_util::StreamExt as _;
use reqwest::{header, redirect, StatusCode, Url};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::AsyncWriteExt as _;
use uuid::Uuid;

/// Debug-only environment variable to point What's New at a local or staging web server.
pub const ENV_WHATS_NEW_URL: &str = "RDIO_WHATS_NEW_URL";

/// Compiled-in live What's New origin. Intentionally `None` until Adam explicitly approves
/// turning the public release feed on.
pub const DEFAULT_WHATS_NEW_BASE_URL: Option<&str> = None;

/// Relative feed endpoint served by `apps/web/admin/feed.mjs`.
pub const WHATS_NEW_FEED_ROUTE: &str = "/api/whats-new";

/// Required prefix for every published media URL in the feed.
pub const WHATS_NEW_MEDIA_PREFIX: &str = "/api/whats-new/media/";

/// Supported wire format version (`apps/web/admin/feed.mjs`).
pub const WHATS_NEW_FEED_FORMAT: u32 = 1;

/// Maximum accepted JSON response size per feed page (1 MiB).
pub const MAX_WHATS_NEW_FEED_BYTES: usize = 1024 * 1024;

/// Maximum accepted media file size (10 MB, matching `apps/web/admin/page/limits.js`).
pub const MAX_WHATS_NEW_MEDIA_BYTES: usize = 10_000_000;

/// Maximum number of paginated pages fetched in a single sync pass.
pub const MAX_WHATS_NEW_SYNC_PAGES: usize = 20;

/// Maximum number of published posts retained locally.
pub const MAX_WHATS_NEW_STORED_POSTS: usize = 200;

/// Defensive ceilings above portal input limits (`74 / 320 / 160` chars).
const MAX_TITLE_CHARS: usize = 200;
const MAX_TEXT_CHARS: usize = 2_000;
const MAX_MEDIA_DESCRIPTION_CHARS: usize = 500;
const MAX_CURSOR_LEN: usize = 128;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MEDIA_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Typed errors produced while configuring, syncing, or caching What's New posts.
#[derive(Debug, Error)]
pub enum WhatsNewError {
    #[error("invalid What's New URL: {0}")]
    InvalidUrl(String),

    #[error("invalid What's New media reference: {0}")]
    InvalidMedia(String),

    #[error("What's New feed response exceeded size limit")]
    ResponseTooLarge,

    #[error("What's New media exceeded 10 MB size limit")]
    MediaTooLarge,

    #[error("What's New media type did not match its bytes")]
    MediaTypeMismatch,

    #[error("What's New feed format {0} is not supported")]
    UnsupportedFormat(u32),

    #[error("What's New HTTP request failed: {0}")]
    Http(String),

    #[error("invalid What's New JSON: {0}")]
    InvalidJson(String),

    #[error("What's New storage error: {0}")]
    Io(#[from] std::io::Error),
}

/// Allowed media MIME types served by `/api/whats-new/media/:id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WhatsNewMediaType {
    #[serde(rename = "image/png")]
    Png,
    #[serde(rename = "image/jpeg")]
    Jpeg,
    #[serde(rename = "image/gif")]
    Gif,
    #[serde(rename = "video/mp4")]
    Mp4,
}

impl WhatsNewMediaType {
    /// Parses an exact allowed MIME type string (ignoring optional charset/parameters).
    #[must_use]
    pub fn from_mime(raw: &str) -> Option<Self> {
        let base = raw.split(';').next()?.trim().to_ascii_lowercase();
        match base.as_str() {
            "image/png" => Some(Self::Png),
            "image/jpeg" => Some(Self::Jpeg),
            "image/gif" => Some(Self::Gif),
            "video/mp4" => Some(Self::Mp4),
            _ => None,
        }
    }

    /// Canonical MIME type string.
    #[must_use]
    pub const fn mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Gif => "image/gif",
            Self::Mp4 => "video/mp4",
        }
    }

    /// Safe fixed file extension for UUID-only local media files.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpg",
            Self::Gif => "gif",
            Self::Mp4 => "mp4",
        }
    }

    /// Returns `true` for MP4 video media.
    #[must_use]
    pub const fn is_video(self) -> bool {
        matches!(self, Self::Mp4)
    }

    /// Sniffs file magic bytes matching `apps/web/admin/media-type.mjs`.
    #[must_use]
    pub fn detect(bytes: &[u8]) -> Option<Self> {
        if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
            return Some(Self::Png);
        }
        if bytes.len() >= 3 && bytes[0] == 0xff && bytes[1] == 0xd8 && bytes[2] == 0xff {
            return Some(Self::Jpeg);
        }
        if bytes.len() >= 6 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") {
            return Some(Self::Gif);
        }
        if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
            return Some(Self::Mp4);
        }
        None
    }
}

/// Configuration for the What's New feed client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhatsNewConfig {
    pub platform: String,
    pub base_url: Option<String>,
}

impl WhatsNewConfig {
    /// Builds a config for `platform` (`"mac"` or `"iphone"`).
    ///
    /// Security rule: `RDIO_WHATS_NEW_URL` is read ONLY in debug builds (`cfg!(debug_assertions)`).
    /// Release builds always use `DEFAULT_WHATS_NEW_BASE_URL` (`None` until approved).
    #[must_use]
    pub fn from_env(platform: impl Into<String>) -> Self {
        let env_url = if cfg!(debug_assertions) {
            std::env::var(ENV_WHATS_NEW_URL).ok()
        } else {
            None
        };
        Self::from_sources(platform, cfg!(debug_assertions), env_url.as_deref())
    }

    /// Pure constructor for unit tests.
    #[must_use]
    pub fn from_sources(
        platform: impl Into<String>,
        allow_env_override: bool,
        env_url: Option<&str>,
    ) -> Self {
        let base_url = if allow_env_override {
            env_url
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| DEFAULT_WHATS_NEW_BASE_URL.map(str::to_owned))
        } else {
            DEFAULT_WHATS_NEW_BASE_URL.map(str::to_owned)
        };
        Self {
            platform: platform.into(),
            base_url,
        }
    }

    /// Returns `true` when a valid base URL is configured.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.base_url
            .as_deref()
            .and_then(|u| validate_whats_new_base_url(u).ok())
            .is_some()
    }
}

fn is_loopback_host(host: Option<&str>) -> bool {
    matches!(host, Some("127.0.0.1" | "localhost" | "::1" | "[::1]"))
}

/// Validates and normalizes the feed origin (`https://rdio.sh`, or loopback `http://` in tests).
pub fn validate_whats_new_base_url(raw: &str) -> Result<Url, WhatsNewError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WhatsNewError::InvalidUrl("empty URL".to_owned()));
    }
    let mut url = Url::parse(trimmed).map_err(|e| WhatsNewError::InvalidUrl(e.to_string()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(WhatsNewError::InvalidUrl(
            "credentials in URL are forbidden".to_owned(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(WhatsNewError::InvalidUrl(
            "query and fragment are forbidden on base URL".to_owned(),
        ));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(WhatsNewError::InvalidUrl("missing host".to_owned()));
    }
    match url.scheme() {
        "https" => {}
        "http" if is_loopback_host(url.host_str()) => {}
        other => {
            return Err(WhatsNewError::InvalidUrl(format!(
                "scheme '{other}' is not allowed"
            )));
        }
    }
    if !matches!(url.path(), "" | "/") {
        return Err(WhatsNewError::InvalidUrl(
            "base URL must be an origin without a path".to_owned(),
        ));
    }
    url.set_path("");
    Ok(url)
}

/// Validates a relative media URL (`^/api/whats-new/media/<canonical-uuid>$`) and returns the
/// canonical lowercase UUID string.
pub fn extract_whats_new_media_id(relative_url: &str) -> Result<String, WhatsNewError> {
    let Some(rest) = relative_url.strip_prefix(WHATS_NEW_MEDIA_PREFIX) else {
        return Err(WhatsNewError::InvalidMedia(
            "media URL must start with /api/whats-new/media/".to_owned(),
        ));
    };
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('\\') {
        return Err(WhatsNewError::InvalidMedia(
            "media ID contains forbidden characters".to_owned(),
        ));
    }
    let parsed = Uuid::parse_str(rest)
        .map_err(|_| WhatsNewError::InvalidMedia("media ID must be a UUID".to_owned()))?;
    let canonical = parsed.hyphenated().to_string();
    if rest != canonical {
        return Err(WhatsNewError::InvalidMedia(
            "media ID must be canonical lowercase hyphenated UUID".to_owned(),
        ));
    }
    Ok(canonical)
}

/// Media metadata stored for a published post.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhatsNewMedia {
    pub id: String,
    pub url: String,
    #[serde(rename = "type")]
    pub media_type: WhatsNewMediaType,
    pub size: usize,
    pub description: String,
}

/// A published What's New post stored locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhatsNewPost {
    pub id: String,
    pub revision: u64,
    pub title: String,
    pub text: String,
    pub platforms: Vec<String>,
    pub media: Option<WhatsNewMedia>,
    pub published_at: String,
}

/// Wire JSON for a media object returned by `GET /api/whats-new`.
#[derive(Debug, Clone, Deserialize)]
struct WireMedia {
    url: String,
    #[serde(rename = "type")]
    media_type: String,
    size: usize,
    description: String,
}

/// Wire JSON for a single feed item (`published`, `withdrawn`, or unknown future state).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireFeedItem {
    id: String,
    #[serde(default)]
    revision: u64,
    state: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    platforms: Vec<String>,
    #[serde(default)]
    media: Option<WireMedia>,
    #[serde(default)]
    published_at: Option<String>,
}

/// Wire JSON for one page from `GET /api/whats-new`.
#[derive(Debug, Clone, Deserialize)]
struct WireFeedPage {
    format: u32,
    items: Vec<WireFeedItem>,
    cursor: String,
    more: bool,
}

/// Persisted local state for one platform's What's New feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhatsNewState {
    pub version: u32,
    pub platform: String,
    pub cursor: Option<String>,
    pub etag: Option<String>,
    pub posts: Vec<WhatsNewPost>,
    pub seen_ids: Vec<String>,
}

impl WhatsNewState {
    #[must_use]
    pub fn empty(platform: impl Into<String>) -> Self {
        Self {
            version: 1,
            platform: platform.into(),
            cursor: None,
            etag: None,
            posts: Vec::new(),
            seen_ids: Vec::new(),
        }
    }

    /// Number of currently stored published posts not yet seen by the user.
    #[must_use]
    pub fn unread_count(&self) -> usize {
        let seen: HashSet<&str> = self.seen_ids.iter().map(String::as_str).collect();
        self.posts
            .iter()
            .filter(|post| !seen.contains(post.id.as_str()))
            .count()
    }

    /// Marks every currently stored post as read, pruning stale seen IDs.
    pub fn mark_all_read(&mut self) -> bool {
        let before = self.unread_count();
        self.seen_ids = self.posts.iter().map(|p| p.id.clone()).collect();
        before > 0
    }

    fn sort_and_prune(&mut self) -> Vec<(String, WhatsNewMediaType)> {
        self.posts.sort_by(|a, b| {
            b.published_at
                .cmp(&a.published_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        let mut removed = Vec::new();
        if self.posts.len() > MAX_WHATS_NEW_STORED_POSTS {
            for post in self.posts.drain(MAX_WHATS_NEW_STORED_POSTS..) {
                if let Some(media) = post.media {
                    removed.push((media.id, media.media_type));
                }
            }
        }
        let active_ids: HashSet<&str> = self.posts.iter().map(|p| p.id.as_str()).collect();
        self.seen_ids.retain(|id| active_ids.contains(id.as_str()));
        removed
    }

    fn apply_wire_page(
        &mut self,
        page: WireFeedPage,
    ) -> Result<Vec<(String, WhatsNewMediaType)>, WhatsNewError> {
        if page.format != WHATS_NEW_FEED_FORMAT {
            return Err(WhatsNewError::UnsupportedFormat(page.format));
        }
        if page.cursor.is_empty() || page.cursor.len() > MAX_CURSOR_LEN {
            return Err(WhatsNewError::InvalidJson("invalid cursor".to_owned()));
        }

        let mut by_id: HashMap<String, WhatsNewPost> = self
            .posts
            .drain(..)
            .map(|post| (post.id.clone(), post))
            .collect();
        let mut candidates_to_purge: Vec<(String, WhatsNewMediaType)> = Vec::new();

        for item in page.items {
            let id = item.id.trim().to_owned();
            if id.is_empty() || id.len() > 128 {
                continue;
            }
            match item.state.as_str() {
                "withdrawn" => {
                    if let Some(existing) = by_id.remove(&id) {
                        if let Some(media) = existing.media {
                            candidates_to_purge.push((media.id, media.media_type));
                        }
                    }
                }
                "published" => {
                    let Some(post) = parse_published_item(&id, item) else {
                        continue;
                    };
                    if let Some(existing) = by_id.get(&id) {
                        if post.revision < existing.revision {
                            continue;
                        }
                        if let Some(old_media) = &existing.media {
                            let same = post.media.as_ref().is_some_and(|m| m.id == old_media.id);
                            if !same {
                                candidates_to_purge
                                    .push((old_media.id.clone(), old_media.media_type));
                            }
                        }
                    }
                    by_id.insert(post.id.clone(), post);
                }
                _ => {
                    // Forward compatibility: ignore unknown future states cleanly.
                }
            }
        }

        self.posts = by_id.into_values().collect();
        candidates_to_purge.extend(self.sort_and_prune());
        self.cursor = Some(page.cursor);

        // Keep any media file still referenced by another active post.
        let active_media: HashSet<&str> = self
            .posts
            .iter()
            .filter_map(|p| p.media.as_ref().map(|m| m.id.as_str()))
            .collect();
        candidates_to_purge.retain(|(id, _)| !active_media.contains(id.as_str()));
        Ok(candidates_to_purge)
    }
}

fn parse_published_item(id: &str, item: WireFeedItem) -> Option<WhatsNewPost> {
    let title = item.title?.trim().to_owned();
    let text = item.text?;
    let published_at = item.published_at?.trim().to_owned();
    if title.is_empty()
        || text.trim().is_empty()
        || published_at.is_empty()
        || title.chars().count() > MAX_TITLE_CHARS
        || text.chars().count() > MAX_TEXT_CHARS
    {
        return None;
    }

    let media = match item.media {
        None => None,
        Some(raw) => {
            let media_id = extract_whats_new_media_id(&raw.url).ok()?;
            let media_type = WhatsNewMediaType::from_mime(&raw.media_type)?;
            if raw.size == 0 || raw.size > MAX_WHATS_NEW_MEDIA_BYTES {
                return None;
            }
            let description = raw.description.trim().to_owned();
            if description.chars().count() > MAX_MEDIA_DESCRIPTION_CHARS {
                return None;
            }
            Some(WhatsNewMedia {
                id: media_id,
                url: raw.url,
                media_type,
                size: raw.size,
                description,
            })
        }
    };

    Some(WhatsNewPost {
        id: id.to_owned(),
        revision: item.revision,
        title,
        text,
        platforms: item.platforms,
        media,
        published_at,
    })
}

/// Outcome of a `WhatsNewClient::sync` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhatsNewSyncOutcome {
    Disabled,
    NotModified,
    Updated { pages_fetched: usize, reset: bool },
    PreservedOnUnavailable { status: u16 },
}

/// Metadata for a locally cached media file (strictly UUID-named under `<root>/media/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedWhatsNewMedia {
    pub id: String,
    pub path: PathBuf,
    pub media_type: WhatsNewMediaType,
}

// The desktop protocol and sync tasks construct separate stores for the same directory.
// Serialize state publication with the last media reference check and rename, never HTTP.
static CACHE_COMMIT: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Persistent disk store for What's New state and cached media under `<data_dir>/whats-new/`.
#[derive(Debug, Clone)]
pub struct WhatsNewStore {
    root_dir: PathBuf,
    platform: String,
}

impl WhatsNewStore {
    #[must_use]
    pub fn new(data_dir: &Path, platform: impl Into<String>) -> Self {
        Self {
            root_dir: data_dir.join("whats-new"),
            platform: platform.into(),
        }
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    #[must_use]
    pub fn media_dir(&self) -> PathBuf {
        self.root_dir.join("media")
    }

    fn state_path(&self) -> PathBuf {
        self.root_dir.join("state.json")
    }

    /// Loads persisted state, returning an empty store if missing or unreadable.
    #[must_use]
    pub fn load(&self) -> WhatsNewState {
        let Ok(bytes) = std::fs::read(self.state_path()) else {
            return WhatsNewState::empty(self.platform.clone());
        };
        match serde_json::from_slice::<WhatsNewState>(&bytes) {
            Ok(mut state) if state.version == 1 && state.platform == self.platform => {
                let _ = state.sort_and_prune();
                state
            }
            _ => WhatsNewState::empty(self.platform.clone()),
        }
    }

    /// Saves state atomically (`0o600` on Unix) via temporary file + rename.
    pub fn save(&self, state: &WhatsNewState) -> Result<(), WhatsNewError> {
        std::fs::create_dir_all(&self.root_dir)?;
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| WhatsNewError::InvalidJson(e.to_string()))?;
        let _guard = CACHE_COMMIT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        atomic_write_file(&self.state_path(), &bytes)?;
        Ok(())
    }

    /// Marks all currently stored posts as read and saves atomically.
    pub fn mark_all_read(&self) -> Result<WhatsNewState, WhatsNewError> {
        let mut state = self.load();
        if state.mark_all_read() {
            self.save(&state)?;
        }
        Ok(state)
    }

    /// Builds the strictly validated UUID-only local file path for a media item.
    pub fn media_file_path(
        &self,
        media_id: &str,
        media_type: WhatsNewMediaType,
    ) -> Result<PathBuf, WhatsNewError> {
        let parsed = Uuid::parse_str(media_id)
            .map_err(|_| WhatsNewError::InvalidMedia("media ID must be a UUID".to_owned()))?;
        let canonical = parsed.hyphenated().to_string();
        if media_id != canonical {
            return Err(WhatsNewError::InvalidMedia(
                "media ID must be canonical lowercase hyphenated UUID".to_owned(),
            ));
        }
        Ok(self
            .media_dir()
            .join(format!("{canonical}.{}", media_type.extension())))
    }

    /// Returns a cached media entry if `media_id` belongs to an active post and exists on disk.
    #[must_use]
    pub fn find_cached_media(&self, media_id: &str) -> Option<CachedWhatsNewMedia> {
        let state = self.load();
        let media = state
            .posts
            .iter()
            .filter_map(|p| p.media.as_ref())
            .find(|m| m.id == media_id)?;
        let path = self.media_file_path(&media.id, media.media_type).ok()?;
        let meta = std::fs::metadata(&path).ok()?;
        if !meta.is_file() {
            return None;
        }
        Some(CachedWhatsNewMedia {
            id: media.id.clone(),
            path,
            media_type: media.media_type,
        })
    }

    /// Removes specific cached media files (best effort).
    pub fn purge_media_items(&self, items: &[(String, WhatsNewMediaType)]) {
        for (id, media_type) in items {
            if let Ok(path) = self.media_file_path(id, *media_type) {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// Drops all cached posts, cursor, `ETag`, seen IDs, and cached media files (for HTTP `410`).
    pub fn reset_all(&self) -> Result<WhatsNewState, WhatsNewError> {
        let fresh = WhatsNewState::empty(self.platform.clone());
        self.save(&fresh)?;
        let media_dir = self.media_dir();
        if let Ok(entries) = std::fs::read_dir(&media_dir) {
            for entry in entries.flatten() {
                if entry.path().is_file() {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        Ok(fresh)
    }
}

/// Ephemeral, no-redirect, zero-auth HTTP client for the public What's New feed.
#[derive(Debug)]
pub struct WhatsNewClient {
    config: WhatsNewConfig,
    http: reqwest::Client,
}

impl WhatsNewClient {
    /// Creates a new What's New HTTP client (no cookies, no redirects, strict timeouts).
    pub fn new(config: WhatsNewConfig) -> Result<Self, WhatsNewError> {
        // `reqwest` is compiled without the `cookies` feature, so no cookie store exists.
        let http = reqwest::Client::builder()
            .redirect(redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| WhatsNewError::Http(e.to_string()))?;
        Ok(Self { config, http })
    }

    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.config.is_configured()
    }

    /// Pulls published updates and withdrawals from the feed into `store`.
    ///
    /// - Never sends cookies, bearer tokens, or account/device identifiers.
    /// - On `410`, resets local store + cached media and retries once from scratch.
    /// - On `404` or any network/server error, keeps existing cached posts untouched.
    pub async fn sync(&self, store: &WhatsNewStore) -> Result<WhatsNewSyncOutcome, WhatsNewError> {
        let Some(raw_base) = self.config.base_url.as_deref() else {
            return Ok(WhatsNewSyncOutcome::Disabled);
        };
        let base_url = validate_whats_new_base_url(raw_base)?;

        let mut state = store.load();
        let mut did_reset = false;
        let mut pages_fetched = 0usize;

        for _ in 0..MAX_WHATS_NEW_SYNC_PAGES {
            let sent_cursor = state.cursor.clone();
            let mut url = base_url.clone();
            url.set_path(WHATS_NEW_FEED_ROUTE);
            {
                let mut pairs = url.query_pairs_mut();
                pairs.append_pair("platform", &self.config.platform);
                if let Some(cursor) = sent_cursor.as_deref() {
                    pairs.append_pair("after", cursor);
                }
            }

            let mut req = self
                .http
                .get(url)
                .header(header::ACCEPT, "application/json");
            if pages_fetched == 0 {
                if let Some(etag) = state.etag.as_deref() {
                    req = req.header(header::IF_NONE_MATCH, etag);
                }
            }

            let resp = req
                .send()
                .await
                .map_err(|e| WhatsNewError::Http(e.to_string()))?;
            let status = resp.status();

            if status == StatusCode::NOT_MODIFIED {
                return Ok(if pages_fetched == 0 && !did_reset {
                    WhatsNewSyncOutcome::NotModified
                } else {
                    WhatsNewSyncOutcome::Updated {
                        pages_fetched,
                        reset: did_reset,
                    }
                });
            }

            if status == StatusCode::GONE {
                if did_reset {
                    return Ok(WhatsNewSyncOutcome::PreservedOnUnavailable {
                        status: status.as_u16(),
                    });
                }
                state = store.reset_all()?;
                did_reset = true;
                continue;
            }

            if status == StatusCode::NOT_FOUND || !status.is_success() {
                return Ok(WhatsNewSyncOutcome::PreservedOnUnavailable {
                    status: status.as_u16(),
                });
            }

            let response_etag = resp
                .headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|v| !v.is_empty() && v.len() <= 256)
                .map(str::to_owned);

            let bytes = read_bounded_bytes(resp, MAX_WHATS_NEW_FEED_BYTES, true).await?;
            let page: WireFeedPage = serde_json::from_slice(&bytes)
                .map_err(|e| WhatsNewError::InvalidJson(e.to_string()))?;
            let more = page.more;
            let page_cursor = page.cursor.clone();

            let mut next_state = state.clone();
            let to_purge = next_state.apply_wire_page(page)?;
            // Only keep ETag when the cursor stayed unchanged (caught up), so the next sync's
            // `If-None-Match` matches the exact `after=<cursor>` query we will send.
            next_state.etag = if !more && sent_cursor.as_deref() == Some(page_cursor.as_str()) {
                response_etag
            } else {
                None
            };
            // Save items + cursor atomically before purging old media or advancing in-memory state.
            store.save(&next_state)?;
            store.purge_media_items(&to_purge);

            state = next_state;
            pages_fetched += 1;

            if !more {
                break;
            }
        }

        Ok(WhatsNewSyncOutcome::Updated {
            pages_fetched,
            reset: did_reset,
        })
    }

    /// Ensures the media for `media_id` is downloaded and validated on disk under a UUID filename.
    ///
    /// Refuses to fetch any UUID not referenced by a currently stored published post.
    pub async fn ensure_media_cached(
        &self,
        store: &WhatsNewStore,
        media_id: &str,
    ) -> Result<CachedWhatsNewMedia, WhatsNewError> {
        if let Some(existing) = store.find_cached_media(media_id) {
            return Ok(existing);
        }

        let state = store.load();
        let media = state
            .posts
            .iter()
            .filter_map(|p| p.media.as_ref())
            .find(|m| m.id == media_id)
            .cloned()
            .ok_or_else(|| {
                WhatsNewError::InvalidMedia(
                    "media ID is not referenced by an active post".to_owned(),
                )
            })?;

        let Some(raw_base) = self.config.base_url.as_deref() else {
            return Err(WhatsNewError::InvalidUrl(
                "What's New feed is disabled".to_owned(),
            ));
        };
        let base_url = validate_whats_new_base_url(raw_base)?;
        let canonical_id = extract_whats_new_media_id(&media.url)?;
        if canonical_id != media.id {
            return Err(WhatsNewError::InvalidMedia("media ID mismatch".to_owned()));
        }

        let mut url = base_url;
        url.set_path(&format!("{WHATS_NEW_MEDIA_PREFIX}{canonical_id}"));

        let resp = self
            .http
            .get(url)
            .timeout(MEDIA_REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| WhatsNewError::Http(e.to_string()))?;

        if resp.status() != StatusCode::OK {
            return Err(WhatsNewError::Http(format!(
                "media fetch returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        let header_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(WhatsNewMediaType::from_mime)
            .ok_or(WhatsNewError::MediaTypeMismatch)?;
        if header_type != media.media_type {
            return Err(WhatsNewError::MediaTypeMismatch);
        }

        if let Some(len) = resp.content_length() {
            if len > MAX_WHATS_NEW_MEDIA_BYTES as u64 {
                return Err(WhatsNewError::MediaTooLarge);
            }
        }

        let bytes = read_bounded_bytes(resp, MAX_WHATS_NEW_MEDIA_BYTES, false).await?;
        let detected = WhatsNewMediaType::detect(&bytes).ok_or(WhatsNewError::MediaTypeMismatch)?;
        if detected != media.media_type {
            return Err(WhatsNewError::MediaTypeMismatch);
        }

        let dest = store.media_file_path(&canonical_id, media.media_type)?;
        std::fs::create_dir_all(store.media_dir())?;
        let tmp = stage_media(&dest, &bytes).await?;
        let _guard = CACHE_COMMIT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !store
            .load()
            .posts
            .iter()
            .any(|post| post.media.as_ref() == Some(&media))
        {
            let _ = std::fs::remove_file(tmp);
            return Err(WhatsNewError::InvalidMedia(
                "media withdrawn during download".to_owned(),
            ));
        }
        if let Err(error) = std::fs::rename(&tmp, &dest) {
            let _ = std::fs::remove_file(tmp);
            return Err(error.into());
        }

        Ok(CachedWhatsNewMedia {
            id: canonical_id,
            path: dest,
            media_type: media.media_type,
        })
    }
}

async fn read_bounded_bytes(
    resp: reqwest::Response,
    limit: usize,
    is_feed: bool,
) -> Result<Vec<u8>, WhatsNewError> {
    if let Some(len) = resp.content_length() {
        if len > limit as u64 {
            return Err(if is_feed {
                WhatsNewError::ResponseTooLarge
            } else {
                WhatsNewError::MediaTooLarge
            });
        }
    }
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| WhatsNewError::Http(e.to_string()))?;
        if out.len().saturating_add(chunk.len()) > limit {
            return Err(if is_feed {
                WhatsNewError::ResponseTooLarge
            } else {
                WhatsNewError::MediaTooLarge
            });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("missing parent directory"))?;
    let tmp = parent.join(format!(".tmp-{}", Uuid::now_v7()));
    std::fs::write(&tmp, bytes)?;
    set_private_permissions(&tmp)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

async fn stage_media(path: &Path, bytes: &[u8]) -> Result<PathBuf, std::io::Error> {
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("missing parent directory"))?;
    let tmp = parent.join(format!(".tmp-{}", Uuid::now_v7()));
    let mut file = tokio::fs::File::create(&tmp).await?;
    file.write_all(bytes).await?;
    file.flush().await?;
    drop(file);
    set_private_permissions(&tmp)?;
    Ok(tmp)
}

#[cfg(unix)]
fn set_private_permissions(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private_permissions(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        extract::{Path as AxumPath, Query, State},
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
        routing::get,
        Router,
    };

    use super::*;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rdio-whats-new-test-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const SAMPLE_PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake";

    #[test]
    fn release_config_ignores_env_override_and_stays_off() {
        let release = WhatsNewConfig::from_sources("mac", false, Some("https://rdio.sh"));
        assert!(!release.is_configured());
        assert_eq!(release.base_url, None);

        let debug = WhatsNewConfig::from_sources("mac", true, Some("http://127.0.0.1:8080"));
        assert!(debug.is_configured());
        assert_eq!(debug.base_url.as_deref(), Some("http://127.0.0.1:8080"));
    }

    #[test]
    fn base_url_validation_requires_https_except_loopback() {
        assert!(validate_whats_new_base_url("https://rdio.sh").is_ok());
        assert!(validate_whats_new_base_url("https://rdio.sh/").is_ok());
        assert!(validate_whats_new_base_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_whats_new_base_url("http://localhost:8080").is_ok());

        assert!(validate_whats_new_base_url("http://rdio.sh").is_err());
        assert!(validate_whats_new_base_url("https://user:pass@rdio.sh").is_err());
        assert!(validate_whats_new_base_url("https://rdio.sh/api/whats-new").is_err());
        assert!(validate_whats_new_base_url("https://rdio.sh?x=1").is_err());
        assert!(validate_whats_new_base_url("javascript:alert(1)").is_err());
    }

    #[test]
    fn media_url_validation_enforces_strict_canonical_uuid() {
        let id = "91ab0000-1111-4222-8333-444455556666";
        assert_eq!(
            extract_whats_new_media_id(&format!("/api/whats-new/media/{id}")).unwrap(),
            id
        );
        assert!(extract_whats_new_media_id(
            "https://evil.example/api/whats-new/media/91ab0000-1111-4222-8333-444455556666"
        )
        .is_err());
        assert!(extract_whats_new_media_id("/api/whats-new/media/../etc/passwd").is_err());
        assert!(extract_whats_new_media_id("/api/whats-new/media/not-a-uuid").is_err());
        assert!(extract_whats_new_media_id(
            "/api/whats-new/media/91AB0000-1111-4222-8333-444455556666"
        )
        .is_err());
        assert!(extract_whats_new_media_id(&format!("/api/whats-new/media/{id}?x=1")).is_err());
    }

    #[test]
    fn magic_byte_detection_matches_allowed_types_only() {
        assert_eq!(
            WhatsNewMediaType::detect(SAMPLE_PNG),
            Some(WhatsNewMediaType::Png)
        );
        assert_eq!(
            WhatsNewMediaType::detect(&[0xff, 0xd8, 0xff, 0xe0]),
            Some(WhatsNewMediaType::Jpeg)
        );
        assert_eq!(
            WhatsNewMediaType::detect(b"GIF89a\x01\x00"),
            Some(WhatsNewMediaType::Gif)
        );
        assert_eq!(
            WhatsNewMediaType::detect(b"\x00\x00\x00\x18ftypmp42"),
            Some(WhatsNewMediaType::Mp4)
        );
        assert_eq!(WhatsNewMediaType::detect(b"<svg><script>"), None);
        assert_eq!(WhatsNewMediaType::detect(b"<html>hi</html>"), None);
    }

    #[test]
    fn reducer_applies_publishes_withdrawals_unknown_fields_and_format_guard() {
        let mut state = WhatsNewState::empty("mac");
        let media_id = "11111111-2222-4333-8444-555566667777";
        let page1: WireFeedPage = serde_json::from_str(&format!(
            r#"{{
              "format": 1,
              "extraIgnoredField": true,
              "items": [
                {{
                  "id": "post-1",
                  "revision": 2,
                  "state": "published",
                  "title": "<b>Plain</b> title",
                  "text": "Line 1\nLine 2",
                  "platforms": ["mac"],
                  "media": {{
                    "url": "/api/whats-new/media/{media_id}",
                    "type": "image/png",
                    "size": 1234,
                    "description": "A screenshot"
                  }},
                  "publishedAt": "2026-12-28T10:00:00Z",
                  "futureField": 42
                }},
                {{
                  "id": "unknown-post",
                  "revision": 1,
                  "state": "withdrawn",
                  "withdrawnAt": "2026-12-28T11:00:00Z"
                }},
                {{
                  "id": "future-item",
                  "revision": 1,
                  "state": "pinned"
                }}
              ],
              "cursor": "10",
              "more": false
            }}"#
        ))
        .unwrap();

        let purged = state.apply_wire_page(page1).unwrap();
        assert_eq!(purged, Vec::new());
        assert_eq!(state.posts.len(), 1);
        assert_eq!(state.posts[0].title, "<b>Plain</b> title");
        assert_eq!(state.unread_count(), 1);
        assert_eq!(state.cursor.as_deref(), Some("10"));

        assert!(state.mark_all_read());
        assert_eq!(state.unread_count(), 0);

        // Withdrawal removes post-1 and returns its media ID for deletion.
        let page2: WireFeedPage = serde_json::from_str(
            r#"{
              "format": 1,
              "items": [
                {"id": "post-1", "revision": 3, "state": "withdrawn", "withdrawnAt": "2026-12-28T12:00:00Z"}
              ],
              "cursor": "11",
              "more": false
            }"#,
        )
        .unwrap();
        let purged = state.apply_wire_page(page2).unwrap();
        assert_eq!(purged, vec![(media_id.to_owned(), WhatsNewMediaType::Png)]);
        assert_eq!(state.posts, Vec::new());

        // Unsupported format does not mutate state.
        let bad_format: WireFeedPage =
            serde_json::from_str(r#"{"format": 2, "items": [], "cursor": "99", "more": false}"#)
                .unwrap();
        assert!(matches!(
            state.apply_wire_page(bad_format),
            Err(WhatsNewError::UnsupportedFormat(2))
        ));
        assert_eq!(state.cursor.as_deref(), Some("11"));
    }

    #[derive(Clone, Default)]
    struct MockServerState {
        mode: String,
        seen_headers: Vec<(String, String)>,
        requests: Vec<String>,
        media_bytes: Vec<u8>,
        media_type: String,
        media_gate: Option<Arc<(tokio::sync::Notify, tokio::sync::Notify)>>,
    }

    async fn spawn_mock_feed(
        shared: Arc<Mutex<MockServerState>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        async fn feed_handler(
            State(shared): State<Arc<Mutex<MockServerState>>>,
            Query(params): Query<HashMap<String, String>>,
            headers: HeaderMap,
        ) -> impl IntoResponse {
            let mut st = shared.lock().unwrap();
            let after = params
                .get("after")
                .cloned()
                .unwrap_or_else(|| "0".to_owned());
            let platform = params.get("platform").cloned().unwrap_or_default();
            st.requests.push(format!("{platform}:{after}"));
            for (k, v) in &headers {
                if let Ok(s) = v.to_str() {
                    st.seen_headers.push((k.as_str().to_owned(), s.to_owned()));
                }
            }

            let media_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
            match st.mode.as_str() {
                "404" => (StatusCode::NOT_FOUND, HeaderMap::new(), String::new()),
                "410_once" => {
                    st.mode = "single".to_owned();
                    (StatusCode::GONE, HeaderMap::new(), String::new())
                }
                "paginated" => {
                    if after == "0" {
                        let body = format!(
                            r#"{{"format":1,"items":[{{"id":"p1","revision":1,"state":"published","title":"First","text":"Body 1","platforms":["mac"],"media":{{"url":"/api/whats-new/media/{media_id}","type":"image/png","size":{},"description":"Shot"}},"publishedAt":"2026-12-28T01:00:00Z"}}],"cursor":"1","more":true}}"#,
                            SAMPLE_PNG.len()
                        );
                        (StatusCode::OK, HeaderMap::new(), body)
                    } else if after == "1" {
                        let body = r#"{"format":1,"items":[{"id":"p2","revision":1,"state":"published","title":"Second","text":"Body 2","platforms":["mac"],"media":null,"publishedAt":"2026-12-28T02:00:00Z"}],"cursor":"2","more":false}"#.to_owned();
                        (StatusCode::OK, HeaderMap::new(), body)
                    } else {
                        let mut resp_headers = HeaderMap::new();
                        resp_headers.insert(header::ETAG, "\"etag-2\"".parse().unwrap());
                        if headers
                            .get(header::IF_NONE_MATCH)
                            .and_then(|v| v.to_str().ok())
                            == Some("\"etag-2\"")
                        {
                            return (StatusCode::NOT_MODIFIED, resp_headers, String::new());
                        }
                        let body =
                            r#"{"format":1,"items":[],"cursor":"2","more":false}"#.to_owned();
                        (StatusCode::OK, resp_headers, body)
                    }
                }
                "withdraw_p1" => {
                    let body = r#"{"format":1,"items":[{"id":"p1","revision":2,"state":"withdrawn","withdrawnAt":"2026-12-28T03:00:00Z"}],"cursor":"3","more":false}"#.to_owned();
                    (StatusCode::OK, HeaderMap::new(), body)
                }
                "redirect" => {
                    let mut h = HeaderMap::new();
                    h.insert(header::LOCATION, "https://evil.example/".parse().unwrap());
                    (StatusCode::FOUND, h, String::new())
                }
                _ => {
                    let body = r#"{"format":1,"items":[{"id":"fresh","revision":1,"state":"published","title":"After reset","text":"Clean","platforms":["mac"],"media":null,"publishedAt":"2026-12-28T04:00:00Z"}],"cursor":"1","more":false}"#.to_owned();
                    (StatusCode::OK, HeaderMap::new(), body)
                }
            }
        }

        async fn media_handler(
            State(shared): State<Arc<Mutex<MockServerState>>>,
            AxumPath(_id): AxumPath<String>,
        ) -> impl IntoResponse {
            let st = shared.lock().unwrap().clone();
            if let Some(gate) = st.media_gate {
                gate.0.notify_one();
                gate.1.notified().await;
            }
            let mut h = HeaderMap::new();
            h.insert(header::CONTENT_TYPE, st.media_type.parse().unwrap());
            (StatusCode::OK, h, st.media_bytes)
        }

        let app = Router::new()
            .route("/api/whats-new", get(feed_handler))
            .route("/api/whats-new/media/{id}", get(media_handler))
            .with_state(shared);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn full_sync_pagination_etag_media_withdrawal_404_and_410_reset() {
        let dir = temp_dir();
        let store = WhatsNewStore::new(&dir, "mac");
        let shared = Arc::new(Mutex::new(MockServerState {
            mode: "paginated".to_owned(),
            media_bytes: SAMPLE_PNG.to_vec(),
            media_type: "image/png".to_owned(),
            ..Default::default()
        }));
        let (base_url, handle) = spawn_mock_feed(shared.clone()).await;

        let client = WhatsNewClient::new(WhatsNewConfig {
            platform: "mac".to_owned(),
            base_url: Some(base_url),
        })
        .unwrap();

        // 1. Multi-page sync pulls p1 and p2, sorted newest-first.
        let outcome = client.sync(&store).await.unwrap();
        assert_eq!(
            outcome,
            WhatsNewSyncOutcome::Updated {
                pages_fetched: 2,
                reset: false
            }
        );
        let state = store.load();
        assert_eq!(state.posts.len(), 2);
        assert_eq!(state.posts[0].id, "p2");
        assert_eq!(state.posts[1].id, "p1");
        assert_eq!(state.cursor.as_deref(), Some("2"));

        // Verify zero auth/cookie headers were sent.
        {
            let st = shared.lock().unwrap();
            assert!(!st
                .seen_headers
                .iter()
                .any(|(k, _)| k == "authorization" || k == "cookie"));
        }

        // 2. Subsequent sync gets ETag, then third sync hits 304 Not Modified.
        let _ = client.sync(&store).await.unwrap();
        assert_eq!(store.load().etag.as_deref(), Some("\"etag-2\""));
        assert_eq!(
            client.sync(&store).await.unwrap(),
            WhatsNewSyncOutcome::NotModified
        );

        // 3. Cache media for p1 and verify UUID filename on disk.
        let media_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let cached = client.ensure_media_cached(&store, media_id).await.unwrap();
        assert!(cached.path.exists());
        assert_eq!(
            cached.path.file_name().and_then(|n| n.to_str()),
            Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.png")
        );

        // Refuses arbitrary UUID not in an active post.
        assert!(client
            .ensure_media_cached(&store, "99999999-9999-4999-8999-999999999999")
            .await
            .is_err());

        // 4. Withdrawal removes p1 AND deletes its cached media file.
        shared.lock().unwrap().mode = "withdraw_p1".to_owned();
        let _ = client.sync(&store).await.unwrap();
        assert_eq!(store.load().posts.len(), 1);
        assert_eq!(store.load().posts[0].id, "p2");
        assert!(!cached.path.exists());

        // 5. HTTP 404 (portal turned off) preserves existing cached posts silently.
        shared.lock().unwrap().mode = "404".to_owned();
        assert_eq!(
            client.sync(&store).await.unwrap(),
            WhatsNewSyncOutcome::PreservedOnUnavailable { status: 404 }
        );
        assert_eq!(store.load().posts.len(), 1);

        // 6. Redirect is refused (not followed) and preserves existing cached posts.
        shared.lock().unwrap().mode = "redirect".to_owned();
        assert_eq!(
            client.sync(&store).await.unwrap(),
            WhatsNewSyncOutcome::PreservedOnUnavailable { status: 302 }
        );
        assert_eq!(store.load().posts.len(), 1);

        // 7. HTTP 410 drops everything and resyncs cleanly from scratch without a cursor.
        shared.lock().unwrap().mode = "410_once".to_owned();
        assert_eq!(
            client.sync(&store).await.unwrap(),
            WhatsNewSyncOutcome::Updated {
                pages_fetched: 1,
                reset: true
            }
        );
        let reset_state = store.load();
        assert_eq!(reset_state.posts.len(), 1);
        assert_eq!(reset_state.posts[0].id, "fresh");
        assert_eq!(reset_state.cursor.as_deref(), Some("1"));

        handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn withdrawn_media_cannot_be_republished_by_a_pending_download() {
        for mode in ["withdraw_p1", "410_once"] {
            let dir = temp_dir();
            let store = WhatsNewStore::new(&dir, "mac");
            let reader = WhatsNewStore::new(&dir, "mac");
            let gate = Arc::new((tokio::sync::Notify::new(), tokio::sync::Notify::new()));
            let shared = Arc::new(Mutex::new(MockServerState {
                mode: "paginated".to_owned(),
                media_bytes: SAMPLE_PNG.to_vec(),
                media_type: "image/png".to_owned(),
                media_gate: Some(gate.clone()),
                ..Default::default()
            }));
            let (base_url, handle) = spawn_mock_feed(shared.clone()).await;
            let client = WhatsNewClient::new(WhatsNewConfig {
                platform: "mac".to_owned(),
                base_url: Some(base_url),
            })
            .unwrap();
            client.sync(&store).await.unwrap();
            let id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
            let (result, ()) = tokio::join!(client.ensure_media_cached(&reader, id), async {
                tokio::time::timeout(Duration::from_secs(5), gate.0.notified())
                    .await
                    .unwrap();
                shared.lock().unwrap().mode = mode.to_owned();
                client.sync(&store).await.unwrap();
                gate.1.notify_one();
            });
            assert!(matches!(result, Err(WhatsNewError::InvalidMedia(_))));
            assert!(!store
                .media_file_path(id, WhatsNewMediaType::Png)
                .unwrap()
                .exists());
            handle.abort();
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn media_magic_byte_mismatch_is_rejected_without_saving() {
        let dir = temp_dir();
        let store = WhatsNewStore::new(&dir, "mac");
        let shared = Arc::new(Mutex::new(MockServerState {
            mode: "paginated".to_owned(),
            media_bytes: b"<html>not a png</html>".to_vec(),
            media_type: "image/png".to_owned(),
            ..Default::default()
        }));
        let (base_url, handle) = spawn_mock_feed(shared).await;

        let client = WhatsNewClient::new(WhatsNewConfig {
            platform: "mac".to_owned(),
            base_url: Some(base_url),
        })
        .unwrap();
        let _ = client.sync(&store).await.unwrap();

        let media_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let err = client
            .ensure_media_cached(&store, media_id)
            .await
            .unwrap_err();
        assert!(matches!(err, WhatsNewError::MediaTypeMismatch));
        assert!(store.find_cached_media(media_id).is_none());

        handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

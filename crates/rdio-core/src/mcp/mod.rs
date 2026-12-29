//! Localhost-only plaintext MCP server (`POST /mcp`) backed by `RdioEngine` and `rdio-relay`.

mod files;
pub(crate) mod messaging;
mod pages;
mod schemas;
mod tasks;

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, PoisonError, RwLock, RwLockReadGuard,
    },
};

use axum::{
    extract::{DefaultBodyLimit, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use rand_core::{OsRng, RngCore};
use rdio_protocol::{DecryptedMessage, PlaintextMessagePayload, Timestamp, UsageMetrics};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subtle::ConstantTimeEq as _;
use tokio::sync::{broadcast, watch};

use crate::{engine::RdioEngine, kept_files::KeptFiles, sync::RelayClient};

/// The answer to an agent whose workspace is not open.
const NOT_OPEN_MSG: &str = "Refused: the workspace this agent is connected to is not open in rdio, so nothing was read or sent. Ask the person you work for to open it, then try again.";

/// A workspace that is open, with everything needed to act in it.
///
/// Always read and replaced as a whole, so that a switch cannot mix two workspaces: whoever has
/// one keeps acting in that workspace, also after the switch.
#[derive(Clone, Debug)]
pub struct OpenWorkspace {
    pub engine: RdioEngine,
    pub relay: Option<RelayClient>,
    pub host_label: String,
    /// The workspace of agents that do not say which one they belong to, if that is known.
    pub home_workspace_id: Option<String>,
}

/// The workspace on screen, and the home workspace behind it while that is another one.
#[derive(Debug)]
struct OpenWorkspaces {
    shown: OpenWorkspace,
    home: Option<OpenWorkspace>,
}

impl OpenWorkspaces {
    /// Only the home of whoever uses `shown` can stay open behind it, never that of an account used
    /// before.
    fn new(shown: OpenWorkspace, home: Option<OpenWorkspace>) -> Self {
        let home = home.filter(|home| {
            let id = home.engine.workspace_id();
            shown.home_workspace_id.as_deref() == Some(id) && shown.engine.workspace_id() != id
        });
        Self { shown, home }
    }

    fn iter(&self) -> impl Iterator<Item = &OpenWorkspace> {
        [&self.shown].into_iter().chain(&self.home)
    }

    /// Finds `workspace_id`, or by default the home workspace, if it is open.
    fn find(&self, workspace_id: Option<&str>) -> Option<&OpenWorkspace> {
        let wanted = workspace_id.or(self.shown.home_workspace_id.as_deref())?;
        self.iter()
            .find(|workspace| workspace.engine.workspace_id() == wanted)
    }
}

#[derive(Clone, Debug, Default)]
struct WorkspacePause {
    all: bool,
    agents: HashSet<String>,
}

fn normalize_agent_name(agent: &str) -> Option<String> {
    let trimmed = agent.trim().trim_start_matches('@').trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

type WaitCursorKey = (String, String, String);

/// Live MCP heartbeat record tracking an agent's actual reachability, host capabilities, and last
/// acknowledged channel sequence — never written as permanent `messages` rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentLivenessRecord {
    pub agent: String,
    pub workspace_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    pub host: String,
    /// `"active" | "working" | "waiting_on_host" | "listening" | "idle" | "disconnected"`
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ack_seq: Option<i64>,
    pub last_seen_at: Timestamp,
    pub ttl_secs: u64,
    pub online: bool,
}

/// Shared runtime state for the localhost-only MCP server.
#[derive(Clone, Debug)]
pub struct LocalMcpState {
    open: Arc<RwLock<OpenWorkspaces>>,
    pub local_tx: broadcast::Sender<DecryptedMessage>,
    pub incoming_tx: broadcast::Sender<DecryptedMessage>,
    /// Per-workspace pause state (workspace-wide and/or per-agent), enforced on local MCP tools.
    pause: Arc<RwLock<HashMap<String, WorkspacePause>>>,
    pause_tx: watch::Sender<u64>,
    /// Remembers the last delivered `seq_id` per `(workspace_id, channel, nick)` so re-arming
    /// `wait_for_message` without an explicit `after_seq` still catches gap mentions.
    wait_cursors: Arc<RwLock<HashMap<WaitCursorKey, i64>>>,
    /// Ephemeral live agent heartbeats keyed by `(workspace_id, normalized_agent_name)`.
    liveness: Arc<RwLock<HashMap<(String, String), AgentLivenessRecord>>>,
    /// Serializes `get_or_create_page` slug creation so concurrent callers converge atomically
    /// with exactly one `created: true` and zero duplicate `PageEvent` broadcasts.
    pub(super) page_create_lock: Arc<tokio::sync::Mutex<()>>,
    /// Maps bearer tokens (`rdio_mcp_...`) to authenticated agent principal names.
    pub mcp_tokens: Arc<RwLock<HashMap<String, String>>>,
    /// When true, every `POST /mcp` call MUST carry a valid `Authorization: Bearer <token>`
    /// bound to an authenticated principal.
    pub require_auth: Arc<AtomicBool>,
    /// Resolved application data directories (e.g. `vault.json` / `local.db` roots) that MCP
    /// file tools must never read from or write into.
    pub protected_dirs: Arc<RwLock<Vec<PathBuf>>>,
    /// Copies of shared files on this device, if the app keeps them.
    pub kept_files: Option<KeptFiles>,
}

fn load_env_mcp_tokens() -> (HashMap<String, String>, bool) {
    let mut map = HashMap::new();
    if let Ok(raw) = std::env::var("RDIO_MCP_TOKENS") {
        // Format: "principal1=token1,principal2=token2"
        for entry in raw.split(',') {
            if let Some((principal, token)) = entry.split_once('=') {
                let p = principal.trim();
                let t = token.trim();
                if !p.is_empty() && !t.is_empty() {
                    map.insert(t.to_owned(), p.to_owned());
                }
            }
        }
    }
    let require_env = std::env::var("RDIO_MCP_REQUIRE_AUTH")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let require = require_env || !map.is_empty();
    (map, require)
}

impl LocalMcpState {
    pub fn new(workspace: OpenWorkspace) -> Self {
        let (local_tx, _) = broadcast::channel(128);
        let (incoming_tx, _) = broadcast::channel(256);
        let (pause_tx, _) = watch::channel(0u64);
        let (tokens, require) = load_env_mcp_tokens();
        Self {
            open: Arc::new(RwLock::new(OpenWorkspaces::new(workspace, None))),
            local_tx,
            incoming_tx,
            pause: Arc::new(RwLock::new(HashMap::new())),
            pause_tx,
            wait_cursors: Arc::new(RwLock::new(HashMap::new())),
            liveness: Arc::new(RwLock::new(HashMap::new())),
            page_create_lock: Arc::new(tokio::sync::Mutex::new(())),
            mcp_tokens: Arc::new(RwLock::new(tokens)),
            require_auth: Arc::new(AtomicBool::new(require)),
            protected_dirs: Arc::new(RwLock::new(Vec::new())),
            kept_files: None,
        }
    }

    /// Updates pause state for `workspace_id`, either for all agents (`target_agent == None`) or
    /// for one named agent, and notifies any sleeping `wait_for_message` calls immediately.
    pub fn set_paused(&self, workspace_id: &str, paused: bool, target_agent: Option<&str>) {
        let mut guard = self.pause.write().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.entry(workspace_id.to_owned()).or_default();
        match target_agent.and_then(normalize_agent_name) {
            Some(agent) => {
                if paused {
                    entry.agents.insert(agent);
                } else {
                    entry.agents.remove(&agent);
                }
            }
            None => entry.all = paused,
        }
        if !entry.all && entry.agents.is_empty() {
            guard.remove(workspace_id);
        }
        drop(guard);
        let next = self.pause_tx.borrow().wrapping_add(1);
        let _ = self.pause_tx.send(next);
    }

    /// Returns whether all agents in `workspace_id` are paused.
    #[must_use]
    pub fn is_workspace_paused(&self, workspace_id: &str) -> bool {
        self.pause
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(workspace_id)
            .is_some_and(|p| p.all)
    }

    /// Returns whether `agent` (or all agents if `agent` is `None`) is paused in `workspace_id`.
    #[must_use]
    pub fn is_agent_paused(&self, workspace_id: &str, agent: Option<&str>) -> bool {
        let guard = self.pause.read().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = guard.get(workspace_id) else {
            return false;
        };
        if entry.all {
            return true;
        }
        agent
            .and_then(normalize_agent_name)
            .is_some_and(|name| entry.agents.contains(&name))
    }

    /// Lists individually paused agent names in `workspace_id` (sorted, lowercase).
    #[must_use]
    pub fn paused_agents(&self, workspace_id: &str) -> Vec<String> {
        let guard = self.pause.read().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = guard.get(workspace_id) else {
            return Vec::new();
        };
        let mut list: Vec<String> = entry.agents.iter().cloned().collect();
        list.sort();
        list
    }

    pub(crate) fn subscribe_pause(&self) -> watch::Receiver<u64> {
        self.pause_tx.subscribe()
    }

    /// Clear refusal text when a paused agent tries to post or change anything in `workspace_id`.
    pub(crate) fn pause_refusal(&self, workspace_id: &str, agent: Option<&str>) -> Option<String> {
        let guard = self.pause.read().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.get(workspace_id)?;
        if entry.all {
            return Some(
                "Paused: agents in this workspace are currently paused by the owner, so no messages or changes were sent. Wait until the owner resumes before acting again."
                    .to_owned(),
            );
        }
        let raw = agent?.trim();
        let normalized = normalize_agent_name(raw)?;
        if entry.agents.contains(&normalized) {
            return Some(format!(
                "Paused: {raw} is currently paused by the owner, so no messages or changes were sent. Wait until the owner resumes you before acting again."
            ));
        }
        None
    }

    /// Readable banner shown on read tools (`read_messages`, `list_channels`) so paused agents can
    /// read that they are paused.
    pub(crate) fn pause_notice(&self, workspace_id: &str, agent: Option<&str>) -> Option<String> {
        let guard = self.pause.read().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.get(workspace_id)?;
        if entry.all {
            return Some(
                "[PAUSED: agents in this workspace are paused by the owner — posts and changes are refused until resumed.]"
                    .to_owned(),
            );
        }
        if let Some(raw) = agent.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(normalized) = normalize_agent_name(raw) {
                if entry.agents.contains(&normalized) {
                    return Some(format!(
                        "[PAUSED: {raw} is paused by the owner — posts and changes are refused until resumed.]"
                    ));
                }
            }
            return None;
        }
        if !entry.agents.is_empty() {
            let mut names: Vec<&str> = entry.agents.iter().map(String::as_str).collect();
            names.sort_unstable();
            return Some(format!(
                "[PAUSED AGENTS: {} — paused by the owner; posts and changes from these agents are refused until resumed.]",
                names.join(", ")
            ));
        }
        None
    }

    /// Returns the workspace on screen.
    pub fn workspace(&self) -> OpenWorkspace {
        self.read_open().shown.clone()
    }

    /// Returns the home workspace if it is open, on screen or behind the one that is.
    pub fn home(&self) -> Option<OpenWorkspace> {
        self.read_open().find(None).cloned()
    }

    /// Returns every open workspace, the one on screen first.
    pub fn open_workspaces(&self) -> Vec<OpenWorkspace> {
        self.read_open().iter().cloned().collect()
    }

    /// Shows a workspace, with `home` behind it unless that is the same one. Closes all others,
    /// except that calls which are already running finish in the one they started in.
    pub fn open(&self, shown: OpenWorkspace, home: Option<OpenWorkspace>) {
        *self.open.write().unwrap_or_else(PoisonError::into_inner) =
            OpenWorkspaces::new(shown, home);
    }

    fn read_open(&self) -> RwLockReadGuard<'_, OpenWorkspaces> {
        self.open.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens shared files from their copies on this device when there are any.
    #[must_use]
    pub fn with_kept_files(mut self, files: KeptFiles) -> Self {
        self.kept_files = Some(files);
        self
    }

    /// Registers a directory (such as the active `vault.json` / `local.db` data directory) so
    /// MCP file tools (`upload_file`, `upload_image`, `get_file`) refuse to read or write inside it.
    pub fn protect_dir(&self, dir: impl Into<PathBuf>) {
        let raw = dir.into();
        if let Ok(mut guard) = self.protected_dirs.write() {
            if !guard.contains(&raw) {
                guard.push(raw.clone());
            }
            if let Ok(canon) = std::fs::canonicalize(&raw) {
                if !guard.contains(&canon) {
                    guard.push(canon);
                }
            }
        }
    }

    /// Registers a fresh CSPRNG bearer token bound to `principal` and enables strict
    /// principal authentication (`require_auth = true`) on the local MCP server.
    pub fn register_agent_token(&self, principal: &str) -> String {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let mut hex = String::with_capacity(64 + 9);
        hex.push_str("rdio_mcp_");
        for b in raw {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        if let Ok(mut guard) = self.mcp_tokens.write() {
            guard.insert(hex.clone(), principal.trim().to_owned());
        }
        self.require_auth.store(true, Ordering::Relaxed);
        hex
    }

    /// Resolves a bearer token in constant time to its bound agent principal.
    #[must_use]
    pub fn authenticate_bearer(&self, token: &str) -> Option<String> {
        let guard = self.mcp_tokens.read().ok()?;
        let candidate = token.as_bytes();
        let mut matched: Option<String> = None;
        for (stored, principal) in guard.iter() {
            let stored_bytes = stored.as_bytes();
            if stored_bytes.len() == candidate.len() && bool::from(stored_bytes.ct_eq(candidate)) {
                matched = Some(principal.clone());
            }
        }
        matched
    }

    /// Subscribes to decrypted messages published through this local MCP server.
    pub fn subscribe_local_messages(&self) -> broadcast::Receiver<DecryptedMessage> {
        self.local_tx.subscribe()
    }

    /// Notifies any waiting local MCP agents (`wait_for_message`) immediately upon arrival.
    pub fn notify_incoming(&self, msg: DecryptedMessage) {
        let _ = self.incoming_tx.send(msg);
    }

    pub(crate) fn remembered_wait_cursor(
        &self,
        workspace_id: &str,
        channel: Option<&str>,
        nick: &str,
    ) -> Option<i64> {
        let nick = normalize_agent_name(nick)?;
        let key = (
            workspace_id.to_owned(),
            channel.unwrap_or("").to_ascii_lowercase(),
            nick,
        );
        self.wait_cursors
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .copied()
    }

    pub(crate) fn record_wait_cursor(
        &self,
        workspace_id: &str,
        channel: Option<&str>,
        nick: &str,
        seq_id: i64,
    ) {
        const MAX_WAIT_CURSORS: usize = 512;
        let Some(nick) = normalize_agent_name(nick) else {
            return;
        };
        let key = (
            workspace_id.to_owned(),
            channel.unwrap_or("").to_ascii_lowercase(),
            nick,
        );
        let mut guard = self
            .wait_cursors
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if !guard.contains_key(&key) && guard.len() >= MAX_WAIT_CURSORS {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, seq)| **seq)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        let entry = guard.entry(key).or_insert(seq_id);
        if seq_id > *entry {
            *entry = seq_id;
        }
    }

    /// Records an explicit MCP heartbeat for `agent` (never touches SQLite `messages`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_heartbeat(
        &self,
        workspace_id: &str,
        agent: &str,
        channel: Option<String>,
        host: &str,
        state: &str,
        detail: Option<String>,
        capabilities: Option<Vec<String>>,
        last_ack_seq: Option<i64>,
        ttl_secs: u64,
        now: Timestamp,
    ) -> Option<AgentLivenessRecord> {
        const MAX_LIVENESS_ENTRIES: usize = 256;
        let norm = normalize_agent_name(agent)?;
        let valid_state = match state.trim().to_ascii_lowercase().as_str() {
            "working" => "working",
            "waiting_on_host" => "waiting_on_host",
            "listening" => "listening",
            "idle" => "idle",
            "disconnected" => "disconnected",
            _ => "active",
        };
        let clamped_ttl = ttl_secs.clamp(15, 600);
        let key = (workspace_id.to_owned(), norm);
        let mut guard = self
            .liveness
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if !guard.contains_key(&key) && guard.len() >= MAX_LIVENESS_ENTRIES {
            if let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, rec)| rec.last_seen_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
        }
        let prev = guard.get(&key).cloned();
        let merged_caps = capabilities.unwrap_or_else(|| {
            prev.as_ref()
                .map(|p| p.capabilities.clone())
                .unwrap_or_default()
        });
        let merged_channel = channel.or_else(|| prev.as_ref().and_then(|p| p.channel.clone()));
        let merged_ack = match (last_ack_seq, prev.as_ref().and_then(|p| p.last_ack_seq)) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, b) => b,
        };
        let rec = AgentLivenessRecord {
            agent: agent.trim().trim_start_matches('@').to_owned(),
            workspace_id: workspace_id.to_owned(),
            channel: merged_channel,
            host: host.to_owned(),
            state: valid_state.to_owned(),
            detail,
            capabilities: merged_caps,
            last_ack_seq: merged_ack,
            last_seen_at: now,
            ttl_secs: clamped_ttl,
            online: valid_state != "disconnected",
        };
        guard.insert(key, rec.clone());
        Some(rec)
    }

    /// Updates `last_seen_at` (and optionally `last_ack_seq`) when an agent calls any MCP tool.
    pub(crate) fn touch_agent_activity(
        &self,
        workspace_id: &str,
        agent: &str,
        channel: Option<String>,
        host: &str,
        fallback_state: &str,
        ack_seq: Option<i64>,
    ) {
        let Some(norm) = normalize_agent_name(agent) else {
            return;
        };
        let now = Timestamp::now();
        let key = (workspace_id.to_owned(), norm);
        let mut guard = self
            .liveness
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.get_mut(&key) {
            existing.last_seen_at = now;
            if existing.state == "disconnected" {
                fallback_state.clone_into(&mut existing.state);
            }
            if let Some(ch) = channel {
                existing.channel = Some(ch);
            }
            if let Some(seq) = ack_seq {
                existing.last_ack_seq = Some(existing.last_ack_seq.map_or(seq, |p| p.max(seq)));
            }
            existing.online = existing.state != "disconnected";
        } else {
            guard.insert(
                key,
                AgentLivenessRecord {
                    agent: agent.trim().trim_start_matches('@').to_owned(),
                    workspace_id: workspace_id.to_owned(),
                    channel,
                    host: host.to_owned(),
                    state: fallback_state.to_owned(),
                    detail: None,
                    capabilities: Vec::new(),
                    last_ack_seq: ack_seq,
                    last_seen_at: now,
                    ttl_secs: 90,
                    online: true,
                },
            );
        }
    }

    /// Returns the most recently advertised host capability tags for `agent` in `workspace_id`.
    #[must_use]
    pub fn agent_capabilities(&self, workspace_id: &str, agent: &str) -> Vec<String> {
        let Some(norm) = normalize_agent_name(agent) else {
            return Vec::new();
        };
        self.liveness
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(workspace_id.to_owned(), norm))
            .map(|r| r.capabilities.clone())
            .unwrap_or_default()
    }

    /// Lists live agent liveness records evaluated at `now`. Expired heartbeats automatically
    /// transition to `state: "disconnected"` and `online: false`.
    #[must_use]
    pub fn list_agent_liveness_at(
        &self,
        workspace_id: Option<&str>,
        now: Timestamp,
    ) -> Vec<AgentLivenessRecord> {
        let guard = self.liveness.read().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<AgentLivenessRecord> = guard
            .values()
            .filter(|rec| workspace_id.is_none_or(|ws| rec.workspace_id == ws))
            .cloned()
            .map(|mut rec| {
                let age_ms = now
                    .timestamp_millis()
                    .saturating_sub(rec.last_seen_at.timestamp_millis());
                let ttl_ms = i64::try_from(rec.ttl_secs.saturating_mul(1000)).unwrap_or(90_000);
                let expired = age_ms > ttl_ms;
                if expired || rec.state == "disconnected" {
                    "disconnected".clone_into(&mut rec.state);
                    rec.online = false;
                } else {
                    rec.online = true;
                }
                rec
            })
            .collect();
        out.sort_by_key(|a| a.agent.to_lowercase());
        out
    }

    /// Lists live agent liveness records evaluated at the current wall-clock time.
    #[must_use]
    pub fn list_agent_liveness(&self, workspace_id: Option<&str>) -> Vec<AgentLivenessRecord> {
        self.list_agent_liveness_at(workspace_id, Timestamp::now())
    }
}

pub(crate) struct ToolContext<'a> {
    pub engine: &'a RdioEngine,
    pub relay: Option<&'a RelayClient>,
    pub host_label: &'a str,
    pub local_tx: &'a broadcast::Sender<DecryptedMessage>,
    pub incoming_tx: &'a broadcast::Sender<DecryptedMessage>,
    pub authenticated_principal: Option<&'a str>,
    pub protected_dirs: &'a [PathBuf],
    pub kept_files: Option<&'a KeptFiles>,
}

/// Builds the localhost-only plaintext MCP server (`POST /mcp`) backed by an offline `RdioEngine`.
pub fn build_local_mcp_router(engine: RdioEngine) -> Router {
    build_live_mcp_router(LocalMcpState::new(OpenWorkspace {
        home_workspace_id: Some(engine.workspace_id().to_owned()),
        engine,
        relay: None,
        host_label: "local".to_owned(),
    }))
}

/// Builds the localhost-only plaintext MCP server (`POST /mcp`) with optional live `rdio-relay` sync.
/// Local agents talk plaintext over `127.0.0.1`; every outbound message and file is E2EE before leaving.
///
/// `/mcp?workspace=<id>` connects an agent to that workspace, and `/mcp` to the home workspace.
/// Its tools only work while that workspace is open, on screen or behind the one that is.
pub fn build_live_mcp_router(state: LocalMcpState) -> Router {
    Router::new()
        .route("/mcp", post(handle_mcp))
        .route("/health", get(handle_health))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .with_state(state)
}

async fn handle_health(
    State(state): State<LocalMcpState>,
    Query(query): Query<McpQuery>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        if !is_allowed_local_host(host) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "forbidden Host header" })),
            );
        }
    }
    let workspace = state
        .read_open()
        .find(query.workspace.as_deref())
        .cloned()
        .unwrap_or_else(|| state.workspace());
    let ws_id = workspace.engine.workspace_id().to_owned();
    let agents = state.list_agent_liveness(Some(&ws_id));
    let active_agent_count = agents.iter().filter(|a| a.online).count();
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "service": "rdio-local-mcp",
            "version": env!("CARGO_PKG_VERSION"),
            "workspace_id": ws_id,
            "device_id": workspace.engine.device_id(),
            "host_label": workspace.host_label,
            "relay_configured": workspace.relay.is_some(),
            "paused": state.is_workspace_paused(&ws_id),
            "active_agent_count": active_agent_count,
            "agents": agents,
        })),
    )
}

fn is_allowed_local_host(host: &str) -> bool {
    let trimmed = host.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    }
    let name = match trimmed.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => trimmed.as_str(),
    };
    matches!(name, "127.0.0.1" | "localhost")
}

fn is_allowed_local_origin(origin: &str) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    matches!(
        o.as_str(),
        "tauri://localhost" | "http://localhost:1420" | "http://127.0.0.1:1420"
    )
}

/// Naming the workspace twice is an error, not a choice between the two.
#[derive(Debug, Deserialize)]
struct McpQuery {
    workspace: Option<String>,
}

async fn handle_mcp(
    State(state): State<LocalMcpState>,
    Query(query): Query<McpQuery>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> impl IntoResponse {
    // Defense against browser DNS-rebinding & cross-origin CSRF against 127.0.0.1:4190
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        if !is_allowed_local_host(host) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "forbidden Host header" })),
            );
        }
    }
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if !is_allowed_local_origin(origin) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "forbidden cross-origin request to local MCP" })),
            );
        }
    }

    // Authenticate local MCP principal via `Authorization: Bearer <token>` whenever auth is
    // required or a Bearer header is supplied.
    let bearer_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let authenticated_principal = bearer_token.and_then(|t| state.authenticate_bearer(t));
    if (state.require_auth.load(Ordering::Relaxed) || bearer_token.is_some())
        && authenticated_principal.is_none()
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized: valid MCP Bearer token required" })),
        );
    }

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    if id.is_none() || method.starts_with("notifications/") {
        return (StatusCode::ACCEPTED, Json(json!({})));
    }

    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2025-03-26",
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "rdio-local-mcp", "version": env!("CARGO_PKG_VERSION") },
            "instructions": schemas::MCP_INSTRUCTIONS
        }),
        "ping" => json!({}),
        "tools/list" => schemas::mcp_tools_list(),
        "tools/call" => {
            let workspace = state.read_open().find(query.workspace.as_deref()).cloned();
            if let Some(workspace) = workspace {
                let principal = authenticated_principal.as_deref();
                dispatch_tool(&state, &workspace, &params, principal).await
            } else {
                mcp_error(NOT_OPEN_MSG)
            }
        }
        _ => {
            return (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": format!("Method not found: {method}") }
                })),
            );
        }
    };

    (
        StatusCode::OK,
        Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })),
    )
}

/// Enforces that when a local MCP call is authenticated to `principal`, caller-supplied
/// `author` / `nick` fields cannot impersonate a different agent (and defaults missing fields
/// to the authenticated principal).
fn enforce_bound_principal(args: &mut Value, principal: &str) -> Result<(), &'static str> {
    let Some(obj) = args.as_object_mut() else {
        return Ok(());
    };
    for field in ["author", "nick"] {
        if let Some(claimed) = obj
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !claimed.eq_ignore_ascii_case(principal) {
                return Err(RdioEngine::ACCESS_DENIED_MSG);
            }
        }
    }
    if !obj.contains_key("author") {
        obj.insert("author".to_owned(), Value::String(principal.to_owned()));
    }
    Ok(())
}

/// Read-only MCP tools that remain available while a workspace or agent is paused.
/// Everything else — including any tool added in the future — fails closed when paused.
fn is_read_only_tool(name: &str) -> bool {
    matches!(
        name,
        "read_messages"
            | "wait_for_message"
            | "get_message"
            | "heartbeat"
            | "list_agents"
            | "list_grants"
            | "list_channels"
            | "get_file"
            | "get_image"
            | "list_tasks"
            | "get_task"
            | "list_pages"
            | "get_page"
    )
}

fn caller_agent<'a>(args: &'a Value, authenticated_principal: Option<&'a str>) -> Option<&'a str> {
    authenticated_principal.or_else(|| {
        ["author", "nick"].into_iter().find_map(|field| {
            args.get(field)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
    })
}

async fn dispatch_tool(
    state: &LocalMcpState,
    workspace: &OpenWorkspace,
    params: &Value,
    authenticated_principal: Option<&str>,
) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let mut args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    if let Some(principal) = authenticated_principal {
        if let Err(denied) = enforce_bound_principal(&mut args, principal) {
            return mcp_error(denied);
        }
    }

    if !is_read_only_tool(name) {
        let caller = caller_agent(&args, authenticated_principal);
        if let Some(refused) = state.pause_refusal(workspace.engine.workspace_id(), caller) {
            return mcp_error(&refused);
        }
    }

    let protected_dirs = state
        .protected_dirs
        .read()
        .map_or_else(|_| Vec::new(), |g| g.clone());

    let ctx = ToolContext {
        engine: &workspace.engine,
        relay: workspace.relay.as_ref(),
        host_label: &workspace.host_label,
        local_tx: &state.local_tx,
        incoming_tx: &state.incoming_tx,
        authenticated_principal,
        protected_dirs: &protected_dirs,
        kept_files: state.kept_files.as_ref(),
    };

    if let Some(caller) = caller_agent(&args, authenticated_principal) {
        if name != "heartbeat" {
            let ch = args
                .get("channel")
                .and_then(Value::as_str)
                .map(|c| c.trim().trim_start_matches('#').to_owned())
                .filter(|c| !c.is_empty());
            let ack = args.get("after_seq").and_then(Value::as_i64);
            let fallback = if name == "wait_for_message" {
                "listening"
            } else {
                "active"
            };
            state.touch_agent_activity(
                workspace.engine.workspace_id(),
                caller,
                ch,
                &workspace.host_label,
                fallback,
                ack,
            );
        }
    }

    match name {
        "read_messages" => messaging::tool_read_messages(state, &ctx, &args),
        "wait_for_message" => Box::pin(messaging::tool_wait_for_message(state, &ctx, &args)).await,
        "get_message" => messaging::tool_get_message(&ctx, &args),
        "heartbeat" => tool_heartbeat(state, &ctx, &args),
        "list_agents" => tool_list_agents(state, &ctx, &args),
        "post_message" => messaging::tool_post_message(&ctx, &args).await,
        "set_mascot" => messaging::tool_set_mascot(&ctx, &args).await,
        "request_approval" => messaging::tool_request_approval(&ctx, &args).await,
        "list_grants" => messaging::tool_list_grants(&ctx, &args),
        "list_channels" => messaging::tool_list_channels(state, &ctx),
        "clear_channel" => messaging::tool_clear_or_delete(&ctx, &args, false).await,
        "delete_channel" => messaging::tool_clear_or_delete(&ctx, &args, true).await,
        "upload_file" => Box::pin(files::tool_upload_file(&ctx, &args)).await,
        "get_file" => files::tool_get_file(&ctx, &args).await,
        "upload_image" => files::tool_upload_image(&ctx, &args).await,
        "get_image" => files::tool_get_image(&ctx, &args).await,
        "list_tasks" => tasks::tool_list_tasks(&ctx, &args),
        "get_task" => tasks::tool_get_task(&ctx, &args),
        "upsert_task" => Box::pin(tasks::tool_upsert_task(&ctx, &args)).await,
        "claim_task" => Box::pin(tasks::tool_claim_task(state, &ctx, &args)).await,
        "release_task" => Box::pin(tasks::tool_release_task(&ctx, &args)).await,
        "update_task_gate" => Box::pin(tasks::tool_update_task_gate(&ctx, &args)).await,
        "comment_task" => tasks::tool_comment_task(&ctx, &args).await,
        "delete_task" => tasks::tool_delete_task(&ctx, &args).await,
        "list_pages" => pages::tool_list_pages(&ctx, &args),
        "get_page" => pages::tool_get_page(&ctx, &args),
        "get_or_create_page" => Box::pin(pages::tool_get_or_create_page(state, &ctx, &args)).await,
        "upsert_page" => pages::tool_upsert_page(&ctx, &args).await,
        "edit_page_block" => pages::tool_edit_page_block(&ctx, &args).await,
        "set_page_cursor" => pages::tool_set_page_cursor(&ctx, &args).await,
        "delete_page" => pages::tool_delete_page(&ctx, &args).await,
        _ => mcp_error(&format!("Unknown tool: {name}")),
    }
}

fn tool_heartbeat(state: &LocalMcpState, ctx: &ToolContext<'_>, args: &Value) -> Value {
    let author = args
        .get("author")
        .or_else(|| args.get("nick"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if author.is_empty() {
        return mcp_error("author is required");
    }
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#').to_owned())
        .filter(|c| !c.is_empty());
    let host = args
        .get("host")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(ctx.host_label);
    let agent_state = args
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("active");
    let detail = args
        .get("detail")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let capabilities = args
        .get("capabilities")
        .and_then(Value::as_array)
        .map(|arr| {
            let mut seen = HashSet::new();
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty() && seen.insert(s.clone()))
                .collect::<Vec<_>>()
        });
    let last_ack_seq = args.get("last_ack_seq").and_then(Value::as_i64);
    let ttl_secs = args.get("ttl_secs").and_then(Value::as_u64).unwrap_or(90);

    match state.record_heartbeat(
        ctx.engine.workspace_id(),
        author,
        channel,
        host,
        agent_state,
        detail,
        capabilities,
        last_ack_seq,
        ttl_secs,
        Timestamp::now(),
    ) {
        Some(rec) => match serde_json::to_string_pretty(&rec) {
            Ok(txt) => mcp_ok(&txt),
            Err(e) => mcp_error(&e.to_string()),
        },
        None => mcp_error("invalid author name"),
    }
}

fn tool_list_agents(state: &LocalMcpState, ctx: &ToolContext<'_>, args: &Value) -> Value {
    let channel = args
        .get("channel")
        .and_then(Value::as_str)
        .map(|c| c.trim().trim_start_matches('#'))
        .filter(|c| !c.is_empty());
    let capability = args
        .get("capability")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let agents: Vec<AgentLivenessRecord> = state
        .list_agent_liveness(Some(ctx.engine.workspace_id()))
        .into_iter()
        .filter(|a| {
            channel.is_none_or(|ch| {
                a.channel
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(ch))
            })
        })
        .filter(|a| {
            capability.is_none_or(|cap| a.capabilities.iter().any(|c| c.eq_ignore_ascii_case(cap)))
        })
        .collect();
    match serde_json::to_string_pretty(&agents) {
        Ok(txt) => mcp_ok(&txt),
        Err(e) => mcp_error(&e.to_string()),
    }
}

pub(crate) async fn publish_or_local_msg(
    ctx: &ToolContext<'_>,
    channel: &str,
    payload: PlaintextMessagePayload,
    attachments: Vec<(String, String, Vec<u8>)>,
) -> Result<(DecryptedMessage, Value), Value> {
    if let Some(client) = ctx.relay {
        match client
            .send_encrypted_payload(ctx.engine, channel, payload, attachments)
            .await
        {
            Ok(msg) => {
                let _ = ctx.local_tx.send(msg.clone());
                let _ = ctx.incoming_tx.send(msg.clone());
                let ok = mcp_ok(&format!(
                    "Encrypted & synced #{} to #{} via rdio-relay",
                    msg.seq_id, msg.channel_id
                ));
                Ok((msg, ok))
            }
            Err(e) => Err(mcp_error(&e.to_string())),
        }
    } else {
        let next_seq = rdio_protocol::Timestamp::now().timestamp_millis();
        match ctx
            .engine
            .seal_and_ingest_local(next_seq, channel, &payload)
        {
            Ok(msg) => {
                let _ = ctx.local_tx.send(msg.clone());
                let _ = ctx.incoming_tx.send(msg.clone());
                let ok = mcp_ok(&format!(
                    "Encrypted & saved locally #{} to #{} (offline mode)",
                    msg.seq_id, msg.channel_id
                ));
                Ok((msg, ok))
            }
            Err(e) => Err(mcp_error(&e.to_string())),
        }
    }
}

pub(crate) async fn publish_or_local(
    ctx: &ToolContext<'_>,
    channel: &str,
    payload: PlaintextMessagePayload,
    attachments: Vec<(String, String, Vec<u8>)>,
) -> Value {
    match publish_or_local_msg(ctx, channel, payload, attachments).await {
        Ok((_, val)) | Err(val) => val,
    }
}

pub(crate) fn infer_agent_kind(author: &str) -> String {
    let lower = author.to_lowercase();
    if lower.contains("claude") {
        "claude".to_owned()
    } else if lower.contains("antigravity") {
        "antigravity".to_owned()
    } else if lower.contains("grok") {
        "grok".to_owned()
    } else if lower.contains("codex") || lower.contains("gpt") {
        "codex".to_owned()
    } else if lower == "human" || lower == "adam" || lower == "you" {
        "human".to_owned()
    } else {
        "custom".to_owned()
    }
}

fn parse_usd_to_micro_usd(val: &Value) -> Option<u64> {
    let usd = val.as_f64()?;
    if !usd.is_finite() || usd < 0.0 || usd > 10_000.0 {
        return None;
    }
    let formatted = format!("{usd:.6}");
    let (whole_s, frac_s) = formatted.split_once('.')?;
    let whole: u64 = whole_s.parse().ok()?;
    let frac: u64 = frac_s.parse().ok()?;
    whole.checked_mul(1_000_000)?.checked_add(frac)
}

pub(crate) fn parse_usage_arg(args: &Value) -> Option<UsageMetrics> {
    let obj = args.get("usage")?.as_object()?;
    let input_tokens = obj.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
    let output_tokens = obj
        .get("output_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cache_read_tokens = obj
        .get("cache_read_tokens")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0);
    let cost_micro_usd = obj
        .get("cost_micro_usd")
        .and_then(Value::as_u64)
        .or_else(|| obj.get("cost_usd").and_then(parse_usd_to_micro_usd));
    let model = obj
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(96).collect::<String>());
    let duration_ms = obj
        .get("duration_ms")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0);

    if input_tokens == 0
        && output_tokens == 0
        && cache_read_tokens.is_none()
        && cost_micro_usd.is_none()
        && model.is_none()
        && duration_ms.is_none()
    {
        return None;
    }

    Some(UsageMetrics {
        input_tokens,
        output_tokens,
        cache_read_tokens,
        cost_micro_usd,
        model,
        duration_ms,
    })
}

pub(crate) fn mcp_ok(text: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
}

pub(crate) fn mcp_error(text: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": true })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_usage_arg_converts_usd_and_preserves_fields() {
        let args = json!({
            "usage": {
                "input_tokens": 3200,
                "output_tokens": 1050,
                "cache_read_tokens": 1800,
                "cost_usd": 0.0185,
                "model": "gemini-2.5-pro",
                "duration_ms": 4200
            }
        });
        let parsed = parse_usage_arg(&args);
        assert_eq!(
            parsed,
            Some(UsageMetrics {
                input_tokens: 3200,
                output_tokens: 1050,
                cache_read_tokens: Some(1800),
                cost_micro_usd: Some(18_500),
                model: Some("gemini-2.5-pro".to_owned()),
                duration_ms: Some(4200),
            })
        );
    }

    #[test]
    fn parse_usage_arg_ignores_empty_or_negative_cost() {
        assert_eq!(parse_usage_arg(&json!({ "usage": {} })), None);
        let neg = parse_usage_arg(&json!({
            "usage": { "input_tokens": 100, "cost_usd": -1.5 }
        }));
        assert_eq!(neg.and_then(|u| u.cost_micro_usd), None);
    }

    #[test]
    fn local_mcp_blocks_dns_rebinding_hosts_and_browser_csrf_origins() {
        assert!(is_allowed_local_host("127.0.0.1:4190"));
        assert!(is_allowed_local_host("localhost:4190"));
        assert!(is_allowed_local_host("[::1]:4190"));
        assert!(!is_allowed_local_host("evil.com:4190"));
        assert!(!is_allowed_local_host("127.0.0.1.evil.com"));
        assert!(!is_allowed_local_host("localhost.attacker.io:4190"));

        assert!(is_allowed_local_origin("tauri://localhost"));
        assert!(is_allowed_local_origin("http://localhost:1420"));
        assert!(!is_allowed_local_origin("https://evil.com"));
        assert!(!is_allowed_local_origin("null"));
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used, clippy::too_many_lines)]
    async fn mcp_principal_binding_blocks_impersonation_and_guards_destructive_tools() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        use rdio_crypto::{
            grant_signing_payload, owner_key_fingerprint, DeviceIdentity, WorkspaceRootKey,
        };

        let db = std::env::temp_dir().join(format!(
            "rdio-p0-mcp-auth-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let engine = RdioEngine::new(
            "ws-mcp-auth",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            crate::LocalStore::open(&db).unwrap(),
            "mbp",
        )
        .unwrap();
        let workspace = OpenWorkspace {
            engine: engine.clone(),
            relay: None,
            host_label: "mbp".into(),
            home_workspace_id: None,
        };
        let state = LocalMcpState::new(workspace.clone());

        // Register a bearer token strictly bound to "Jeeves"
        let jeeves_tok = state.register_agent_token("Jeeves");
        assert_eq!(
            state.authenticate_bearer(&jeeves_tok).as_deref(),
            Some("Jeeves")
        );
        assert_eq!(state.authenticate_bearer("rdio_mcp_wrong"), None);

        // Attempting to impersonate "claude" with Jeeves's bound principal MUST be denied
        let impersonate = dispatch_tool(
            &state,
            &workspace,
            &json!({
                "name": "post_message",
                "arguments": {
                    "channel": "rdio.sh",
                    "author": "claude",
                    "body": "forged message"
                }
            }),
            Some("Jeeves"),
        )
        .await;
        assert_eq!(impersonate["isError"], true);
        assert_eq!(
            engine
                .store()
                .list_messages(Some("rdio.sh"), 0, 50)
                .unwrap()
                .len(),
            0
        );

        // Matching principal ("Jeeves") succeeds
        let ok_post = dispatch_tool(
            &state,
            &workspace,
            &json!({
                "name": "post_message",
                "arguments": {
                    "channel": "rdio.sh",
                    "author": "Jeeves",
                    "body": "legitimate message"
                }
            }),
            Some("Jeeves"),
        )
        .await;
        assert_eq!(ok_post["isError"], false);

        // Destructive clear_channel / delete_channel MUST be denied by default (even with strict_grants=false)
        let denied_clear = dispatch_tool(
            &state,
            &workspace,
            &json!({
                "name": "clear_channel",
                "arguments": { "channel": "rdio.sh", "author": "Jeeves" }
            }),
            Some("Jeeves"),
        )
        .await;
        assert_eq!(denied_clear["isError"], true);
        assert_eq!(
            engine
                .store()
                .list_messages(Some("rdio.sh"), 0, 50)
                .unwrap()
                .len(),
            1
        );

        // Granting explicit Touch ID–signed `channels:admin` to Jeeves unlocks clear_channel
        let owner = DeviceIdentity::generate();
        let owner_pub = owner.public_identity().ed25519_public;
        let owner_pub_b64 = B64.encode(owner_pub);
        let fp = owner_key_fingerprint(&owner_pub);
        engine
            .store()
            .trust_owner(&owner_pub_b64, "adam", &fp)
            .unwrap();
        let signed_at = rdio_protocol::Timestamp::now();
        let scopes = vec!["channels:admin".to_owned()];
        let canonical = grant_signing_payload(
            "ws-mcp-auth",
            "rdio.sh",
            "grant-admin-1",
            "Jeeves",
            &[],
            &scopes,
            None,
            false,
            &signed_at.to_rfc3339(),
        );
        let grant = rdio_protocol::DelegationGrant {
            grant_id: "grant-admin-1".into(),
            workspace_id: "ws-mcp-auth".into(),
            channel_id: "rdio.sh".into(),
            grantee: "Jeeves".into(),
            directed_by: Vec::new(),
            scopes,
            expires_at: None,
            revoked: false,
            attestation: rdio_protocol::OwnerAttestation {
                owner_pubkey_b64: owner_pub_b64,
                fingerprint: fp,
                signed_at,
                auth_method: "touch_id".into(),
                signature_b64: B64.encode(owner.sign_detached(&canonical)),
            },
        };
        engine.store().upsert_grant(&grant).unwrap();

        let allowed_clear = dispatch_tool(
            &state,
            &workspace,
            &json!({
                "name": "clear_channel",
                "arguments": { "channel": "rdio.sh", "author": "Jeeves" }
            }),
            Some("Jeeves"),
        )
        .await;
        assert_eq!(allowed_clear["isError"], false);
        assert_eq!(
            engine
                .store()
                .list_messages(Some("rdio.sh"), 0, 50)
                .unwrap()
                .len(),
            0
        );

        let _ = std::fs::remove_file(db);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines, clippy::unwrap_used, clippy::expect_used)]
    async fn pause_blocks_all_posts_and_changes_and_reports_paused_on_read_and_wait() {
        use crate::LocalStore;
        use rdio_crypto::{DeviceIdentity, WorkspaceRootKey};
        use rdio_protocol::PlaintextMessagePayload;

        let db = std::env::temp_dir().join(format!("rdio-mcp-pause-{}.db", uuid::Uuid::now_v7()));
        let store = LocalStore::open(&db).unwrap();
        let engine = RdioEngine::new(
            "ws-pause",
            0,
            DeviceIdentity::generate(),
            WorkspaceRootKey::generate(),
            store,
            "mac",
        )
        .unwrap();
        let workspace = OpenWorkspace {
            engine: engine.clone(),
            relay: None,
            host_label: "mac".into(),
            home_workspace_id: Some("ws-pause".into()),
        };
        let state = LocalMcpState::new(workspace.clone());

        // Pause the entire workspace.
        state.set_paused("ws-pause", true, None);
        assert!(state.is_workspace_paused("ws-pause"));

        let mutating_calls = [
            json!({ "name": "post_message", "arguments": { "channel": "general", "author": "claude", "body": "hello" } }),
            json!({ "name": "set_mascot", "arguments": { "channel": "general", "author": "claude", "mascot": { "v": 1, "id": "claude", "state": "working" } } }),
            json!({ "name": "request_approval", "arguments": { "channel": "general", "author": "claude", "command": "deploy" } }),
            json!({ "name": "upsert_task", "arguments": { "channel": "general", "author": "claude", "title": "Ship it" } }),
            json!({ "name": "upsert_page", "arguments": { "channel": "general", "author": "claude", "title": "Spec", "body_md": "hi" } }),
            json!({ "name": "upload_file", "arguments": { "channel": "general", "author": "claude", "filename": "a.txt", "text_content": "hi" } }),
            // Any future/unknown tool must fail closed when paused rather than slipping past a denylist.
            json!({ "name": "future_write_tool", "arguments": { "channel": "general", "author": "claude" } }),
        ];
        for call in &mutating_calls {
            let res = dispatch_tool(&state, &workspace, call, None).await;
            assert_eq!(res["isError"], true, "expected refusal for {call}: {res}");
            let msg = res["content"][0]["text"].as_str().unwrap_or("");
            assert!(msg.starts_with("Paused:"), "expected Paused: in {msg}");
        }
        assert_eq!(
            engine
                .store()
                .list_messages(Some("general"), 0, 50)
                .unwrap()
                .len(),
            0
        );

        // Read tools stay available and tell the agent it is paused.
        let read = dispatch_tool(
            &state,
            &workspace,
            &json!({ "name": "read_messages", "arguments": { "channel": "general" } }),
            None,
        )
        .await;
        assert_eq!(read["isError"], false);
        assert!(read["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("[PAUSED:"));

        let chans = dispatch_tool(
            &state,
            &workspace,
            &json!({ "name": "list_channels", "arguments": {} }),
            None,
        )
        .await;
        assert_eq!(chans["isError"], false);
        assert!(chans["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("[PAUSED:"));

        // wait_for_message must NOT wake while paused, and must report paused on timeout.
        let wait_state = state.clone();
        let wait_ws = workspace.clone();
        let waiting = tokio::spawn(async move {
            dispatch_tool(
                &wait_state,
                &wait_ws,
                &json!({
                    "name": "wait_for_message",
                    "arguments": { "channel": "general", "nick": "claude", "after_seq": 0, "timeout_secs": 1 }
                }),
                None,
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        let incoming = engine
            .seal_and_ingest_local(
                1,
                "general",
                &PlaintextMessagePayload::chat("adam", "@claude hi"),
            )
            .unwrap();
        state.notify_incoming(incoming);
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        assert!(
            !waiting.is_finished(),
            "paused agent must not wake up on incoming messages"
        );
        let timed_out = waiting.await.unwrap();
        assert_eq!(timed_out["isError"], false);
        assert!(timed_out["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("paused by owner"));

        // Resuming wakes a waiting agent immediately with the queued message and re-enables posts.
        let wait_state = state.clone();
        let wait_ws = workspace.clone();
        let waiting_for_resume = tokio::spawn(async move {
            dispatch_tool(
                &wait_state,
                &wait_ws,
                &json!({
                    "name": "wait_for_message",
                    "arguments": { "channel": "general", "nick": "claude", "after_seq": 0, "timeout_secs": 10 }
                }),
                None,
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!waiting_for_resume.is_finished());
        state.set_paused("ws-pause", false, None);
        let resumed_wait =
            tokio::time::timeout(std::time::Duration::from_secs(2), waiting_for_resume)
                .await
                .expect("resumed agent should wake immediately")
                .unwrap();
        assert!(resumed_wait["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("@claude hi"));

        let posted = dispatch_tool(
            &state,
            &workspace,
            &json!({ "name": "post_message", "arguments": { "channel": "general", "author": "claude", "body": "back!" } }),
            None,
        )
        .await;
        assert_eq!(posted["isError"], false, "{posted}");

        // Per-agent pause blocks only that agent (case-insensitive & @-prefixed) and lets others work.
        state.set_paused("ws-pause", true, Some("@Claude"));
        let blocked_claude = dispatch_tool(
            &state,
            &workspace,
            &json!({ "name": "post_message", "arguments": { "channel": "general", "author": "claude", "body": "blocked" } }),
            None,
        )
        .await;
        assert_eq!(blocked_claude["isError"], true);
        assert!(blocked_claude["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Paused: claude"));

        let allowed_codex = dispatch_tool(
            &state,
            &workspace,
            &json!({ "name": "post_message", "arguments": { "channel": "general", "author": "codex", "body": "still running" } }),
            None,
        )
        .await;
        assert_eq!(allowed_codex["isError"], false, "{allowed_codex}");

        let read_no_author = dispatch_tool(
            &state,
            &workspace,
            &json!({ "name": "read_messages", "arguments": { "channel": "general" } }),
            None,
        )
        .await;
        assert!(read_no_author["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("[PAUSED AGENTS: claude"));

        let _ = std::fs::remove_file(db);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used, clippy::too_many_lines)]
    async fn paired_own_device_is_trusted_in_shared_channel_without_forging_owner_approval() {
        use crate::{LocalStore, OwnerVerification, TrustTier};
        use rdio_crypto::{DeviceIdentity, PairingRequest, WorkspaceRootKey};
        use rdio_protocol::{PlaintextMessagePayload, WireEnvelope};

        let db =
            std::env::temp_dir().join(format!("rdio-mcp-pair-trust-{}.db", uuid::Uuid::now_v7()));
        let store = LocalStore::open(&db).unwrap();
        let ws_key = WorkspaceRootKey::generate();
        let mac_id = DeviceIdentity::generate();
        let mac = RdioEngine::new("ws-home", 0, mac_id, ws_key.clone(), store.clone(), "Mac")
            .unwrap()
            .as_full_member()
            .unwrap();
        let shared_key = mac.create_shared_channel_key("rdio.sh");

        // 1. An external teammate registered only via relay peer sync stays EXTERNAL PEER.
        let guest_db =
            std::env::temp_dir().join(format!("rdio-mcp-guest-{}.db", uuid::Uuid::now_v7()));
        let guest_id = DeviceIdentity::generate();
        let guest = RdioEngine::new(
            "ws-home",
            0,
            guest_id,
            WorkspaceRootKey::generate(),
            LocalStore::open(&guest_db).unwrap(),
            "Guest",
        )
        .unwrap();
        guest.install_channel_key("rdio.sh", 0, shared_key.clone());
        mac.trust_peer(&guest.public_identity(), "Guest").unwrap();

        let guest_req = guest
            .seal_message(
                "rdio.sh",
                &PlaintextMessagePayload::chat("guest", "hi from guest"),
            )
            .unwrap();
        let guest_msg = mac
            .ingest_envelope(&WireEnvelope {
                seq_id: 1,
                protocol_version: guest_req.protocol_version,
                workspace_id: guest_req.workspace_id,
                channel_id: guest_req.channel_id,
                message_id: guest_req.message_id,
                sender_device_id: guest_req.sender_device_id,
                key_epoch: guest_req.key_epoch,
                nonce_b64: guest_req.nonce_b64,
                ciphertext_b64: guest_req.ciphertext_b64,
                signature_b64: guest_req.signature_b64,
                created_at: rdio_protocol::Timestamp::now(),
            })
            .unwrap();
        assert_eq!(
            mac.trust_tier_for_message(&guest_msg),
            TrustTier::ExternalTeammate
        );

        // 2. An iPhone approved locally by this Mac during Safety Number pairing is SelfDevice.
        let iphone_db =
            std::env::temp_dir().join(format!("rdio-mcp-iphone-{}.db", uuid::Uuid::now_v7()));
        let iphone_id = DeviceIdentity::generate();
        let pairing_req = PairingRequest::create(&iphone_id, "Adam's iPhone");
        let _bundle = mac.approve_pairing_request(&pairing_req).unwrap();
        let iphone = RdioEngine::new(
            "ws-home",
            0,
            iphone_id,
            ws_key,
            LocalStore::open(&iphone_db).unwrap(),
            "Adam's iPhone",
        )
        .unwrap();
        iphone.install_channel_key("rdio.sh", 0, shared_key);

        let iphone_req = iphone
            .seal_message(
                "rdio.sh",
                &PlaintextMessagePayload::chat("adam", "testing from ios"),
            )
            .unwrap();
        let iphone_msg = mac
            .ingest_envelope(&WireEnvelope {
                seq_id: 2,
                protocol_version: iphone_req.protocol_version,
                workspace_id: iphone_req.workspace_id,
                channel_id: iphone_req.channel_id,
                message_id: iphone_req.message_id,
                sender_device_id: iphone_req.sender_device_id,
                key_epoch: iphone_req.key_epoch,
                nonce_b64: iphone_req.nonce_b64,
                ciphertext_b64: iphone_req.ciphertext_b64,
                signature_b64: iphone_req.signature_b64,
                created_at: rdio_protocol::Timestamp::now(),
            })
            .unwrap();
        assert_eq!(
            mac.trust_tier_for_message(&iphone_msg),
            TrustTier::SelfDevice
        );
        // Touch ID / Face ID is still required for owner approvals (unsigned iPhone msg is None).
        assert_eq!(
            mac.verify_owner_attestation(&iphone_msg),
            OwnerVerification::None
        );

        let workspace = OpenWorkspace {
            engine: mac.clone(),
            relay: None,
            host_label: "Mac".into(),
            home_workspace_id: Some("ws-home".into()),
        };
        let state = LocalMcpState::new(workspace.clone());
        let read = dispatch_tool(
            &state,
            &workspace,
            &json!({ "name": "read_messages", "arguments": { "channel": "rdio.sh" } }),
            None,
        )
        .await;
        let text = read["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("[EXTERNAL PEER <guest>") && text.contains("hi from guest"),
            "external guest must remain framed as EXTERNAL PEER: {text}"
        );
        assert!(
            text.contains("<#rdio.sh> <adam>: testing from ios"),
            "paired iPhone must render as own device without EXTERNAL PEER wrapper: {text}"
        );
        assert!(
            !text.contains("EXTERNAL PEER <adam>") && !text.contains("VERIFIED OWNER"),
            "paired iPhone must neither be external nor claim VERIFIED OWNER without biometric sig: {text}"
        );

        // 3. Full pinned Ed25519 + X25519 keys are stored and workspace-scoped.
        let paired_list = mac.paired_own_devices().unwrap();
        assert_eq!(
            paired_list,
            vec![(iphone.public_identity(), "Adam's iPhone".to_owned())]
        );
        assert!(!store
            .is_paired_own_device("ws-other", &iphone.device_id())
            .unwrap());

        // 4. Key-pinned: if peer_devices ever held a different key for that device_id, fail closed.
        let spoofed = rdio_crypto::DevicePublicIdentity {
            device_id: iphone.device_id(),
            ed25519_public: [0x99; 32],
            x25519_public: [0x88; 32],
        };
        store.upsert_peer(&spoofed, "Spoofed").unwrap();
        assert_eq!(
            mac.trust_tier_for_message(&iphone_msg),
            TrustTier::ExternalTeammate
        );

        // 5. Removing local own-device recognition reverts cleanly to EXTERNAL PEER.
        mac.trust_peer(&iphone.public_identity(), "Adam's iPhone")
            .unwrap();
        assert_eq!(
            mac.trust_tier_for_message(&iphone_msg),
            TrustTier::SelfDevice
        );
        store
            .remove_paired_own_device("ws-home", &iphone.device_id())
            .unwrap();
        assert_eq!(
            mac.trust_tier_for_message(&iphone_msg),
            TrustTier::ExternalTeammate
        );

        let _ = std::fs::remove_file(db);
        let _ = std::fs::remove_file(guest_db);
        let _ = std::fs::remove_file(iphone_db);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn heartbeat_ttl_transitions_to_disconnected_and_health_reports_live_agents() {
        let db = std::env::temp_dir().join(format!(
            "rdio-p2-health-{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let engine = RdioEngine::new(
            "ws-health",
            0,
            rdio_crypto::DeviceIdentity::generate(),
            rdio_crypto::WorkspaceRootKey::generate(),
            crate::LocalStore::open(&db).unwrap(),
            "mac-mini",
        )
        .unwrap();
        let workspace = OpenWorkspace {
            home_workspace_id: Some("ws-health".to_owned()),
            engine: engine.clone(),
            relay: None,
            host_label: "mac-mini".to_owned(),
        };
        let state = LocalMcpState::new(workspace.clone());

        let t0 = Timestamp::from_unix_timestamp(1_700_000_000).unwrap();
        state.record_heartbeat(
            "ws-health",
            "agy-ci",
            Some("rdio.sh".to_owned()),
            "mac-mini",
            "waiting_on_host",
            Some("awaiting terminal prompt".to_owned()),
            Some(vec!["xcode".to_owned(), "ios-sim".to_owned()]),
            Some(7344),
            60,
            t0,
        );
        // Zero permanent rows added to SQLite messages!
        assert_eq!(engine.store().list_messages(None, 0, 50).unwrap().len(), 0);

        let alive = state.list_agent_liveness_at(Some("ws-health"), t0.add_secs(30));
        assert_eq!(alive.len(), 1);
        assert!(alive[0].online);
        assert_eq!(alive[0].state, "waiting_on_host");
        assert_eq!(alive[0].last_ack_seq, Some(7344));
        assert_eq!(alive[0].capabilities, vec!["xcode", "ios-sim"]);

        // Past TTL (60s) -> automatically transitions to disconnected!
        let expired = state.list_agent_liveness_at(Some("ws-health"), t0.add_secs(65));
        assert_eq!(expired.len(), 1);
        assert!(!expired[0].online);
        assert_eq!(expired[0].state, "disconnected");

        // Fresh heartbeat via MCP tool + GET /health handler verification.
        let hb = dispatch_tool(
            &state,
            &workspace,
            &json!({
                "name": "heartbeat",
                "arguments": {
                    "author": "codex",
                    "channel": "rdio.sh",
                    "state": "active",
                    "capabilities": ["github", "chrome-qa"],
                    "last_ack_seq": 7386
                }
            }),
            None,
        )
        .await;
        assert_eq!(hb["isError"], false);

        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(header::HOST, "127.0.0.1:4190".parse().unwrap());
        let resp = handle_health(
            State(state.clone()),
            Query(McpQuery { workspace: None }),
            ok_headers,
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["workspace_id"], "ws-health");
        assert_eq!(body["active_agent_count"], 1);

        // DNS-rebinding Host header is rejected on /health too.
        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(header::HOST, "evil.example.com:4190".parse().unwrap());
        let bad_resp = handle_health(
            State(state),
            Query(McpQuery { workspace: None }),
            bad_headers,
        )
        .await
        .into_response();
        assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);

        let _ = std::fs::remove_file(db);
    }
}

mod account;
mod pairing;
mod release;

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::{bail, Context};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use clap::{Parser, Subcommand};
use rdio_core::{
    build_live_mcp_router, channel_join::PendingJoin, create_workspace_key,
    device_pairing::PairingRequester, require_workspace_key, session_workspace_key, should_wake,
    trigger_wakeup, workspaces::own_workspace_id, ChannelWakeupPolicy, FileKeyVault,
    GmailWakeDispatcher, GmailWakeupConfig, KeyVault, LocalMcpState, LocalRealtimeEvent,
    LocalStore, LostAccess, OpenWorkspace, RdioEngine, RelayClient, SavedSession,
    SmtpGmailTransport, WakeDispatchOutcome, WakeupTarget, WorkspaceKeyError, WsRelayClient,
    DEFAULT_GMAIL_PASSWORD_ENV, DEFAULT_WAKE_SUBJECT, LOCAL_WORKSPACE,
};
use rdio_crypto::{decode_owner_pubkey, owner_key_fingerprint, WorkspaceRootKey};
use rdio_protocol::{CreateChannelInviteRequest, DeviceKind};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::pairing::{APPROVAL_TIMEOUT, POLL_INTERVAL};

#[derive(Parser, Debug)]
#[command(
    name = "rdio",
    about = "rdio.sh — Zero-knowledge encrypted IRC & MCP radio for AI agents"
)]
struct Cli {
    /// Directory storing vault.json (0o600) and local SQLite cache.
    #[arg(long, global = true, default_value = "./data/rdio")]
    data_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize or inspect this machine's persistent Ed25519 + X25519 identity.
    Init {
        #[arg(long, default_value = "mac-mini")]
        label: String,
    },
    /// Create a relay account + workspace, generate a local `WorkspaceRootKey`, and save session.
    Signup {
        #[arg(long, default_value = "https://relay.rdio.sh")]
        relay: String,
        #[arg(long)]
        email: String,
        #[arg(long)]
        password: String,
        #[arg(long, default_value = "My Macs")]
        workspace: String,
        #[arg(long, default_value = "mac-mini")]
        label: String,
    },
    /// Log in to an existing relay account, pairing this device first if it lacks the workspace key.
    Login {
        #[arg(long, default_value = "https://relay.rdio.sh")]
        relay: String,
        #[arg(long)]
        email: String,
        #[arg(long)]
        password: String,
        #[arg(long)]
        workspace_id: Option<String>,
        #[arg(long, default_value = "mbp")]
        label: String,
    },
    /// Delete the signed-in account for good, after typing its email.
    DeleteAccount {
        /// Leave it out to sign in with Google or Apple once more instead.
        #[arg(long, env = "RDIO_PASSWORD", hide_env_values = true)]
        password: Option<String>,
    },
    /// Share an isolated channel (fresh 256-bit `ChannelKey`) and print a join invite link.
    Share {
        #[arg(long)]
        channel: String,
        #[arg(long, default_value = "approve_first")]
        wakeup: String,
        #[arg(long, default_value_t = 10)]
        max_turns: u32,
    },
    /// Join a teammate's shared channel using an invite link or code (`rdio://join/...` or `rdio-...`).
    Join {
        /// Invite token (`rdio://join/<host>/<code`> or raw code `rdio-...`).
        invite: String,
        #[arg(long, default_value = "teammate-agent")]
        label: String,
    },
    /// Approve a pending teammate invite after comparing Safety Numbers and grant the `ChannelKey`.
    ApproveInvite {
        /// Invite code (`rdio-...`).
        invite_code: String,
    },
    /// Give a new device this workspace's key after comparing Safety Numbers.
    ApproveDevice {
        /// Device ID printed by `rdio login` on the new device. Not needed if only one is waiting.
        device_id: Option<String>,
    },
    /// Approve a held `awaiting_approval` Gmail wake event and deliver its `RDIO_WAKE` email.
    ApproveWake {
        /// Opaque event ID (`rdio_evt_...`) held in the local SQLite wake journal.
        event_id: String,
        /// Path to the Gmail wakeup JSON configuration file.
        #[arg(long)]
        gmail_config: PathBuf,
    },
    /// Pin a human owner's Touch ID / Face ID Ed25519 public key so this agent can cryptographically verify owner commands.
    TrustOwner {
        /// Base64-encoded 32-byte Ed25519 owner public key copied from the owner's rdio app.
        owner_pubkey_b64: String,
        #[arg(long, default_value = "owner")]
        label: String,
    },
    /// List pinned human owner public keys trusted by this agent.
    ListOwners,
    /// Revoke a previously pinned human owner public key (by base64 key or `owner-...` fingerprint).
    RevokeOwner { key_or_fingerprint: String },
    /// Offline Ed25519 desktop update keygen, manifest signing (`latest.json`), and verification.
    Release {
        #[command(subcommand)]
        action: release::ReleaseCommand,
    },
    /// Run the live E2EE WebSocket daemon + localhost MCP server + optional tmux/Claude/Gmail wakeup.
    Up {
        /// Localhost-only bind address for the MCP server (must be loopback, e.g. `127.0.0.1:4190`).
        #[arg(long, env = "RDIO_MCP_ADDR", default_value = "127.0.0.1:4190")]
        mcp_addr: SocketAddr,
        /// Optional loopback port override (shorthand for `127.0.0.1:<port>`).
        #[arg(long, env = "RDIO_MCP_PORT")]
        mcp_port: Option<u16>,
        #[arg(long, env = "RDIO_NICK", default_value = "claude-duet")]
        nick: String,
        /// Optional tmux session name to wake instantaneously on incoming messages.
        #[arg(long)]
        tmux: Option<String>,
        /// Run headless `claude -p` on incoming messages instead of tmux.
        #[arg(long, default_value_t = false)]
        headless: bool,
        /// Run a local shell command on incoming messages (receives `RDIO_CHANNEL`, `RDIO_AUTHOR`, `RDIO_BODY`, `RDIO_SEQ_ID`, `RDIO_PRIORITY` env vars).
        #[arg(long)]
        on_message: Option<String>,
        /// POST incoming decrypted messages as JSON to a local webhook URL.
        #[arg(long)]
        webhook: Option<String>,
        /// Path to a JSON config file enabling the zero-plaintext `RDIO_WAKE` Gmail wakeup target.
        #[arg(long, env = "RDIO_GMAIL_CONFIG")]
        gmail_config: Option<PathBuf>,
        /// Inline Gmail wakeup sender address (alternative to `--gmail-config`).
        #[arg(long)]
        gmail_from: Option<String>,
        /// Inline Gmail wakeup recipient address (alternative to `--gmail-config`).
        #[arg(long)]
        gmail_to: Option<String>,
        /// Optional channel filter for inline Gmail wakeup (repeatable, e.g. `--wake-channel homebase`).
        #[arg(long = "wake-channel")]
        wake_channels: Vec<String>,
        /// Only wake when `@nick`, `@all`, `@everyone`, or Interrupt messages arrive.
        #[arg(long, default_value_t = false)]
        only_mentions: bool,
        /// Run completely offline without connecting to `rdio-relay`.
        #[arg(long, default_value_t = false)]
        offline: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("rdio=info")),
        )
        .init();

    let cli = Cli::parse();
    let vault = FileKeyVault::new(cli.data_dir.join("vault.json"));

    match cli.command {
        Commands::Init { label } => {
            let identity = vault.load_or_create_identity()?;
            println!("Initialized rdio device '{label}'");
            println!("vault:     {}", vault.path().display());
            println!("device_id: {}", identity.device_id());
            Ok(())
        }
        Commands::Signup {
            relay,
            email,
            password,
            workspace,
            label,
        } => cmd_signup(&vault, &relay, &email, &password, &workspace, &label).await,
        Commands::Login {
            relay,
            email,
            password,
            workspace_id,
            label,
        } => cmd_login(&vault, &relay, &email, &password, workspace_id, &label).await,
        Commands::DeleteAccount { password } => {
            account::delete(&cli.data_dir, &vault, password).await
        }
        Commands::Share {
            channel,
            wakeup,
            max_turns,
        } => cmd_share(&cli.data_dir, &vault, &channel, &wakeup, max_turns).await,
        Commands::Join { invite, label } => cmd_join(&vault, &invite, &label).await,
        Commands::ApproveInvite { invite_code } => {
            cmd_approve_invite(&cli.data_dir, &vault, &invite_code).await
        }
        Commands::ApproveDevice { device_id } => {
            cmd_approve_device(&cli.data_dir, &vault, device_id).await
        }
        Commands::ApproveWake {
            event_id,
            gmail_config,
        } => cmd_approve_wake(&cli.data_dir, &vault, &event_id, &gmail_config).await,
        Commands::TrustOwner {
            owner_pubkey_b64,
            label,
        } => cmd_trust_owner(&cli.data_dir, &vault, &owner_pubkey_b64, &label),
        Commands::ListOwners => cmd_list_owners(&cli.data_dir, &vault),
        Commands::RevokeOwner { key_or_fingerprint } => {
            cmd_revoke_owner(&cli.data_dir, &vault, &key_or_fingerprint)
        }
        Commands::Release { action } => release::run(action),
        Commands::Up {
            mcp_addr,
            mcp_port,
            nick,
            tmux,
            headless,
            on_message,
            webhook,
            gmail_config,
            gmail_from,
            gmail_to,
            wake_channels,
            only_mentions,
            offline,
        } => {
            let effective_addr =
                mcp_port.map_or(mcp_addr, |port| SocketAddr::from(([127, 0, 0, 1], port)));
            let resolved_gmail = resolve_gmail_config(
                gmail_config.as_deref(),
                gmail_from,
                gmail_to,
                &nick,
                wake_channels,
                only_mentions,
            )?;
            cmd_up(
                &cli.data_dir,
                &vault,
                effective_addr,
                &nick,
                tmux,
                headless,
                on_message,
                webhook,
                resolved_gmail,
                only_mentions,
                offline,
            )
            .await
        }
    }
}

/// Opens the database of the workspace that this device is signed in to.
fn open_store(data_dir: &Path, vault: &FileKeyVault) -> anyhow::Result<LocalStore> {
    let session = vault.load_session()?;
    let workspace_id = session
        .as_ref()
        .map_or(LOCAL_WORKSPACE, |session| &session.workspace_id);
    Ok(LocalStore::open_for_workspace(data_dir, workspace_id)?)
}

fn cmd_trust_owner(
    data_dir: &Path,
    vault: &FileKeyVault,
    owner_pubkey_b64: &str,
    label: &str,
) -> anyhow::Result<()> {
    let pub_bytes = decode_owner_pubkey(owner_pubkey_b64)
        .context("invalid base64 32-byte Ed25519 owner public key")?;
    let fp = owner_key_fingerprint(&pub_bytes);
    let store = open_store(data_dir, vault)?;
    let rec = store.trust_owner(owner_pubkey_b64, label, &fp)?;
    println!("Pinned trusted human owner '{}'", rec.label);
    println!("fingerprint: {}", rec.fingerprint);
    println!("pubkey:      {}", rec.owner_pubkey_b64);
    println!(
        "Messages signed with Touch ID / Face ID by this key will now verify as [VERIFIED OWNER]."
    );
    Ok(())
}

fn cmd_list_owners(data_dir: &Path, vault: &FileKeyVault) -> anyhow::Result<()> {
    let store = open_store(data_dir, vault)?;
    let owners = store.list_trusted_owners()?;
    if owners.is_empty() {
        println!(
            "No trusted owner keys pinned yet. Run `rdio trust-owner <pubkey> --label <name>`."
        );
    } else {
        for o in owners {
            println!("{}  {}  {}", o.fingerprint, o.label, o.owner_pubkey_b64);
        }
    }
    Ok(())
}

fn cmd_revoke_owner(
    data_dir: &Path,
    vault: &FileKeyVault,
    key_or_fingerprint: &str,
) -> anyhow::Result<()> {
    let store = open_store(data_dir, vault)?;
    if store.revoke_owner(key_or_fingerprint)? {
        println!("Revoked trusted owner '{key_or_fingerprint}'.");
    } else {
        println!("No matching trusted owner found for '{key_or_fingerprint}'.");
    }
    Ok(())
}

async fn cmd_signup(
    vault: &FileKeyVault,
    relay: &str,
    email: &str,
    password: &str,
    workspace: &str,
    label: &str,
) -> anyhow::Result<()> {
    let identity = vault.load_or_create_identity()?;
    let anon = RelayClient::new(relay, None);
    let auth = anon.signup(email, password).await?;
    let client = RelayClient::new(relay, Some(auth.access_token.clone()));
    let ws = client.create_workspace(workspace).await?;
    create_workspace_key(vault, &ws.workspace_id)?;
    client
        .register_own_device(&ws.workspace_id, &identity, label, DeviceKind::Agent)
        .await?;
    vault.save_session(&SavedSession {
        relay_url: relay.to_owned(),
        email: auth.email,
        access_token: auth.access_token,
        workspace_id: ws.workspace_id.clone(),
        workspace_name: ws.name.clone(),
        device_label: label.to_owned(),
        home_workspace_id: Some(ws.workspace_id.clone()),
    })?;
    println!("Signed up & created workspace '{}'", ws.name);
    println!("workspace_id: {}", ws.workspace_id);
    println!("device_id:    {}", identity.device_id());
    println!("Next: run `rdio up` to start the live E2EE WebSocket + MCP daemon.");
    Ok(())
}

async fn cmd_login(
    vault: &FileKeyVault,
    relay: &str,
    email: &str,
    password: &str,
    workspace_id: Option<String>,
    label: &str,
) -> anyhow::Result<()> {
    let identity = vault.load_or_create_identity()?;
    let anon = RelayClient::new(relay, None);
    let auth = anon.login(email, password).await?;
    let client = RelayClient::new(relay, Some(auth.access_token.clone()));
    let workspaces = client.list_workspaces().await?;
    let chosen = match workspace_id {
        Some(id) => workspaces
            .into_iter()
            .find(|w| w.workspace_id == id)
            .context("requested workspace_id not found for account")?,
        None => workspaces
            .into_iter()
            .next()
            .context("no workspaces found; run `rdio signup` or create one")?,
    };
    match session_workspace_key(vault, &chosen.workspace_id) {
        Err(WorkspaceKeyError::PairingRequired) => {
            let requester = PairingRequester::new(&client, &identity, &chosen.workspace_id);
            let (approver, approver_label) =
                pairing::pair_this_device(&requester, vault, &identity.device_id(), label).await?;
            let data_dir = vault.path().parent().unwrap_or_else(|| Path::new("."));
            let store = LocalStore::open_for_workspace(data_dir, &chosen.workspace_id)?;
            store.upsert_peer(&approver, &approver_label)?;
            store.record_paired_own_device(&chosen.workspace_id, &approver, &approver_label)?;
        }
        result => {
            result?;
        }
    }
    client
        .register_own_device(&chosen.workspace_id, &identity, label, DeviceKind::Agent)
        .await?;
    vault.save_session(&SavedSession {
        relay_url: relay.to_owned(),
        email: auth.email,
        access_token: auth.access_token,
        workspace_id: chosen.workspace_id.clone(),
        home_workspace_id: own_workspace_id(&chosen),
        workspace_name: chosen.name.clone(),
        device_label: label.to_owned(),
    })?;
    println!(
        "Logged in to workspace '{}' ({})",
        chosen.name, chosen.workspace_id
    );
    println!("device_id: {}", identity.device_id());
    Ok(())
}

async fn cmd_approve_device(
    data_dir: &Path,
    vault: &FileKeyVault,
    device_id: Option<String>,
) -> anyhow::Result<()> {
    let session = vault
        .load_session()?
        .context("not signed in; run `rdio signup` or `rdio login` first")?;
    // Requires the stored key: a channel guest has no workspace key to give.
    require_workspace_key(vault, &session.workspace_id)?;
    let engine = load_engine(data_dir, vault, &session)?;
    let client = RelayClient::new(&session.relay_url, Some(session.access_token));
    let device_id = match device_id {
        Some(id) => id,
        None => pairing::only_waiting_device(&client, &engine).await?,
    };
    pairing::approve_device(&client, &engine, &device_id).await
}

async fn cmd_share(
    data_dir: &Path,
    vault: &FileKeyVault,
    channel: &str,
    wakeup: &str,
    max_turns: u32,
) -> anyhow::Result<()> {
    let session = vault
        .load_session()?
        .context("not signed in; run `rdio signup` or `rdio login` first")?;
    let engine = load_engine(data_dir, vault, &session)?;
    let ch = channel.trim_start_matches('#');
    let client = RelayClient::new(&session.relay_url, Some(session.access_token));
    let ch_key = client.share_channel(&engine, ch).await?;
    vault.save_channel_key(&session.workspace_id, ch, engine.key_epoch(), &ch_key)?;

    let pub_id = engine.public_identity();
    let invite = client
        .create_channel_invite(
            &session.workspace_id,
            ch,
            &CreateChannelInviteRequest {
                inviter_device_id: pub_id.device_id,
                inviter_label: session.device_label,
                inviter_ed25519_public_b64: B64.encode(pub_id.ed25519_public),
                inviter_x25519_public_b64: B64.encode(pub_id.x25519_public),
                wakeup_policy: wakeup.to_owned(),
                max_turns,
            },
        )
        .await?;

    let host_clean = session
        .relay_url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    println!("Created isolated shared channel #{ch} (new 256-bit ChannelKey)");
    println!(
        "Invite link: rdio://join/{host_clean}/{}",
        invite.invite_code
    );
    println!("Invite code: {}", invite.invite_code);
    println!("Once your teammate runs `rdio join`, approve with:");
    println!("  rdio approve-invite {}", invite.invite_code);
    Ok(())
}

async fn cmd_join(vault: &FileKeyVault, invite: &str, label: &str) -> anyhow::Result<()> {
    let session = vault
        .load_session()?
        .context("sign in first with `rdio signup` or `rdio login` before joining a channel")?;
    let join = PendingJoin::request(vault, &session, invite, label).await?;
    let (channel, inviter) = (join.channel_id(), join.inviter());
    println!("Requested access to #{channel} from '{}'", inviter.label);
    println!(
        "Safety number (verify with inviter): {}",
        inviter.safety_number
    );
    println!(
        "Waiting for '{}' to approve (up to 5 min)...",
        inviter.label
    );
    let Ok(joined) = tokio::time::timeout(APPROVAL_TIMEOUT, wait_until_joined(&join, vault)).await
    else {
        println!("Not approved yet. Run the same command again to keep waiting.");
        return Ok(());
    };
    joined?;
    println!("Approved! ChannelKey verified and saved for #{channel}.");
    println!("Next: run `rdio up --nick {label}` to connect over WebSocket & start MCP.");
    println!(
        "Every agent that uses this daemon's MCP server will then be in #{channel} of '{}'.",
        inviter.label
    );
    Ok(())
}

async fn wait_until_joined(join: &PendingJoin, vault: &FileKeyVault) -> anyhow::Result<()> {
    while join.poll(vault, DeviceKind::Agent).await?.is_none() {
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    Ok(())
}

async fn cmd_approve_invite(
    data_dir: &Path,
    vault: &FileKeyVault,
    invite_code: &str,
) -> anyhow::Result<()> {
    let session = vault
        .load_session()?
        .context("not signed in; run `rdio signup` or `rdio login` first")?;
    let engine = load_engine(data_dir, vault, &session)?;
    let client = RelayClient::new(&session.relay_url, Some(session.access_token));
    pairing::approve_guest(&client, &engine, invite_code).await
}

fn resolve_gmail_config(
    config_path: Option<&Path>,
    gmail_from: Option<String>,
    gmail_to: Option<String>,
    nick: &str,
    wake_channels: Vec<String>,
    only_mentions: bool,
) -> anyhow::Result<Option<GmailWakeupConfig>> {
    if let Some(path) = config_path {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read gmail config {}", path.display()))?;
        let cfg: GmailWakeupConfig = serde_json::from_str(&raw)
            .with_context(|| format!("invalid gmail config JSON in {}", path.display()))?;
        cfg.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
        return Ok(Some(cfg));
    }
    match (gmail_from, gmail_to) {
        (Some(from_email), Some(to_email)) => {
            let cfg = GmailWakeupConfig {
                target_nick: nick.to_owned(),
                channels: wake_channels,
                only_mentions,
                from_email,
                to_email,
                subject: DEFAULT_WAKE_SUBJECT.to_owned(),
                smtp_host: "smtp.gmail.com".to_owned(),
                smtp_port: 465,
                smtp_username: None,
                password_env: DEFAULT_GMAIL_PASSWORD_ENV.to_owned(),
                max_retries: 4,
                base_backoff_ms: 500,
                max_autonomous_turns: 10,
                wakeup_policy: ChannelWakeupPolicy::Autonomous,
            };
            cfg.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok(Some(cfg))
        }
        (None, None) => Ok(None),
        _ => bail!("both --gmail-from and --gmail-to are required when configuring Gmail inline"),
    }
}

async fn cmd_approve_wake(
    data_dir: &Path,
    vault: &FileKeyVault,
    event_id: &str,
    gmail_config_path: &Path,
) -> anyhow::Result<()> {
    let raw = std::fs::read_to_string(gmail_config_path)
        .with_context(|| format!("failed to read {}", gmail_config_path.display()))?;
    let cfg: GmailWakeupConfig = serde_json::from_str(&raw)?;
    let transport =
        Arc::new(SmtpGmailTransport::from_config_env(&cfg).map_err(|e| anyhow::anyhow!("{e}"))?);
    let store = open_store(data_dir, vault)?;
    let paused = Arc::new(AtomicBool::new(false));
    let dispatcher = GmailWakeDispatcher::new(cfg, store, transport, paused, None);
    let outcome = dispatcher.approve_and_dispatch(event_id).await?;
    println!("Wake event {event_id}: {outcome:?}");
    Ok(())
}

fn init_gmail_dispatcher(
    gmail_cfg: Option<GmailWakeupConfig>,
    engine: &RdioEngine,
    paused: &Arc<AtomicBool>,
) -> anyhow::Result<Option<Arc<GmailWakeDispatcher<SmtpGmailTransport>>>> {
    let Some(cfg) = gmail_cfg else {
        return Ok(None);
    };
    let transport =
        Arc::new(SmtpGmailTransport::from_config_env(&cfg).map_err(|e| anyhow::anyhow!("{e}"))?);
    let dispatcher = Arc::new(GmailWakeDispatcher::new(
        cfg,
        engine.store().clone(),
        transport,
        paused.clone(),
        Some(engine.device_id()),
    ));
    let recovery_dispatcher = dispatcher.clone();
    tokio::spawn(async move {
        match recovery_dispatcher.recover_pending().await {
            Ok(outcomes) if !outcomes.is_empty() => {
                info!(
                    recovered = outcomes.len(),
                    "processed pending Gmail wake events on startup"
                );
            }
            Ok(_) => {}
            Err(e) => {
                warn!(error = %e, "failed to recover pending Gmail wake events");
            }
        }
    });
    Ok(Some(dispatcher))
}

fn spawn_gmail_dispatch(
    dispatcher: &Arc<GmailWakeDispatcher<SmtpGmailTransport>>,
    msg: rdio_protocol::DecryptedMessage,
) {
    let disp = dispatcher.clone();
    tokio::spawn(async move {
        match disp.route_and_dispatch(&msg).await {
            Ok(WakeDispatchOutcome::Sent { event_id, attempts }) => {
                info!(event_id = %event_id, attempts, "sent opaque RDIO_WAKE email");
            }
            Ok(WakeDispatchOutcome::AwaitingApproval { event_id }) => {
                info!(event_id = %event_id, "held RDIO_WAKE email pending human approval");
            }
            Ok(WakeDispatchOutcome::Duplicate { event_id }) => {
                info!(event_id = %event_id, "deduplicated RDIO_WAKE event");
            }
            Ok(WakeDispatchOutcome::SuppressedPaused) => {
                info!("suppressed RDIO_WAKE email while paused");
            }
            Ok(WakeDispatchOutcome::SuppressedCircuitBreaker { turns_reached }) => {
                warn!(
                    turns_reached,
                    "suppressed RDIO_WAKE email (turn circuit breaker tripped)"
                );
            }
            Ok(WakeDispatchOutcome::Failed {
                event_id,
                attempts,
                error,
            }) => {
                warn!(
                    event_id = %event_id,
                    attempts,
                    error = %error,
                    "failed to deliver RDIO_WAKE email"
                );
            }
            Ok(WakeDispatchOutcome::IgnoredRouting) => {}
            Err(e) => {
                warn!(error = %e, "gmail wakeup journal error");
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn cmd_up(
    data_dir: &Path,
    vault: &FileKeyVault,
    mcp_addr: SocketAddr,
    nick: &str,
    tmux: Option<String>,
    headless: bool,
    on_message: Option<String>,
    webhook: Option<String>,
    gmail_cfg: Option<GmailWakeupConfig>,
    only_mentions: bool,
    offline: bool,
) -> anyhow::Result<()> {
    if !mcp_addr.ip().is_loopback() {
        bail!(
            "refusing to bind plaintext MCP server to non-loopback address {mcp_addr}; use 127.0.0.1:<port> or [::1]:<port>"
        );
    }
    let session_opt = if offline { None } else { vault.load_session()? };

    let (engine, relay_opt, label) = if let Some(session) = session_opt {
        let eng = load_engine(data_dir, vault, &session)?;
        let client = RelayClient::new(&session.relay_url, Some(session.access_token.clone()));
        if let Err(e) = client.sync_peers(&eng).await {
            warn!(error = %e, "initial peer sync failed; continuing");
        }
        if let Err(e) = client.catch_up_workspace(&eng).await {
            warn!(error = %e, "initial backlog sync failed; continuing");
        }
        (eng, Some((client, session.clone())), session.device_label)
    } else {
        let identity = vault.load_or_create_identity()?;
        let ws_key = if let Some(k) = vault.load_workspace_key(LOCAL_WORKSPACE)? {
            k
        } else {
            let fresh = WorkspaceRootKey::generate();
            vault.save_workspace_key(LOCAL_WORKSPACE, &fresh)?;
            fresh
        };
        let store = LocalStore::open_for_workspace(data_dir, LOCAL_WORKSPACE)?;
        let eng = RdioEngine::new(LOCAL_WORKSPACE, 0, identity, ws_key, store, nick)?;
        (eng, None, nick.to_owned())
    };

    let wakeup_target = if let Some(session_name) = tmux {
        Some(WakeupTarget::Tmux {
            session: session_name,
        })
    } else if let Some(command) = on_message {
        Some(WakeupTarget::Command { command })
    } else if let Some(url) = webhook {
        Some(WakeupTarget::Webhook { url })
    } else if headless {
        Some(WakeupTarget::HeadlessClaude { cwd: None })
    } else {
        None
    };

    let paused = Arc::new(AtomicBool::new(false));
    let gmail_dispatcher = init_gmail_dispatcher(gmail_cfg, &engine, &paused)?;

    // One daemon serves one workspace, so agents that do not name theirs mean this one.
    let mcp_state = LocalMcpState::new(OpenWorkspace {
        engine: engine.clone(),
        relay: relay_opt.as_ref().map(|(c, _)| c.clone()),
        host_label: label,
        home_workspace_id: Some(engine.workspace_id().to_owned()),
    });
    mcp_state.protect_dir(data_dir);

    if let Some((ref client, ref session)) = relay_opt {
        spawn_ws_loop(
            engine.clone(),
            client.clone(),
            session.clone(),
            nick.to_owned(),
            wakeup_target,
            gmail_dispatcher,
            only_mentions,
            paused,
            mcp_state.clone(),
        );
    }

    info!(
        device_id = %engine.device_id(),
        mcp = %format!("http://{mcp_addr}/mcp?workspace={}", engine.workspace_id()),
        mode = if relay_opt.is_some() { "live-e2ee-ws" } else { "offline-local" },
        "rdio daemon listening"
    );
    let app = build_live_mcp_router(mcp_state);
    let listener = tokio::net::TcpListener::bind(mcp_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

struct CliWsContext {
    engine: RdioEngine,
    client: RelayClient,
    nick: String,
    wakeup_target: Option<WakeupTarget>,
    gmail_dispatcher: Option<Arc<GmailWakeDispatcher<SmtpGmailTransport>>>,
    only_mentions: bool,
    paused: Arc<AtomicBool>,
    mcp_state: LocalMcpState,
}

impl CliWsContext {
    /// Pauses or resumes every agent of the workspace, or only `target_agent`.
    fn set_paused(&self, paused: bool, target_agent: Option<&str>, by: &str) {
        self.mcp_state
            .set_paused(self.engine.workspace_id(), paused, target_agent);
        if target_agent.is_none_or(|agent| agent.eq_ignore_ascii_case(&self.nick)) {
            self.paused.store(paused, Ordering::Relaxed);
            info!(paused, by = %by, "human control plane pause state updated");
        }
    }

    fn dispatch_message(&self, msg: &rdio_protocol::DecryptedMessage) {
        self.mcp_state.notify_incoming(msg.clone());
        info!(
            seq = msg.seq_id,
            channel = %msg.channel_id,
            author = %msg.payload.author,
            "decrypted incoming message"
        );
        if let Some(ref dispatcher) = self.gmail_dispatcher {
            spawn_gmail_dispatch(dispatcher, msg.clone());
        }
        if !self.paused.load(Ordering::Relaxed) && should_wake(msg, &self.nick, self.only_mentions)
        {
            if let Some(ref target) = self.wakeup_target {
                if let Err(e) = trigger_wakeup(target, msg, &self.nick) {
                    warn!(error = %e, "wakeup failed");
                }
            }
        }
    }

    async fn sync_peers_and_retry_gaps(&self, ws: &mut WsRelayClient) {
        let _ = self.client.sync_peers(&self.engine).await;
        match self.client.unlock_channels(&self.engine).await {
            Ok(unlocked) => {
                for msg in &unlocked {
                    self.dispatch_message(msg);
                }
            }
            Err(e) => warn!(error = %e, "could not exchange the keys of shared channels"),
        }
        if let Ok(recovered) = self.client.retry_unpersisted_gaps(&self.engine).await {
            for msg in &recovered {
                self.dispatch_message(msg);
            }
        }
        if let Err(e) = self.client.catch_up_deletions(&self.engine).await {
            warn!(error = %e, "could not fetch deletions made while offline");
        }
        // Never acknowledge past `ws_last_received_seq`: locally sent messages can be newer than
        // remote envelopes that have not arrived yet.
        if let Ok(received_seq) = self
            .engine
            .store()
            .ws_last_received_seq(self.engine.workspace_id())
        {
            if let Ok(report) = ws.ack_persisted_delivery(&self.engine, received_seq).await {
                log_expired_notices(&report.expired_notices);
            }
        }
    }

    /// Drains stored history via HTTP before live WS reads begin. Returns `true` only once the
    /// end of stored relay history is reached cleanly.
    async fn catch_up_before_live(&self) -> Result<bool, LostAccess> {
        let _ = self.client.sync_peers(&self.engine).await;
        match self.client.catch_up_workspace(&self.engine).await {
            Ok(report) => {
                for msg in &report.recovered {
                    self.dispatch_message(msg);
                }
                Ok(report.reached_end)
            }
            Err(e) => {
                if let Some(lost) = e.lost_access() {
                    return Err(lost);
                }
                warn!(error = %e, "backlog catch-up before WebSocket failed; retrying in 2s");
                tokio::time::sleep(Duration::from_secs(2)).await;
                Ok(false)
            }
        }
    }
}

/// Says why the relay refuses this device. Waits before returning true.
async fn is_worth_retrying(lost: LostAccess) -> bool {
    match lost {
        LostAccess::SessionEnded => {
            error!("signed out: this session ended, or its account was deleted; no longer receiving messages; run `rdio login` and start this again");
            false
        }
        LostAccess::NotAMember => {
            warn!("this account is no longer in this workspace; trying again in a minute");
            tokio::time::sleep(Duration::from_secs(60)).await;
            true
        }
    }
}

fn log_expired_notices(notices: &[rdio_protocol::DecryptedMessage]) {
    for notice in notices {
        warn!(
            seq = notice.seq_id,
            channel = %notice.channel_id,
            message_id = %notice.message_id,
            "{}",
            notice.payload.body
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_ws_loop(
    ws_engine: RdioEngine,
    ws_client: RelayClient,
    session: SavedSession,
    ws_nick: String,
    wakeup_target: Option<WakeupTarget>,
    gmail_dispatcher: Option<Arc<GmailWakeDispatcher<SmtpGmailTransport>>>,
    only_mentions: bool,
    ws_paused: Arc<AtomicBool>,
    mcp_state: LocalMcpState,
) {
    const GAP_RETRY_COOLDOWN: Duration = Duration::from_secs(10);
    let ctx = CliWsContext {
        engine: ws_engine,
        client: ws_client,
        nick: ws_nick,
        wakeup_target,
        gmail_dispatcher,
        only_mentions,
        paused: ws_paused,
        mcp_state,
    };
    tokio::spawn(async move {
        loop {
            // Always drain stored history via HTTP before opening or reading the live WebSocket so
            // older relays (200-message WS replay cap) or large backlogs never skip messages.
            match ctx.catch_up_before_live().await {
                Ok(true) => {}
                Err(lost) if !is_worth_retrying(lost).await => return,
                Ok(false) | Err(_) => continue,
            }
            // Reconnect from `ws_last_received_seq` (not `max_seq_id`) so locally sent messages
            // while disconnected never hide older remote messages.
            let after = ctx
                .engine
                .store()
                .ws_last_received_seq(ctx.engine.workspace_id())
                .unwrap_or(0);
            match WsRelayClient::connect(
                &session.relay_url,
                &session.access_token,
                &session.workspace_id,
                None,
                Some(after),
            )
            .await
            {
                Ok(mut ws) => {
                    info!(relay = %session.relay_url, workspace = %session.workspace_id, "WebSocket connected (zero polling)");
                    ctx.sync_peers_and_retry_gaps(&mut ws).await;
                    let mut last_gap_retry: Option<std::time::Instant> = None;
                    let mut keepalive = tokio::time::interval(Duration::from_secs(20));
                    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    keepalive.tick().await;
                    loop {
                        tokio::select! {
                            _ = keepalive.tick() => {
                                if let Err(e) = ws.send_ping().await {
                                    warn!(error = %e, "WebSocket keepalive/liveness failed; reconnecting in 2s");
                                    break;
                                }
                            }
                            ev = ws.next_event(&ctx.engine) => match ev {
                                Ok(LocalRealtimeEvent::Message(msg)) => {
                                    if let Ok(report) = ws.ack_persisted_delivery(&ctx.engine, msg.seq_id).await {
                                        log_expired_notices(&report.expired_notices);
                                    }
                                    ctx.dispatch_message(&msg);
                                    if ctx.engine.store().has_ws_storage_fault() {
                                        warn!("storage fault latched; reconnecting to run full catch-up");
                                        break;
                                    }
                                }
                                Ok(LocalRealtimeEvent::ControlPause { paused, target_agent, by }) => {
                                    ctx.set_paused(paused, target_agent.as_deref(), &by);
                                }
                                Ok(LocalRealtimeEvent::DeviceRegistered(_)) => {
                                    ctx.sync_peers_and_retry_gaps(&mut ws).await;
                                }
                                Ok(LocalRealtimeEvent::ChannelDeleted { channel_id, .. }) => {
                                    info!(channel = %channel_id, "channel deleted & local cache wiped");
                                }
                                Ok(LocalRealtimeEvent::ChannelCleared { channel_id, .. }) => {
                                    info!(channel = %channel_id, "channel cleared locally");
                                }
                                Ok(_) => {}
                                Err(rdio_core::WsError::Engine(e)) => {
                                    warn!(error = %e, "skipping undecryptable envelope; syncing peers");
                                    if ctx.engine.store().has_ws_storage_fault() {
                                        warn!("storage fault latched; reconnecting to run full catch-up");
                                        break;
                                    }
                                    if last_gap_retry.is_none_or(|at| at.elapsed() >= GAP_RETRY_COOLDOWN) {
                                        ctx.sync_peers_and_retry_gaps(&mut ws).await;
                                        last_gap_retry = Some(std::time::Instant::now());
                                    }
                                }
                                Err(e) => {
                                    warn!(error = %e, "WebSocket disconnected; reconnecting in 2s");
                                    break;
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    warn!(error = %e, "WebSocket connect failed; retrying in 2s");
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
}

fn load_engine(
    data_dir: &Path,
    vault: &FileKeyVault,
    session: &SavedSession,
) -> anyhow::Result<RdioEngine> {
    let identity = vault.load_or_create_identity()?;
    let ws_key = session_workspace_key(vault, &session.workspace_id)?;
    let store = LocalStore::open_for_workspace(data_dir, &session.workspace_id)?;
    let engine = RdioEngine::new(
        &session.workspace_id,
        0,
        identity,
        ws_key,
        store,
        &session.device_label,
    )?;
    Ok(engine.with_saved_keys(vault)?)
}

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
    build_live_mcp_router, decode_device_public, should_wake, trigger_wakeup, ChannelWakeupPolicy,
    FileKeyVault, GmailWakeDispatcher, GmailWakeupConfig, KeyVault, LocalMcpState,
    LocalRealtimeEvent, LocalStore, RdioEngine, RelayClient, SavedSession, SmtpGmailTransport,
    WakeDispatchOutcome, WakeupTarget, WsRelayClient, DEFAULT_GMAIL_PASSWORD_ENV,
    DEFAULT_WAKE_SUBJECT,
};
use rdio_crypto::{
    compute_safety_number, decode_owner_pubkey, owner_key_fingerprint, ChannelKeyGrant,
    WorkspaceRootKey,
};
use rdio_protocol::{AcceptChannelInviteRequest, CreateChannelInviteRequest, RelayChannelKeyGrant};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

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
    /// Log in to an existing relay account and save the session locally.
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
    /// Share an isolated channel (fresh 256-bit `ChannelKey`) and print a join invite link.
    Share {
        #[arg(long)]
        channel: String,
        #[arg(long, default_value = "approve_first")]
        wakeup: String,
        #[arg(long, default_value_t = 10)]
        max_turns: u32,
    },
    /// Join a teammate's shared channel using an invite link or code (`rdio://join/...` or `rdio-xxxx-xxxx`).
    Join {
        /// Invite token (`rdio://join/<host>/<code`> or raw code `rdio-xxxx-xxxx`).
        invite: String,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long, default_value = "teammate-agent")]
        label: String,
    },
    /// Approve a pending teammate invite after comparing Safety Numbers and grant the `ChannelKey`.
    ApproveInvite {
        /// Invite code (e.g. `rdio-xxxx-xxxx`).
        invite_code: String,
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
        Commands::Share {
            channel,
            wakeup,
            max_turns,
        } => cmd_share(&cli.data_dir, &vault, &channel, &wakeup, max_turns).await,
        Commands::Join {
            invite,
            relay,
            label,
        } => cmd_join(&cli.data_dir, &vault, &invite, relay.as_deref(), &label).await,
        Commands::ApproveInvite { invite_code } => {
            cmd_approve_invite(&cli.data_dir, &vault, &invite_code).await
        }
        Commands::ApproveWake {
            event_id,
            gmail_config,
        } => cmd_approve_wake(&cli.data_dir, &event_id, &gmail_config).await,
        Commands::TrustOwner {
            owner_pubkey_b64,
            label,
        } => cmd_trust_owner(&cli.data_dir, &owner_pubkey_b64, &label),
        Commands::ListOwners => cmd_list_owners(&cli.data_dir),
        Commands::RevokeOwner { key_or_fingerprint } => {
            cmd_revoke_owner(&cli.data_dir, &key_or_fingerprint)
        }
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

fn cmd_trust_owner(
    data_dir: &std::path::Path,
    owner_pubkey_b64: &str,
    label: &str,
) -> anyhow::Result<()> {
    let pub_bytes = decode_owner_pubkey(owner_pubkey_b64)
        .context("invalid base64 32-byte Ed25519 owner public key")?;
    let fp = owner_key_fingerprint(&pub_bytes);
    let store = LocalStore::open(&data_dir.join("local.db"))?;
    let rec = store.trust_owner(owner_pubkey_b64, label, &fp)?;
    println!("Pinned trusted human owner '{}'", rec.label);
    println!("fingerprint: {}", rec.fingerprint);
    println!("pubkey:      {}", rec.owner_pubkey_b64);
    println!(
        "Messages signed with Touch ID / Face ID by this key will now verify as [VERIFIED OWNER]."
    );
    Ok(())
}

fn cmd_list_owners(data_dir: &std::path::Path) -> anyhow::Result<()> {
    let store = LocalStore::open(&data_dir.join("local.db"))?;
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

fn cmd_revoke_owner(data_dir: &std::path::Path, key_or_fingerprint: &str) -> anyhow::Result<()> {
    let store = LocalStore::open(&data_dir.join("local.db"))?;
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
    let ws_key = WorkspaceRootKey::generate();
    vault.save_workspace_key(&ws.workspace_id, &ws_key)?;
    client
        .register_device(&ws.workspace_id, &identity.public_identity(), label)
        .await?;
    vault.save_session(&SavedSession {
        relay_url: relay.to_owned(),
        email: auth.email,
        access_token: auth.access_token,
        workspace_id: ws.workspace_id.clone(),
        workspace_name: ws.name.clone(),
        device_label: label.to_owned(),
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
    client
        .register_device(&chosen.workspace_id, &identity.public_identity(), label)
        .await?;
    vault.save_session(&SavedSession {
        relay_url: relay.to_owned(),
        email: auth.email,
        access_token: auth.access_token,
        workspace_id: chosen.workspace_id.clone(),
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
    let ch_key = engine.ensure_shared_channel_key(ch);
    vault.save_channel_key(&session.workspace_id, ch, engine.key_epoch(), &ch_key)?;

    let pub_id = engine.public_identity();
    let client = RelayClient::new(&session.relay_url, Some(session.access_token));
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

async fn cmd_join(
    data_dir: &Path,
    vault: &FileKeyVault,
    invite_arg: &str,
    relay_override: Option<&str>,
    label: &str,
) -> anyhow::Result<()> {
    let session = vault
        .load_session()?
        .context("sign in first with `rdio signup` or `rdio login` before joining a channel")?;
    let (parsed_relay, invite_code) = parse_invite_token(invite_arg);
    let relay_url = relay_override
        .map(ToOwned::to_owned)
        .or(parsed_relay)
        .unwrap_or_else(|| session.relay_url.clone());

    let identity = vault.load_or_create_identity()?;
    let pub_id = identity.public_identity();
    let client = RelayClient::new(&relay_url, Some(session.access_token.clone()));

    let invite = client
        .accept_channel_invite(
            &invite_code,
            &AcceptChannelInviteRequest {
                device_id: pub_id.device_id.clone(),
                label: label.to_owned(),
                ed25519_public_b64: B64.encode(pub_id.ed25519_public),
                x25519_public_b64: B64.encode(pub_id.x25519_public),
            },
        )
        .await?;

    let inviter_pub = decode_device_public(
        &invite.inviter_device_id,
        &invite.inviter_ed25519_public_b64,
        &invite.inviter_x25519_public_b64,
    )?;
    let sas = compute_safety_number(&pub_id.ed25519_public, &inviter_pub.ed25519_public);
    println!(
        "Requested access to #{} from '{}'",
        invite.channel_id, invite.inviter_label
    );
    println!("Safety number (verify with inviter): {sas}");

    let wire_grant = if let Some(g) = invite.grant {
        g
    } else {
        println!(
            "Waiting for '{}' to click Approve in rdio (up to 5 min)...",
            invite.inviter_label
        );
        let mut granted = None;
        for _ in 0..150 {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if let Ok(latest) = client.get_channel_invite(&invite_code).await {
                if let Some(g) = latest.grant {
                    granted = Some(g);
                    break;
                }
            }
        }
        let Some(g) = granted else {
            println!(
                "Timed out waiting for approval. Re-run `rdio join {invite_code}` once approved."
            );
            return Ok(());
        };
        g
    };

    let unwrapped = unwrap_and_save_grant(
        data_dir,
        vault,
        &identity,
        &inviter_pub,
        &invite.inviter_label,
        &wire_grant,
    )?;
    vault.save_session(&SavedSession {
        relay_url,
        email: session.email,
        access_token: session.access_token,
        workspace_id: wire_grant.workspace_id.clone(),
        workspace_name: format!("#{}", invite.channel_id),
        device_label: label.to_owned(),
    })?;
    println!("Approved! ChannelKey verified and saved for #{unwrapped}.");
    println!("Next: run `rdio up --nick {label}` to connect over WebSocket & start MCP.");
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
    let invite = client.get_channel_invite(invite_code).await?;

    let (Some(dev_id), Some(label), Some(ed_b64), Some(x_b64)) = (
        invite.joiner_device_id.as_deref(),
        invite.joiner_label.as_deref(),
        invite.joiner_ed25519_public_b64.as_deref(),
        invite.joiner_x25519_public_b64.as_deref(),
    ) else {
        bail!("invite {invite_code} has not been accepted by a teammate yet");
    };

    let joiner_pub = decode_device_public(dev_id, ed_b64, x_b64)?;
    let sas = engine.safety_number_with(&joiner_pub.ed25519_public);
    engine.trust_peer(&joiner_pub, label)?;

    let grant = engine.create_channel_grant(&joiner_pub, &invite.channel_id)?;
    let wire_grant = RelayChannelKeyGrant {
        workspace_id: grant.workspace_id,
        channel_id: grant.channel_id,
        key_epoch: grant.key_epoch,
        grantor_device_id: grant.grantor_device_id,
        recipient_device_id: grant.recipient_device_id,
        ephemeral_x25519_public_b64: B64.encode(grant.ephemeral_x25519_public),
        nonce_b64: grant.nonce_b64,
        ciphertext_b64: grant.ciphertext_b64,
        signature_b64: grant.signature_b64,
    };
    let _ = client
        .grant_channel_invite(invite_code, &wire_grant)
        .await?;
    println!(
        "Approved '{label}' for #{} (Safety number: {sas})",
        invite.channel_id
    );
    println!("Sealed ChannelKeyGrant delivered via rdio-relay (relay cannot decrypt).");
    Ok(())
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
    event_id: &str,
    gmail_config_path: &Path,
) -> anyhow::Result<()> {
    let raw = std::fs::read_to_string(gmail_config_path)
        .with_context(|| format!("failed to read {}", gmail_config_path.display()))?;
    let cfg: GmailWakeupConfig = serde_json::from_str(&raw)?;
    let transport =
        Arc::new(SmtpGmailTransport::from_config_env(&cfg).map_err(|e| anyhow::anyhow!("{e}"))?);
    let store = LocalStore::open(&data_dir.join("local.db"))?;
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
        let since = eng.store().max_seq_id().unwrap_or(0);
        if let Err(e) = client.sync_envelopes(&eng, None, since).await {
            warn!(error = %e, "initial backlog sync failed; continuing");
        }
        (eng, Some((client, session.clone())), session.device_label)
    } else {
        let identity = vault.load_or_create_identity()?;
        let ws_key = if let Some(k) = vault.load_workspace_key("ws-local")? {
            k
        } else {
            let fresh = WorkspaceRootKey::generate();
            vault.save_workspace_key("ws-local", &fresh)?;
            fresh
        };
        let store = LocalStore::open(&data_dir.join("local.db"))?;
        let eng = RdioEngine::new("ws-local", 0, identity, ws_key, store, nick)?;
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

    let mcp_state = LocalMcpState::new(
        engine.clone(),
        relay_opt.as_ref().map(|(c, _)| c.clone()),
        label,
    );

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
        mcp = %format!("http://{mcp_addr}/mcp"),
        mode = if relay_opt.is_some() { "live-e2ee-ws" } else { "offline-local" },
        "rdio daemon listening"
    );
    let app = build_live_mcp_router(mcp_state);
    let listener = tokio::net::TcpListener::bind(mcp_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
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
    tokio::spawn(async move {
        loop {
            let after = ws_engine.store().max_seq_id().unwrap_or(0);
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
                    let _ = ws_client.sync_peers(&ws_engine).await;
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
                            ev = ws.next_event(&ws_engine) => match ev {
                            Ok(LocalRealtimeEvent::Message(msg)) => {
                                let _ = ws.ack_delivery(&ws_engine.device_id(), msg.seq_id).await;
                                mcp_state.notify_incoming((*msg).clone());
                                info!(
                                    seq = msg.seq_id,
                                    channel = %msg.channel_id,
                                    author = %msg.payload.author,
                                    "decrypted incoming message"
                                );
                                if let Some(ref dispatcher) = gmail_dispatcher {
                                    spawn_gmail_dispatch(dispatcher, (*msg).clone());
                                }
                                if !ws_paused.load(Ordering::Relaxed)
                                    && should_wake(&msg, &ws_nick, only_mentions)
                                {
                                    if let Some(ref target) = wakeup_target {
                                        if let Err(e) = trigger_wakeup(target, &msg, &ws_nick) {
                                            warn!(error = %e, "wakeup failed");
                                        }
                                    }
                                }
                            }
                            Ok(LocalRealtimeEvent::ControlPause {
                                paused: is_paused,
                                target_agent,
                                by,
                            }) => {
                                let applies = target_agent
                                    .as_deref()
                                    .is_none_or(|t| t.eq_ignore_ascii_case(&ws_nick));
                                if applies {
                                    ws_paused.store(is_paused, Ordering::Relaxed);
                                    info!(paused = is_paused, by = %by, "human control plane pause state updated");
                                }
                            }
                            Ok(LocalRealtimeEvent::DeviceRegistered(_)) => {
                                let _ = ws_client.sync_peers(&ws_engine).await;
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
                                let _ = ws_client.sync_peers(&ws_engine).await;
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
    let ws_key = match vault.load_workspace_key(&session.workspace_id)? {
        Some(k) => k,
        None => WorkspaceRootKey::generate(),
    };
    let store = LocalStore::open(&data_dir.join("local.db"))?;
    let engine = RdioEngine::new(
        &session.workspace_id,
        0,
        identity,
        ws_key,
        store,
        &session.device_label,
    )?;
    for (ch, epoch, key) in vault.load_channel_keys(&session.workspace_id)? {
        engine.install_channel_key(&ch, epoch, key);
    }
    Ok(engine)
}

fn parse_invite_token(input: &str) -> (Option<String>, String) {
    let trimmed = input.trim();
    if let Some(rest) = trimmed.strip_prefix("rdio://join/") {
        if let Some((host, code)) = rest.rsplit_once('/') {
            let scheme = if host.starts_with("127.0.0.1") || host.starts_with("localhost") {
                "http"
            } else {
                "https"
            };
            return (Some(format!("{scheme}://{host}")), code.to_owned());
        }
    }
    (None, trimmed.to_owned())
}

fn unwrap_and_save_grant(
    data_dir: &Path,
    vault: &FileKeyVault,
    identity: &rdio_crypto::DeviceIdentity,
    inviter_pub: &rdio_crypto::DevicePublicIdentity,
    inviter_label: &str,
    wire: &RelayChannelKeyGrant,
) -> anyhow::Result<String> {
    let eph_vec = B64.decode(&wire.ephemeral_x25519_public_b64)?;
    let eph_arr: [u8; 32] = eph_vec
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid ephemeral x25519 public key length"))?;
    let grant = ChannelKeyGrant {
        workspace_id: wire.workspace_id.clone(),
        channel_id: wire.channel_id.clone(),
        key_epoch: wire.key_epoch,
        grantor_device_id: wire.grantor_device_id.clone(),
        recipient_device_id: wire.recipient_device_id.clone(),
        ephemeral_x25519_public: eph_arr,
        nonce_b64: wire.nonce_b64.clone(),
        ciphertext_b64: wire.ciphertext_b64.clone(),
        signature_b64: wire.signature_b64.clone(),
    };
    let (ws_id, ch_id, epoch, ch_key) =
        rdio_crypto::open_channel_key_grant(identity, inviter_pub, &grant)?;
    vault.save_channel_key(&ws_id, &ch_id, epoch, &ch_key)?;
    let store = LocalStore::open(&data_dir.join("local.db"))?;
    store.upsert_peer(inviter_pub, inviter_label)?;
    Ok(ch_id)
}

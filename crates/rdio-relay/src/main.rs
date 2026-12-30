use std::{net::SocketAddr, path::PathBuf};

use rdio_relay::{
    build_router_behind, metrics_router, AppState, Billing, ClientIpSource, FileStore,
    MetricsToken, PushNotifier, RelayDb, SocialSignIn, StripeSettings, WorkspaceHub,
};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("rdio_relay=info")),
        )
        .init();

    let host = std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".into());
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8788);

    let db = if let Ok(database_url) = std::env::var("DATABASE_URL") {
        if database_url.trim().is_empty() {
            open_local_sqlite()?
        } else {
            info!("connecting rdio-relay to PostgreSQL (DATABASE_URL)");
            RelayDb::connect_postgres(&database_url)
                .await
                .map_err(anyhow::Error::msg)?
        }
    } else {
        open_local_sqlite()?
    };

    let files = FileStore::from_env().map_err(anyhow::Error::msg)?;
    info!(in_bucket = files.is_some(), "encrypted files");
    let db = match files {
        Some(files) => db.with_files_in(files),
        None => db,
    };
    let backend = db.backend_name();

    let billing = StripeSettings::from_env()
        .map_err(anyhow::Error::msg)?
        .map(Billing::new)
        .transpose()
        .map_err(anyhow::Error::msg)?;
    info!(on = billing.is_some(), "paid plans");

    tokio::spawn(sweep(db.clone(), billing.clone()));

    let mut hub = WorkspaceHub::default();
    if let Some(push) = PushNotifier::from_env(&db).map_err(anyhow::Error::msg)? {
        info!("push notifications are on");
        hub = hub.with_push(push);
    } else {
        warn!("push notifications are off: RDIO_APNS_KEY is not set");
    }
    let social = SocialSignIn::from_env().map_err(anyhow::Error::msg)?;
    info!(providers = ?social.providers(), "sign-in providers");
    let metrics = MetricsToken::from_env()
        .map_err(anyhow::Error::msg)?
        .map(|token| metrics_router(db.clone(), token));
    info!(on = metrics.is_some(), "daily totals for the admin portal");
    let state = AppState { db, hub, social };
    let billing = billing.map(|billing| billing.router(state.clone()));
    let app = build_router_behind(state, client_ip_source())
        .merge(metrics.unwrap_or_default())
        .merge(billing.unwrap_or_default());

    let addr: SocketAddr = format!("{host}:{port}").parse()?;
    info!(
        storage = backend,
        "rdio-relay (zero-knowledge) listening on http://{addr}"
    );
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

/// Every ten minutes, removes what the relay should no longer have.
async fn sweep(db: RelayDb, billing: Option<Billing>) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(600));
    interval.tick().await;
    loop {
        interval.tick().await;
        match db.purge_expired().await {
            Ok((0, 0)) => {}
            Ok((envs, blobs)) => info!(
                purged_envelopes = envs,
                purged_blobs = blobs,
                "TTL sweep purged expired ciphertext"
            ),
            // Expired files keep using their workspace's storage until this works again.
            Err(e) => warn!(error = %e, "TTL sweep failed"),
        }
        // After expired files have left the database.
        if let Err(e) = db.purge_stored_files().await {
            warn!(error = %e, "stored file sweep failed");
        }
        if let Err(e) = db.purge_old_deletions().await {
            warn!(error = %e, "deletion sweep failed");
        }
        // After the messages, whose senders' keys may no longer be needed.
        if let Err(e) = db.purge_former_devices().await {
            warn!(error = %e, "former device sweep failed");
        }
        if let Err(e) = db.purge_expired_pairing_requests().await {
            warn!(error = %e, "pairing request sweep failed");
        }
        if let Err(e) = db.add_up_activity(rdio_protocol::Timestamp::now()).await {
            warn!(error = %e, "adding up daily activity failed");
        }
        match db.purge_expired_sessions().await {
            Ok(0) => {}
            Ok(purged_sessions) => info!(purged_sessions, "purged expired sessions"),
            Err(e) => warn!(error = %e, "session sweep failed"),
        }
        if let Err(e) = db.purge_expired_push_tickets().await {
            warn!(error = %e, "push ticket sweep failed");
        }
        if let Some(billing) = &billing {
            if let Err(e) = billing.stop_abandoned(&db).await {
                warn!(error = %e, "ending payments of deleted workspaces failed");
            }
        }
    }
}

/// Heroku (which sets `DYNO`) routes every request through its own proxy. Other proxied hosts must
/// opt in with `RDIO_TRUST_PROXY=true`.
fn client_ip_source() -> ClientIpSource {
    let opted_in = std::env::var("RDIO_TRUST_PROXY").is_ok_and(|v| v == "true");
    if opted_in || std::env::var_os("DYNO").is_some() {
        ClientIpSource::TrustedProxy
    } else {
        ClientIpSource::Socket
    }
}

fn open_local_sqlite() -> anyhow::Result<RelayDb> {
    let db_path = PathBuf::from(
        std::env::var("RDIO_RELAY_DB").unwrap_or_else(|_| "./data/rdio-relay.db".into()),
    );
    info!(path = %db_path.display(), "opening rdio-relay local SQLite store");
    RelayDb::open(&db_path).map_err(anyhow::Error::msg)
}

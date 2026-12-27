use std::{net::SocketAddr, path::PathBuf};

use rdio_relay::{build_router, AppState, RelayDb, WorkspaceHub};
use tracing::info;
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

    let backend = db.backend_name();

    // Periodic TTL sweep for ephemeral blind mailbox cleanup
    let sweep_db = db.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(600));
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Ok((envs, blobs)) = sweep_db.purge_expired().await {
                if envs > 0 || blobs > 0 {
                    info!(
                        purged_envelopes = envs,
                        purged_blobs = blobs,
                        "TTL sweep purged expired ciphertext"
                    );
                }
            }
        }
    });

    let state = AppState {
        db,
        hub: WorkspaceHub::default(),
    };
    let app = build_router(state);

    let addr: SocketAddr = format!("{host}:{port}").parse()?;
    info!(
        storage = backend,
        "rdio-relay (zero-knowledge) listening on http://{addr}"
    );
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

fn open_local_sqlite() -> anyhow::Result<RelayDb> {
    let db_path = PathBuf::from(
        std::env::var("RDIO_RELAY_DB").unwrap_or_else(|_| "./data/rdio-relay.db".into()),
    );
    info!(path = %db_path.display(), "opening rdio-relay local SQLite store");
    RelayDb::open(&db_path).map_err(anyhow::Error::msg)
}

//! `arp-relay` binary: run the public relay on Linux.
//!
//! Configuration via environment:
//! - `ARP_RELAY_ADDR`          listen address (default 127.0.0.1:8090; use a
//!   reverse proxy or a private interface + TLS in
//!   production)
//! - `ARP_RELAY_DB`            SQLite path (default /var/lib/arp-relay/relay.db
//!   when its parent exists, else ./arp-relay.db)
//! - `ARP_RELAY_NAME`          server name shown in /v1/info
//! - `ARP_RELAY_ADMIN_TOKEN`   enables GET /v1/stats
//! - `ARP_RELAY_MAX_ENVELOPE_BYTES` and `ARP_RELAY_QUEUE_MAX` set delivery limits
//! - `ARP_RELAY_DEV_ALLOW_PRIVATE_CALLBACKS=1`  allow private wakeup targets
//!   (local/test use ONLY)

use std::net::SocketAddr;
use std::path::PathBuf;

use arp_relay::{serve, Limits};

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn default_db_path() -> PathBuf {
    let var = PathBuf::from("/var/lib/arp-relay/relay.db");
    if var.parent().is_some_and(|p| p.is_dir()) {
        return var;
    }
    PathBuf::from("arp-relay.db")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "arp_relay=info".into()),
        )
        .init();

    let addr: SocketAddr = env_or("ARP_RELAY_ADDR", "127.0.0.1:8090").parse()?;
    let db = std::env::var_os("ARP_RELAY_DB")
        .map(PathBuf::from)
        .unwrap_or_else(default_db_path);
    anyhow::ensure!(!db.as_os_str().is_empty(), "ARP_RELAY_DB cannot be empty");
    let name = env_or("ARP_RELAY_NAME", "arp-relay");
    let admin_token = std::env::var("ARP_RELAY_ADMIN_TOKEN").ok();

    let mut limits = Limits::default();
    if let Ok(v) = std::env::var("ARP_RELAY_MAX_ENVELOPE_BYTES") {
        limits.max_envelope_bytes = v.parse()?;
    }
    if let Ok(v) = std::env::var("ARP_RELAY_QUEUE_MAX") {
        limits.mailbox_queue_max = v.parse()?;
    }
    limits.dev_allow_private_callbacks = std::env::var("ARP_RELAY_DEV_ALLOW_PRIVATE_CALLBACKS")
        .map(|v| v == "1")
        .unwrap_or(false);

    if let Some(parent) = db.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // SQLite inherits the DB file's permissions for its WAL and shared memory.
    // Pre-create private files before any sensitive material can be committed.
    #[cfg(unix)]
    if db != std::path::Path::new(":memory:") {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&db)
        {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    serve(addr, db, limits, name, admin_token).await
}

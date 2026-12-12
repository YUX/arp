//! Session engine: the single place that orchestrates keys, ratchets, the
//! local store, and the relay API. The CLI and the MCP facade are both thin
//! wrappers over this.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Serialize};

pub use crate::message::{
    InboxReport, IncomingMessage, PayloadBodyView, RejectedEnvelope, SendReport, SendStatus,
    SyncReport,
};
use arp_core::{now, DeviceId, IdentityKeys, Invite, PublicBundle, RatchetState};

mod inbox;
mod locks;
use locks::Access;
mod outbox;

use crate::relay_api::RelayApi;
use crate::store::{ConversationRow, Store};

/// Default envelope TTL: 7 days.
pub const DEFAULT_TTL_SECS: u64 = 7 * 24 * 3600;

#[derive(Serialize, Deserialize, Clone)]
pub struct ClientConfig {
    pub relay: String,
    pub device_id: String,
    pub api_token: String,
    #[serde(default)]
    pub display_name: String,
}

pub struct Client {
    pub home: PathBuf,
    pub identity: IdentityKeys,
    pub config: ClientConfig,
    pub store: Store,
    api: RelayApi,
}

impl Client {
    pub fn home_dir() -> PathBuf {
        std::env::var_os("ARP_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let base = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                base.join(".arp")
            })
    }

    pub fn open(home: Option<&Path>) -> Result<Client> {
        let home = home.map(Path::to_path_buf).unwrap_or_else(Self::home_dir);
        check_home(&home)?;

        let keys_path = home.join("identity.json");
        let config_path = home.join("config.json");
        let db_path = home.join("state.db");
        for path in [&keys_path, &config_path, &db_path] {
            let metadata = path.symlink_metadata().with_context(|| {
                format!(
                    "missing {}. Initialize a new home or restore the complete existing home",
                    path.display()
                )
            })?;
            ensure!(
                metadata.is_file() && metadata.len() > 0,
                "expected a nonempty regular file at {}",
                path.display()
            );
        }
        let identity: IdentityKeys = serde_json::from_slice(&std::fs::read(&keys_path)?)
            .context("identity file corrupted")?;
        let config: ClientConfig = serde_json::from_slice(&std::fs::read(&config_path)?)
            .context("config file corrupted")?;
        identity.validate()?;
        ensure!(
            config.device_id == identity.device_id().0,
            "identity and config device IDs differ"
        );
        let store = Store::open_existing(&db_path)?;
        Self::from_parts(home, identity, config, store)
    }

    fn from_parts(
        home: PathBuf,
        identity: IdentityKeys,
        config: ClientConfig,
        store: Store,
    ) -> Result<Self> {
        ensure!(!config.api_token.trim().is_empty(), "empty relay API token");
        let mut api = RelayApi::new(&config.relay, &config.api_token)?;
        api.set_device_id(config.device_id.clone());
        store.bind_identity(&identity)?;
        Ok(Client {
            home,
            identity,
            config,
            store,
            api,
        })
    }

    /// Create a fresh endpoint: keys, config, store, relay registration.
    pub async fn init(home: Option<&Path>, relay: &str, display_name: &str) -> Result<Client> {
        let home = home.map(Path::to_path_buf).unwrap_or_else(Self::home_dir);
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(&home)?;
        check_home(&home)?;
        let _guard = locks::acquire(&home, Access::Initialize).await?;

        let keys_path = home.join("identity.json");
        let config_path = home.join("config.json");
        let db_path = home.join("state.db");
        for path in [&keys_path, &config_path, &db_path] {
            ensure!(
                !path.try_exists()? && !path.is_symlink(),
                "refusing to overwrite {}",
                path.display()
            );
        }
        let identity = IdentityKeys::generate();
        let reg_api = RelayApi::new(relay, "")?;
        let reg = reg_api
            .register(&identity.bundle, display_name)
            .await
            .map_err(|e| anyhow!("relay registration failed: {e}"))?;
        let expected = identity.bundle.device_id().0;
        if reg.device_id != expected {
            return Err(anyhow!(
                "relay assigned a different device id ({}) than our keys ({expected})",
                reg.device_id
            ));
        }
        let config = ClientConfig {
            relay: relay.to_string(),
            device_id: reg.device_id,
            api_token: reg.api_token,
            display_name: display_name.to_string(),
        };
        write_private(&keys_path, &identity)?;
        let store = Store::open(&db_path)?;
        if let Some(limit) = reg.max_envelope_bytes {
            store.remember_envelope_limit(limit)?;
        }
        // Publish the config last. A concurrent open cannot observe an
        // endpoint with credentials but no database.
        write_private(&config_path, &config)?;
        Self::from_parts(home, identity, config, store)
    }

    pub fn fingerprint(&self) -> String {
        self.identity.fingerprint().display()
    }

    pub fn device_id(&self) -> &str {
        &self.config.device_id
    }

    // ---- pairing ----

    pub fn create_invite(&mut self, ttl_secs: u64, note: Option<String>) -> Result<Invite> {
        ensure!(ttl_secs > 0, "invite TTL must be positive");
        let invite = Invite::create(&self.identity, &self.config.relay, ttl_secs, note)?;
        self.store
            .add_pending_invite(&invite.body.token, invite.body.exp)?;
        Ok(invite)
    }

    pub async fn set_wakeup(&mut self, url: &str, bearer: Option<&str>) -> Result<()> {
        self.api.set_wakeup(url, bearer).await
    }

    pub async fn relay_info(&self) -> Result<serde_json::Value> {
        let info = self.api.info().await?;
        if info["protocol"] == arp_core::PROTOCOL_VERSION {
            if let Some(limit) = info["limits"]["max_envelope_bytes"].as_u64() {
                ensure!(limit > 0, "invalid relay envelope limit");
                self.store
                    .remember_envelope_limit(usize::try_from(limit)?)?;
            }
        }
        Ok(info)
    }

    pub async fn relay_status(&self) -> Result<serde_json::Value> {
        self.api.status(&self.config.device_id).await
    }

    /// Expensive checks used by doctor, outside message processing.
    pub fn check_sessions(&self) -> Result<()> {
        for contact in self.store.contacts()? {
            let Some(row) = self.store.get_conversation(&contact.conv)? else {
                continue;
            };
            if !row.admitted {
                continue;
            }
            let (bundle, state) = row.session(&self.identity)?;
            bundle.verify_self()?;
            state.validate_keypair()?;
            if let Some(reason) = self.recovery_issue(&row.conv, i64::MAX, now())? {
                anyhow::bail!("{}: {reason}", row.conv);
            }
        }
        Ok(())
    }

    pub fn list_conversations(&self) -> Result<Vec<ConversationRow>> {
        Ok(self.store.list_conversations()?)
    }

    async fn update_contact(&self, peer: &str, admit: bool) -> Result<()> {
        if admit {
            self.api.admit_contact(peer).await?;
        } else {
            self.api.revoke_contact(peer).await?;
        }
        self.store.finish_contact(peer, admit)?;
        Ok(())
    }

    /// Retry only changes interrupted between the local commit and relay update.
    pub async fn repair_contacts(&self) -> Result<()> {
        let mut failure = None;
        for peer in self.store.changed_contacts()? {
            let _guard = locks::acquire(&self.home, Access::Peer(&peer)).await?;
            // A revoke can supersede admission while waiting for a sender.
            if let Some(admit) = self.store.contact_change(&peer)? {
                if let Err(error) = self.update_contact(&peer, admit).await {
                    failure = Some(error);
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

    pub async fn revoke(&mut self, peer: &str) -> Result<()> {
        let _guard = locks::acquire(&self.home, Access::Peer(peer)).await?;
        self.store.revoke(peer)?;
        self.update_contact(peer, false)
            .await
            .context("revoked locally, run sync to retry relay removal")
    }

    pub async fn sync(&mut self, limit: i64) -> Result<SyncReport> {
        let incoming = self.sync_inbox(limit).await;
        // A broken mailbox page must not indefinitely postpone revocations
        // or delivery of an already committed outbox.
        let repair = if incoming.is_err() {
            self.repair_contacts().await.err()
        } else {
            None
        };
        let outgoing = self.retry_pending().await?;
        let (sent, counts) = (outgoing.sent, outgoing.counts);
        let mut report = incoming.with_context(|| {
            let detail = repair
                .map(|e| format!(". Contact repair failed: {e}"))
                .unwrap_or_default();
            format!(
                "inbox sync failed. {sent} outbound accepted, {} pending{detail}",
                counts.live
            )
        })?;
        if let Some(warning) = outgoing.warning {
            report.warn(warning);
        }
        Ok(SyncReport {
            received: report.received.len(),
            pending_inbox: self.store.pending_count()?,
            sent,
            failed: counts.live,
            rejected: report.rejected,
            expired_outbox: counts.expired,
            deferred: report.deferred,
            warning: report.warning,
        })
    }
}

impl ConversationRow {
    fn paired(
        identity: &IdentityKeys,
        bundle: &PublicBundle,
        ratchet: &RatchetState,
        display: String,
    ) -> Result<Self> {
        let created = now();
        let peer = bundle.fingerprint();
        Ok(Self {
            conv: identity.fingerprint().conversation_with(&peer),
            peer_device: DeviceId::from_fingerprint(&peer).0,
            peer_bundle_json: serde_json::to_string(bundle)?,
            pinned_fingerprint: peer.0,
            state_json: serde_json::to_string(ratchet)?,
            admitted: true,
            created,
            last_activity: created,
            display,
        })
    }

    pub(crate) fn session(&self, identity: &IdentityKeys) -> Result<(PublicBundle, RatchetState)> {
        let bundle: PublicBundle = serde_json::from_str(&self.peer_bundle_json)?;
        let ratchet: RatchetState = serde_json::from_str(&self.state_json)?;
        let peer = bundle.fingerprint();
        ensure!(
            self.admitted
                && DeviceId::from_fingerprint(&peer).0 == self.peer_device
                && peer.0 == self.pinned_fingerprint
                && identity.fingerprint().conversation_with(&peer) == self.conv
                && ratchet.conversation() == self.conv,
            "conversation does not match the admitted peer"
        );
        Ok((bundle, ratchet))
    }
}

// An arbitrary --home may point at a shared directory. Never silently change
// its permissions, including when a read-only command targets the wrong path.
fn check_home(home: &Path) -> Result<()> {
    let metadata = home
        .symlink_metadata()
        .with_context(|| format!("cannot access ARP home {}", home.display()))?;
    ensure!(
        metadata.is_dir(),
        "ARP home must be a directory, not a symbolic link"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "use a private ARP home (mode 0700)"
        );
    }
    Ok(())
}

/// Write new secret material without truncating a file or following a symlink.
pub fn write_private(path: &Path, value: &impl Serialize) -> Result<()> {
    use std::io::Write;
    let bytes = serde_json::to_vec_pretty(value)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(())
}

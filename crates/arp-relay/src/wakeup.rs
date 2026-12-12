//! Best-effort mailbox hints. The SQLite worker owns the two indexes. Network
//! I/O and cooldown timers run on Tokio, with no connection or lock held.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{RequestBuilder, Url};
use serde_json::json;
use tokio::sync::Notify;

use crate::{db::NotificationTarget, error::RelayError, mcp_events, App};

pub(crate) const MAX_CALLBACK_URL_BYTES: usize = 8192;
const MAX_PENDING_TARGETS: usize = 512;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Default)]
pub struct MailboxSignals {
    waiters: HashMap<String, Weak<Notify>>,
    pending: HashMap<NotificationTarget, u64>,
}

impl MailboxSignals {
    pub(crate) fn notify(&self, device: &str) {
        if let Some(signal) = self.waiters.get(device).and_then(Weak::upgrade) {
            signal.notify_waiters();
        }
    }

    pub(crate) fn signal_for(&mut self, device: &str) -> Arc<Notify> {
        if let Some(signal) = self.waiters.get(device).and_then(Weak::upgrade) {
            return signal;
        }
        let signal = Arc::new(Notify::new());
        self.waiters
            .insert(device.to_owned(), Arc::downgrade(&signal));
        signal
    }

    pub(crate) fn prune(&mut self) {
        self.waiters.retain(|_, signal| signal.strong_count() > 0);
    }

    // Serialize retirement with enqueue. Arrivals either advance a live
    // worker's watermark or start a new worker, including at the boundary.
    fn next(&mut self, target: &NotificationTarget, generation: u64) -> Option<u64> {
        let latest = *self.pending.get(target)?;
        if latest > generation {
            Some(latest)
        } else {
            self.pending.remove(target);
            None
        }
    }
}

/// Called in commit order. Drop excess hints under pressure. Durable mail is
/// always available to a subsequent sync, even when no hints can be sent.
pub(crate) fn schedule(
    app: &Arc<App>,
    signals: &mut MailboxSignals,
    targets: Vec<NotificationTarget>,
    generation: u64,
    runtime: &tokio::runtime::Handle,
) {
    for target in targets {
        if let Some(latest) = signals.pending.get_mut(&target) {
            *latest = (*latest).max(generation);
        } else if signals.pending.len() < MAX_PENDING_TARGETS {
            signals.pending.insert(target.clone(), generation);
            let app = app.clone();
            runtime.spawn(async move {
                // Hints are best effort. Do not keep the process or its SQLite
                // owner alive while a callback, retry or cooldown is pending.
                tokio::select! {
                    biased;
                    _ = app.shutdown_requested() => {}
                    _ = run_delivery(&app, target, generation) => {}
                }
            });
        } else {
            tracing::warn!("notification capacity reached, dropping hint");
        }
    }
}

async fn run_delivery(app: &App, target: NotificationTarget, mut generation: u64) {
    let cooldown = Duration::from_secs(app.limits.wakeup_cooldown_secs);
    loop {
        let started = tokio::time::Instant::now();
        if dispatch(app, target.clone(), generation).await.is_err() {
            tracing::error!("could not claim mailbox notification");
        }
        tokio::time::sleep(cooldown.saturating_sub(started.elapsed())).await;
        let key = target.clone();
        match app
            .db
            .run(move |db| Ok(db.signals.next(&key, generation)))
            .await
        {
            Ok(Some(latest)) => generation = latest,
            _ => return,
        }
    }
}

async fn dispatch(
    app: &App,
    target: NotificationTarget,
    generation: u64,
) -> Result<(), RelayError> {
    match target {
        NotificationTarget::Webhook(device) => {
            let key = device.clone();
            let Some(hook) = app.db.run(move |db| db.claim_webhook(&key)).await? else {
                return Ok(());
            };
            app.counters.wakeups.fetch_add(1, Ordering::Relaxed);
            let body = json!({"v":1, "mailbox":device, "generation":hook.generation});
            if !app
                .wakeup
                .fire(&hook.url, hook.bearer.as_deref(), &body)
                .await
            {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let current = app
                    .db
                    .run(move |db| db.webhook_for_retry(&device, hook.generation))
                    .await?;
                if let Some(current) = current.filter(|h| h.url == hook.url) {
                    app.wakeup
                        .fire(&current.url, current.bearer.as_deref(), &body)
                        .await;
                }
            }
        }
        NotificationTarget::Subscription(id) => {
            if let Some(sub) = app
                .db
                .run(move |db| db.claim_event_delivery(&id, generation))
                .await?
            {
                app.counters.wakeups.fetch_add(1, Ordering::Relaxed);
                mcp_events::deliver_event(app, sub).await;
            }
        }
    }
    Ok(())
}

// Conservative callback policy based on the IANA special-purpose registries.
// Restrict IPv6 to ordinary global unicast, excluding transition mechanisms,
// documentation and protocol assignments. Do not translate mapped addresses.
fn ip_is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_documentation()
                && !matches!(
                    v4.octets(),
                    [0 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [198, 18..=19, ..]
                )
        }
        IpAddr::V6(v6) => {
            let [a, b, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&a)
                && !matches!(
                    (a, b),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
                )
        }
    }
}

/// Validate the exact addresses returned to the HTTP connector. Checking
/// only at registration would let the connector use a different DNS answer.
#[derive(Clone, Copy)]
struct CallbackDns {
    allow_private: bool,
}

impl CallbackDns {
    fn check(self, addresses: &[SocketAddr]) -> std::io::Result<()> {
        if addresses.is_empty()
            || (!self.allow_private && addresses.iter().any(|a| !ip_is_public(a.ip())))
        {
            return Err(std::io::Error::other("callback has no safe route"));
        }
        Ok(())
    }

    async fn lookup(self, host: &str) -> std::io::Result<Vec<SocketAddr>> {
        let addresses = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, 0)))
            .await??
            .collect::<Vec<_>>();
        self.check(&addresses)?;
        Ok(addresses)
    }
}

impl Resolve for CallbackDns {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = *self;
        Box::pin(async move {
            let addrs = policy.lookup(name.as_str()).await?;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

#[derive(Clone)]
pub struct WakeupDispatcher {
    http: reqwest::Client,
    dns: CallbackDns,
}

impl WakeupDispatcher {
    pub fn new(dev_allow_private: bool) -> Self {
        let dns = CallbackDns {
            allow_private: dev_allow_private,
        };
        let http = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(dns))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .expect("callback HTTP client");
        Self { http, dns }
    }

    fn parse(&self, url: &str) -> Result<Url, &'static str> {
        if url.len() > MAX_CALLBACK_URL_BYTES {
            return Err("callback URL too long");
        }
        let url = Url::parse(url).map_err(|_| "invalid callback URL")?;
        if !(url.scheme() == "https" || (self.dns.allow_private && url.scheme() == "http")) {
            return Err("only HTTPS callbacks are accepted");
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.port() == Some(0)
        {
            return Err("invalid callback URL components");
        }
        // Literal addresses bypass the connector's DNS resolver.
        if url.domain().is_none() {
            let addr = url
                .socket_addrs(|| None)
                .map_err(|_| "invalid callback address")?;
            self.dns
                .check(&addr)
                .map_err(|_| "non-public callback address")?;
        }
        Ok(url)
    }

    pub async fn validate(&self, url: &str) -> Result<(), String> {
        let parsed = self.parse(url)?;
        if let Some(host) = parsed.domain() {
            self.dns
                .lookup(host)
                .await
                .map_err(|_| "could not resolve a public callback address")?;
        }
        Ok(())
    }

    pub(crate) fn post(&self, url: &str) -> Result<RequestBuilder, &'static str> {
        Ok(self.http.post(self.parse(url)?))
    }

    /// True if delivered or no retry is appropriate. Never log callback URLs.
    async fn fire(&self, url: &str, bearer: Option<&str>, body: &serde_json::Value) -> bool {
        let Ok(mut request) = self.post(url) else {
            return true;
        };
        if let Some(token) = bearer {
            request = request.bearer_auth(token);
        }
        match request.json(body).send().await {
            Ok(response) if response.status().is_success() => true,
            Ok(response) => {
                let status = response.status();
                tracing::warn!(%status, "wakeup rejected");
                !retryable(status)
            }
            Err(_) => {
                tracing::warn!("wakeup delivery failed");
                false
            }
        }
    }
}

pub(crate) fn retryable(status: reqwest::StatusCode) -> bool {
    status.is_server_error() || matches!(status.as_u16(), 408 | 425 | 429)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ip_classification() {
        for ip in [
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "2606:4700:4700::1111",
        ] {
            assert!(ip_is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "0.0.0.1",
            "224.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "198.18.1.1",
            "243.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "64:ff9b::1",
            "2001:db8::1",
            "2002::1",
            "3fff:fff::1",
        ] {
            assert!(!ip_is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn policy_applies_to_literals_registration_and_connect() {
        let dispatcher = WakeupDispatcher::new(false);
        for url in [
            "https://[::ffff:127.0.0.1]/",
            "https://127.1/",
            "http://8.8.8.8/",
            "https://user@8.8.8.8/",
            "https://8.8.8.8/#fragment",
        ] {
            assert!(dispatcher.validate(url).await.is_err());
            assert!(dispatcher.post(url).is_err());
        }
        let dns = dispatcher.dns;
        assert!(dns
            .check(&["1.1.1.1:0".parse().unwrap(), "127.0.0.1:0".parse().unwrap()])
            .is_err());
        assert!(dns.resolve("localhost".parse().unwrap()).await.is_err());
        assert!(dispatcher
            .validate("https://[2606:4700:4700::1111]/")
            .await
            .is_ok());
    }

    #[test]
    fn waiter_cleanup_preserves_live_signals() {
        let mut signals = MailboxSignals::default();
        let n = signals.signal_for("a");
        signals.prune();
        assert!(Arc::ptr_eq(&n, &signals.signal_for("a")));
        drop(n);
        signals.prune();
        assert!(signals.waiters.is_empty());
    }
}

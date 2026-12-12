//! ARP public relay.
//!
//! Deliberately narrow responsibilities (research/architecture-and-validation):
//! service authentication, recipient-approved delivery (contact ACLs),
//! durable ciphertext store-and-forward with dedup + TTL, public key bundles
//! endpoints can independently verify, opaque wakeup hints, health/stats.
//!
//! The relay never sees message plaintext or decryption keys. It verifies the sender envelope
//! signature against the *registered* bundle purely as a service-level
//! anti-spoofing check; confidentiality and integrity remain endpoint-owned.

pub mod db;
pub mod error;
pub mod mcp_events;
mod page;
pub mod wakeup;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{watch, Semaphore};

pub use arp_core::random_bytes;
use arp_core::{now, DeviceId, Envelope, EnvelopeMeta, PublicBundle};
use db::{Db, DbWorker, Enqueue};
use error::RelayError::{self, *};
use wakeup::WakeupDispatcher;

const MAX_DISPLAY_NAME_BYTES: usize = 256;
const MAX_BEARER_BYTES: usize = 4096;
const MAX_CONTROL_BYTES: usize = 64 * 1024;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone)]
pub struct Limits {
    pub max_envelope_bytes: usize,
    pub mailbox_queue_max: i64,
    pub enqueues_per_minute: u32,
    pub fetch_limit_max: i64,
    pub contacts_max: usize,
    pub wakeup_cooldown_secs: u64,
    pub long_poll_max_secs: u64,
    pub dev_allow_private_callbacks: bool,
    /// Test hook: zero delays make event retries immediate.
    pub mcp_fast_retries: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_envelope_bytes: arp_core::MAX_ENVELOPE_BYTES,
            mailbox_queue_max: 1000,
            enqueues_per_minute: 120,
            fetch_limit_max: 200,
            contacts_max: 100,
            wakeup_cooldown_secs: 10,
            long_poll_max_secs: 25,
            dev_allow_private_callbacks: false,
            mcp_fast_retries: false,
        }
    }
}

impl Limits {
    // Allow at most 32 concurrent verification jobs. Reduce parallelism
    // proportionally when configured for envelopes larger than 1 MiB.
    fn upload_slots(&self) -> usize {
        (32 * 1024 * 1024 / self.max_envelope_bytes).min(32)
    }

    pub fn mcp_retry_delays_secs(&self) -> [u64; 3] {
        if self.mcp_fast_retries {
            [0, 0, 0]
        } else {
            [1, 4, 16]
        }
    }
}

pub struct App {
    pub db: DbWorker,
    pub limits: Limits,
    pub wakeup: WakeupDispatcher,
    pub server_name: String,
    admin_token_hash: Option<String>,
    uploads: Arc<Semaphore>,
    downloads: Arc<Semaphore>,
    stopping: watch::Sender<bool>,
    pub counters: Counters,
}

impl App {
    // Late subscribers also see a shutdown requested before their first poll.
    async fn shutdown_requested(&self) {
        let mut rx = self.stopping.subscribe();
        let _ = rx.wait_for(|stopping| *stopping).await;
    }
}

#[derive(Default)]
pub struct Counters {
    pub enqueued: AtomicU64,
    pub duplicates: AtomicU64,
    pub fetched: AtomicU64,
    pub acked: AtomicU64,
    pub rejected: AtomicU64,
    pub wakeups: AtomicU64,
}

pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

// ---- request/response types ----

#[derive(Deserialize)]
struct RegisterRequest {
    bundle: PublicBundle,
    #[serde(default)]
    display_name: String,
}

#[derive(Deserialize)]
struct ContactRequest {
    peer: String,
}

#[derive(Deserialize)]
struct WakeupRequest {
    url: String,
    #[serde(default)]
    bearer: Option<String>,
}

#[derive(Deserialize)]
struct AckRequest {
    ids: Vec<String>,
}

#[derive(Deserialize)]
struct FetchQuery {
    after: Option<i64>,
    limit: Option<i64>,
    /// Long-poll up to this many seconds when the mailbox is empty.
    wait: Option<u64>,
}

// ---- auth ----

fn token_hash(headers: &HeaderMap) -> Result<String, RelayError> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty())
        .ok_or(Unauthorized)?;
    Ok(hash_token(token))
}

async fn authed_device(app: &App, headers: &HeaderMap) -> Result<String, RelayError> {
    let hash = token_hash(headers)?;
    app.db
        .try_run(move |db| db.device_by_token(&hash)?.ok_or(Unauthorized))
        .await
}

/// Authenticate and access a mailbox in a single trip to the storage owner.
async fn with_owner<T: Send + 'static>(
    app: &App,
    headers: &HeaderMap,
    mailbox: String,
    action: impl FnOnce(&mut Db, &str) -> Result<T, RelayError> + Send + 'static,
) -> Result<T, RelayError> {
    let hash = token_hash(headers)?;
    app.db
        .try_run(move |db| {
            let device = db.device_by_token(&hash)?.ok_or(Unauthorized)?;
            if device != mailbox {
                return Err(Forbidden("token does not own this mailbox".into()));
            }
            action(db, &device)
        })
        .await
}

// ---- handlers ----

async fn mcp_post(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> axum::response::Response {
    mcp_events::handle_mcp_post(app, headers, body).await
}

async fn healthz(State(app): State<Arc<App>>) -> impl IntoResponse {
    // Liveness must not depend on queue depth or the latency of a WAL sync.
    let ok = !app.db.is_closed();
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(json!({"ok": ok, "version": VERSION})))
}

async fn info(State(app): State<Arc<App>>) -> impl IntoResponse {
    Json(json!({
        "name": app.server_name,
        "version": VERSION,
        "protocol": arp_core::PROTOCOL_VERSION,
        "limits": {
            "max_envelope_bytes": app.limits.max_envelope_bytes,
            "concurrent_uploads": app.limits.upload_slots(),
            "max_fetch_bytes": db::MAX_FETCH_BYTES,
            "concurrent_fetch_bytes": page::DOWNLOAD_BUDGET,
            "max_retention_secs": db::MAX_RETENTION_SECS,
            "max_display_name_bytes": MAX_DISPLAY_NAME_BYTES,
            "max_callback_url_bytes": wakeup::MAX_CALLBACK_URL_BYTES,
            "max_bearer_bytes": MAX_BEARER_BYTES,
            "subscriptions_max": db::MAX_SUBSCRIPTIONS,
            "mailbox_queue_max": app.limits.mailbox_queue_max,
            "enqueues_per_minute": app.limits.enqueues_per_minute,
            "fetch_limit_max": app.limits.fetch_limit_max,
            "contacts_max": app.limits.contacts_max,
            "wakeup_cooldown_secs": app.limits.wakeup_cooldown_secs,
            "long_poll_max_secs": app.limits.long_poll_max_secs,
        }
    }))
}

async fn register_device(
    State(app): State<Arc<App>>,
    Json(req): Json<RegisterRequest>,
) -> Result<impl IntoResponse, RelayError> {
    if req.display_name.len() > MAX_DISPLAY_NAME_BYTES
        || req.display_name.contains(char::is_control)
    {
        return Err(BadRequest("invalid display name".into()));
    }
    req.bundle
        .verify_self()
        .map_err(|e| BadRequest(e.to_string()))?;
    let device_id = req.bundle.device_id().0;
    let bundle = serde_json::to_string(&req.bundle).map_err(|e| BadRequest(e.to_string()))?;
    let token = hex::encode(random_bytes(32));
    let hash = hash_token(&token);
    let device_id = app
        .db
        .try_run(move |db| {
            db.insert_device(&device_id, &bundle, &req.display_name, &hash)?;
            Ok(device_id)
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "device_id": device_id,
            "api_token": token,
            "max_envelope_bytes": app.limits.max_envelope_bytes,
        })),
    ))
}

async fn get_device(
    State(app): State<Arc<App>>,
    Path(device_id): Path<String>,
) -> Result<impl IntoResponse, RelayError> {
    let row = app
        .db
        .try_run(move |db| db.get_device(&device_id)?.ok_or(NotFound))
        .await?;
    let bundle: PublicBundle =
        serde_json::from_str(&row.bundle_json).map_err(|e| DbError(e.to_string()))?;
    Ok(Json(json!({
        "device_id": row.device_id,
        "display_name": row.display_name,
        "created": row.created,
        "bundle": bundle,
    })))
}

async fn admit_contact(
    State(app): State<Arc<App>>,
    Path(me): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ContactRequest>,
) -> Result<impl IntoResponse, RelayError> {
    let max = app.limits.contacts_max;
    let peer = with_owner(&app, &headers, me, move |db, owner| {
        if !DeviceId::is_valid(&req.peer) {
            return Err(BadRequest("invalid peer".into()));
        }
        db.admit_contact(owner, &req.peer, max)?;
        Ok(req.peer)
    })
    .await?;
    Ok(Json(json!({"admitted": peer})))
}

async fn list_contacts(
    State(app): State<Arc<App>>,
    Path(me): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, RelayError> {
    let contacts = with_owner(&app, &headers, me, |db, owner| db.list_contacts(owner)).await?;
    Ok(Json(json!({"contacts": contacts})))
}

async fn revoke_contact(
    State(app): State<Arc<App>>,
    Path((me, peer)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, RelayError> {
    let peer = with_owner(&app, &headers, me, move |db, owner| {
        db.revoke_contact(owner, &peer)?
            .then_some(peer)
            .ok_or(NotFound)
    })
    .await?;
    Ok(Json(json!({"revoked": peer})))
}

fn verify_envelope(
    bytes: &[u8],
    sender: &str,
    recipient: &str,
    bundle_json: &str,
    max_bytes: usize,
) -> Result<(EnvelopeMeta, String), RelayError> {
    let envelope: Envelope =
        serde_json::from_slice(bytes).map_err(|_| BadRequest("invalid envelope".into()))?;
    if envelope.meta.from != sender || envelope.meta.to != recipient {
        return Err(BadRequest(
            "envelope does not match credentials or mailbox".into(),
        ));
    }
    if envelope.is_expired(now()) {
        return Err(BadRequest("envelope expired".into()));
    }
    let encoded = serde_json::to_string(&envelope).map_err(|e| BadRequest(e.to_string()))?;
    if encoded.len() > max_bytes {
        return Err(BadRequest(format!("envelope exceeds {max_bytes} bytes")));
    }
    let bundle: PublicBundle =
        serde_json::from_str(bundle_json).map_err(|e| DbError(e.to_string()))?;
    let verifying = bundle.verifying_key().map_err(|e| DbError(e.to_string()))?;
    envelope
        .verify_signature(&verifying)
        .map_err(|_| BadRequest("envelope signature failed verification".into()))?;
    Ok((envelope.meta, encoded))
}

async fn enqueue_message(
    State(app): State<Arc<App>>,
    Path(recipient): Path<String>,
    request: Request,
) -> Result<Response, RelayError> {
    let hash = token_hash(request.headers())?;
    let is_json = request
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return Err(BadRequest("expected application/json".into()));
    }
    // Admit before buffering. Keep the permit with the work if the network
    // request is cancelled during signature verification or the SQLite write.
    let permit = app
        .uploads
        .clone()
        .try_acquire_owned()
        .map_err(|_| RateLimited)?;
    let (sender, bundle) = app.db.try_run(move |db| db.sender_by_token(&hash)).await?;
    let read = Bytes::from_request(request, &());
    let bytes = match tokio::time::timeout(std::time::Duration::from_secs(30), read).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(rejection)) => return Ok(rejection.into_response()),
        Err(_) => return Ok(StatusCode::REQUEST_TIMEOUT.into_response()),
    };
    let max = app.limits.max_envelope_bytes;
    // Keep parsing, canonicalization, hex decoding and signature verification
    // off both the SQLite thread and the async I/O executor.
    let (permit, verified) = tokio::task::spawn_blocking(move || {
        (
            permit,
            verify_envelope(&bytes, &sender, &recipient, &bundle, max),
        )
    })
    .await
    .map_err(|e| DbError(e.to_string()))?;
    let (meta, encoded) = verified.inspect_err(|_| {
        app.counters.rejected.fetch_add(1, Ordering::Relaxed);
    })?;

    let handle = tokio::runtime::Handle::current();
    let state = app.clone();
    let result = app
        .db
        .try_run(move |db| {
            let _permit = permit;
            let limits = &state.limits;
            let result = db.enqueue(
                &meta,
                &encoded,
                limits.mailbox_queue_max,
                limits.enqueues_per_minute,
            )?;
            if let Enqueue::Accepted { seq, .. } = result {
                // Notify in commit order, including on a disconnected request.
                state.counters.enqueued.fetch_add(1, Ordering::Relaxed);
                db.signals.notify(&meta.to);
                match db.notification_targets(&meta.to) {
                    Ok(targets) => {
                        wakeup::schedule(&state, &mut db.signals, targets, seq as u64, &handle)
                    }
                    Err(_) => tracing::error!("could not load notification targets"),
                }
            } else {
                state.counters.duplicates.fetch_add(1, Ordering::Relaxed);
            }
            Ok(result)
        })
        .await
        .inspect_err(|_| {
            app.counters.rejected.fetch_add(1, Ordering::Relaxed);
        })?;
    Ok(Json(match result {
        Enqueue::Accepted { seq, depth } => {
            json!({"accepted": true, "seq": seq, "queue_depth": depth})
        }
        Enqueue::Duplicate { seq } => json!({"accepted": true, "duplicate": true, "seq": seq}),
    })
    .into_response())
}

async fn fetch_messages(
    State(app): State<Arc<App>>,
    Path(me): Path<String>,
    headers: HeaderMap,
    Query(q): Query<FetchQuery>,
) -> Result<Response, RelayError> {
    let after = q.after.unwrap_or(0);
    let limit = q.limit.unwrap_or(50).clamp(1, app.limits.fetch_limit_max);
    let wait = q.wait.unwrap_or(0).min(app.limits.long_poll_max_secs);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait);
    let page = loop {
        let budget = app.downloads.clone();
        let (page, signal) = with_owner(&app, &headers, me.clone(), move |db, owner| {
            let rows = db.fetch_after(owner, after, limit)?;
            // Arm the waiter on the DB thread before a later enqueue can
            // commit. Empty polls reserve no download capacity.
            let signal = (rows.is_empty() && wait != 0)
                .then(|| db.signals.signal_for(owner).notified_owned());
            Ok((page::PendingPage::reserve(rows, after, budget)?, signal))
        })
        .await?;
        let Some(signal) = signal else { break page };
        tokio::select! {
            biased;
            _ = app.shutdown_requested() => break page,
            _ = tokio::time::sleep_until(deadline) => break page,
            _ = signal => {}
        }
    };
    let count = page.len();
    let response = page.render().await?;
    app.counters
        .fetched
        .fetch_add(count as u64, Ordering::Relaxed);
    Ok(response)
}

async fn ack_messages(
    State(app): State<Arc<App>>,
    Path(me): Path<String>,
    headers: HeaderMap,
    Json(req): Json<AckRequest>,
) -> Result<impl IntoResponse, RelayError> {
    if req.ids.len() > 1000 {
        return Err(BadRequest("too many ids in one ack".into()));
    }
    let n = with_owner(&app, &headers, me, move |db, owner| db.ack(owner, &req.ids)).await?;
    app.counters.acked.fetch_add(n as u64, Ordering::Relaxed);
    Ok(Json(json!({"acked": n})))
}

async fn set_wakeup(
    State(app): State<Arc<App>>,
    Path(me): Path<String>,
    headers: HeaderMap,
    Json(req): Json<WakeupRequest>,
) -> Result<impl IntoResponse, RelayError> {
    // Authenticate before even attempting callback DNS resolution.
    with_owner(&app, &headers, me.clone(), |_, _| Ok(())).await?;
    if let Some(bearer) = &req.bearer {
        if bearer.is_empty()
            || bearer.len() > MAX_BEARER_BYTES
            || !bearer.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(BadRequest("invalid callback bearer".into()));
        }
    }
    app.wakeup.validate(&req.url).await.map_err(BadRequest)?;
    let url = app
        .db
        .try_run(move |db| {
            db.set_wakeup(&me, &req.url, req.bearer.as_deref())?;
            Ok(req.url)
        })
        .await?;
    Ok(Json(json!({"wakeup": url})))
}

async fn clear_wakeup(
    State(app): State<Arc<App>>,
    Path(me): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, RelayError> {
    let cleared = with_owner(&app, &headers, me, |db, owner| db.clear_wakeup(owner)).await?;
    if !cleared {
        return Err(NotFound);
    }
    Ok(Json(json!({"cleared": true})))
}

async fn mailbox_status(
    State(app): State<Arc<App>>,
    Path(me): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, RelayError> {
    let (device, queue_depth, contacts, wakeup) = with_owner(&app, &headers, me, |db, owner| {
        Ok((
            owner.to_owned(),
            db.queue_depth(owner)?,
            db.list_contacts(owner)?,
            db.get_wakeup(owner)?,
        ))
    })
    .await?;
    Ok(Json(json!({
        "device": device,
        "queue_depth": queue_depth,
        "contacts": contacts,
        "wakeup_url": wakeup.map(|w| w.url),
    })))
}

async fn stats(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, RelayError> {
    let Some(admin) = &app.admin_token_hash else {
        return Err(Forbidden(
            "stats endpoint disabled (set ARP_RELAY_ADMIN_TOKEN)".into(),
        ));
    };
    if !bool::from(token_hash(&headers)?.as_bytes().ct_eq(admin.as_bytes())) {
        return Err(Unauthorized);
    }
    let (devices, stored, contacts, wakeups) = app.db.try_run(|db| db.counts()).await?;
    Ok(Json(json!({
        "devices": devices,
        "stored_messages": stored,
        "contacts": contacts,
        "wakeup_registrations": wakeups,
        "counters": {
            "enqueued": app.counters.enqueued.load(Ordering::Relaxed),
            "duplicates": app.counters.duplicates.load(Ordering::Relaxed),
            "fetched": app.counters.fetched.load(Ordering::Relaxed),
            "acked": app.counters.acked.load(Ordering::Relaxed),
            "rejected": app.counters.rejected.load(Ordering::Relaxed),
            "wakeups": app.counters.wakeups.load(Ordering::Relaxed),
        }
    })))
}

pub fn build_router(
    db_path: &std::path::Path,
    limits: Limits,
    server_name: String,
    admin_token: Option<String>,
) -> anyhow::Result<(Router, Arc<App>)> {
    anyhow::ensure!(
        (1..=db::MAX_FETCH_BYTES).contains(&limits.max_envelope_bytes),
        "max envelope size must be in 1..={}",
        db::MAX_FETCH_BYTES
    );
    anyhow::ensure!(
        limits.mailbox_queue_max > 0,
        "mailbox queue size must be positive"
    );
    anyhow::ensure!(
        (1..=1000).contains(&limits.fetch_limit_max),
        "fetch limit must be in 1..=1000"
    );
    anyhow::ensure!(
        limits.long_poll_max_secs <= 3600,
        "long poll exceeds one hour"
    );
    let app = Arc::new(App {
        db: DbWorker::start(Db::open(db_path)?)?,
        uploads: Arc::new(Semaphore::new(limits.upload_slots())),
        downloads: Arc::new(Semaphore::new(page::DOWNLOAD_BUDGET)),
        stopping: watch::channel(false).0,
        wakeup: WakeupDispatcher::new(limits.dev_allow_private_callbacks),
        limits,
        server_name,
        admin_token_hash: admin_token
            .filter(|t| !t.is_empty())
            .map(|t| hash_token(&t)),
        counters: Counters::default(),
    });
    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/info", get(info))
        .route("/v1/devices", post(register_device))
        .route("/v1/devices/{device_id}", get(get_device))
        .route(
            "/v1/mailbox/{me}/contacts",
            post(admit_contact).get(list_contacts),
        )
        .route("/v1/mailbox/{me}/contacts/{peer}", delete(revoke_contact))
        .route(
            "/v1/mailbox/{device}/messages",
            post(enqueue_message)
                .get(fetch_messages)
                .layer(DefaultBodyLimit::max(
                    app.limits.max_envelope_bytes + MAX_CONTROL_BYTES,
                )),
        )
        .route("/v1/mailbox/{me}/acks", post(ack_messages))
        .route(
            "/v1/mailbox/{me}/wakeup",
            post(set_wakeup).delete(clear_wakeup),
        )
        .route("/v1/mailbox/{me}/status", get(mailbox_status))
        .route("/v1/stats", get(stats))
        .route("/mcp", post(mcp_post))
        .layer(DefaultBodyLimit::max(MAX_CONTROL_BYTES))
        .with_state(app.clone());
    Ok((router, app))
}

pub async fn serve(
    addr: SocketAddr,
    db_path: PathBuf,
    limits: Limits,
    server_name: String,
    admin_token: Option<String>,
) -> anyhow::Result<()> {
    let (router, app) = build_router(&db_path, limits, server_name, admin_token)?;
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    tracing::info!("arp-relay {} listening on {bound}", VERSION);

    let shutdown = async move {
        #[cfg(unix)]
        let term = terminate.recv();
        #[cfg(not(unix))]
        let term = std::future::pending::<()>();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term => {},
        }
        tracing::info!("shutdown signal received");
    };
    serve_until(listener, router, app, shutdown).await
}

async fn serve_until(
    listener: tokio::net::TcpListener,
    router: Router,
    app: Arc<App>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let stopping = app.stopping.clone();
    let server = axum::serve(listener, router).with_graceful_shutdown(async move {
        shutdown.await;
        stopping.send_replace(true);
    });
    let maintain = async {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            match app.db.purge_expired().await {
                Ok(n) if n > 0 => tracing::info!("purged {n} expired envelopes"),
                Ok(_) => {}
                Err(e) => tracing::error!("purge failed: {e}"),
            }
        }
    };
    // Maintenance cannot outlive the listener. A submitted batch finishes
    // on the worker even if shutdown interrupts the remainder of the sweep.
    let result = tokio::select! {
        result = server => result,
        _ = maintain => unreachable!(),
    };
    app.stopping.send_replace(true);
    app.db.shutdown().await?;
    Ok(result?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn upload_saturation_is_local_to_enqueue_and_recovers() -> anyhow::Result<()> {
        let limits = Limits {
            max_envelope_bytes: db::MAX_FETCH_BYTES,
            ..Limits::default()
        };
        let (_, app) = build_router(
            std::path::Path::new(":memory:"),
            limits,
            "test".into(),
            None,
        )?;
        assert_eq!(app.uploads.available_permits(), 8);
        let held = app.uploads.try_acquire_many(8)?;
        let upload = || {
            let request = Request::builder()
                .header("authorization", "Bearer missing")
                .header("content-type", "application/json")
                .body(axum::body::Body::empty())
                .unwrap();
            enqueue_message(State(app.clone()), Path("receiver".into()), request)
        };
        assert!(matches!(upload().await, Err(RateLimited)));
        assert_eq!(app.db.run(|db| db.counts()).await?, (0, 0, 0, 0));
        drop(held);
        assert!(matches!(upload().await, Err(Unauthorized)));
        assert_eq!(app.uploads.available_permits(), 8);
        Ok(())
    }

    #[test]
    fn invalid_limits_fail_before_router_creation() {
        for limits in [
            Limits {
                max_envelope_bytes: usize::MAX,
                ..Limits::default()
            },
            Limits {
                fetch_limit_max: 0,
                ..Limits::default()
            },
            Limits {
                long_poll_max_secs: u64::MAX,
                ..Limits::default()
            },
        ] {
            assert!(build_router(
                std::path::Path::new(":memory:"),
                limits,
                "test".into(),
                None
            )
            .is_err());
        }
    }

    #[tokio::test]
    async fn shutdown_releases_waiting_poll_and_stalled_callback() -> anyhow::Result<()> {
        let callback = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let callback_addr = callback.local_addr()?;
        let limits = Limits {
            dev_allow_private_callbacks: true,
            ..Limits::default()
        };
        let (router, app) = build_router(
            std::path::Path::new(":memory:"),
            limits,
            "test".into(),
            None,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!(
            "http://{}/v1/mailbox/owner/messages?wait=25",
            listener.local_addr()?
        );
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_until(listener, router, app.clone(), async {
            stopped.await.unwrap();
        }));
        let state = app.clone();
        let runtime = tokio::runtime::Handle::current();
        let signal = app
            .db
            .run(move |db| {
                db.insert_device("owner", "{}", "owner", &hash_token("token"))?;
                db.set_wakeup("owner", &format!("http://{callback_addr}/hook"), None)?;
                let targets = db.notification_targets("owner")?;
                wakeup::schedule(&state, &mut db.signals, targets, 1, &runtime);
                Ok(db.signals.signal_for("owner"))
            })
            .await?;
        let client = reqwest::Client::builder().no_proxy().build()?;
        let poll = tokio::spawn(client.get(endpoint).bearer_auth("token").send());
        let timeout = std::time::Duration::from_secs(5);
        let (_socket, _) = tokio::time::timeout(timeout, callback.accept()).await??;
        tokio::time::timeout(timeout, async {
            while Arc::strong_count(&signal) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        stop.send(()).unwrap();
        let response = tokio::time::timeout(timeout, poll)
            .await???
            .error_for_status()?;
        assert_eq!(
            response.json::<serde_json::Value>().await?,
            json!({"messages": [], "next_cursor": 0})
        );
        tokio::time::timeout(timeout, server).await???;
        assert!(app.db.is_closed());
        tokio::time::timeout(timeout, async {
            while app.stopping.receiver_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        Ok(())
    }
}

//! SQLite persistence for the relay. Ciphertext envelopes, device bundles,
//! contact approvals, and wakeup registrations. A dedicated owner runs all
//! transactions, including SQLite busy waits and WAL syncs, off Tokio workers.

use std::collections::HashMap;
use std::path::Path;

use arp_core::{now, EnvelopeKind, EnvelopeMeta};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use tokio::sync::{mpsc, oneshot};

use crate::error::RelayError::{self, *};
use crate::mcp_events::ROTATION_GRACE_SECS;
use crate::page::FRAME_BYTES;
use crate::wakeup::MailboxSignals;

pub(crate) const MAX_SUBSCRIPTIONS: usize = 16;
pub(crate) const MAX_FETCH_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_RETENTION_SECS: u64 = 30 * 24 * 3600;

const QUEUE_CAPACITY: usize = 64;
const PURGE_ROWS: usize = 128;
const PURGE_BYTES: usize = 4 * 1024 * 1024;

enum Job {
    Run(Box<dyn FnOnce(&mut Db) + Send>),
    Stop(oneshot::Sender<()>),
}

/// Requests fail fast when all queue slots are full. Maintenance and the
/// bounded set of callback workers can wait their turn without losing work.
#[derive(Clone)]
pub struct DbWorker(mpsc::Sender<Job>);

impl DbWorker {
    pub(crate) fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    pub(crate) fn start(mut db: Db) -> std::io::Result<Self> {
        let (tx, mut rx) = mpsc::channel(QUEUE_CAPACITY);
        std::thread::Builder::new()
            .name("arp-sqlite".into())
            .spawn(move || {
                let mut done = None;
                while let Some(job) = rx.blocking_recv() {
                    match job {
                        Job::Run(job) => job(&mut db),
                        Job::Stop(reply) => {
                            rx.close();
                            done = Some(reply);
                        }
                    }
                }
                // A restart must not race a still-open writer or checkpoint.
                drop(db);
                if let Some(reply) = done {
                    let _ = reply.send(());
                }
            })?;
        Ok(Self(tx))
    }

    fn stopped() -> RelayError {
        DbError("relay storage worker stopped".into())
    }

    pub(crate) async fn shutdown(&self) -> Result<(), RelayError> {
        let (reply, result) = oneshot::channel();
        self.0
            .send(Job::Stop(reply))
            .await
            .map_err(|_| Self::stopped())?;
        result.await.map_err(|_| Self::stopped())
    }

    pub async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Db) -> Result<T, RelayError> + Send + 'static,
    ) -> Result<T, RelayError> {
        let slot = self.0.reserve().await.map_err(|_| Self::stopped())?;
        Self::submit(slot, job).await
    }

    pub(crate) async fn try_run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Db) -> Result<T, RelayError> + Send + 'static,
    ) -> Result<T, RelayError> {
        let slot = self.0.try_reserve().map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => RateLimited,
            mpsc::error::TrySendError::Closed(_) => Self::stopped(),
        })?;
        Self::submit(slot, job).await
    }

    async fn submit<T: Send + 'static>(
        slot: mpsc::Permit<'_, Job>,
        job: impl FnOnce(&mut Db) -> Result<T, RelayError> + Send + 'static,
    ) -> Result<T, RelayError> {
        let (reply, result) = oneshot::channel();
        slot.send(Job::Run(Box::new(move |db| {
            // Once accepted, complete the operation even on HTTP disconnect.
            let _ = reply.send(job(db));
        })));
        result.await.map_err(|_| Self::stopped())?
    }

    /// One queue slot per batch. Requests already waiting execute before the
    /// next batch, even when the relay starts with a large expiry backlog.
    pub(crate) async fn purge_expired(&self) -> Result<usize, RelayError> {
        let cutoff = now();
        let mut total = 0;
        let mut first = true;
        loop {
            let (deleted, more) = self
                .run(move |db| {
                    if first {
                        db.signals.prune();
                    }
                    db.purge_batch(cutoff)
                })
                .await?;
            first = false;
            total += deleted;
            if !more {
                return Ok(total);
            }
        }
    }
}

pub struct Db {
    conn: Connection,
    pub(crate) signals: MailboxSignals,
    // Only successful, non-duplicate enqueues in the current minute count.
    minute: u64,
    enqueued: HashMap<String, u32>,
}

pub struct DeviceRow {
    pub device_id: String,
    pub bundle_json: String,
    pub display_name: String,
    pub created: u64,
}

pub(crate) enum Enqueue {
    Duplicate { seq: i64 },
    Accepted { seq: i64, depth: i64 },
}

pub struct MessageRow {
    pub seq: i64,
    pub envelope_json: String,
}

pub struct EventSubRow {
    pub id: String,
    pub device: String,
    pub event_name: String,
    pub url: String,
    pub secret: String,
    pub secret_prev: Option<String>,
    pub rotated_at: u64,
    pub last_gen: u64,
    pub verified_at: u64,
    pub created: u64,
    pub refresh_before: u64,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum NotificationTarget {
    Webhook(String),
    Subscription(String),
}

pub(crate) struct Webhook {
    pub url: String,
    pub bearer: Option<String>,
    pub generation: u64,
}

pub struct WakeupRow {
    pub url: String,
    pub generation: u64,
    pub last_fired: u64,
}

impl Db {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> rusqlite::Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        // Senders discard their durable copy once a commit is acknowledged.
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS devices (
                device_id   TEXT PRIMARY KEY,
                bundle      TEXT NOT NULL,
                display_name TEXT NOT NULL DEFAULT '',
                token_hash  TEXT NOT NULL,
                created     INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS devices_token_hash ON devices(token_hash);
            CREATE TABLE IF NOT EXISTS contacts (
                owner      TEXT NOT NULL,
                peer       TEXT NOT NULL,
                created    INTEGER NOT NULL,
                PRIMARY KEY (owner, peer)
            );
            CREATE TABLE IF NOT EXISTS messages (
                seq       INTEGER PRIMARY KEY AUTOINCREMENT,
                id        TEXT NOT NULL UNIQUE,
                to_dev    TEXT NOT NULL,
                from_dev  TEXT NOT NULL,
                kind      TEXT NOT NULL DEFAULT 'message',
                envelope  TEXT NOT NULL,
                created   INTEGER NOT NULL,
                exp       INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_messages_to_seq ON messages(to_dev, seq);
            CREATE INDEX IF NOT EXISTS idx_messages_exp ON messages(exp);
            CREATE INDEX IF NOT EXISTS idx_messages_depth ON messages(to_dev, exp, kind);
            CREATE TABLE IF NOT EXISTS event_subs (
                id          TEXT PRIMARY KEY,
                device      TEXT NOT NULL,
                event_name  TEXT NOT NULL,
                url         TEXT NOT NULL,
                secret      TEXT NOT NULL,
                secret_prev TEXT,
                rotated_at  INTEGER NOT NULL DEFAULT 0,
                last_gen    INTEGER NOT NULL DEFAULT 0,
                verified_at INTEGER NOT NULL DEFAULT 0,
                created     INTEGER NOT NULL,
                refresh_before INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_event_subs_device ON event_subs(device);
            CREATE INDEX IF NOT EXISTS idx_event_subs_expiry ON event_subs(refresh_before);
            CREATE INDEX IF NOT EXISTS idx_event_subs_rotation ON event_subs(rotated_at)
                WHERE secret_prev IS NOT NULL;
            CREATE TABLE IF NOT EXISTS wakeup (
                device     TEXT PRIMARY KEY,
                url        TEXT NOT NULL,
                bearer     TEXT,
                generation INTEGER NOT NULL DEFAULT 0,
                last_fired INTEGER NOT NULL DEFAULT 0
            );
            "#,
        )?;
        Ok(Db {
            conn,
            signals: MailboxSignals::default(),
            minute: 0,
            enqueued: HashMap::new(),
        })
    }

    // ---- devices ----

    pub fn insert_device(
        &self,
        device_id: &str,
        bundle_json: &str,
        display_name: &str,
        token_hash: &str,
    ) -> Result<(), RelayError> {
        self.conn
            .execute(
                "INSERT INTO devices (device_id, bundle, display_name, token_hash, created)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![device_id, bundle_json, display_name, token_hash, now()],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _)
                    if f.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    Conflict("device already registered".into())
                }
                other => DbError(other.to_string()),
            })?;
        Ok(())
    }

    pub fn device_by_token(&self, token_hash: &str) -> Result<Option<String>, RelayError> {
        self.conn
            .prepare_cached("SELECT device_id FROM devices WHERE token_hash = ?1")?
            .query_row([token_hash], |r| r.get(0))
            .optional()
            .map_err(Into::into)
    }

    pub(crate) fn sender_by_token(&self, token_hash: &str) -> Result<(String, String), RelayError> {
        self.conn
            .prepare_cached("SELECT device_id, bundle FROM devices WHERE token_hash = ?1")?
            .query_row([token_hash], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
            .ok_or(Unauthorized)
    }

    pub fn get_device(&self, device_id: &str) -> Result<Option<DeviceRow>, RelayError> {
        let conn = &self.conn;
        conn.query_row(
            "SELECT device_id, bundle, display_name, created FROM devices WHERE device_id = ?1",
            params![device_id],
            |r| {
                Ok(DeviceRow {
                    device_id: r.get(0)?,
                    bundle_json: r.get(1)?,
                    display_name: r.get(2)?,
                    created: r.get(3)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn set_display_name(&self, device_id: &str, name: &str) -> Result<(), RelayError> {
        self.conn.execute(
            "UPDATE devices SET display_name = ?2 WHERE device_id = ?1",
            params![device_id, name],
        )?;
        Ok(())
    }

    // ---- contacts ----

    /// Contact repair can safely race other admissions, including at capacity.
    pub(crate) fn admit_contact(
        &mut self,
        owner: &str,
        peer: &str,
        max: usize,
    ) -> Result<(), RelayError> {
        if owner == peer {
            return Err(BadRequest("cannot admit your own device".into()));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if Self::is_contact(&tx, owner, peer)? {
            return Ok(());
        }
        if !Self::registered(&tx, peer)? {
            return Err(BadRequest("peer device is not registered".into()));
        }
        let others: usize = tx.query_row(
            "SELECT COUNT(*) FROM contacts WHERE owner = ?1",
            params![owner],
            |r| r.get(0),
        )?;
        if others >= max {
            return Err(Forbidden("contact limit reached".into()));
        }
        tx.execute(
            "INSERT INTO contacts (owner, peer, created) VALUES (?1, ?2, ?3)",
            params![owner, peer, now()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn revoke_contact(&self, owner: &str, peer: &str) -> Result<bool, RelayError> {
        let n = self.conn.execute(
            "DELETE FROM contacts WHERE owner = ?1 AND peer = ?2",
            params![owner, peer],
        )?;
        Ok(n > 0)
    }

    fn registered(conn: &Connection, device: &str) -> rusqlite::Result<bool> {
        conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM devices WHERE device_id = ?1)")?
            .query_row([device], |r| r.get(0))
    }

    fn is_contact(conn: &Connection, owner: &str, peer: &str) -> rusqlite::Result<bool> {
        conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM contacts WHERE owner = ?1 AND peer = ?2)")?
            .query_row([owner, peer], |row| row.get(0))
    }

    pub fn list_contacts(&self, owner: &str) -> Result<Vec<String>, RelayError> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT peer FROM contacts WHERE owner = ?1 ORDER BY created, peer")?;
        let rows = stmt.query_map(params![owner], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---- messages ----

    /// Check admission and queue capacity in the same transaction as the insert.
    /// A sender recovering from a lost response can retry the exact envelope
    /// even if the first attempt filled the last slot or used its last permit.
    pub(crate) fn enqueue(
        &mut self,
        meta: &EnvelopeMeta,
        encoded: &str,
        queue_max: i64,
        enqueues_per_minute: u32,
    ) -> Result<Enqueue, RelayError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = now();
        if meta.exp <= now || meta.exp - now > MAX_RETENTION_SECS {
            return Err(BadRequest(
                "expiration outside the relay retention window".into(),
            ));
        }

        // Pair requests are exempt from the ACL, never from registration.
        let pairing = meta.kind == EnvelopeKind::PairAccept;
        if pairing {
            if !Self::registered(&tx, &meta.to)? {
                return Err(NotFound);
            }
        } else if !Self::is_contact(&tx, &meta.to, &meta.from)? {
            return Err(Forbidden("recipient has not admitted this sender".into()));
        }

        // Read ciphertext only when an ID exists. Binding the new ciphertext
        // here would make SQLite copy it even on the common first delivery.
        let existing: Option<(i64, bool)> = tx
            .prepare_cached("SELECT seq, envelope FROM messages WHERE id = ?1")?
            .query_row([&meta.id], |row| {
                Ok((
                    row.get(0)?,
                    row.get_ref(1)? == rusqlite::types::ValueRef::Text(encoded.as_bytes()),
                ))
            })
            .optional()?;
        match existing {
            Some((seq, true)) => return Ok(Enqueue::Duplicate { seq }),
            Some((_, false)) => return Err(Conflict("message id already in use".into())),
            None => {}
        }

        // Only pairing pays for a second aggregate. Both queries use the
        // covering index, avoiding reads of large ciphertext pages.
        let depth = if pairing {
            let (depth, attempts): (i64, i64) = tx
                .prepare_cached(
                    "SELECT COUNT(*), COUNT(*) FILTER (WHERE kind = 'pair_accept')
                     FROM messages WHERE to_dev = ?1 AND exp > ?2",
                )?
                .query_row(params![meta.to, now], |row| Ok((row.get(0)?, row.get(1)?)))?;
            if attempts >= 20 {
                return Err(Forbidden("too many pending pairing attempts".into()));
            }
            depth
        } else {
            Self::live_count(&tx, &meta.to, now)?
        };
        if depth >= queue_max {
            return Err(Forbidden("recipient mailbox is full".into()));
        }

        if self.minute != now / 60 {
            self.minute = now / 60;
            self.enqueued.clear();
        }
        let count = self.enqueued.entry(meta.from.clone()).or_default();
        if *count >= enqueues_per_minute {
            return Err(RateLimited);
        }
        let kind = serde_json::to_value(meta.kind).map_err(|e| BadRequest(e.to_string()))?;
        tx.prepare_cached(
            "INSERT INTO messages (id, to_dev, from_dev, kind, envelope, created, exp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?
        .execute(params![
            meta.id,
            meta.to,
            meta.from,
            kind.as_str(),
            encoded,
            now,
            meta.exp
        ])?;
        let seq = tx.last_insert_rowid();
        tx.commit()?;
        *count += 1;
        Ok(Enqueue::Accepted {
            seq,
            depth: depth + 1,
        })
    }

    pub fn fetch_after(
        &self,
        to_dev: &str,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<MessageRow>, RelayError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT seq, envelope FROM messages
             WHERE to_dev = ?1 AND seq > ?2 AND exp > ?3
             ORDER BY seq LIMIT ?4",
        )?;
        let mut rows = stmt.query(params![to_dev, after_seq, now(), limit])?;
        let mut messages = Vec::new();
        // Reserve 64 bytes for JSON framing and a signed 64-bit cursor, both
        // at the page level and per item. Always return at least one valid
        // row, even if a larger record predates the current size limits.
        let mut remaining = MAX_FETCH_BYTES - FRAME_BYTES;
        while let Some(row) = rows.next()? {
            let encoded = row
                .get_ref(1)?
                .as_str()
                .map_err(|_| DbError("invalid envelope column".into()))?;
            let size = encoded.len() + FRAME_BYTES;
            if size > remaining && !messages.is_empty() {
                break;
            }
            remaining = remaining.saturating_sub(size);
            messages.push(MessageRow {
                seq: row.get(0)?,
                envelope_json: encoded.to_owned(),
            });
        }
        Ok(messages)
    }

    fn live_count(conn: &Connection, recipient: &str, at: u64) -> rusqlite::Result<i64> {
        conn.prepare_cached("SELECT COUNT(*) FROM messages WHERE to_dev = ?1 AND exp > ?2")?
            .query_row(params![recipient, at], |r| r.get(0))
    }

    pub fn queue_depth(&self, to_dev: &str) -> Result<i64, RelayError> {
        Ok(Self::live_count(&self.conn, to_dev, now())?)
    }

    pub fn ack(&mut self, to_dev: &str, ids: &[String]) -> Result<usize, RelayError> {
        if ids.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.transaction()?;
        let mut n = 0;
        {
            let mut stmt =
                tx.prepare_cached("DELETE FROM messages WHERE to_dev = ?1 AND id = ?2")?;
            for id in ids {
                n += stmt.execute(params![to_dev, id])?;
            }
        }
        tx.commit()?;
        Ok(n)
    }

    /// Synchronous maintenance for standalone databases. The server runs
    /// the same bounded transactions as separate jobs on its storage worker.
    pub fn purge_expired(&mut self) -> Result<usize, RelayError> {
        let cutoff = now();
        self.signals.prune();
        let mut total = 0;
        loop {
            let (deleted, more) = self.purge_batch(cutoff)?;
            total += deleted;
            if !more {
                return Ok(total);
            }
        }
    }

    fn purge_batch(&mut self, cutoff: u64) -> Result<(usize, bool), RelayError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // SQLite reads the length from the record header. Do not materialize
        // ciphertext solely to bound a cleanup transaction.
        let mut ids = Vec::new();
        let mut remaining = PURGE_BYTES;
        let mut more = false;
        {
            let mut select = tx.prepare_cached(
                "SELECT seq, octet_length(envelope) FROM messages
                 WHERE exp <= ?1 ORDER BY exp, seq LIMIT ?2",
            )?;
            let mut rows = select.query(params![cutoff, PURGE_ROWS])?;
            while let Some(row) = rows.next()? {
                let size: usize = row.get(1)?;
                // A single legacy oversized record must still make progress.
                if !ids.is_empty() && size > remaining {
                    more = true;
                    break;
                }
                remaining = remaining.saturating_sub(size);
                ids.push(row.get::<_, i64>(0)?);
            }
        }
        {
            let mut delete = tx.prepare_cached("DELETE FROM messages WHERE seq = ?1")?;
            for id in &ids {
                delete.execute([id])?;
            }
        }
        let expired = tx.execute(
            "DELETE FROM event_subs WHERE rowid IN (
                SELECT rowid FROM event_subs WHERE refresh_before <= ?1
                ORDER BY refresh_before LIMIT ?2)",
            params![cutoff, PURGE_ROWS],
        )?;
        let rotated = tx.execute(
            "UPDATE event_subs SET secret_prev = NULL, rotated_at = 0 WHERE rowid IN (
                SELECT rowid FROM event_subs WHERE secret_prev IS NOT NULL AND rotated_at <= ?1
                ORDER BY rotated_at LIMIT ?2)",
            params![cutoff.saturating_sub(ROTATION_GRACE_SECS), PURGE_ROWS],
        )?;
        tx.commit()?;
        more |= [ids.len(), expired, rotated].contains(&PURGE_ROWS);
        Ok((ids.len(), more))
    }

    // ---- wakeup ----

    pub fn set_wakeup(
        &self,
        device: &str,
        url: &str,
        bearer: Option<&str>,
    ) -> Result<(), RelayError> {
        self.conn.execute(
            "INSERT INTO wakeup (device, url, bearer, generation, last_fired)
                 VALUES (?1, ?2, ?3, 0, 0)
                 ON CONFLICT(device) DO UPDATE SET url = excluded.url, bearer = excluded.bearer",
            params![device, url, bearer],
        )?;
        Ok(())
    }

    pub fn clear_wakeup(&self, device: &str) -> Result<bool, RelayError> {
        let n = self
            .conn
            .execute("DELETE FROM wakeup WHERE device = ?1", params![device])?;
        Ok(n > 0)
    }

    pub fn get_wakeup(&self, device: &str) -> Result<Option<WakeupRow>, RelayError> {
        self.conn
            .query_row(
                "SELECT url, generation, last_fired FROM wakeup WHERE device = ?1",
                params![device],
                |r| {
                    Ok(WakeupRow {
                        url: r.get(0)?,
                        generation: r.get(1)?,
                        last_fired: r.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// The scheduler only needs stable IDs. No callback credentials or
    /// destinations are cached across a cooldown or an unsubscribe.
    pub(crate) fn notification_targets(
        &self,
        device: &str,
    ) -> Result<Vec<NotificationTarget>, RelayError> {
        let conn = &self.conn;
        let mut stmt = conn.prepare_cached(
            "SELECT NULL FROM wakeup WHERE device = ?1
             UNION ALL SELECT id FROM event_subs
             WHERE device = ?1 AND verified_at > 0 AND refresh_before > ?2",
        )?;
        let rows = stmt.query_map(params![device, now()], |r| {
            Ok(match r.get::<_, Option<String>>(0)? {
                Some(id) => NotificationTarget::Subscription(id),
                None => NotificationTarget::Webhook(device.to_owned()),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn webhook(row: &rusqlite::Row<'_>) -> rusqlite::Result<Webhook> {
        Ok(Webhook {
            url: row.get(0)?,
            bearer: row.get(1)?,
            generation: row.get(2)?,
        })
    }

    /// Read the URL and its bearer from the same version of the registration.
    pub(crate) fn claim_webhook(&self, device: &str) -> Result<Option<Webhook>, RelayError> {
        Ok(self
            .conn
            .query_row(
                "UPDATE wakeup SET generation = generation + 1, last_fired = ?2
             WHERE device = ?1 RETURNING url, bearer, generation",
                params![device, now()],
                Self::webhook,
            )
            .optional()?)
    }

    pub(crate) fn webhook_for_retry(
        &self,
        device: &str,
        generation: u64,
    ) -> Result<Option<Webhook>, RelayError> {
        Ok(self
            .conn
            .query_row(
                "SELECT url, bearer, generation FROM wakeup WHERE device = ?1 AND generation = ?2",
                params![device, generation],
                Self::webhook,
            )
            .optional()?)
    }

    // ---- MCP event subscriptions ----

    fn subscription_expiry(now: u64, ttl_secs: u64) -> Result<u64, RelayError> {
        if !(1..=crate::mcp_events::MAX_SUB_TTL_SECS).contains(&ttl_secs) {
            return Err(BadRequest("invalid subscription TTL".into()));
        }
        Ok(now + ttl_secs)
    }

    /// A recent verification may cover identical resubscriptions. The
    /// verification timestamp is never extended without a fresh challenge.
    pub(crate) fn renew_verified_subscription(
        &self,
        (id, legacy_id): (&str, &str),
        secret: &str,
        ttl_secs: u64,
    ) -> Result<Option<u64>, RelayError> {
        let now = now();
        let refresh_before = Self::subscription_expiry(now, ttl_secs)?;
        Ok(self
            .conn
            .query_row(
                "UPDATE event_subs SET refresh_before = ?5
             WHERE id = ?1 AND secret = ?2 AND refresh_before > ?3
               AND verified_at > ?3 - 60 AND verified_at <= ?3
               AND NOT EXISTS(SELECT 1 FROM event_subs WHERE id = ?4 AND id != ?1)
             RETURNING refresh_before",
                params![id, secret, now, legacy_id, refresh_before],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Called only after the callback passed the challenge. Failed renewals
    /// leave the working subscription, including its original expiry, intact.
    pub(crate) fn save_verified_subscription(
        &mut self,
        (id, legacy_id): (&str, &str),
        device: &str,
        event_name: &str,
        url: &str,
        secret: &str,
        ttl_secs: u64,
    ) -> Result<u64, RelayError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = now();
        let refresh_before = Self::subscription_expiry(now, ttl_secs)?;
        tx.execute(
            "DELETE FROM event_subs WHERE device = ?1 AND refresh_before <= ?2",
            params![device, now],
        )?;
        // Older clients hashed omitted arguments as null. Preserve the active
        // subscription and its generation under the canonical empty-object ID.
        if id != legacy_id {
            tx.execute(
                "UPDATE OR IGNORE event_subs SET id = ?1 WHERE id = ?2 AND device = ?3",
                params![id, legacy_id, device],
            )?;
            tx.execute(
                "DELETE FROM event_subs WHERE id = ?1 AND device = ?2",
                params![legacy_id, device],
            )?;
        }
        let count: usize = tx.query_row(
            "SELECT COUNT(*) FROM event_subs WHERE device = ?1 AND id != ?2",
            params![device, id],
            |r| r.get(0),
        )?;
        if count >= MAX_SUBSCRIPTIONS {
            return Err(Forbidden("subscription limit reached".into()));
        }
        let changed = tx.execute(
            "INSERT INTO event_subs (id, device, event_name, url, secret, verified_at, created, refresh_before)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                secret_prev = CASE WHEN secret != excluded.secret THEN secret ELSE secret_prev END,
                rotated_at = CASE WHEN secret != excluded.secret THEN excluded.verified_at ELSE rotated_at END,
                secret = excluded.secret, verified_at = excluded.verified_at,
                refresh_before = excluded.refresh_before
             WHERE device = excluded.device AND event_name = excluded.event_name AND url = excluded.url",
            params![id, device, event_name, url, secret, now, refresh_before],
        )?;
        if changed == 0 {
            return Err(Conflict("subscription id already in use".into()));
        }
        tx.commit()?;
        Ok(refresh_before)
    }

    fn event_sub(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventSubRow> {
        Ok(EventSubRow {
            id: row.get(0)?,
            device: row.get(1)?,
            event_name: row.get(2)?,
            url: row.get(3)?,
            secret: row.get(4)?,
            secret_prev: row.get(5)?,
            rotated_at: row.get(6)?,
            last_gen: row.get(7)?,
            verified_at: row.get(8)?,
            created: row.get(9)?,
            refresh_before: row.get(10)?,
        })
    }

    /// Claim the current generation only while the subscription is active.
    pub(crate) fn claim_event_delivery(
        &self,
        id: &str,
        generation: u64,
    ) -> Result<Option<EventSubRow>, RelayError> {
        Ok(self
            .conn
            .query_row(
                "UPDATE event_subs SET last_gen = ?2
             WHERE id = ?1 AND last_gen < ?2 AND verified_at > 0 AND refresh_before > ?3
             RETURNING id, device, event_name, url, secret, secret_prev, rotated_at, last_gen,
                       verified_at, created, refresh_before",
                params![id, generation, now()],
                Self::event_sub,
            )
            .optional()?)
    }

    pub(crate) fn event_for_retry(
        &self,
        id: &str,
        generation: u64,
    ) -> Result<Option<EventSubRow>, RelayError> {
        Ok(self.conn.query_row(
            "SELECT id, device, event_name, url, secret, secret_prev, rotated_at, last_gen,
                    verified_at, created, refresh_before
             FROM event_subs WHERE id = ?1 AND last_gen = ?2 AND verified_at > 0 AND refresh_before > ?3",
            params![id, generation, now()],
            Self::event_sub,
        ).optional()?)
    }

    pub(crate) fn delete_event_sub(&self, (id, legacy_id): (&str, &str)) -> Result<(), RelayError> {
        self.conn.execute(
            "DELETE FROM event_subs WHERE id IN (?1, ?2)",
            [id, legacy_id],
        )?;
        Ok(())
    }

    // ---- stats ----

    pub fn counts(&self) -> Result<(i64, i64, i64, i64), RelayError> {
        let conn = &self.conn;
        let devices = conn.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0))?;
        let stored = conn.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))?;
        let contacts = conn.query_row("SELECT COUNT(*) FROM contacts", [], |r| r.get(0))?;
        let wakeups = conn.query_row("SELECT COUNT(*) FROM wakeup", [], |r| r.get(0))?;
        Ok((devices, stored, contacts, wakeups))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contact_repair_is_idempotent_at_capacity() -> anyhow::Result<()> {
        let mut db = Db::open_in_memory()?;
        for device in ["alice", "bob", "carol"] {
            db.insert_device(device, "{}", device, device)?;
        }
        db.admit_contact("alice", "bob", 1)?;
        db.admit_contact("alice", "bob", 1)?;
        assert!(matches!(
            db.admit_contact("alice", "carol", 1),
            Err(Forbidden(_))
        ));
        assert_eq!(db.list_contacts("alice")?, ["bob"]);
        Ok(())
    }

    #[test]
    fn delayed_notifications_recheck_registration_and_renewal() -> anyhow::Result<()> {
        let mut db = Db::open_in_memory()?;
        db.set_wakeup("alice", "https://example.test", Some("old"))?;
        db.save_verified_subscription(
            ("s", "old-s"),
            "alice",
            "event",
            "https://example.test",
            "original",
            300,
        )?;
        assert_eq!(db.notification_targets("alice")?.len(), 2);
        db.save_verified_subscription(
            ("s", "old-s"),
            "alice",
            "event",
            "https://example.test",
            "rotated",
            300,
        )?;
        let updated = db.claim_event_delivery("s", 1)?.unwrap();
        assert_eq!(updated.secret, "rotated");
        assert_eq!(updated.secret_prev.as_deref(), Some("original"));
        assert!(db.claim_event_delivery("s", 1)?.is_none());

        let hook = db.claim_webhook("alice")?.unwrap();
        assert_eq!(hook.bearer.as_deref(), Some("old"));
        db.set_wakeup("alice", "https://example.test", Some("new"))?;
        let retry = db.webhook_for_retry("alice", hook.generation)?.unwrap();
        assert_eq!(retry.bearer.as_deref(), Some("new"));
        db.clear_wakeup("alice")?;
        assert!(db.webhook_for_retry("alice", hook.generation)?.is_none());
        db.delete_event_sub(("s", "old-s"))?;
        assert!(db.event_for_retry("s", 1)?.is_none());
        assert!(db.claim_webhook("alice")?.is_none());
        assert!(db.claim_event_delivery("s", 2)?.is_none());
        Ok(())
    }

    #[test]
    fn legacy_reverification_retains_generation_and_expires_old_secrets() -> anyhow::Result<()> {
        let mut db = Db::open_in_memory()?;
        let ids = ("new", "old");
        let url = "https://example.test";
        db.save_verified_subscription(("old", "old"), "alice", "event", url, "first", 300)?;
        assert!(db.claim_event_delivery("old", 7)?.is_some());
        assert!(db.renew_verified_subscription(ids, "first", 120)?.is_none());
        db.save_verified_subscription(ids, "alice", "event", url, "next", 300)?;
        assert_eq!(db.notification_targets("alice")?.len(), 1);
        assert!(db.claim_event_delivery("new", 7)?.is_none());
        let retry = db.event_for_retry("new", 7)?.unwrap();
        assert_eq!(retry.secret, "next");
        assert_eq!(retry.secret_prev.as_deref(), Some("first"));
        assert!(db.renew_verified_subscription(ids, "first", 120)?.is_none());
        assert!(db.renew_verified_subscription(ids, "next", 120)?.is_some());
        db.conn.execute(
            "UPDATE event_subs SET verified_at = verified_at - 60, rotated_at = 1",
            [],
        )?;
        assert!(db.renew_verified_subscription(ids, "next", 120)?.is_none());
        db.purge_expired()?;
        assert!(db.event_for_retry("new", 7)?.unwrap().secret_prev.is_none());
        db.conn
            .execute("UPDATE event_subs SET refresh_before = ?1", [now()])?;
        assert!(db.event_for_retry("new", 7)?.is_none());
        db.purge_expired()?;
        let count: i64 = db
            .conn
            .query_row("SELECT COUNT(*) FROM event_subs", [], |r| r.get(0))?;
        assert_eq!(count, 0);
        Ok(())
    }

    #[test]
    fn subscription_cap_allows_renewal_and_reclaims_expired_slots() -> anyhow::Result<()> {
        let mut db = Db::open_in_memory()?;
        let add = |db: &mut Db, id: &str| {
            db.save_verified_subscription(
                (id, id),
                "a",
                "event",
                "https://example.test",
                "secret",
                60,
            )
        };
        for n in 0..MAX_SUBSCRIPTIONS {
            add(&mut db, &n.to_string())?;
        }
        add(&mut db, "0")?;
        assert!(matches!(add(&mut db, "extra"), Err(Forbidden(_))));
        db.conn.execute(
            "UPDATE event_subs SET refresh_before = 0 WHERE id = '0'",
            [],
        )?;
        add(&mut db, "extra")?;
        assert_eq!(db.notification_targets("a")?.len(), MAX_SUBSCRIPTIONS);
        Ok(())
    }

    #[test]
    fn fetch_budget_advances_cursor_through_large_records() -> anyhow::Result<()> {
        let db = Db::open_in_memory()?;
        let chunk = "x".repeat(MAX_FETCH_BYTES / 2);
        for id in ["one", "two"] {
            db.conn.execute(
                "INSERT INTO messages (id, to_dev, from_dev, envelope, created, exp)
                 VALUES (?1, 'a', 'b', ?2, ?3, ?4)",
                params![id, chunk, now(), now() + 60],
            )?;
        }
        let first = db.fetch_after("a", 0, 50)?;
        assert_eq!(first.len(), 1);
        let next = db.fetch_after("a", first[0].seq, 50)?;
        assert_eq!(next.len(), 1);
        assert!(next[0].seq > first[0].seq);
        assert!(db.fetch_after("a", next[0].seq, 50)?.is_empty());
        Ok(())
    }

    #[test]
    fn pairing_needs_a_live_destination_and_a_bounded_expiry() -> anyhow::Result<()> {
        let mut db = Db::open_in_memory()?;
        let mut meta = EnvelopeMeta {
            v: arp_core::PROTOCOL_VERSION,
            kind: EnvelopeKind::PairAccept,
            id: "id".into(),
            conv: "conv".into(),
            from: "alice".into(),
            to: "bob".into(),
            created: now(),
            exp: now() + 60,
        };
        assert!(matches!(db.enqueue(&meta, "{}", 1, 1), Err(NotFound)));
        db.insert_device("bob", "{}", "bob", "hash")?;
        assert!(matches!(db.enqueue(&meta, "{}", 1, 0), Err(RateLimited)));
        meta.exp = u64::MAX;
        assert!(matches!(db.enqueue(&meta, "{}", 1, 1), Err(BadRequest(_))));
        meta.exp = now();
        assert!(matches!(db.enqueue(&meta, "{}", 1, 1), Err(BadRequest(_))));
        assert_eq!(db.queue_depth("bob")?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn expiry_burst_yields_to_queued_work_without_skipping_records() -> anyhow::Result<()> {
        let db = Db::open_in_memory()?;
        let expired = 2 * PURGE_ROWS + 7;
        db.conn.execute(
            "WITH RECURSIVE nums(i) AS (
                VALUES(1) UNION ALL SELECT i+1 FROM nums WHERE i < ?1
             )
             INSERT INTO messages (id, to_dev, from_dev, envelope, created, exp)
             SELECT i, 'owner', 'peer', '{}', 0, 1 FROM nums",
            [expired],
        )?;
        db.conn.execute(
            "INSERT INTO messages (id, to_dev, from_dev, envelope, created, exp)
             VALUES ('live', 'owner', 'peer', '{}', 0, ?1)",
            [i64::MAX],
        )?;
        let worker = DbWorker::start(db)?;
        // Queue the first purge batch and a status read in a known order
        // before releasing the worker. Avoid making any timing assumption.
        let (release, wait) = std::sync::mpsc::channel();
        worker.0.try_reserve()?.send(Job::Run(Box::new(move |_| {
            wait.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        })));
        let (sweep, between, _) = tokio::join!(
            biased;
            worker.purge_expired(),
            worker.try_run(|db| Ok((db.counts()?.1, db.queue_depth("owner")?))),
            async { release.send(()).unwrap() }
        );
        assert_eq!(between?, ((expired + 1 - PURGE_ROWS) as i64, 1));
        assert_eq!(sweep?, expired);
        assert_eq!(worker.run(|db| db.counts()).await?.1, 1);
        worker.shutdown().await?;
        Ok(())
    }

    #[test]
    fn expiry_respects_byte_budget_and_handles_one_oversized_legacy_row() -> anyhow::Result<()> {
        let mut db = Db::open_in_memory()?;
        for (id, bytes) in [(1, PURGE_BYTES + 1), (2, PURGE_BYTES), (3, 1)] {
            db.conn.execute(
                "INSERT INTO messages (id, to_dev, from_dev, envelope, created, exp)
                 VALUES (?1, 'owner', 'peer', CAST(zeroblob(?2) AS TEXT), 0, 99)",
                params![id, bytes],
            )?;
        }
        assert_eq!(db.purge_batch(98)?, (0, false));
        assert_eq!(db.purge_batch(99)?, (1, true));
        assert_eq!(db.purge_batch(99)?, (1, true));
        assert_eq!(db.purge_batch(99)?, (1, false));
        Ok(())
    }

    #[test]
    fn cleanup_bounds_expired_subscriptions_and_retired_keys_independently() -> anyhow::Result<()> {
        let mut db = Db::open_in_memory()?;
        let cutoff = 1_000;
        for (prefix, expiry) in [("expired", cutoff), ("live", cutoff + 1)] {
            db.conn.execute(
                "WITH RECURSIVE nums(i) AS (
                    VALUES(1) UNION ALL SELECT i+1 FROM nums WHERE i < ?1
                 )
                 INSERT INTO event_subs (id, device, event_name, url, secret, secret_prev,
                                         rotated_at, created, refresh_before)
                 SELECT ?2 || i, i, 'event', 'url', 'secret',
                        CASE WHEN ?2 = 'live' THEN 'old' END, ?3, 0, ?4 FROM nums",
                params![PURGE_ROWS + 1, prefix, cutoff - ROTATION_GRACE_SECS, expiry],
            )?;
        }
        let counts = |db: &Db| {
            db.conn.query_row(
                "SELECT COUNT(*), COUNT(secret_prev) FROM event_subs",
                [],
                |r| Ok((r.get::<_, usize>(0)?, r.get::<_, usize>(1)?)),
            )
        };
        assert_eq!(db.purge_batch(cutoff)?, (0, true));
        assert_eq!(counts(&db)?, (PURGE_ROWS + 2, 1));
        assert_eq!(db.purge_batch(cutoff)?, (0, false));
        assert_eq!(counts(&db)?, (PURGE_ROWS + 1, 0));
        Ok(())
    }

    #[tokio::test]
    async fn full_queue_rejects_requests_and_shutdown_drains_accepted_work() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("relay.db");
        let worker = DbWorker::start(Db::open(&path)?)?;
        let slots = worker.0.try_reserve_many(QUEUE_CAPACITY)?;
        assert!(matches!(worker.try_run(|_| Ok(())).await, Err(RateLimited)));
        drop(slots);
        let (write, stop) = tokio::join!(
            biased;
            worker.try_run(|db| db.insert_device("d", "{}", "owner", "token")),
            worker.shutdown()
        );
        write?;
        stop?;
        assert!(worker.is_closed());
        let reopened = Db::open(&path)?;
        assert_eq!(reopened.device_by_token("token")?.as_deref(), Some("d"));
        Ok(())
    }
}

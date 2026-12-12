//! Endpoint-local transactional store (SQLite).
//!
//! A write transaction takes SQLite's writer lock *before* reading state.
//! A second process sharing this home therefore always sees the previous
//! commit. Keep network operations outside these short transactions.

use anyhow::ensure;
use arp_core::{
    now, Envelope, EnvelopeKind, IdentityKeys, MAX_SKIP_KEYS_PER_CHAIN, MAX_TOTAL_SKIP_KEYS,
};
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use std::path::Path;

pub struct Store {
    conn: Connection,
}

#[derive(Clone)]
pub struct ConversationRow {
    pub conv: String,
    pub peer_device: String,
    pub peer_bundle_json: String,
    pub pinned_fingerprint: String,
    pub state_json: String,
    pub admitted: bool,
    pub created: u64,
    pub last_activity: u64,
    pub display: String,
}

#[derive(Clone)]
pub struct OutboxRow {
    pub id: String,
    pub conv: String,
    pub envelope_json: String,
    pub tries: u32,
    pub last_error: Option<String>,
    pub created: u64,
}

/// Read-only projections never load ratchet keys or queued ciphertext.
#[derive(serde::Serialize)]
pub struct Contact {
    pub conv: String,
    pub peer_device: String,
    #[serde(rename = "peer_display")]
    pub display: String,
    pub admitted: bool,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct OutboxCounts {
    pub live: usize,
    pub expired: usize,
}

pub(crate) struct RetryQueue {
    pub conv: String,
    pub peer: String,
    pub through: i64,
}

pub(crate) enum Expiry {
    Pairing,
    Gap,
    Budget,
}

pub struct OutboxDiagnostic {
    pub id: String,
    pub tries: u32,
    pub last_error: Option<String>,
}

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    /// An existing home must never silently acquire a fresh, empty ratchet
    /// database, even if its state file disappears during startup.
    pub(crate) fn open_existing(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.prepare(
            "SELECT 1 FROM meta, conversations, outbox, inbox_seen, pending_invites LIMIT 0",
        )?;
        Self::init(conn)
    }

    pub(crate) fn bind_identity(&self, identity: &IdentityKeys) -> anyhow::Result<()> {
        let fingerprint = identity.fingerprint().0;
        let stored = || {
            self.conn
                .query_row(
                    "SELECT value FROM meta WHERE key = 'identity_fingerprint'",
                    [],
                    |row| row.get::<_, String>(0),
                )
                .optional()
        };
        if let Some(bound) = stored()? {
            ensure!(
                bound == fingerprint,
                "state.db belongs to a different identity"
            );
            return Ok(());
        }
        // Legacy homes have no binding. Check the conversation IDs against
        // both identities before pinning the full local fingerprint.
        self.write(|db| {
            for row in db.list_conversations()?.into_iter().filter(|r| r.admitted) {
                row.session(identity)?;
            }
            db.conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES ('identity_fingerprint', ?1)",
                [&fingerprint],
            )?;
            ensure!(
                stored()? == Some(fingerprint),
                "state.db belongs to a different identity"
            );
            Ok(())
        })
    }

    fn init(mut conn: Connection) -> rusqlite::Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        let version =
            |db: &Connection| db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0));
        if version(&conn)? != 3 {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // A concurrent open may have already applied the migration.
            let current = version(&tx)?;
            if !(0..=3).contains(&current) {
                return Err(rusqlite::Error::InvalidQuery);
            }
            if current == 0 {
                tx.execute_batch(
                    r#"
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS conversations (
                conv        TEXT PRIMARY KEY,
                peer_device TEXT NOT NULL,
                peer_bundle TEXT NOT NULL,
                pinned_fp   TEXT NOT NULL,
                state       TEXT NOT NULL,
                admitted    INTEGER NOT NULL DEFAULT 0,
                created     INTEGER NOT NULL,
                last_activity INTEGER NOT NULL,
                display     TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS outbox (
                id       TEXT PRIMARY KEY,
                conv     TEXT NOT NULL,
                envelope TEXT NOT NULL,
                tries    INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created  INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS inbox_seen (
                id       TEXT PRIMARY KEY,
                received INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pending_invites (
                token   TEXT PRIMARY KEY,
                created INTEGER NOT NULL,
                exp     INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS inbox_pending (
                seq INTEGER PRIMARY KEY,
                id TEXT NOT NULL UNIQUE,
                sealed BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS contact_changes (
                peer TEXT PRIMARY KEY,
                admit INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO contact_changes (peer, admit)
                SELECT peer_device, 1 FROM conversations WHERE admitted = 1;
            "#,
                )?;
            }
            if current < 2 {
                // Extract expiry once on upgrade. Routine syncs can skip old
                // ciphertext without parsing it or incrementing retry counts.
                tx.execute_batch(
                    "ALTER TABLE outbox ADD COLUMN expires INTEGER NOT NULL DEFAULT 0;
                     UPDATE outbox SET expires = json_extract(envelope, '$.exp');
                     CREATE INDEX outbox_by_conversation ON outbox(conv);
                     PRAGMA user_version = 2;",
                )?;
            }
            if current < 3 {
                // Keep the skipped-position check independent of ciphertext size.
                // The original signed JSON remains the only retransmission source.
                tx.execute_batch(
                    "ALTER TABLE outbox ADD COLUMN chain TEXT NOT NULL DEFAULT '';
                     ALTER TABLE outbox ADD COLUMN position INTEGER NOT NULL DEFAULT 0;
                     ALTER TABLE outbox ADD COLUMN pairing INTEGER NOT NULL DEFAULT 0;
                     UPDATE outbox SET chain = json_extract(envelope, '$.hdr.dh'),
                                       position = json_extract(envelope, '$.hdr.n'),
                                       pairing = json_extract(envelope, '$.kind') = 'pair_accept';
                     CREATE INDEX outbox_schedule ON outbox(expires, conv);
                     CREATE INDEX outbox_history ON outbox(conv, expires, pairing, chain, position);
                     PRAGMA user_version = 3;",
                )?;
            }
            tx.commit()?;
        }
        Ok(Store { conn })
    }

    /// No await points inside a write. Errors and unwinding roll back all changes.
    pub(crate) fn write<T>(
        &self,
        change: impl FnOnce(&Self) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let result = change(self)?;
        tx.commit()?;
        Ok(result)
    }

    fn position(&self, key: &str) -> rusqlite::Result<i64> {
        self.conn
            .prepare_cached(
                "SELECT COALESCE((SELECT CAST(value AS INTEGER) FROM meta WHERE key = ?1), 0)",
            )?
            .query_row([key], |r| r.get(0))
    }

    /// A legacy relay may not publish a cap during registration. Doctor
    /// refreshes the same setting for all processes using this database.
    pub(crate) fn remember_envelope_limit(&self, bytes: usize) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES ('envelope_limit', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value WHERE value != excluded.value",
            [bytes.min(arp_core::MAX_ENVELOPE_BYTES)],
        )?;
        Ok(())
    }

    pub(crate) fn envelope_limit(&self) -> rusqlite::Result<usize> {
        let advertised = self.position("envelope_limit")?;
        Ok(if advertised > 0 {
            (advertised as usize).min(arp_core::MAX_ENVELOPE_BYTES)
        } else {
            arp_core::MAX_ENVELOPE_BYTES
        })
    }

    pub(crate) fn cursor(&self) -> rusqlite::Result<i64> {
        self.position("mailbox_cursor")
    }

    pub(crate) fn scan_after(&self) -> rusqlite::Result<i64> {
        self.position("scan_after")
    }

    // Multiple fetches may finish out of order. Only move the scan hint if
    // another reader has not already changed it, and never regress the ACK.
    pub(crate) fn finish_page(&self, ack: i64, previous: i64, next: i64) -> anyhow::Result<()> {
        self.write(|db| {
            if ack > 0 {
                db.conn
                    .prepare_cached(
                        "INSERT INTO meta (key, value) VALUES ('mailbox_cursor', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value
                     WHERE CAST(meta.value AS INTEGER) < ?1",
                    )?
                    .execute([ack])?;
            }
            if next != previous {
                db.conn
                    .prepare_cached(
                        "INSERT INTO meta (key, value) VALUES ('scan_after', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value
                     WHERE CAST(meta.value AS INTEGER) = ?2",
                    )?
                    .execute([next, previous])?;
            }
            Ok(())
        })
    }

    pub fn get_conversation(&self, conv: &str) -> rusqlite::Result<Option<ConversationRow>> {
        self.conn
            .prepare_cached(&format!("{CONVERSATIONS} WHERE conv = ?1"))?
            .query_row([conv], conversation)
            .optional()
    }

    pub(crate) fn admitted_peer(&self, conv: &str) -> rusqlite::Result<Option<String>> {
        self.conn
            .prepare_cached("SELECT peer_device FROM conversations WHERE conv = ?1 AND admitted")?
            .query_row([conv], |row| row.get(0))
            .optional()
    }

    pub fn find_conversation_by_peer(
        &self,
        peer: &str,
    ) -> rusqlite::Result<Option<ConversationRow>> {
        self.conn
            .query_row(
                &format!(
                    "{CONVERSATIONS} WHERE peer_device = ?1 ORDER BY last_activity DESC LIMIT 1"
                ),
                [peer],
                conversation,
            )
            .optional()
    }

    pub fn list_conversations(&self) -> rusqlite::Result<Vec<ConversationRow>> {
        let mut stmt = self
            .conn
            .prepare(&format!("{CONVERSATIONS} ORDER BY last_activity DESC"))?;
        let rows = stmt.query_map([], conversation)?;
        rows.collect()
    }

    pub fn contacts(&self) -> rusqlite::Result<Vec<Contact>> {
        let mut stmt = self.conn.prepare(
            "SELECT conv, peer_device, display, admitted FROM conversations ORDER BY last_activity DESC, conv",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(Contact {
                conv: row.get(0)?,
                peer_device: row.get(1)?,
                display: row.get(2)?,
                admitted: row.get(3)?,
            })
        })?;
        rows.collect()
    }

    pub(crate) fn insert_conversation(&self, row: &ConversationRow) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO conversations
                (conv, peer_device, peer_bundle, pinned_fp, state, admitted, created, last_activity, display)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![row.conv, row.peer_device, row.peer_bundle_json, row.pinned_fingerprint,
                    row.state_json, row.admitted, row.created, row.last_activity, row.display],
        )?;
        self.schedule_contact(&row.peer_device, true)
    }

    pub(crate) fn advance(&self, conv: &str, state: &str) -> rusqlite::Result<()> {
        if self.conn.prepare_cached(
            "UPDATE conversations SET state = ?2, last_activity = ?3 WHERE conv = ?1 AND admitted",
        )?.execute(params![conv, state, now()])? != 1
        {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        Ok(())
    }

    pub(crate) fn revoke(&self, peer: &str) -> anyhow::Result<()> {
        self.write(|db| {
            db.conn.execute("DELETE FROM outbox WHERE conv IN (SELECT conv FROM conversations WHERE peer_device = ?1)", [peer])?;
            db.conn.execute("DELETE FROM conversations WHERE peer_device = ?1", [peer])?;
            db.schedule_contact(peer, false)?;
            Ok(())
        })
    }

    fn schedule_contact(&self, peer: &str, admit: bool) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO contact_changes (peer, admit) VALUES (?1, ?2)
             ON CONFLICT(peer) DO UPDATE SET admit = excluded.admit",
            params![peer, admit],
        )?;
        Ok(())
    }

    pub(crate) fn changed_contacts(&self) -> rusqlite::Result<Vec<String>> {
        // Release capacity before retrying admissions.
        let mut stmt = self
            .conn
            .prepare_cached("SELECT peer FROM contact_changes ORDER BY admit, peer")?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        rows.collect()
    }

    pub(crate) fn contact_change(&self, peer: &str) -> rusqlite::Result<Option<bool>> {
        self.conn
            .prepare_cached("SELECT admit FROM contact_changes WHERE peer = ?1")?
            .query_row([peer], |row| row.get(0))
            .optional()
    }

    pub(crate) fn finish_contact(&self, peer: &str, admit: bool) -> rusqlite::Result<()> {
        self.conn.execute(
            "DELETE FROM contact_changes WHERE peer = ?1 AND admit = ?2",
            params![peer, admit],
        )?;
        Ok(())
    }

    pub(crate) fn record_incoming(&self, id: &str, sealed: &[u8]) -> rusqlite::Result<()> {
        self.conn
            .prepare_cached("INSERT INTO inbox_seen (id, received) VALUES (?1, ?2)")?
            .execute(params![id, now()])?;
        self.conn
            .prepare_cached("INSERT INTO inbox_pending (id, sealed) VALUES (?1, ?2)")?
            .execute(params![id, sealed])?;
        Ok(())
    }

    pub fn seen(&self, id: &str) -> rusqlite::Result<bool> {
        self.conn
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM inbox_seen WHERE id = ?1)")?
            .query_row([id], |r| r.get(0))
    }

    pub fn pending_count(&self) -> rusqlite::Result<usize> {
        self.conn
            .query_row("SELECT count(*) FROM inbox_pending", [], |r| r.get(0))
    }

    /// Borrow ciphertext from each SQLite row to avoid copying a page of
    /// sealed blobs when the caller already has the decrypted messages.
    pub(crate) fn for_each_pending(
        &self,
        limit: i64,
        mut read: impl FnMut(&str, &[u8]) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT id, sealed FROM inbox_pending ORDER BY seq LIMIT ?1")?;
        let mut rows = stmt.query([limit])?;
        let mut bytes = 0;
        while let Some(row) = rows.next()? {
            let sealed = row.get_ref(1)?.as_blob()?;
            if bytes > 0 && bytes + sealed.len() > 4 * 1024 * 1024 {
                break;
            }
            bytes += sealed.len();
            read(row.get_ref(0)?.as_str()?, sealed)?;
        }
        Ok(())
    }

    pub(crate) fn remove_pending(&self, ids: &[String]) -> anyhow::Result<usize> {
        self.write(|db| {
            let mut stmt = db
                .conn
                .prepare_cached("DELETE FROM inbox_pending WHERE id = ?1")?;
            let mut removed = 0;
            for id in ids {
                removed += stmt.execute([id])?;
            }
            Ok(removed)
        })
    }

    pub(crate) fn queue(&self, envelope: &Envelope, encoded: &str) -> rusqlite::Result<()> {
        let meta = &envelope.meta;
        self.conn
            .prepare_cached(
                "INSERT INTO outbox (id, conv, envelope, created, expires, chain, position, pairing)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?
            .execute(params![meta.id, meta.conv, encoded, meta.created, meta.exp, envelope.hdr.dh,
                             envelope.hdr.n, meta.kind == EnvelopeKind::PairAccept])?;
        Ok(())
    }

    pub(crate) fn has_live_outbox(&self, conv: &str, at: u64) -> rusqlite::Result<bool> {
        self.conn
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM outbox WHERE conv = ?1 AND expires > ?2)")?
            .query_row(params![conv, at], |row| row.get(0))
    }

    /// An expired send may have been lost. Inspect at most one more position
    /// than the receiver can retain. Never re-encrypt or recycle these keys.
    pub(crate) fn expiry(
        &self,
        conv: &str,
        before: i64,
        at: u64,
    ) -> rusqlite::Result<Option<Expiry>> {
        let (total, pairing): (usize, bool) = self
            .conn
            .prepare_cached(
                "SELECT count(*), coalesce(max(pairing), 0) FROM
             (SELECT pairing FROM outbox INDEXED BY outbox_history
              WHERE conv = ?1 AND expires <= ?2 AND rowid < ?3 LIMIT ?4)",
            )?
            .query_row(params![conv, at, before, MAX_TOTAL_SKIP_KEYS + 1], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
        if total > MAX_TOTAL_SKIP_KEYS {
            return Ok(Some(Expiry::Budget));
        }
        if total > MAX_SKIP_KEYS_PER_CHAIN as usize {
            // Subtracting the row number groups consecutive counters within
            // a DH chain. Separate gaps do not consume one another's gap limit.
            let gap: bool = self.conn.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM (
                    SELECT chain, position - row_number() OVER (PARTITION BY chain ORDER BY position) AS run
                    FROM outbox INDEXED BY outbox_history
                    WHERE conv = ?1 AND expires <= ?2 AND rowid < ?3
                 ) GROUP BY chain, run HAVING count(*) > ?4)"
            )?.query_row(params![conv, at, before, MAX_SKIP_KEYS_PER_CHAIN], |r| r.get(0))?;
            if gap {
                return Ok(Some(Expiry::Gap));
            }
        }
        Ok(pairing.then_some(Expiry::Pairing))
    }

    /// Snapshot one upper bound per live conversation. The retry loop holds
    /// no SQLite cursor across network I/O, even for a large offline backlog.
    pub(crate) fn retry_queues(&self) -> rusqlite::Result<Vec<RetryQueue>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT o.conv, c.peer_device, max(o.rowid) FROM outbox AS o INDEXED BY outbox_schedule
             JOIN conversations AS c USING(conv) WHERE c.admitted AND o.expires > ?1
             GROUP BY o.conv ORDER BY min(o.rowid)",
        )?;
        let rows = stmt.query_map([now()], |r| {
            Ok(RetryQueue {
                conv: r.get(0)?,
                peer: r.get(1)?,
                through: r.get(2)?,
            })
        })?;
        rows.collect()
    }

    pub(crate) fn next_queued(
        &self,
        queue: &RetryQueue,
        after: i64,
        at: u64,
    ) -> rusqlite::Result<Option<(i64, String, String)>> {
        self.conn.prepare_cached(
            "SELECT rowid, id, envelope FROM outbox INDEXED BY outbox_by_conversation
             WHERE conv = ?1 AND rowid > ?2 AND rowid <= ?3 AND expires > ?4 ORDER BY rowid LIMIT 1"
        )?.query_row(params![queue.conv, after, queue.through, at], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()
    }

    pub fn outbox_counts(&self) -> rusqlite::Result<OutboxCounts> {
        self.conn
            .prepare_cached(
                "SELECT count(*), (SELECT count(*) FROM outbox)
             FROM outbox INDEXED BY outbox_schedule WHERE expires > ?1",
            )?
            .query_row([now()], |r| {
                let live = r.get(0)?;
                let total: usize = r.get(1)?;
                Ok(OutboxCounts {
                    live,
                    expired: total - live,
                })
            })
    }

    pub fn outbox_diagnostics(&self, limit: usize) -> rusqlite::Result<Vec<OutboxDiagnostic>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, tries, CASE WHEN expires <= ?2 THEN 'envelope expired' ELSE last_error END
                      FROM outbox ORDER BY rowid LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit, now()], |row| {
            Ok(OutboxDiagnostic {
                id: row.get(0)?,
                tries: row.get(1)?,
                last_error: row.get(2)?,
            })
        })?;
        rows.collect()
    }

    pub fn outbox_pending(&self) -> rusqlite::Result<Vec<OutboxRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, conv, envelope, tries, CASE WHEN expires <= ?1 THEN 'envelope expired' ELSE last_error END,
                    created FROM outbox ORDER BY rowid",
        )?;
        let rows = stmt.query_map([now()], |r| {
            Ok(OutboxRow {
                id: r.get(0)?,
                conv: r.get(1)?,
                envelope_json: r.get(2)?,
                tries: r.get(3)?,
                last_error: r.get(4)?,
                created: r.get(5)?,
            })
        })?;
        rows.collect()
    }

    pub fn outbox_count(&self) -> rusqlite::Result<usize> {
        self.conn
            .query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))
    }

    pub(crate) fn outbox_mark_sent(&self, id: &str) -> rusqlite::Result<()> {
        self.conn
            .prepare_cached("DELETE FROM outbox WHERE id = ?1")?
            .execute([id])?;
        Ok(())
    }

    pub(crate) fn outbox_mark_error(&self, id: &str, err: &str) -> rusqlite::Result<()> {
        self.conn
            .prepare_cached("UPDATE outbox SET tries = tries + 1, last_error = ?2 WHERE id = ?1")?
            .execute(params![id, err])?;
        Ok(())
    }

    pub(crate) fn add_pending_invite(&self, token: &str, exp: u64) -> rusqlite::Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        let created = now();
        tx.execute("DELETE FROM pending_invites WHERE exp <= ?1", [created])?;
        tx.execute(
            "INSERT INTO pending_invites (token, created, exp) VALUES (?1, ?2, ?3)",
            params![token, created, exp],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn has_valid_invite(&self) -> rusqlite::Result<bool> {
        self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pending_invites WHERE exp > ?1)",
            [now()],
            |row| row.get(0),
        )
    }

    pub(crate) fn consume_pending_invite(&self, token: &str) -> rusqlite::Result<bool> {
        let n = self.conn.execute(
            "DELETE FROM pending_invites WHERE token = ?1 AND exp > ?2",
            params![token, now()],
        )?;
        Ok(n == 1)
    }

    pub fn integrity_check(&self) -> rusqlite::Result<bool> {
        let ok: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        Ok(ok == "ok")
    }
}

const CONVERSATIONS: &str = "SELECT conv, peer_device, peer_bundle, pinned_fp, state, admitted,
    created, last_activity, display FROM conversations";

fn conversation(r: &rusqlite::Row<'_>) -> rusqlite::Result<ConversationRow> {
    Ok(ConversationRow {
        conv: r.get(0)?,
        peer_device: r.get(1)?,
        peer_bundle_json: r.get(2)?,
        pinned_fingerprint: r.get(3)?,
        state_json: r.get(4)?,
        admitted: r.get(5)?,
        created: r.get(6)?,
        last_activity: r.get(7)?,
        display: r.get(8)?,
    })
}

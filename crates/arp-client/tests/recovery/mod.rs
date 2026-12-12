//! Regression tests for recoverable gaps, expiry and bounds advertised by the relay.
use super::{api, expect_message, reopen, send, Relay};
use anyhow::Result;
use arp_core::{
    now, Envelope, EnvelopeKind, EnvelopeMeta, Payload, PayloadBody, RatchetState,
    MAX_SKIP_KEYS_PER_CHAIN, PROTOCOL_VERSION,
};
use rusqlite::Connection;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn an_authenticated_gap_remains_recoverable_even_at_page_size_one() -> Result<()> {
    let relay = Relay::start().await?;
    let (a, mut b, conv) = relay.pair().await?;
    // Derive genuine packets at positions 0 and 513. Deliver 513 first.
    let mut chain: RatchetState =
        serde_json::from_str(&a.store.get_conversation(&conv)?.unwrap().state_json)?;
    let packet = |chain: &mut RatchetState, text: &str| -> Result<Envelope> {
        let meta = EnvelopeMeta {
            v: PROTOCOL_VERSION,
            id: Envelope::new_message_id(),
            conv: conv.clone(),
            from: a.device_id().into(),
            to: b.device_id().into(),
            kind: EnvelopeKind::Message,
            created: now(),
            exp: now() + 600,
        };
        let payload = Payload::new(PayloadBody::Message { text: text.into() });
        let (hdr, ct) = chain.encrypt(&payload.encode(), &arp_core::canonical(&meta))?;
        Ok(Envelope::signed(meta, hdr, &ct, &a.identity)?)
    };
    let first = packet(&mut chain, "first")?;
    for _ in 0..MAX_SKIP_KEYS_PER_CHAIN {
        chain.encrypt(b"omitted", b"")?;
    }
    let later = packet(&mut chain, "later")?;
    let sender = api(&a)?;
    sender.enqueue(&later).await?;
    sender.enqueue(&first).await?;
    let before = b.store.get_conversation(&conv)?.unwrap().state_json;
    let blocked = b.sync_inbox(1).await?;
    assert_eq!(blocked.deferred.len(), 1);
    assert_eq!(blocked.deferred[0].id, later.meta.id);
    assert!(blocked.received.is_empty() && blocked.rejected.is_empty());
    assert_eq!(blocked.next_cursor, 0);
    assert_eq!(b.relay_status().await?["queue_depth"], 2);
    assert!(!b.store.seen(&later.meta.id)?);
    assert!(b.store.get_conversation(&conv)?.unwrap().state_json == before);
    let mut b = reopen(b)?;
    let predecessor = b.inbox(1).await?;
    assert_eq!(predecessor.received[0].id, first.meta.id);
    let recovered = b.inbox(1).await?;
    assert_eq!(recovered.received[0].id, later.meta.id);
    assert_eq!(recovered.next_cursor, predecessor.next_cursor);
    assert_eq!(b.relay_status().await?["queue_depth"], 0);
    assert!(b.inbox(1).await?.received.is_empty());
    Ok(())
}

#[tokio::test]
async fn rejected_copy_cannot_poison_the_replay_journal() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let id = send(&mut a, &conv, "intact").await?;
    let original = api(&b)?.fetch(0, 1, 0).await?.messages.remove(0).envelope;
    let db = Connection::open(relay.dir.path().join("relay.db"))?;
    db.execute("UPDATE messages SET envelope = json_set(envelope,'$.sig',lower(hex(zeroblob(64)))) WHERE id = ?1", [&id])?;
    let report = b.sync(1).await?;
    assert_eq!(report.rejected[0].id, id);
    assert!(report.deferred.is_empty());
    assert!(!b.store.seen(&id)?);
    api(&a)?.enqueue(&original).await?;
    expect_message(&mut b, &id, "intact").await?;
    assert!(b.store.seen(&id)?);
    Ok(())
}

#[tokio::test]
async fn relay_size_limit_is_checked_before_commit_and_survives_restart() -> Result<()> {
    let relay = Relay::with_limit(2048).await?;
    let (a, mut b, conv) = relay.pair().await?;
    let mut a = reopen(a)?;
    let before = a.store.get_conversation(&conv)?.unwrap().state_json;
    let too_large = "x".repeat(1600);
    assert!(send(&mut a, &conv, &too_large)
        .await
        .unwrap_err()
        .to_string()
        .contains("2048"));
    assert_eq!(a.store.outbox_count()?, 0);
    assert!(a.store.get_conversation(&conv)?.unwrap().state_json == before);
    let id = send(&mut a, &conv, "still fits").await?;
    expect_message(&mut b, &id, "still fits").await?;
    let db = Connection::open(a.home.join("state.db"))?;
    db.execute("DELETE FROM meta WHERE key='envelope_limit'", [])?;
    a.relay_info().await?;
    assert!(send(&mut a, &conv, &too_large).await.is_err());
    assert_eq!(a.store.outbox_count()?, 0);
    Ok(())
}

#[tokio::test]
async fn round_robin_retry_preserves_each_peers_order() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let mut c = relay.client("c").await?;
    let other = c.accept_invite(&a.create_invite(300, None)?).await?;
    a.inbox(10).await?;
    relay.outage.all.store(true, Ordering::SeqCst);
    let first = send(&mut a, &conv, "a1").await?;
    let second = send(&mut a, &conv, "a2").await?;
    let third = send(&mut a, &other, "b1").await?;
    relay.outage.all.store(false, Ordering::SeqCst);
    assert_eq!(a.flush_outbox().await?, (3, 0));
    let db = Connection::open(relay.dir.path().join("relay.db"))?;
    let ids = db
        .prepare("SELECT id FROM messages ORDER BY seq")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert_eq!(ids, [first, third, second]);
    assert_eq!(b.inbox(3).await?.received.len(), 2);
    assert_eq!(c.inbox(3).await?.received.len(), 1);
    Ok(())
}

#[tokio::test]
async fn gap_checks_distinguish_consecutive_positions_from_total_budget() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, _b, conv) = relay.pair().await?;
    // These rows represent expired metadata only. No synthetic ciphertext
    // should ever be transmitted or used as a source of message keys.
    let db = Connection::open(a.home.join("state.db"))?;
    let gap = MAX_SKIP_KEYS_PER_CHAIN;
    let insert = |start: u32, end: u32| {
        db.execute(
            "WITH RECURSIVE counters(n) AS
                (SELECT ?2 UNION ALL SELECT n+1 FROM counters WHERE n < ?3)
             INSERT INTO outbox(id, conv, envelope, created, expires, chain, position)
             SELECT printf('msg_%032x',n), ?1, '{}', 0, 1, 'same', n FROM counters",
            rusqlite::params![conv, start, end],
        )
    };
    insert(0, gap - 1)?;
    a.check_sessions()?;
    insert(gap, gap)?;
    let before = a.store.get_conversation(&conv)?.unwrap().state_json;
    assert!(send(&mut a, &conv, "too far")
        .await
        .unwrap_err()
        .to_string()
        .contains("gap limit"));
    assert!(a.store.get_conversation(&conv)?.unwrap().state_json == before);
    db.execute("DELETE FROM outbox WHERE position=?1", [gap])?;
    insert(gap + 1, 2 * gap)?;
    a.check_sessions()?;
    insert(2 * gap + 2, 2 * gap + 2)?;
    assert!(a
        .check_sessions()
        .unwrap_err()
        .to_string()
        .contains("budget"));
    let report = a.sync(10).await?;
    assert_eq!(report.failed, 0);
    assert_eq!(report.expired_outbox, arp_core::MAX_TOTAL_SKIP_KEYS + 1);
    Ok(())
}

#[tokio::test]
async fn schema_two_preserves_signed_outbox_and_backfills_pairing_position() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    relay.outage.all.store(true, Ordering::SeqCst);
    let id = send(&mut a, &conv, "survives migration").await?;
    let pending = a.store.outbox_pending()?.remove(0);
    let signed: Envelope = serde_json::from_str(&pending.envelope_json)?;
    let home = a.home.clone();
    drop(a);
    let db = Connection::open(home.join("state.db"))?;
    super::delivery::restore_schema_two(&db)?;
    let mut a = arp_client::Client::open(Some(&home))?;
    let (raw, chain, n, pairing): (String, String, u32, bool) = db.query_row(
        "SELECT envelope, chain, position, pairing FROM outbox WHERE id=?1",
        [&id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    assert!(raw == pending.envelope_json);
    assert_eq!((chain, n, pairing), (signed.hdr.dh, signed.hdr.n, false));
    relay.outage.all.store(false, Ordering::SeqCst);
    assert_eq!(a.flush_outbox().await?, (1, 0));
    expect_message(&mut b, &id, "survives migration").await
}

#[tokio::test]
async fn expired_pairing_stops_transmission_until_a_verified_reply() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    // The relay accepted the handshake but the sender lost its HTTP result.
    // An authenticated reply can subsequently prove the session is usable.
    let db = Connection::open(b.home.join("state.db"))?;
    db.execute(
        "INSERT INTO outbox(id,conv,envelope,created,expires,pairing)
                VALUES ('expired',?1,'{}',0,1,1)",
        [&conv],
    )?;
    assert!(send(&mut b, &conv, "wait")
        .await
        .unwrap_err()
        .to_string()
        .contains("pairing expired"));
    assert!(b.check_sessions().is_err());
    let id = send(&mut a, &conv, "proof").await?;
    expect_message(&mut b, &id, "proof").await?;
    b.check_sessions()?;
    let id = send(&mut b, &conv, "resumed").await?;
    expect_message(&mut a, &id, "resumed").await
}

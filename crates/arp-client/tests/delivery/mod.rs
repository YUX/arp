//! Crash boundaries, concurrent clients and the user-visible CLI/MCP paths.

use super::{api, expect_message, reopen, send, Relay};
use std::{
    collections::HashSet,
    process::{Command, Stdio},
    sync::{atomic::Ordering, Arc, Barrier},
    time::Duration,
};

use anyhow::Result;
use arp_client::{mcp::handle_request, Client};
use serde_json::{json, Value};

#[tokio::test]
async fn simultaneous_sends_from_one_home_use_distinct_chain_positions() -> Result<()> {
    const WRITERS: usize = 6;
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let first = send(&mut a, &conv, "warm up the sending chain").await?;
    expect_message(&mut b, &first, "warm up the sending chain").await?;

    // As with independent MCP processes, each writer owns a separate SQLite
    // connection. Synchronize after open so scheduling cannot serialize setup.
    let clients = (0..WRITERS)
        .map(|_| Client::open(Some(&a.home)))
        .collect::<Result<Vec<_>>>()?;
    let start = Arc::new(Barrier::new(WRITERS));
    let mut tasks = tokio::task::JoinSet::new();
    for (i, mut client) in clients.into_iter().enumerate() {
        let start = start.clone();
        let conv = conv.clone();
        tasks.spawn_blocking(move || {
            let runtime = tokio::runtime::Handle::current();
            start.wait();
            runtime.block_on(send(&mut client, &conv, &format!("message {i}")))
        });
    }
    let mut sent = HashSet::new();
    while let Some(result) = tasks.join_next().await {
        sent.insert(result??);
    }
    assert_eq!(sent.len(), WRITERS);
    let queued = api(&b)?.fetch(0, 10, 0).await?;
    let positions: HashSet<_> = queued
        .messages
        .iter()
        .map(|m| (&m.envelope.hdr.dh, m.envelope.hdr.n))
        .collect();
    assert_eq!(positions.len(), WRITERS);
    assert!(queued
        .messages
        .windows(2)
        .all(|items| items[0].envelope.hdr.n + 1 == items[1].envelope.hdr.n));

    let report = b.inbox(10).await?;
    assert!(report.rejected.is_empty(), "{:?}", report.rejected);
    assert_eq!(report.received.len(), WRITERS);
    let received: HashSet<_> = report.received.into_iter().map(|m| m.id).collect();
    assert_eq!(sent, received);

    let mut a = reopen(a)?;
    let reply = send(&mut b, &conv, "all received").await?;
    expect_message(&mut a, &reply, "all received").await
}

#[tokio::test]
async fn two_local_consumers_do_not_duplicate_a_message() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let mut other = Client::open(Some(&b.home))?;
    let id = send(&mut a, &conv, "only once").await?;
    let (first, second) = tokio::try_join!(b.inbox(10), other.inbox(10))?;
    assert!(first.rejected.is_empty() && second.rejected.is_empty());
    let delivered: Vec<_> = first
        .received
        .into_iter()
        .chain(second.received)
        .map(|m| m.id)
        .collect();
    assert_eq!(delivered, [id]);
    assert!(b.inbox(10).await?.received.is_empty());
    Ok(())
}

#[tokio::test]
async fn inbox_survives_failed_relay_ack_restart_and_offline_read() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let id = send(&mut a, &conv, "keep until read").await?;
    relay.outage.acks.store(true, Ordering::SeqCst);
    let report = b.sync_inbox(10).await?;
    assert!(report.warning.is_some());
    assert_eq!(b.relay_status().await?["queue_depth"], 1);

    // The endpoint has committed the message but the relay still holds it.
    relay.outage.all.store(true, Ordering::SeqCst);
    let mut b = reopen(b)?;
    expect_message(&mut b, &id, "keep until read").await?;

    relay.outage.all.store(false, Ordering::SeqCst);
    relay.outage.acks.store(false, Ordering::SeqCst);
    let mut b = reopen(b)?;
    let report = b.inbox(10).await?;
    assert!(report.received.is_empty() && report.rejected.is_empty());
    assert_eq!(b.relay_status().await?["queue_depth"], 0);
    Ok(())
}

fn cli(client: &Client) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_arp"));
    cmd.arg("--home").arg(&client.home);
    cmd
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_sync_and_watch_leave_messages_for_the_next_inbox() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, b, conv) = relay.pair().await?;
    let first = send(&mut a, &conv, "sync message").await?;
    let sync = cli(&b).arg("sync").output()?;
    assert!(sync.status.success(), "{sync:?}");
    assert_eq!(b.relay_status().await?["queue_depth"], 0);

    let second = send(&mut a, &conv, "watch message").await?;
    assert_eq!(b.relay_status().await?["queue_depth"], 1);
    let mut watch = cli(&b)
        .arg("watch")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // Stop the process as soon as it has acknowledged the second message.
    // Reap it even if the relay request fails or the test times out.
    let drained = tokio::time::timeout(Duration::from_secs(10), async {
        while b.relay_status().await?["queue_depth"] != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        anyhow::Ok(())
    })
    .await;
    let _ = watch.kill();
    watch.wait()?;
    drained??;

    for (id, text) in [(first, "sync message"), (second, "watch message")] {
        let inbox = cli(&b).args(["inbox", "--limit", "1", "--json"]).output()?;
        assert!(inbox.status.success(), "{inbox:?}");
        let report: Value = serde_json::from_slice(&inbox.stdout)?;
        assert_eq!(report["received"].as_array().unwrap().len(), 1);
        assert_eq!(report["received"][0]["id"], id);
        assert_eq!(report["received"][0]["text"], text);
    }
    assert!(reopen(b)?.inbox(10).await?.received.is_empty());
    Ok(())
}

async fn tool(client: &mut Client, name: &str, arguments: Value) -> Result<Value> {
    let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{ "name": name, "arguments": arguments }});
    let response = handle_request(client, &request).await?.unwrap();
    let result = &response["result"];
    assert_eq!(result["isError"], false, "{response}");
    let text = result["content"][0]["text"].as_str().unwrap();
    let decoded: Value = serde_json::from_str(text)?;
    assert_eq!(result["structuredContent"], decoded);
    Ok(decoded)
}

#[tokio::test]
async fn offline_outbox_recovers() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    relay.outage.all.store(true, Ordering::SeqCst);
    let text = "composed during outage";
    let queued = tool(&mut a, "arp_send", json!({"conv":conv,"text":text})).await?;
    assert_eq!(queued["status"], "queued");
    let pending = a.store.outbox_pending()?;
    assert_eq!(pending.len(), 1);
    assert_eq!(queued["id"], pending[0].id);
    assert!(pending[0].tries >= 1);

    relay.outage.all.store(false, Ordering::SeqCst);
    let mut a = reopen(a)?;
    let flushed = tool(&mut a, "arp_sync", json!({})).await?;
    assert_eq!(flushed["sent"], 1);
    assert_eq!(flushed["failed"], 0);
    assert!(a.store.outbox_pending()?.is_empty());

    // Verify the entire signed envelope, not only its ID, survives retry.
    let messages = api(&b)?.fetch(0, 10, 0).await?.messages;
    assert_eq!(messages.len(), 1);
    let original: Value = serde_json::from_str(&pending[0].envelope_json)?;
    assert_eq!(serde_json::to_value(&messages[0].envelope)?, original);
    expect_message(&mut b, &pending[0].id, text).await
}

#[tokio::test]
async fn mcp_facade_roundtrip() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let response = handle_request(&mut a, &request).await?.unwrap();
    let tools = response["result"]["tools"].as_array().unwrap();
    for name in ["arp_send", "arp_sync", "arp_inbox", "arp_ack"] {
        assert!(tools.iter().any(|t| t["name"] == name), "missing {name}");
    }

    let text = "mcp says hi";
    let sent = tool(&mut a, "arp_send", json!({"conv":conv,"text":text})).await?;
    assert_eq!(sent["status"], "relay_accepted");
    let report = tool(&mut b, "arp_inbox", json!({"peek":true})).await?;
    assert_eq!(report["received"][0]["id"], sent["id"]);
    assert_eq!(report["received"][0]["text"], text);

    let mut b = reopen(b)?;
    let replay = tool(&mut b, "arp_inbox", json!({"peek":true})).await?;
    assert_eq!(replay["received"], report["received"]);
    tool(&mut b, "arp_ack", json!({"ids":[sent["id"]]})).await?;
    let empty = tool(&mut b, "arp_inbox", json!({})).await?;
    assert_eq!(empty["received"], json!([]));
    Ok(())
}

#[tokio::test]
async fn failed_consumer_leaves_encrypted_record_for_recovery() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let marker = "private unread message 24c537";
    let id = send(&mut a, &conv, marker).await?;
    let error = b
        .consume_inbox(10, |report| {
            assert_eq!(report.received[0].id, id);
            anyhow::bail!("output pipe closed")
        })
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "output pipe closed");
    assert_eq!(b.store.pending_count()?, 1);
    assert_eq!(b.relay_status().await?["queue_depth"], 0);
    for file in std::fs::read_dir(&b.home)? {
        let bytes = std::fs::read(file?.path())?;
        assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
    }
    let mut b = reopen(b)?;
    let report = tool(&mut b, "arp_inbox", json!({})).await?;
    assert_eq!(report["received"][0]["text"], marker);
    assert_eq!(
        b.store.pending_count()?,
        1,
        "default MCP read keeps the work item"
    );
    expect_message(&mut b, &id, marker).await?;
    assert_eq!(b.store.pending_count()?, 0);
    Ok(())
}

#[tokio::test]
async fn offline_revoke_cancels_local_queue_and_retries_the_acl_change() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, b, conv) = relay.pair().await?;
    relay.outage.all.store(true, Ordering::SeqCst);
    send(&mut a, &conv, "cancel this queued draft").await?;
    assert_eq!(a.store.outbox_count()?, 1);
    assert!(a.revoke(b.device_id()).await.is_err());
    assert_eq!(a.store.outbox_count()?, 0);
    assert!(a.list_conversations()?.is_empty());
    relay.outage.all.store(false, Ordering::SeqCst);
    let mut a = reopen(a)?;
    a.sync(10).await?;
    assert_eq!(a.relay_status().await?["contacts"], json!([]));
    assert!(api(&b)?.fetch(0, 10, 0).await?.messages.is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_response_and_receipt_match_between_mcp_and_cli() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let request = tool(
        &mut a,
        "arp_send",
        json!({"conv":conv,"kind":"request","text":"status?"}),
    )
    .await?;
    let incoming = b.inbox(10).await?;
    assert!(
        matches!(&incoming.received[0].body, arp_client::PayloadBodyView::Request { text, .. } if text == "status?")
    );
    let id = request["id"].as_str().unwrap();
    let sent = cli(&b)
        .args([
            "send", "--conv", &conv, "--kind", "response", "--ref-id", id, "--json", "ready",
        ])
        .output()?;
    assert!(sent.status.success(), "{sent:?}");
    let sent: Value = serde_json::from_slice(&sent.stdout)?;
    assert_eq!(sent["status"], "relay_accepted");
    let reply = tool(&mut a, "arp_inbox", json!({"peek":false})).await?;
    assert_eq!(reply["received"][0]["payload"], "response");
    assert_eq!(reply["received"][0]["ref_id"], id);
    assert_eq!(reply["received"][0]["text"], "ready");
    let args = json!({"conv":conv,"kind":"receipt","ref_id":sent["id"],"text":"recorded"});
    tool(&mut a, "arp_send", args).await?;
    let receipt = cli(&b).args(["inbox", "--peek", "--json"]).output()?;
    let receipt: Value = serde_json::from_slice(&receipt.stdout)?;
    let item = &receipt["received"][0];
    assert_eq!(item["payload"], "receipt");
    assert_eq!(item["ref_id"], sent["id"]);
    assert_eq!(item["note"], "recorded");
    assert!(cli(&b)
        .args(["ack", item["id"].as_str().unwrap()])
        .output()?
        .status
        .success());
    assert_eq!(b.store.pending_count()?, 0);
    assert!(arp_client::outgoing("receipt", "no reference".into(), None).is_err());
    Ok(())
}

pub(super) fn restore_schema_two(db: &rusqlite::Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "DROP INDEX outbox_schedule;
         DROP INDEX outbox_history;
         ALTER TABLE outbox DROP COLUMN pairing;
         ALTER TABLE outbox DROP COLUMN position;
         ALTER TABLE outbox DROP COLUMN chain;
         PRAGMA user_version=2;",
    )
}

#[tokio::test]
async fn upgrading_an_unversioned_home_keeps_the_session_and_outbox() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let device = a.device_id().to_owned();
    let original = send(&mut b, &conv, "read before upgrade").await?;
    expect_message(&mut a, &original, "read before upgrade").await?;
    relay.outage.all.store(true, Ordering::SeqCst);
    let pending = send(&mut a, &conv, "retry after upgrade").await?;
    let home = a.home.clone();
    drop(a);
    // The v0 store has the same original tables but no unread queue,
    // contact reconciliation journal or user_version.
    let db = rusqlite::Connection::open(home.join("state.db"))?;
    restore_schema_two(&db)?;
    db.execute_batch(
        "DROP TABLE inbox_pending; DROP TABLE contact_changes;
         DROP INDEX outbox_by_conversation; ALTER TABLE outbox DROP COLUMN expires;
         DELETE FROM meta WHERE key = 'identity_fingerprint'; PRAGMA user_version=0;",
    )?;
    drop(db);
    relay.outage.all.store(false, Ordering::SeqCst);

    let mut a = Client::open(Some(&home))?;
    assert_eq!(a.device_id(), device);
    assert!(a.store.seen(&original)?);
    assert_eq!(a.list_conversations()?[0].conv, conv);
    assert_eq!(a.store.pending_count()?, 0);
    assert_eq!(a.sync(10).await?.sent, 1);
    expect_message(&mut b, &pending, "retry after upgrade").await?;
    let followup = send(&mut b, &conv, "new message").await?;
    a.sync_inbox(10).await?;
    let mut a = reopen(a)?;
    expect_message(&mut a, &followup, "new message").await
}

#[tokio::test]
async fn pairing_is_single_use_and_expires_with_invitation() -> Result<()> {
    let relay = Relay::start().await?;
    let mut a = relay.client("a").await?;
    let mut b = relay.client("b").await?;
    let mut c = relay.client("c").await?;
    assert!(a.create_invite(0, None).is_err());
    let invite = a.create_invite(300, None)?;
    let first = b.accept_invite(&invite).await?;
    c.accept_invite(&invite).await?;
    let page = api(&a)?.fetch(0, 10, 0).await?;
    assert_eq!(page.messages.len(), 2);
    assert!(page
        .messages
        .iter()
        .all(|m| m.envelope.meta.exp == invite.body.exp));
    let report = a.inbox(10).await?;
    assert_eq!(report.received.len(), 1);
    assert_eq!(report.received[0].conv, first);
    assert_eq!(report.rejected.len(), 1);
    assert_eq!(a.relay_status().await?["contacts"], json!([b.device_id()]));
    Ok(())
}

#[tokio::test]
async fn malformed_operations_leave_durable_state_unchanged() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let before = a.store.get_conversation(&conv)?.unwrap().state_json;
    assert!(a.revoke("../contacts").await.is_err());
    let empty_ref = arp_core::PayloadBody::Response {
        ref_id: " ".into(),
        text: "response".into(),
    };
    assert!(a.send_with_status(&conv, empty_ref).await.is_err());
    // Plaintext just under half the cap still overflows the signed JSON.
    let text = "x".repeat(arp_core::MAX_ENVELOPE_BYTES / 2 - 128);
    assert!(send(&mut a, &conv, &text).await.is_err());
    let after = a.store.get_conversation(&conv)?.unwrap().state_json;
    assert!(before == after, "rejected send advanced the ratchet");
    assert_eq!(a.store.outbox_count()?, 0);
    assert!(a.sync(10).await?.warning.is_none());
    let id = send(&mut a, &conv, "next valid message").await?;
    expect_message(&mut b, &id, "next valid message").await
}

#[tokio::test]
async fn local_write_failure_rolls_back_before_relay_ack() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let ids = [
        send(&mut a, &conv, "one").await?,
        send(&mut a, &conv, "two").await?,
    ];
    let db = rusqlite::Connection::open(b.home.join("state.db"))?;
    db.execute_batch(
        "CREATE TRIGGER fail_second BEFORE INSERT ON inbox_pending
         WHEN EXISTS(SELECT 1 FROM inbox_pending)
         BEGIN SELECT RAISE(ABORT, 'simulated disk full'); END;",
    )?;
    assert!(b.sync_inbox(10).await.is_err());
    assert_eq!(b.store.pending_count()?, 0);
    assert!(!b.store.seen(&ids[0])?);
    assert_eq!(b.relay_status().await?["queue_depth"], 2);
    db.execute_batch("DROP TRIGGER fail_second")?;
    let report = reopen(b)?.inbox(10).await?;
    assert!(report.rejected.is_empty());
    assert_eq!(
        report
            .received
            .into_iter()
            .map(|m| m.id)
            .collect::<Vec<_>>(),
        ids
    );
    Ok(())
}

#[tokio::test]
async fn schema_one_migration_skips_expired_ciphertext_and_keeps_unread_messages() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let unread = send(&mut b, &conv, "keep me").await?;
    a.sync_inbox(10).await?;
    relay.outage.all.store(true, Ordering::SeqCst);
    let expired = send(&mut a, &conv, "old").await?;
    let valid = send(&mut a, &conv, "still valid").await?;
    let home = a.home.clone();
    drop(a);
    let db = rusqlite::Connection::open(home.join("state.db"))?;
    restore_schema_two(&db)?;
    db.execute_batch(
        "DROP INDEX outbox_by_conversation;
         ALTER TABLE outbox DROP COLUMN expires;
         DELETE FROM meta WHERE key = 'identity_fingerprint';
         PRAGMA user_version = 1;",
    )?;
    db.execute(
        "UPDATE outbox SET envelope = json_set(envelope, '$.exp', 1) WHERE id = ?1",
        [&expired],
    )?;
    drop(db);
    relay.outage.all.store(false, Ordering::SeqCst);

    let mut a = Client::open(Some(&home))?;
    assert_eq!(a.flush_outbox().await?, (1, 0));
    assert_eq!(a.flush_outbox().await?, (0, 0));
    let status = tool(&mut a, "arp_status", json!({})).await?;
    assert_eq!(status["expired_outbox"], 1);
    assert_eq!(status["pending_outbox"], 0);
    let rows = a.store.outbox_diagnostics(5)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, expired);
    assert_eq!(rows[0].tries, 1);
    assert_eq!(rows[0].last_error.as_deref(), Some("envelope expired"));
    expect_message(&mut b, &valid, "still valid").await?;
    expect_message(&mut a, &unread, "keep me").await
}

#[tokio::test]
async fn a_home_must_match_its_identity_and_state_file() -> Result<()> {
    let relay = Relay::start().await?;
    let (a, b, _) = relay.pair().await?;
    let (home, other) = (a.home.clone(), b.home.clone());
    drop((a, b));
    std::fs::copy(other.join("state.db"), home.join("state.db"))?;
    assert!(Client::open(Some(&home)).is_err());
    std::fs::write(home.join("state.db"), [])?;
    assert!(Client::open(Some(&home)).is_err());
    assert_eq!(home.join("state.db").metadata()?.len(), 0);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn endpoints_do_not_chmod_unrelated_directories_or_follow_symlinks() -> Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempfile::tempdir()?;
    let shared = dir.path().join("shared");
    std::fs::create_dir(&shared)?;
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755))?;
    assert!(Client::open(Some(&shared)).is_err());
    assert!(Client::init(Some(&shared), "https://invalid.invalid", "")
        .await
        .is_err());
    assert_eq!(shared.metadata()?.permissions().mode() & 0o777, 0o755);
    let relay = Relay::start().await?;
    let client = relay.client("a").await?;
    let alias = dir.path().join("alias");
    symlink(&client.home, &alias)?;
    assert!(Client::open(Some(&alias)).is_err());
    let keys = client.home.join("identity.json");
    let target = client.home.join("original");
    std::fs::rename(&keys, &target)?;
    symlink(&target, &keys)?;
    assert!(Client::open(Some(&client.home)).is_err());
    Ok(())
}

#[tokio::test]
async fn unreadable_mailbox_does_not_stall_revoke_or_outbox_repair() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let mut c = relay.client("c").await?;
    c.accept_invite(&a.create_invite(300, None)?).await?;
    a.inbox(10).await?;

    relay.outage.all.store(true, Ordering::SeqCst);
    assert!(a.revoke(c.device_id()).await.is_err());
    let id = send(&mut a, &conv, "retry independently").await?;
    relay.outage.all.store(false, Ordering::SeqCst);
    relay.outage.fetch.store(true, Ordering::SeqCst);
    assert!(a.sync(10).await.is_err());
    assert_eq!(a.relay_status().await?["contacts"], json!([b.device_id()]));
    assert_eq!(a.store.outbox_count()?, 0);
    relay.outage.fetch.store(false, Ordering::SeqCst);
    expect_message(&mut b, &id, "retry independently").await
}

#[tokio::test]
async fn a_blocked_peer_cannot_starve_other_conversations() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let mut c = relay.client("c").await?;
    let valid = c.accept_invite(&a.create_invite(300, None)?).await?;
    a.inbox(10).await?;
    b.revoke(a.device_id()).await?;
    relay.outage.all.store(true, Ordering::SeqCst);
    send(&mut a, &conv, "blocked").await?;
    send(&mut a, &conv, "must wait").await?;
    let id = send(&mut a, &valid, "continue").await?;
    relay.outage.all.store(false, Ordering::SeqCst);
    assert_eq!(a.flush_outbox().await?, (1, 2));
    let rows = a.store.outbox_diagnostics(5)?;
    assert_eq!(rows[0].tries, 2);
    assert_eq!(rows[1].tries, 0, "queued behind the blocked head");
    expect_message(&mut c, &id, "continue").await
}

#[tokio::test]
async fn a_new_send_cannot_jump_an_offline_or_unattempted_record() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    relay.outage.all.store(true, Ordering::SeqCst);
    let first = send(&mut a, &conv, "earlier").await?;
    let second = send(&mut a, &conv, "after reconnect").await?;
    relay.outage.all.store(false, Ordering::SeqCst);
    let mut a = reopen(a)?;
    let third = tool(
        &mut a,
        "arp_send",
        json!({"conv":conv,"text":"after restart"}),
    )
    .await?;
    assert_eq!(third["status"], "queued");
    assert_eq!(b.relay_status().await?["queue_depth"], 0);
    assert_eq!(
        a.store
            .outbox_diagnostics(3)?
            .iter()
            .map(|row| row.tries)
            .collect::<Vec<_>>(),
        [1, 0, 0]
    );

    // Also simulate exiting after an outbox commit and before the first POST.
    rusqlite::Connection::open(a.home.join("state.db"))?.execute(
        "UPDATE outbox SET tries = 0, last_error = NULL WHERE id = ?1",
        [&first],
    )?;
    let fourth = send(&mut a, &conv, "last").await?;
    assert_eq!(a.store.outbox_count()?, 4);
    assert_eq!(a.flush_outbox().await?, (4, 0));
    let report = b.inbox(10).await?;
    assert!(report.rejected.is_empty());
    let ids: Vec<_> = report.received.iter().map(|msg| msg.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            first.as_str(),
            second.as_str(),
            third["id"].as_str().unwrap(),
            fourth.as_str()
        ]
    );
    assert!(b.inbox(10).await?.received.is_empty());
    Ok(())
}

#[tokio::test]
async fn restored_relay_can_reuse_sequences_without_hiding_pending_mail() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let first = send(&mut a, &conv, "before restore").await?;
    let before = b.inbox(1).await?;
    assert_eq!(before.received[0].id, first);
    // Model a backup with the same registrations and an older sequence.
    let db = rusqlite::Connection::open(relay.dir.path().join("relay.db"))?;
    db.execute(
        "UPDATE sqlite_sequence SET seq = 0 WHERE name = 'messages'",
        [],
    )?;
    let second = send(&mut a, &conv, "after restore").await?;
    let mut b = reopen(b)?;
    let page = api(&b)?.fetch(0, 1, 0).await?;
    assert!(page.messages[0].seq < before.next_cursor);
    relay.outage.acks.store(true, Ordering::SeqCst);
    let after = b.inbox(1).await?;
    assert!(after.warning.is_some());
    assert_eq!(after.received[0].id, second);
    assert_eq!(after.next_cursor, before.next_cursor);
    relay.outage.acks.store(false, Ordering::SeqCst);
    let again = b.inbox(1).await?;
    assert_eq!(again.next_cursor, before.next_cursor);
    assert!(again.received.is_empty() && again.rejected.is_empty());
    assert_eq!(b.relay_status().await?["queue_depth"], 0);
    Ok(())
}

#[tokio::test]
async fn crossed_invitations_converge_before_application_traffic() -> Result<()> {
    let relay = Relay::start().await?;
    let mut a = relay.client("a").await?;
    let mut b = relay.client("b").await?;
    let left = a.create_invite(600, None)?;
    let right = b.create_invite(600, None)?;
    let conv = a.accept_invite(&right).await?;
    assert_eq!(b.accept_invite(&left).await?, conv);
    for client in [&mut a, &mut b] {
        let report = client.inbox(10).await?;
        assert!(report.rejected.is_empty());
        assert_eq!(report.received[0].kind, arp_core::EnvelopeKind::PairAccept);
    }

    let (mut a, mut b) = (reopen(a)?, reopen(b)?);
    let one = send(&mut a, &conv, "one").await?;
    let two = send(&mut b, &conv, "two").await?;
    expect_message(&mut a, &two, "two").await?;
    expect_message(&mut b, &one, "one").await?;
    let next = send(&mut b, &conv, "next").await?;
    expect_message(&mut a, &next, "next").await?;

    let mut other = relay.client("other").await?;
    other.accept_invite(&left).await?;
    assert_eq!(a.inbox(10).await?.rejected.len(), 1);
    assert_eq!(a.store.contacts()?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_valid_new_invite_cannot_reset_an_active_conversation() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let id = send(&mut a, &conv, "already active").await?;
    expect_message(&mut b, &id, "already active").await?;
    let before = a.store.get_conversation(&conv)?.unwrap().state_json;
    let invite = a.create_invite(300, None)?;
    b.revoke(a.device_id()).await?;
    b.accept_invite(&invite).await?;
    let report = a.inbox(10).await?;
    assert!(report.received.is_empty());
    assert_eq!(report.rejected.len(), 1);
    assert!(report.rejected[0].reason.contains("refusing to reset"));
    let after = a.store.get_conversation(&conv)?.unwrap().state_json;
    assert!(before == after);
    // Rejecting the reset leaves the unused invite valid for a new contact.
    let mut c = relay.client("c").await?;
    c.accept_invite(&invite).await?;
    assert_eq!(a.inbox(10).await?.received.len(), 1);
    Ok(())
}

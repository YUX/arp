//! MCP Events profile tests against a stand-in subscriber callback
//! (what ChatGPT would operate for a Dot): challenge verification, Standard
//! Webhooks signature validation, opaque payloads, unsubscribe, coalescing.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};

use arp_core::{
    now, Envelope, EnvelopeKind, EnvelopeMeta, IdentityKeys, Payload, PayloadBody, RatchetState,
    PROTOCOL_VERSION,
};
use arp_relay::{build_router, Limits};

struct Callback {
    deliveries: Mutex<Vec<(serde_json::Value, Value)>>, // (headers-ish, body)
    fail_challenge: AtomicBool,
    challenges: AtomicUsize,
    arrived: tokio::sync::Notify,
    statuses: Mutex<std::collections::VecDeque<u16>>,
}

async fn start_relay() -> anyhow::Result<(u16, tempfile::TempDir)> {
    let (port, dir, _) = start_relay_with(Limits {
        wakeup_cooldown_secs: 0,
        ..Limits::default()
    })
    .await?;
    Ok((port, dir))
}

async fn start_relay_with(
    limits: Limits,
) -> anyhow::Result<(u16, tempfile::TempDir, Arc<arp_relay::App>)> {
    let dir = tempfile::tempdir()?;
    let (router, app) = build_router(
        &dir.path().join("relay.db"),
        Limits {
            dev_allow_private_callbacks: true,
            mcp_fast_retries: true,
            ..limits
        },
        "test-relay".into(),
        None,
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    Ok((port, dir, app))
}

/// Stand-in ChatGPT callback: echoes the verification challenge (unless
/// configured to fail) and records every delivery with its headers.
async fn start_callback(fail_challenge: bool) -> anyhow::Result<(u16, Arc<Callback>)> {
    let state = Arc::new(Callback {
        deliveries: Mutex::new(Vec::new()),
        fail_challenge: AtomicBool::new(fail_challenge),
        challenges: AtomicUsize::new(0),
        arrived: tokio::sync::Notify::new(),
        statuses: Mutex::default(),
    });
    let s2 = state.clone();
    let app = Router::new().route(
        "/hook",
        post(move |headers: axum::http::HeaderMap, raw: String| {
            let s3 = s2.clone();
            async move {
                let body: Value = serde_json::from_str(&raw).unwrap();
                let hdrs = json!({
                    "raw": raw,
                    "webhook_id": headers.get("webhook-id").and_then(|v| v.to_str().ok()),
                    "webhook_timestamp": headers.get("webhook-timestamp").and_then(|v| v.to_str().ok()),
                    "webhook_signature": headers.get("webhook-signature").and_then(|v| v.to_str().ok()),
                    "sub_id": headers.get("X-MCP-Subscription-Id").and_then(|v| v.to_str().ok()),
                });
                if body.get("type").and_then(Value::as_str) == Some("verification") {
                    s3.challenges.fetch_add(1, Ordering::SeqCst);
                    let challenge = if s3.fail_challenge.load(Ordering::SeqCst) {
                        "wrong-echo".to_string()
                    } else {
                        body["challenge"].as_str().unwrap_or_default().to_string()
                    };
                    return (axum::http::StatusCode::OK, Json(json!({"challenge": challenge})));
                }
                s3.deliveries.lock().unwrap().push((hdrs, body));
                s3.arrived.notify_one();
                let status = s3.statuses.lock().unwrap().pop_front().unwrap_or(200);
                (axum::http::StatusCode::from_u16(status).unwrap(), Json(json!({})))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Ok((port, state))
}

fn make_secret(byte: u8) -> String {
    use base64::Engine;
    format!(
        "whsec_{}",
        base64::engine::general_purpose::STANDARD.encode([byte; 32])
    )
}

async fn register_device(url: &str, name: &str) -> anyhow::Result<(IdentityKeys, String)> {
    let id = IdentityKeys::generate();
    let resp = reqwest::Client::new()
        .post(format!("{url}/v1/devices"))
        .json(&json!({"bundle": id.bundle, "display_name": name}))
        .send()
        .await?;
    let v: Value = resp.json().await?;
    Ok((id, v["api_token"].as_str().unwrap().to_string()))
}

async fn mcp_call(url: &str, token: &str, body: Value) -> anyhow::Result<Value> {
    let resp = reqwest::Client::new()
        .post(format!("{url}/mcp"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await?;
    Ok(resp.json().await?)
}

async fn deliver_one_message(
    url: &str,
    from: &IdentityKeys,
    from_token: &str,
    to_bundle: &arp_core::PublicBundle,
    to_dev: &str,
) -> anyhow::Result<()> {
    let env = make_envelope(from, to_bundle, "SECRET-DELIVERY-MARKER-31a4")?;
    reqwest::Client::new()
        .post(format!("{url}/v1/mailbox/{to_dev}/messages"))
        .bearer_auth(from_token)
        .json(&env)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

fn make_envelope(
    from: &IdentityKeys,
    to_bundle: &arp_core::PublicBundle,
    text: &str,
) -> anyhow::Result<Envelope> {
    let conv = from.conversation_with(to_bundle);
    let mut ratchet = RatchetState::init_initiator(&conv, &to_bundle.x25519_public()?)?;
    let meta = EnvelopeMeta {
        v: PROTOCOL_VERSION,
        id: Envelope::new_message_id(),
        conv: conv.clone(),
        from: from.bundle.device_id().0,
        to: to_bundle.device_id().0,
        kind: EnvelopeKind::Message,
        created: now(),
        exp: now() + 600,
    };
    let (header, ct) = ratchet.encrypt(
        &Payload::new(PayloadBody::Message { text: text.into() }).encode(),
        &arp_core::canonical(&meta),
    )?;
    Ok(Envelope::signed(meta, header, &ct, from)?)
}

fn verify_standard_webhooks_signature(
    secret: &str,
    webhook_id: &str,
    timestamp: &str,
    body: &str,
    signature_header: &str,
) -> bool {
    use base64::Engine;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let key = base64::engine::general_purpose::STANDARD
        .decode(secret.trim_start_matches("whsec_"))
        .unwrap();
    for candidate in signature_header.split(' ') {
        let Some(sig_b64) = candidate.strip_prefix("v1,") else {
            continue;
        };
        let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
        mac.update(format!("{webhook_id}.{timestamp}").as_bytes());
        mac.update(b".");
        mac.update(body.as_bytes());
        let expected =
            base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
        if sig_b64 == expected {
            return true;
        }
    }
    false
}

#[tokio::test]
async fn dot_style_subscribe_and_delivery() -> anyhow::Result<()> {
    let (relay_port, _dir) = start_relay().await?;
    let (cb_port, callback) = start_callback(false).await?;
    let url = format!("http://127.0.0.1:{relay_port}");
    let secret = make_secret(9);

    let (dot, dot_token) = register_device(&url, "dot").await?;
    let (peer, peer_token) = register_device(&url, "peer").await?;
    let dot_dev = dot.bundle.device_id().0;

    // initialize + events/list
    let resp = mcp_call(
        &url,
        &dot_token,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
    )
    .await?;
    assert_eq!(resp["result"]["protocolVersion"], "2026-07-28");
    assert!(resp["result"]["capabilities"]["events"].is_object());
    let resp = mcp_call(
        &url,
        &dot_token,
        json!({"jsonrpc":"2.0","id":2,"method":"events/list"}),
    )
    .await?;
    let events = resp["result"]["events"].as_array().unwrap();
    assert_eq!(events[0]["name"], "arp_inbox_changed");
    assert_eq!(events[0]["delivery"][0], "webhook");

    // subscribe: relay challenges the callback, which echoes correctly
    let resp = mcp_call(&url, &dot_token, json!({
        "jsonrpc":"2.0","id":3,"method":"events/subscribe",
        "params":{
            "name":"arp_inbox_changed",
            "arguments":{},
            "delivery":{"mode":"webhook","url":format!("http://127.0.0.1:{cb_port}/hook"),"secret":secret}
        }
    }))
    .await?;
    assert!(resp.get("error").is_none(), "subscribe failed: {resp}");
    let sub_id = resp["result"]["id"].as_str().unwrap().to_string();
    assert!(sub_id.starts_with("sub_"));
    assert!(resp["result"]["refreshBefore"].is_string());
    assert!(resp["result"]["cursor"].is_null());

    // idempotent resubscribe → same deterministic id
    let resp = mcp_call(&url, &dot_token, json!({
        "jsonrpc":"2.0","id":4,"method":"events/subscribe",
        "params":{
            "name":"arp_inbox_changed",
            "delivery":{"mode":"webhook","url":format!("http://127.0.0.1:{cb_port}/hook"),"secret":secret}
        }
    }))
    .await?;
    assert_eq!(resp["result"]["id"].as_str().unwrap(), sub_id);

    assert_eq!(callback.challenges.load(Ordering::SeqCst), 1);

    // A failed challenge on renewal must leave the working subscription active.
    callback.fail_challenge.store(true, Ordering::SeqCst);
    let failed = mcp_call(&url, &dot_token, json!({
        "jsonrpc":"2.0","id":7,"method":"events/subscribe",
        "params":{
            "name":"arp_inbox_changed","arguments":{},
            "delivery":{"mode":"webhook","url":format!("http://127.0.0.1:{cb_port}/hook"),"secret":make_secret(2)}
        }
    })).await?;
    assert_eq!(failed["error"]["code"], -32015);

    // dot admits peer so the relay accepts the enqueue
    reqwest::Client::new()
        .post(format!("{url}/v1/mailbox/{dot_dev}/contacts"))
        .bearer_auth(&dot_token)
        .json(&json!({"peer": peer.bundle.device_id().0}))
        .send()
        .await?;

    // message arrives → signed event fires
    deliver_one_message(&url, &peer, &peer_token, &dot.bundle, &dot_dev).await?;
    wait_for_deliveries(&callback, 1).await?;
    let (headers, body) = callback.deliveries.lock().unwrap()[0].clone();

    // Signature is a valid Standard Webhooks v1 signature over id.ts.body
    let webhook_id = headers["webhook_id"].as_str().unwrap_or("");
    let ts = headers["webhook_timestamp"].as_str().unwrap_or("");
    let sig = headers["webhook_signature"].as_str().unwrap_or("");
    assert_eq!(
        webhook_id,
        body["eventId"].as_str().unwrap(),
        "webhook-id equals eventId"
    );
    assert_eq!(headers["sub_id"].as_str().unwrap_or(""), sub_id);
    assert!(
        verify_standard_webhooks_signature(
            &secret,
            webhook_id,
            ts,
            headers["raw"].as_str().unwrap(),
            sig
        ),
        "event must carry a valid whsec signature"
    );

    // Event shape and opacity
    assert_eq!(body["name"], "arp_inbox_changed");
    assert_eq!(body.get("cursor"), Some(&Value::Null));
    assert!(
        body["timestamp"].as_str().unwrap().ends_with('Z'),
        "ISO8601 with timezone"
    );
    assert!(body["data"]["mailbox"].is_string());
    assert!(body["data"]["generation"].is_i64());
    assert!(
        !body.to_string().contains("SECRET-DELIVERY-MARKER-31a4"),
        "event must be content-free"
    );

    // Unsubscribe (idempotent), then no further deliveries.
    let resp = mcp_call(&url, &dot_token, json!({
        "jsonrpc":"2.0","id":5,"method":"events/unsubscribe",
        "params":{"name":"arp_inbox_changed","arguments":{},
                  "delivery":{"mode":"webhook","url":format!("http://127.0.0.1:{cb_port}/hook")}}
    }))
    .await?;
    assert!(resp.get("error").is_none());
    let again = mcp_call(&url, &dot_token, json!({
        "jsonrpc":"2.0","id":6,"method":"events/unsubscribe",
        "params":{"name":"arp_inbox_changed","arguments":{},
                  "delivery":{"mode":"webhook","url":format!("http://127.0.0.1:{cb_port}/hook")}}
    }))
    .await?;
    assert!(again.get("error").is_none(), "unsubscribe is idempotent");

    deliver_one_message(&url, &peer, &peer_token, &dot.bundle, &dot_dev).await?;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(
        callback.deliveries.lock().unwrap().len(),
        1,
        "no delivery after unsubscribe"
    );
    Ok(())
}

async fn wait_for_deliveries(callback: &Callback, count: usize) -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(6), async {
        while callback.deliveries.lock().unwrap().len() < count {
            callback.arrived.notified().await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn challenge_failure_rejects_subscription() -> anyhow::Result<()> {
    let (relay_port, _dir) = start_relay().await?;
    let (cb_port, _cb) = start_callback(true).await?; // echoes WRONG challenge
    let url = format!("http://127.0.0.1:{relay_port}");

    let (_, dot_token) = register_device(&url, "dot").await?;
    let resp = mcp_call(&url, &dot_token, json!({
        "jsonrpc":"2.0","id":1,"method":"events/subscribe",
        "params":{
            "name":"arp_inbox_changed",
            "arguments":{},
            "delivery":{"mode":"webhook","url":format!("http://127.0.0.1:{cb_port}/hook"),"secret":make_secret(9)}
        }
    }))
    .await?;
    let err = resp["error"].as_object().unwrap();
    assert_eq!(
        err["code"].as_i64().unwrap(),
        -32015,
        "CallbackEndpointError: {resp}"
    );
    assert_eq!(err["data"]["reason"], "challenge_failed");
    Ok(())
}

#[tokio::test]
async fn bad_secret_and_unknown_event_rejected() -> anyhow::Result<()> {
    let (relay_port, _dir) = start_relay().await?;
    let url = format!("http://127.0.0.1:{relay_port}");
    let (_dot, dot_token) = register_device(&url, "dot").await?;

    // secret too short after decoding
    use base64::Engine;
    let short = format!(
        "whsec_{}",
        base64::engine::general_purpose::STANDARD.encode(b"tooshort")
    );
    let resp = mcp_call(&url, &dot_token, json!({
        "jsonrpc":"2.0","id":1,"method":"events/subscribe",
        "params":{"name":"arp_inbox_changed","arguments":{},
                  "delivery":{"mode":"webhook","url":"https://callback.example/hook","secret":short}}
    }))
    .await?;
    assert_eq!(resp["error"]["code"].as_i64().unwrap(), -32602);

    // unknown event
    let resp = mcp_call(&url, &dot_token, json!({
        "jsonrpc":"2.0","id":2,"method":"events/subscribe",
        "params":{"name":"nonexistent","arguments":{},
                  "delivery":{"mode":"webhook","url":"https://callback.example/hook","secret":make_secret(9)}}
    }))
    .await?;
    assert_eq!(resp["error"]["code"].as_i64().unwrap(), -32602);

    // unauthenticated MCP access
    let resp: Value = reqwest::Client::new()
        .post(format!("{url}/mcp"))
        .json(&json!({"jsonrpc":"2.0","id":3,"method":"events/list"}))
        .send()
        .await?
        .json()
        .await?;
    assert!(
        resp.get("error").is_some(),
        "MCP events require endpoint auth: {resp}"
    );
    Ok(())
}

#[tokio::test]
async fn coalescing_across_bursts() -> anyhow::Result<()> {
    let (relay_port, _dir, _) = start_relay_with(Limits {
        wakeup_cooldown_secs: 2,
        ..Default::default()
    })
    .await?;
    let (cb_port, callback) = start_callback(false).await?;
    let url = format!("http://127.0.0.1:{relay_port}");

    let (dot, dot_token) = register_device(&url, "dot").await?;
    let (peer, peer_token) = register_device(&url, "peer").await?;
    let dot_dev = dot.bundle.device_id().0;
    mcp_call(&url, &dot_token, json!({
        "jsonrpc":"2.0","id":1,"method":"events/subscribe",
        "params":{"name":"arp_inbox_changed","arguments":{},
                  "delivery":{"mode":"webhook","url":format!("http://127.0.0.1:{cb_port}/hook"),"secret":make_secret(9)}}
    }))
    .await?;
    reqwest::Client::new()
        .post(format!("{url}/v1/mailbox/{dot_dev}/contacts"))
        .bearer_auth(&dot_token)
        .json(&json!({"peer": peer.bundle.device_id().0}))
        .send()
        .await?;

    reqwest::Client::new()
        .post(format!("{url}/v1/mailbox/{dot_dev}/wakeup"))
        .bearer_auth(&dot_token)
        .json(&json!({"url":format!("http://127.0.0.1:{cb_port}/hook")}))
        .send()
        .await?
        .error_for_status()?;

    // Both channels deliver the first message immediately and the latest
    // generation after cooldown, without requiring another enqueue.
    for _ in 0..5 {
        deliver_one_message(&url, &peer, &peer_token, &dot.bundle, &dot_dev).await?;
    }
    wait_for_deliveries(&callback, 4).await?;
    let deliveries = callback.deliveries.lock().unwrap();
    let webhooks: Vec<_> = deliveries
        .iter()
        .filter_map(|(_, body)| body["generation"].as_i64())
        .collect();
    let events: Vec<_> = deliveries
        .iter()
        .filter_map(|(_, body)| body["data"]["generation"].as_i64())
        .collect();
    assert_eq!(webhooks, [1, 2]);
    assert_eq!(events, [1, 5]);
    Ok(())
}

#[tokio::test]
async fn same_envelope_retry_survives_full_mailbox_and_exhausted_rate_limit() -> anyhow::Result<()>
{
    let (relay_port, _dir, _) = start_relay_with(Limits {
        mailbox_queue_max: 1,
        enqueues_per_minute: 1,
        ..Default::default()
    })
    .await?;
    let url = format!("http://127.0.0.1:{relay_port}");
    let (recipient, token) = register_device(&url, "recipient").await?;
    let (peer, peer_token) = register_device(&url, "peer").await?;
    let device = recipient.bundle.device_id().0;
    let mailbox = format!("{url}/v1/mailbox/{device}");
    let client = reqwest::Client::new();
    client
        .post(format!("{mailbox}/contacts"))
        .bearer_auth(&token)
        .json(&json!({"peer":peer.bundle.device_id().0}))
        .send()
        .await?
        .error_for_status()?;

    let send = |envelope: &Envelope| {
        client
            .post(format!("{mailbox}/messages"))
            .bearer_auth(&peer_token)
            .json(envelope)
            .send()
    };
    let first = make_envelope(&peer, &recipient.bundle, "first")?;
    let accepted: Value = send(&first).await?.error_for_status()?.json().await?;
    assert_eq!(accepted["queue_depth"], 1);
    let duplicate: Value = send(&first).await?.error_for_status()?.json().await?;
    assert_eq!(duplicate["duplicate"], true);
    assert_eq!(duplicate["seq"], accepted["seq"]);

    let mut other = make_envelope(&peer, &recipient.bundle, "other")?;
    assert_eq!(send(&other).await?.status(), reqwest::StatusCode::FORBIDDEN);
    other.meta.id = first.meta.id;
    other.sig = peer.sign(&other.binding()?)?;
    assert_eq!(send(&other).await?.status(), reqwest::StatusCode::CONFLICT);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn health_responds_while_storage_is_busy() -> anyhow::Result<()> {
    let (port, _dir, app) = start_relay_with(Limits::default()).await?;
    let (ready, started) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let busy = tokio::spawn(async move {
        app.db
            .run(move |_| {
                let _ = ready.send(());
                Ok(blocked.recv_timeout(Duration::from_secs(5)).is_ok())
            })
            .await
    });
    started.await?;
    let response = reqwest::get(format!("http://127.0.0.1:{port}/healthz"))
        .await?
        .error_for_status()?;
    assert_eq!(response.json::<Value>().await?["ok"], true);
    release.send(())?;
    assert!(busy.await??);
    Ok(())
}

#[tokio::test]
async fn concurrent_long_polls_receive_the_same_large_envelope() -> anyhow::Result<()> {
    let (port, _dir) = start_relay().await?;
    let url = format!("http://127.0.0.1:{port}");
    let (receiver, token) = register_device(&url, "receiver").await?;
    let (peer, peer_token) = register_device(&url, "peer").await?;
    let mailbox = format!("{url}/v1/mailbox/{}", receiver.device_id().0);
    let client = reqwest::Client::new();
    client
        .post(format!("{mailbox}/contacts"))
        .bearer_auth(&token)
        .json(&json!({"peer":peer.device_id().0}))
        .send()
        .await?
        .error_for_status()?;

    let envelope = make_envelope(&peer, &receiver.bundle, &"x".repeat(64 * 1024))?;
    let poll = || {
        client
            .get(format!("{mailbox}/messages?wait=20"))
            .bearer_auth(&token)
            .timeout(Duration::from_secs(5))
            .send()
    };
    let send = client
        .post(format!("{mailbox}/messages"))
        .bearer_auth(&peer_token)
        .json(&envelope)
        .send();
    let (first, second, enqueue) = tokio::try_join!(poll(), poll(), send)?;
    let accepted: Value = enqueue.error_for_status()?.json().await?;
    for result in [first, second] {
        let page: Value = result.error_for_status()?.json().await?;
        assert_eq!(page["next_cursor"], accepted["seq"]);
        assert_eq!(page["messages"][0]["seq"], accepted["seq"]);
        assert_eq!(page["messages"][0]["envelope"], json!(envelope));
    }
    Ok(())
}

#[tokio::test]
async fn rotation_and_transient_retry_preserve_exact_signed_event() -> anyhow::Result<()> {
    let (relay_port, _dir) = start_relay().await?;
    let (cb_port, callback) = start_callback(false).await?;
    let url = format!("http://127.0.0.1:{relay_port}");
    let (owner, token) = register_device(&url, "owner").await?;
    let (peer, peer_token) = register_device(&url, "peer").await?;
    let device = owner.device_id().0;
    let mut request = json!({
        "jsonrpc":"2.0","id":1,"method":"events/subscribe",
        "params":{"name":"arp_inbox_changed","arguments":{"unsupported":true},
        "delivery":{"mode":"webhook","url":format!("http://127.0.0.1:{cb_port}/hook"),"secret":make_secret(1)}}
    });
    let bad = mcp_call(&url, &token, request.clone()).await?;
    assert_eq!(bad["error"]["code"], -32602);
    assert_eq!(callback.challenges.load(Ordering::SeqCst), 0);
    request["params"]["arguments"] = json!({});
    for byte in [1, 2] {
        request["params"]["delivery"]["secret"] = json!(make_secret(byte));
        let result = mcp_call(&url, &token, request.clone()).await?;
        assert!(result["result"]["id"].is_string());
    }
    assert_eq!(callback.challenges.load(Ordering::SeqCst), 2);
    reqwest::Client::new()
        .post(format!("{url}/v1/mailbox/{device}/contacts"))
        .bearer_auth(&token)
        .json(&json!({"peer":peer.device_id().0}))
        .send()
        .await?
        .error_for_status()?;

    callback.statuses.lock().unwrap().extend([503, 410]);
    deliver_one_message(&url, &peer, &peer_token, &owner.bundle, &device).await?;
    wait_for_deliveries(&callback, 2).await?;
    // A fresh event passes through the same serialized delivery worker.
    // If 410 is retried, the third delivery will still carry the first ID.
    deliver_one_message(&url, &peer, &peer_token, &owner.bundle, &device).await?;
    wait_for_deliveries(&callback, 3).await?;
    let deliveries = callback.deliveries.lock().unwrap();
    assert_eq!(deliveries[0].0["raw"], deliveries[1].0["raw"]);
    assert_ne!(deliveries[1].1["eventId"], deliveries[2].1["eventId"]);
    for (headers, _) in deliveries.iter() {
        for byte in [1, 2] {
            assert!(verify_standard_webhooks_signature(
                &make_secret(byte),
                headers["webhook_id"].as_str().unwrap(),
                headers["webhook_timestamp"].as_str().unwrap(),
                headers["raw"].as_str().unwrap(),
                headers["webhook_signature"].as_str().unwrap()
            ));
        }
    }
    Ok(())
}

#[test]
fn event_timestamps_cover_an_entire_gregorian_cycle() {
    use arp_relay::mcp_events::iso8601;
    let mut seconds = 0;
    for year in 1970..2370 {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let february = if leap { 29 } else { 28 };
        for (m, days) in [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
            .into_iter()
            .enumerate()
        {
            for day in 1..=days {
                assert_eq!(
                    iso8601(seconds),
                    format!("{year}-{:02}-{day:02}T00:00:00Z", m + 1)
                );
                seconds += 86400;
            }
        }
    }
    assert_eq!(seconds, 146097 * 86400);
}

#[tokio::test]
async fn registration_returns_configured_envelope_limit() -> anyhow::Result<()> {
    let (port, _dir, _) = start_relay_with(Limits {
        max_envelope_bytes: 8192,
        ..Limits::default()
    })
    .await?;
    let response: Value = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/v1/devices"))
        .json(&json!({"bundle": IdentityKeys::generate().bundle}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(response["max_envelope_bytes"], 8192);
    Ok(())
}

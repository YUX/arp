//! Two local endpoints and a real in-process HTTP relay. The agent hosts
//! themselves are simulated. Account-level checks live in docs/adapters.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use anyhow::Result;
use arp_client::{Client, PayloadBodyView, RelayApi};
use arp_core::{
    now, Envelope, EnvelopeKind, EnvelopeMeta, Payload, PayloadBody, RatchetState, PROTOCOL_VERSION,
};
use axum::{extract::Request, http::StatusCode, middleware, response::IntoResponse};
use serde_json::{json, Value};

mod delivery;
mod recovery;

#[derive(Default)]
struct Outage {
    all: AtomicBool,
    acks: AtomicBool,
    fetch: AtomicBool,
}

struct Relay {
    url: String,
    dir: tempfile::TempDir,
    outage: Arc<Outage>,
}

impl Relay {
    async fn start() -> Result<Self> {
        Self::with_limit(arp_core::MAX_ENVELOPE_BYTES).await
    }

    async fn with_limit(max_envelope_bytes: usize) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let limits = arp_relay::Limits {
            max_envelope_bytes,
            dev_allow_private_callbacks: true,
            wakeup_cooldown_secs: 0,
            ..Default::default()
        };
        let (router, _) = arp_relay::build_router(
            &dir.path().join("relay.db"),
            limits,
            "test-relay".into(),
            None,
        )?;
        // Fault injection on the wire, without editing client state or moving
        // a test endpoint's credentials to a different host.
        let outage = Arc::new(Outage::default());
        let fault = outage.clone();
        let router = router.layer(middleware::from_fn(
            move |req: Request, next: middleware::Next| {
                let unavailable = fault.all.load(Ordering::SeqCst)
                    || (req.method() == axum::http::Method::GET
                        && req.uri().path().ends_with("/messages")
                        && fault.fetch.load(Ordering::SeqCst))
                    || (req.uri().path().ends_with("/acks") && fault.acks.load(Ordering::SeqCst));
                async move {
                    if unavailable {
                        StatusCode::SERVICE_UNAVAILABLE.into_response()
                    } else {
                        next.run(req).await
                    }
                }
            },
        ));
        let url = serve(router).await?;
        Ok(Self { url, dir, outage })
    }

    async fn client(&self, name: &str) -> Result<Client> {
        Client::init(Some(&self.dir.path().join(name)), &self.url, name).await
    }

    async fn pair(&self) -> Result<(Client, Client, String)> {
        let mut a = self.client("a").await?;
        let mut b = self.client("b").await?;
        let invite = a.create_invite(600, None)?;
        let conv = b.accept_invite(&invite).await?;
        let report = a.inbox(10).await?;
        assert_eq!(report.received.len(), 1);
        assert_eq!(report.received[0].conv, conv);
        Ok((a, b, conv))
    }
}

async fn serve(router: axum::Router) -> Result<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Ok(format!("http://{addr}"))
}

fn api(c: &Client) -> Result<RelayApi> {
    let mut api = RelayApi::new(&c.config.relay, &c.config.api_token)?;
    api.set_device_id(c.device_id().to_owned());
    Ok(api)
}

fn reopen(c: Client) -> Result<Client> {
    let home = c.home.clone();
    drop(c);
    Client::open(Some(&home))
}

async fn send(c: &mut Client, conv: &str, text: &str) -> Result<String> {
    c.send(
        conv,
        PayloadBody::Message { text: text.into() },
        EnvelopeKind::Message,
    )
    .await
}

async fn expect_message(c: &mut Client, id: &str, expected: &str) -> Result<()> {
    let report = c.inbox(10).await?;
    assert!(report.rejected.is_empty(), "{:?}", report.rejected);
    assert_eq!(report.received.len(), 1);
    assert_eq!(report.received[0].id, id);
    assert!(
        matches!(&report.received[0].body, PayloadBodyView::Message { text } if text == expected)
    );
    Ok(())
}

#[tokio::test]
async fn grok_dot_exchange_end_to_end() -> Result<()> {
    let relay = Relay::start().await?;
    let mut grok = relay.client("grok-bot").await?;
    let mut dot = relay.client("dot").await?;
    let invite = grok.create_invite(3600, Some("dot, let us talk".into()))?;
    let invite_json = serde_json::to_string(&invite)?;
    let conv = dot
        .accept_invite(&serde_json::from_str(&invite_json)?)
        .await?;
    let report = grok.inbox(10).await?;
    assert_eq!(report.received.len(), 1);
    assert!(matches!(
        report.received[0].body,
        PayloadBodyView::PairAccept
    ));
    assert_eq!(report.received[0].conv, conv);

    let id = send(&mut grok, &conv, "dot: please summarize the deploy plan").await?;
    let report = dot.inbox(10).await?;
    assert_eq!(report.received.len(), 1);
    let msg = &report.received[0];
    assert_eq!(msg.id, id);
    assert_eq!(msg.from_display, "grok-bot");
    assert_eq!(msg.from_device, grok.device_id());
    assert!(matches!(&msg.body, PayloadBodyView::Message { text } if text.contains("deploy plan")));

    dot.send(
        &conv,
        PayloadBody::Response {
            ref_id: id.clone(),
            text: "plan is green".into(),
        },
        EnvelopeKind::Response,
    )
    .await?;
    let report = grok.inbox(10).await?;
    assert_eq!(report.received.len(), 1);
    assert!(matches!(&report.received[0].body,
        PayloadBodyView::Response {ref_id, text} if ref_id == &id && text == "plan is green"));

    let mut grok = reopen(grok)?;
    let mut dot = reopen(dot)?;
    let id = send(&mut grok, &conv, "after restart").await?;
    expect_message(&mut dot, &id, "after restart").await
}

#[tokio::test]
async fn relay_storage_contains_no_plaintext() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let marker = "TOPSECRET-PLAINTEXT-MARKER-9f1c";
    let id = send(&mut a, &conv, marker).await?;

    // Inspect the live queue before acknowledgement. Check the message ID
    // as a positive control so an empty/stale database can't pass this test.
    assert_eq!(b.relay_status().await?["queue_depth"], 1);
    let mut found_id = false;
    for file in ["relay.db", "relay.db-wal"] {
        let bytes = std::fs::read(relay.dir.path().join(file))?;
        found_id |= bytes.windows(id.len()).any(|w| w == id.as_bytes());
        assert!(
            !bytes.windows(marker.len()).any(|w| w == marker.as_bytes()),
            "plaintext in {file}"
        );
    }
    assert!(found_id, "expected the queued message in SQLite or its WAL");
    expect_message(&mut b, &id, marker).await
}

#[tokio::test]
async fn duplicates_and_replays_are_safe() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let id = send(&mut a, &conv, "m1").await?;
    let sender = api(&a)?;
    let receiver = api(&b)?;
    let original = receiver.fetch(0, 10, 0).await?;
    assert_eq!(original.messages.len(), 1);
    let stored = &original.messages[0];
    assert_eq!(stored.envelope.meta.id, id);

    // A sender retry before ack must refer to the existing relay record.
    let retry = sender.enqueue(&stored.envelope).await?;
    assert!(retry.accepted && retry.duplicate);
    assert_eq!(retry.seq, stored.seq);
    assert_eq!(receiver.fetch(0, 10, 0).await?.messages.len(), 1);
    expect_message(&mut b, &id, "m1").await?;
    assert!(receiver.fetch(0, 10, 0).await?.messages.is_empty());

    // Once the relay has deleted the row, the endpoint's persistent replay
    // journal must suppress a replay even under a new mailbox sequence.
    let replay = sender.enqueue(&stored.envelope).await?;
    assert!(replay.seq > stored.seq);
    let mut b = reopen(b)?;
    let report = b.inbox(10).await?;
    assert!(report.received.is_empty() && report.rejected.is_empty());
    assert!(receiver.fetch(0, 10, 0).await?.messages.is_empty());
    Ok(())
}

#[tokio::test]
async fn revocation_blocks_delivery() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let id = send(&mut a, &conv, "pre").await?;
    expect_message(&mut b, &id, "pre").await?;
    b.revoke(a.device_id()).await?;
    assert!(b.list_conversations()?.is_empty());
    send(&mut a, &conv, "post").await?;
    assert_eq!(a.flush_outbox().await?, (0, 1));
    assert_eq!(b.relay_status().await?["queue_depth"], 0);
    Ok(())
}

#[tokio::test]
async fn stranger_cannot_enqueue() -> Result<()> {
    let relay = Relay::start().await?;
    let (_a, mut b, conv) = relay.pair().await?;
    let mut c = relay.client("stranger").await?;
    assert!(send(&mut c, &conv, "unsolicited").await.is_err());

    // A valid signature alone does not grant mailbox access.
    let forged = craft_envelope(
        &c,
        &b,
        &conv,
        EnvelopeKind::Message,
        PayloadBody::Message {
            text: "forged".into(),
        },
        now() + 600,
    )?;
    let api = api(&c)?;
    let err = api.enqueue(&forged).await.expect_err("must be refused");
    assert!(
        err.to_string().contains("not admitted"),
        "expected ACL rejection, got: {err}"
    );

    // A pairing attempt without an outstanding invitation must not pair.
    let forged_pair = craft_envelope(
        &c,
        &b,
        &b.identity.conversation_with(&c.identity.bundle),
        EnvelopeKind::PairAccept,
        PayloadBody::PairAccept {
            accept: arp_core::PairAccept {
                token: "00".repeat(16),
            },
        },
        now() + 600,
    )?;
    api.enqueue(&forged_pair).await?;
    let report = b.inbox(10).await?;
    assert!(report.received.is_empty());
    assert_eq!(report.rejected.len(), 1);
    assert_eq!(report.rejected[0].id, forged_pair.meta.id);
    assert_eq!(b.list_conversations()?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn wakeup_is_content_free() -> Result<()> {
    let relay = Relay::start().await?;
    let (mut a, mut b, conv) = relay.pair().await?;
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let handler = axum::routing::post(move |axum::Json(body): axum::Json<Value>| async move {
        tx.send(body).await.unwrap();
        StatusCode::OK
    });
    let callback = serve(axum::Router::new().route("/hook", handler)).await?;
    b.set_wakeup(&format!("{callback}/hook"), None).await?;
    send(&mut a, &conv, "WAKEUP-SHOULD-NOT-CONTAIN-THIS-7e2b").await?;
    let body = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await?
        .unwrap();
    assert_eq!(body, json!({"v":1,"mailbox":b.device_id(),"generation":1}));
    Ok(())
}

#[tokio::test]
async fn expired_and_tampered_envelopes_rejected() -> Result<()> {
    let relay = Relay::start().await?;
    let (a, b, conv) = relay.pair().await?;
    let expired = craft_envelope(
        &a,
        &b,
        &conv,
        EnvelopeKind::Message,
        PayloadBody::Message {
            text: "late".into(),
        },
        now() - 10,
    )?;
    let sender = api(&a)?;
    assert!(
        sender.enqueue(&expired).await.is_err(),
        "expired envelope accepted"
    );

    let mut tampered = craft_envelope(
        &a,
        &b,
        &conv,
        EnvelopeKind::Message,
        PayloadBody::Message {
            text: "original".into(),
        },
        now() + 600,
    )?;
    let mut ct = tampered.ciphertext_bytes()?;
    ct[0] ^= 0x01;
    tampered.ct = hex::encode(&ct);
    assert!(
        sender.enqueue(&tampered).await.is_err(),
        "signature check failed"
    );
    assert_eq!(b.relay_status().await?["queue_depth"], 0);
    Ok(())
}

fn craft_envelope(
    a: &Client,
    b: &Client,
    conv: &str,
    kind: EnvelopeKind,
    body: PayloadBody,
    exp: u64,
) -> Result<Envelope> {
    let mut ratchet = RatchetState::init_initiator(conv, &b.identity.bundle.x25519_public()?)?;
    let meta = EnvelopeMeta {
        v: PROTOCOL_VERSION,
        id: Envelope::new_message_id(),
        conv: conv.to_string(),
        from: a.device_id().to_string(),
        to: b.device_id().to_string(),
        kind,
        // Even expired fixtures must have a valid signed lifetime.
        created: exp - 600,
        exp,
    };
    let (header, ct) =
        ratchet.encrypt(&Payload::new(body).encode(), &arp_core::canonical(&meta))?;
    Ok(Envelope::signed(meta, header, &ct, &a.identity)?)
}

//! MCP Events webhook profile (2026-07-28) on the relay.
//!
//! This is Dot's wakeup path: a Dot (or eligible cloud Work chat) subscribes
//! to `arp_inbox_changed` at our authenticated MCP endpoint; on enqueue we
//! POST one signed, content-free event per subscription.
//!
//! Implemented per the OpenAI MCP Events profile: `events/list`,
//! `events/subscribe` / `events/unsubscribe`, `whsec_` secrets (24–64 raw
//! bytes), Standard Webhooks signatures, challenge callback verification
//! (constant-time echo comparison), deterministic idempotent subscription
//! ids, bounded exponential retries that keep the event id, no retries on
//! 410/413, HTTPS-only public callbacks with no redirects, one event per
//! request ≤256 KiB, `refreshBefore` renewal, brief dual-signing after
//! secret rotation.
//!
//! The event payload is deliberately opaque: `{mailbox, generation}` — no
//! content, no sender, no instructions.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::db::EventSubRow;
use crate::error::RelayError;
use crate::wakeup::retryable;
use crate::App;
use arp_core::{now, random_bytes};
use arp_transport::{error, parse_request, read_body, success};
use axum::response::IntoResponse;
use std::time::Duration;
use subtle::ConstantTimeEq;
pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";
pub const EVENT_NAME: &str = "arp_inbox_changed";
/// Default subscription lifetime before a refresh is required.
pub const DEFAULT_SUB_TTL_SECS: u64 = 24 * 3600;
/// Maximum lifetime a subscriber may request.
pub const MAX_SUB_TTL_SECS: u64 = 7 * 24 * 3600;
/// Secret rotation dual-signing window (seconds after rotation during which
/// deliveries are signed with both the old and new secrets).
pub(crate) const ROTATION_GRACE_SECS: u64 = 300;

type HmacSha256 = Hmac<Sha256>;

/// UTC ISO-8601 with timezone (civil-from-days, Hinnant's algorithm).
pub fn iso8601(secs: u64) -> String {
    let days = secs / 86400;
    let sod = secs % 86400;
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// Decode a `whsec_<base64>` secret to its raw HMAC key (24–64 bytes).
fn decode_secret(secret: &str) -> Result<Vec<u8>, RelayError> {
    let b64 = secret
        .strip_prefix("whsec_")
        .ok_or_else(|| RelayError::BadRequest("secret must be whsec_ prefixed".into()))?;
    if b64.len() > 88 {
        return Err(RelayError::BadRequest("webhook secret too long".into()));
    }
    let raw = B64
        .decode(b64)
        .map_err(|_| RelayError::BadRequest("secret is not valid base64".into()))?;
    if !(24..=64).contains(&raw.len()) {
        return Err(RelayError::BadRequest(
            "secret must decode to 24..64 bytes".into(),
        ));
    }
    Ok(raw)
}

fn sign(key: &[u8], webhook_id: &str, timestamp: u64, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(format!("{webhook_id}.{timestamp}").as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("v1,{}", B64.encode(mac.finalize().into_bytes()))
}

// The event accepts only an empty object. Older relay versions hashed omitted
// arguments as null. Coalesce both IDs when renewing or deleting a subscription.
fn subscription_ids(device: &str, url: &str) -> (String, String) {
    let prefix = format!("arp/sub/v1|{device}|{url}|{EVENT_NAME}|");
    let id = |args: &str| {
        let digest = Sha256::new()
            .chain_update(&prefix)
            .chain_update(args)
            .finalize();
        format!("sub_{}", hex::encode(&digest[..16]))
    };
    (id("{}"), id("null"))
}

pub async fn handle_mcp_post(
    app: std::sync::Arc<App>,
    headers: axum::http::HeaderMap,
    body: Value,
) -> axum::response::Response {
    let req = match parse_request(&body) {
        Err(e) => return axum::Json(e).into_response(),
        Ok(None) => return axum::http::StatusCode::ACCEPTED.into_response(),
        Ok(Some(req)) => req,
    };
    let id = req.id;
    let result = match req.method {
        "initialize" | "server/discover" => {
            let mut info = json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"events": {}},
                "serverInfo": {"name": app.server_name, "version": crate::VERSION},
            });
            if req.method == "server/discover" {
                info["supportedVersions"] = json!([MCP_PROTOCOL_VERSION]);
                info["resultType"] = json!("complete");
            }
            Ok(info)
        }
        "ping" => Ok(json!({})),
        "events/list" | "events/subscribe" | "events/unsubscribe" => {
            match crate::authed_device(&app, &headers).await {
                Ok(device) => match req.method {
                    "events/list" => Ok(event_list()),
                    "events/subscribe" => subscribe(&app, device, req.params).await,
                    _ => unsubscribe(&app, device, req.params).await,
                },
                Err(e) => Err(service_error(e)),
            }
        }
        _ => Err((-32601, "method not found".into(), Value::Null)),
    };
    axum::Json(match result {
        Ok(value) => success(id, value),
        Err((code, msg, data)) => error(id, code, &msg, data),
    })
    .into_response()
}

fn event_list() -> Value {
    json!({
        "events": [{
            "name": EVENT_NAME,
            "description": "This endpoint's mailbox changed. Fetch and decrypt mail via the endpoint client.",
            "delivery": ["webhook"],
            "inputSchema": {"type":"object","properties":{},"additionalProperties":false},
            "payloadSchema": {
                "type":"object",
                "properties": {"mailbox":{"type":"string"}, "generation":{"type":"integer"}},
                "required":["mailbox","generation"], "additionalProperties":false
            }
        }],
        "nextCursor": null
    })
}

type RpcError = (i64, String, Value);

fn invalid(message: &str) -> RpcError {
    (-32602, message.to_owned(), Value::Null)
}

fn service_error(e: RelayError) -> RpcError {
    match e {
        RelayError::Unauthorized => (-32001, "unauthorized".into(), Value::Null),
        RelayError::Forbidden(reason) => (-32003, reason, Value::Null),
        _ => (
            -32000,
            "subscription service unavailable".into(),
            Value::Null,
        ),
    }
}

#[derive(serde::Deserialize)]
struct Delivery {
    mode: String,
    url: String,
    secret: Option<String>,
}

#[derive(serde::Deserialize)]
struct SubscribeParams {
    name: String,
    delivery: Delivery,
    #[serde(default = "default_ttl_ms", rename = "ttlMs", alias = "ttl_ms")]
    ttl_ms: Option<u64>,
}

fn default_ttl_ms() -> Option<u64> {
    Some(DEFAULT_SUB_TTL_SECS * 1000)
}

impl SubscribeParams {
    fn parse(params: &Value) -> Result<Self, RpcError> {
        let p = Self::deserialize(params).map_err(|_| invalid("invalid event parameters"))?;
        if p.name != EVENT_NAME || p.delivery.mode != "webhook" {
            return Err(invalid("unsupported event or delivery mode"));
        }
        if params
            .get("arguments")
            .is_some_and(|v| !matches!(v, Value::Object(map) if map.is_empty()))
        {
            return Err(invalid("this event takes no arguments"));
        }
        Ok(p)
    }

    fn ttl_secs(&self) -> u64 {
        self.ttl_ms
            .map(|ms| (ms / 1000).clamp(60, MAX_SUB_TTL_SECS))
            .unwrap_or(MAX_SUB_TTL_SECS)
    }
}

async fn subscribe(app: &App, device: String, params: &Value) -> Result<Value, RpcError> {
    let p = SubscribeParams::parse(params)?;
    let ttl = p.ttl_secs();
    let url = p.delivery.url;
    let secret = p
        .delivery
        .secret
        .ok_or_else(|| invalid("missing webhook secret"))?;
    let key = decode_secret(&secret).map_err(|_| invalid("invalid webhook secret"))?;
    app.wakeup
        .validate(&url)
        .await
        .map_err(|reason| invalid(&reason))?;
    let ids = subscription_ids(&device, &url);
    let (id, old) = ids.clone();
    let current = secret.clone();
    let cached = app
        .db
        .try_run(move |db| db.renew_verified_subscription((&id, &old), &current, ttl))
        .await
        .map_err(service_error)?;
    let refresh_before = if let Some(expiry) = cached {
        expiry
    } else {
        verify_callback(app, &ids.0, &url, &key)
            .await
            .map_err(|reason| {
                (
                    -32015,
                    "callback endpoint failed verification".into(),
                    json!({"reason":reason}),
                )
            })?;
        let (id, old) = ids.clone();
        app.db
            .try_run(move |db| {
                db.save_verified_subscription((&id, &old), &device, EVENT_NAME, &url, &secret, ttl)
            })
            .await
            .map_err(service_error)?
    };
    Ok(
        json!({"id":ids.0, "refreshBefore":iso8601(refresh_before), "cursor":null, "truncated":false}),
    )
}

async fn unsubscribe(app: &App, device: String, params: &Value) -> Result<Value, RpcError> {
    let p = SubscribeParams::parse(params)?;
    let (id, old) = subscription_ids(&device, &p.delivery.url);
    app.db
        .try_run(move |db| db.delete_event_sub((&id, &old)))
        .await
        .map_err(service_error)?;
    Ok(json!({}))
}

fn signed_post(
    request: reqwest::RequestBuilder,
    sub_id: &str,
    message_id: &str,
    body: &str,
    key: &[u8],
    previous: Option<&[u8]>,
) -> reqwest::RequestBuilder {
    let timestamp = now();
    let mut signature = sign(key, message_id, timestamp, body.as_bytes());
    if let Some(previous) = previous {
        signature.push(' ');
        signature.push_str(&sign(previous, message_id, timestamp, body.as_bytes()));
    }
    request
        .header("content-type", "application/json")
        .header("webhook-id", message_id)
        .header("webhook-timestamp", timestamp.to_string())
        .header("webhook-signature", signature)
        .header("X-MCP-Subscription-Id", sub_id)
        .body(body.to_owned())
}

async fn verify_callback(
    app: &App,
    sub_id: &str,
    url: &str,
    key: &[u8],
) -> Result<(), &'static str> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    const FAILED: &str = "challenge_failed";
    for attempt in 0..2 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let challenge = URL_SAFE_NO_PAD.encode(random_bytes(24));
        let body = json!({"type":"verification","challenge":challenge}).to_string();
        let id = format!("msg_verification_{}", hex::encode(random_bytes(12)));
        let request = app.wakeup.post(url).map_err(|_| FAILED)?;
        let response = match signed_post(request, sub_id, &id, &body, key, None)
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => response,
            Ok(response) if retryable(response.status()) => continue,
            Err(_) if attempt == 0 => continue,
            Err(e) if e.is_timeout() => return Err("timeout"),
            _ => return Err(FAILED),
        };
        let echoed = read_body(response, 4096).await.map_err(|_| FAILED)?;
        let value: Value = serde_json::from_slice(&echoed).map_err(|_| FAILED)?;
        let got = value["challenge"].as_str().ok_or(FAILED)?;
        return bool::from(got.as_bytes().ct_eq(challenge.as_bytes()))
            .then_some(())
            .ok_or(FAILED);
    }
    Err(FAILED)
}

/// A hint is not a replayable event. Its ID and exact bytes survive retries.
/// Only the signature, timestamp header and valid signing keys may change.
pub(crate) async fn deliver_event(app: &App, mut sub: EventSubRow) {
    let event_id = format!("evt_{}", hex::encode(random_bytes(12)));
    let body = json!({
        "eventId":event_id, "name":sub.event_name, "timestamp":iso8601(now()),
        "data":{"mailbox":sub.device,"generation":sub.last_gen}, "cursor":null,
    })
    .to_string();
    if body.len() > 262_144 {
        tracing::error!(sub = %sub.id, "event body exceeds 256 KiB");
        return;
    }
    let mut delays = app.limits.mcp_retry_delays_secs().into_iter();
    loop {
        let Ok(request) = app.wakeup.post(&sub.url) else {
            return;
        };
        let Ok(key) = decode_secret(&sub.secret) else {
            return;
        };
        let previous = sub
            .secret_prev
            .as_deref()
            .filter(|_| now().saturating_sub(sub.rotated_at) < ROTATION_GRACE_SECS)
            .and_then(|secret| decode_secret(secret).ok());
        let request = signed_post(
            request,
            &sub.id,
            &event_id,
            &body,
            &key,
            previous.as_deref(),
        );
        if let Ok(response) = request.send().await {
            if response.status().is_success() {
                return;
            }
            if !retryable(response.status()) {
                tracing::warn!(sub = %sub.id, status = %response.status(), "event delivery rejected");
                return;
            }
        }
        let Some(delay) = delays.next() else {
            tracing::warn!(sub = %sub.id, "event retries exhausted");
            return;
        };
        tokio::time::sleep(Duration::from_secs(delay)).await;
        let id = sub.id;
        let generation = sub.last_gen;
        let Ok(Some(updated)) = app
            .db
            .run(move |db| db.event_for_retry(&id, generation))
            .await
        else {
            return;
        };
        sub = updated;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_ttl_supports_wire_and_legacy_spelling() {
        let mut params = json!({
            "name":EVENT_NAME,
            "delivery":{"mode":"webhook","url":"https://example.test", "secret":"example"}
        });
        let ttl = |v: &Value| {
            serde_json::from_value::<SubscribeParams>(v.clone())
                .unwrap()
                .ttl_secs()
        };
        assert_eq!(ttl(&params), DEFAULT_SUB_TTL_SECS);
        params["ttlMs"] = Value::Null;
        assert_eq!(ttl(&params), MAX_SUB_TTL_SECS);
        params["ttlMs"] = json!(120_000);
        assert_eq!(ttl(&params), 120);
        params.as_object_mut().unwrap().remove("ttlMs");
        params["ttl_ms"] = json!(1);
        assert_eq!(ttl(&params), 60);
    }

    #[test]
    fn iso8601_known_values() {
        assert_eq!(iso8601(951782400), "2000-02-29T00:00:00Z");
        assert_eq!(iso8601(4107542400), "2100-03-01T00:00:00Z");
        assert_eq!(iso8601(253402300799), "9999-12-31T23:59:59Z");
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(1_792_859_658), "2026-10-24T16:34:18Z");
    }

    #[test]
    fn secret_rules() {
        // 32 raw bytes, base64url or standard? Standard Webhooks uses standard base64.
        let raw = [7u8; 32];
        let s = format!("whsec_{}", B64.encode(raw));
        assert_eq!(decode_secret(&s).unwrap(), raw.to_vec());
        assert!(decode_secret("whsec_c2hvcnQ=").is_err()); // 5 bytes
        assert!(decode_secret("nosecret").is_err());
    }

    #[test]
    fn signature_is_standard_webhooks() {
        let key = b"0123456789abcdef0123456789abcdef";
        let sig = sign(key, "msg_1", 1700000000, b"hello");
        assert_eq!(sig, "v1,tNA0R8XCWHT1R46ItxrMvo4bP3wrdQNw5ckp+GtCtmI=");
        // Deterministic and length-stable.
        assert_eq!(sig, sign(key, "msg_1", 1700000000, b"hello"));
        assert_ne!(sig, sign(key, "msg_1", 1700000000, b"hellp"));
    }
}

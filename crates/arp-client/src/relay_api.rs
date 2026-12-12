//! HTTP client for the relay. Ciphertext in, ciphertext out — plus service
//! metadata (device bundles, tokens). All failures are surfaced as errors;
//! the session layer decides retry policy.

use anyhow::{anyhow, bail, ensure, Result};
use reqwest::{Method, RequestBuilder, StatusCode};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use arp_core::{DeviceId, Envelope, PublicBundle};
use arp_transport::read_body;

const METADATA_LIMIT: usize = 128 * 1024;
const PAGE_LIMIT: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct RelayApi {
    base: reqwest::Url,
    token: String,
    http: reqwest::Client,
    device_id: String,
}

#[derive(Deserialize)]
pub struct RegisterResponse {
    pub device_id: String,
    pub api_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_envelope_bytes: Option<usize>,
}

#[derive(Deserialize, Debug)]
pub struct DeviceResponse {
    pub device_id: String,
    pub display_name: String,
    #[serde(default)]
    pub created: u64,
    pub bundle: PublicBundle,
}

#[derive(Deserialize, Debug)]
pub struct FetchResponse {
    pub messages: Vec<FetchedMessage>,
    pub next_cursor: i64,
}

#[derive(Deserialize, Debug)]
pub struct FetchedMessage {
    pub seq: i64,
    pub envelope: Envelope,
}

#[derive(Deserialize, Debug)]
pub struct EnqueueResponse {
    pub accepted: bool,
    #[serde(default)]
    pub duplicate: bool,
    pub seq: i64,
}

impl RelayApi {
    pub fn new(base: &str, token: &str) -> Result<Self> {
        let mut base = reqwest::Url::parse(base)?;
        let local = matches!(base.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        if !(base.scheme() == "https" || (local && base.scheme() == "http")) {
            anyhow::bail!("relay URL must use https (or http on loopback)");
        }
        if !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            anyhow::bail!("use a relay base URL without credentials, query or fragment");
        }
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        let mut builder = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(40))
            .connect_timeout(std::time::Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none());
        if local {
            builder = builder.no_proxy();
        }
        Ok(RelayApi {
            base,
            token: token.to_string(),
            http: builder.build()?,
            device_id: String::new(),
        })
    }

    // Never let a remote mailbox field change the target of a bearer request.
    fn mailbox(&self, method: Method, device: &str, path: &str) -> Result<RequestBuilder> {
        ensure!(DeviceId::is_valid(device), "invalid mailbox device id");
        let url = self.base.join(&format!("v1/mailbox/{device}/{path}"))?;
        Ok(self.http.request(method, url).bearer_auth(&self.token))
    }

    pub async fn info(&self) -> Result<Value> {
        request(self.http.get(self.base.join("v1/info")?), "relay info").await
    }

    pub async fn register(
        &self,
        bundle: &PublicBundle,
        display_name: &str,
    ) -> Result<RegisterResponse> {
        let req = self
            .http
            .post(self.base.join("v1/devices")?)
            .json(&json!({"bundle":bundle, "display_name":display_name}));
        let reg: RegisterResponse = request(req, "register").await?;
        ensure!(
            !reg.api_token.is_empty()
                && reg.api_token.len() <= 4096
                && reg.api_token.bytes().all(|c| c.is_ascii_graphic()),
            "relay returned an invalid token"
        );
        Ok(reg)
    }

    pub async fn get_device(&self, device_id: &str) -> Result<DeviceResponse> {
        ensure!(DeviceId::is_valid(device_id), "invalid device id");
        let url = self.base.join(&format!("v1/devices/{device_id}"))?;
        request(self.http.get(url), "device lookup").await
    }

    pub async fn admit_contact(&self, peer: &str) -> Result<()> {
        ensure!(DeviceId::is_valid(peer), "invalid peer id");
        let req = self
            .mailbox(Method::POST, &self.device_id, "contacts")?
            .json(&json!({"peer":peer}));
        let result: Value = request(req, "admit contact").await?;
        ensure!(
            result["admitted"] == peer,
            "relay did not confirm admission"
        );
        Ok(())
    }

    pub async fn revoke_contact(&self, peer: &str) -> Result<()> {
        ensure!(DeviceId::is_valid(peer), "invalid peer id");
        let response = self
            .mailbox(Method::DELETE, &self.device_id, &format!("contacts/{peer}"))?
            .send()
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        let result: Value = decode(response, "revoke contact", METADATA_LIMIT).await?;
        ensure!(
            result["revoked"] == peer,
            "relay did not confirm revocation"
        );
        Ok(())
    }

    pub async fn enqueue(&self, envelope: &Envelope) -> Result<EnqueueResponse> {
        self.enqueue_encoded(&envelope.meta.to, serde_json::to_string(envelope)?)
            .await
    }

    /// Both initial delivery and retries send the exact JSON stored on disk.
    pub(crate) async fn enqueue_encoded(
        &self,
        to: &str,
        encoded: String,
    ) -> Result<EnqueueResponse> {
        let req = self
            .mailbox(Method::POST, to, "messages")?
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(encoded);
        let result: EnqueueResponse = request(req, "enqueue").await?;
        ensure!(
            result.accepted && result.seq > 0,
            "relay did not confirm enqueue"
        );
        Ok(result)
    }

    pub async fn fetch(&self, after: i64, limit: i64, wait_secs: u64) -> Result<FetchResponse> {
        ensure!(after >= 0 && limit > 0, "invalid fetch range");
        let response = self
            .mailbox(Method::GET, &self.device_id, "messages")?
            .query(&json!({"after":after, "limit":limit, "wait":wait_secs}))
            .send()
            .await?;
        let page: FetchResponse = decode(response, "fetch", PAGE_LIMIT).await?;
        // Validate the entire page before advancing any conversation state.
        ensure!(
            page.messages.len() as i64 <= limit,
            "oversized mailbox page"
        );
        let mut last = after;
        for item in &page.messages {
            ensure!(
                Envelope::is_valid_id(&item.envelope.meta.id)
                    && DeviceId::is_valid(&item.envelope.meta.from),
                "invalid mailbox record identifiers"
            );
            ensure!(item.seq > last, "relay returned an unordered mailbox page");
            last = item.seq;
        }
        ensure!(page.next_cursor == last, "inconsistent mailbox cursor");
        Ok(page)
    }

    pub async fn ack(&self, ids: &[String]) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        #[derive(Deserialize)]
        struct AckResponse {
            acked: usize,
        }
        let req = self
            .mailbox(Method::POST, &self.device_id, "acks")?
            .json(&json!({"ids":ids}));
        let result: AckResponse = request(req, "ack").await?;
        // Concurrent readers or a lost first response can yield fewer deletes.
        ensure!(result.acked <= ids.len(), "invalid acknowledgement count");
        Ok(result.acked)
    }

    pub async fn set_wakeup(&self, url: &str, bearer: Option<&str>) -> Result<()> {
        let req = self
            .mailbox(Method::POST, &self.device_id, "wakeup")?
            .json(&json!({"url":url, "bearer":bearer}));
        let _: Value = request(req, "set wakeup").await?;
        Ok(())
    }

    pub async fn status(&self, device_id: &str) -> Result<Value> {
        request(self.mailbox(Method::GET, device_id, "status")?, "status").await
    }

    pub fn set_device_id(&mut self, device_id: String) {
        self.device_id = device_id;
    }
}

async fn request<T: DeserializeOwned>(req: RequestBuilder, operation: &str) -> Result<T> {
    decode(req.send().await?, operation, METADATA_LIMIT).await
}

async fn decode<T: DeserializeOwned>(
    response: reqwest::Response,
    operation: &str,
    limit: usize,
) -> Result<T> {
    let status = response.status();
    if !status.is_success() {
        // Never persist remote bodies, reflected credentials or control sequences.
        let reason = if let Ok(body) = read_body(response, 4096).await {
            let error = serde_json::from_slice::<Value>(&body).unwrap_or_default();
            match error["message"].as_str() {
                Some("forbidden: recipient has not admitted this sender") => {
                    "recipient has not admitted this sender"
                }
                Some("forbidden: recipient mailbox is full") => "recipient mailbox is full",
                Some("bad request: envelope expired") => "envelope expired",
                Some(reason) if reason.starts_with("bad request: envelope exceeds ") => {
                    "envelope exceeds the relay limit, run doctor to refresh the saved limit"
                }
                _ if status == StatusCode::PAYLOAD_TOO_LARGE => {
                    "body too large, check relay and proxy limits"
                }
                _ => "request rejected",
            }
        } else {
            "unreadable error response"
        };
        bail!("{operation} failed: {status} ({reason})");
    }
    let bytes = read_body(response, limit)
        .await
        .map_err(|reason| anyhow!("{operation}: {reason}"))?;
    serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid {operation} response"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_paths_and_relay_authority_are_constrained() {
        for base in [
            "http://example.test",
            "https://user@example.test/",
            "https://example.test/?key=x",
        ] {
            assert!(RelayApi::new(base, "").is_err());
        }
        let api = RelayApi::new("https://example.test/prefix", "test").unwrap();
        assert!(api.mailbox(Method::GET, "../contacts", "messages").is_err());
        let req = api
            .mailbox(Method::GET, "dev_0123456789abcdef", "messages")
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            req.url().path(),
            "/prefix/v1/mailbox/dev_0123456789abcdef/messages"
        );
    }

    #[tokio::test]
    async fn malformed_success_and_chunked_overflow_are_errors() -> Result<()> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut api = RelayApi::new(&format!("http://{}", listener.local_addr()?), "test")?;
        api.set_device_id("dev_0123456789abcdef".into());
        let server = tokio::spawn(async move {
            for data in [
                r#"{"messages":[],"next_cursor":17}"#.to_string(),
                " ".repeat(METADATA_LIMIT + 1),
            ] {
                let (stream, _) = listener.accept().await?;
                let mut stream = BufReader::new(stream);
                loop {
                    let mut line = String::new();
                    if stream.read_line(&mut line).await? == 0 || line == "\r\n" {
                        break;
                    }
                }
                let response = format!("HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{data}\r\n0\r\n\r\n", data.len());
                stream.write_all(response.as_bytes()).await?;
            }
            anyhow::Ok(())
        });
        assert!(api
            .fetch(10, 1, 0)
            .await
            .unwrap_err()
            .to_string()
            .contains("cursor"));
        assert!(api
            .info()
            .await
            .unwrap_err()
            .to_string()
            .contains("size limit"));
        server.await??;
        Ok(())
    }
}

//! Shared CLI and MCP message vocabulary and public delivery reports.
use anyhow::{bail, ensure, Result};
use arp_core::{EnvelopeKind, PayloadBody};
use serde::{Deserialize, Serialize};

/// A decrypted, authenticated incoming message ready for the agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingMessage {
    pub id: String,
    pub conv: String,
    pub from_device: String,
    pub from_display: String,
    pub kind: EnvelopeKind,
    pub sent: u64,
    #[serde(flatten)]
    pub body: PayloadBodyView,
}

/// Printable view of the payload body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "payload")]
pub enum PayloadBodyView {
    Message {
        text: String,
    },
    Request {
        text: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        deadline: Option<u64>,
    },
    Response {
        ref_id: String,
        text: String,
    },
    Receipt {
        ref_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    PairAccept,
    Control {
        text: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxReport {
    pub received: Vec<IncomingMessage>,
    /// Permanent rejections during signature, decryption or payload checks.
    /// Local storage and transport failures leave the relay copy retryable.
    pub rejected: Vec<RejectedEnvelope>,
    #[serde(default)]
    pub deferred: Vec<EnvelopeIssue>,
    pub next_cursor: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

impl InboxReport {
    pub(crate) fn warn(&mut self, warning: String) {
        self.warning = Some(match self.warning.take() {
            Some(previous) => format!("{previous}. {warning}"),
            None => warning,
        });
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeIssue {
    pub id: String,
    pub from_device: String,
    pub reason: String,
}

pub type RejectedEnvelope = EnvelopeIssue;

pub(crate) fn view_of(body: PayloadBody) -> PayloadBodyView {
    match body {
        PayloadBody::Message { text } => PayloadBodyView::Message { text },
        PayloadBody::Request {
            text,
            ref_id,
            deadline,
        } => PayloadBodyView::Request {
            text,
            ref_id,
            deadline,
        },
        PayloadBody::Response { ref_id, text } => PayloadBodyView::Response { ref_id, text },
        PayloadBody::Receipt { ref_id, note } => PayloadBodyView::Receipt { ref_id, note },
        PayloadBody::PairAccept { .. } => PayloadBodyView::PairAccept,
        PayloadBody::Control { text } => PayloadBodyView::Control { text },
    }
}

/// Keep the public vocabulary and reply references consistent on both surfaces.
pub fn outgoing(kind: &str, text: String, ref_id: Option<String>) -> Result<PayloadBody> {
    if ref_id.is_some() {
        ensure!(
            matches!(kind, "request" | "response" | "receipt"),
            "unexpected reference id"
        );
    }
    let required = || anyhow::anyhow!("a reference id is required for {kind}");
    let body = match kind {
        "message" => PayloadBody::Message { text },
        "request" => PayloadBody::Request {
            text,
            ref_id,
            deadline: None,
        },
        "response" => PayloadBody::Response {
            ref_id: ref_id.ok_or_else(required)?,
            text,
        },
        "receipt" => PayloadBody::Receipt {
            ref_id: ref_id.ok_or_else(required)?,
            note: Some(text),
        },
        "control" => PayloadBody::Control { text },
        _ => bail!("unknown message kind"),
    };
    body.validate()?;
    Ok(body)
}

impl PayloadBodyView {
    pub fn text(&self) -> &str {
        match self {
            Self::Message { text }
            | Self::Request { text, .. }
            | Self::Response { text, .. }
            | Self::Control { text } => text,
            Self::Receipt { note, .. } => note.as_deref().unwrap_or_default(),
            Self::PairAccept => "[pairing completed]",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SendStatus {
    Queued,
    RelayAccepted,
}

#[derive(Debug, Serialize)]
pub struct SendReport {
    pub id: String,
    pub status: SendStatus,
}

#[derive(Debug, Serialize)]
pub struct SyncReport {
    pub received: usize,
    pub pending_inbox: usize,
    pub sent: usize,
    pub failed: usize,
    pub expired_outbox: usize,
    pub deferred: Vec<EnvelopeIssue>,
    pub rejected: Vec<RejectedEnvelope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

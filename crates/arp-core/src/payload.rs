//! Plaintext application record carried inside the envelope ciphertext.

use serde::{Deserialize, Serialize};

use crate::{util::is_hex, ArpError, EnvelopeKind, Result, PROTOCOL_VERSION};

/// Proves possession of the pairing invite token. Sent as the first
/// message of every new conversation by the invitee.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairAccept {
    pub token: String,
}

impl std::fmt::Debug for PairAccept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairAccept").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum PayloadBody {
    Message {
        text: String,
    },
    Request {
        text: String,
        /// Id of the message this replies to, if any.
        #[serde(skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,
        /// Advisory processing deadline (unix seconds).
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
    /// First message in a conversation: invite-token proof.
    PairAccept {
        accept: PairAccept,
    },
    /// Housekeeping (key notices, test probes). Never executable content.
    Control {
        text: String,
    },
}

impl PayloadBody {
    /// References may come from an application, but cannot be blank.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Request {
                ref_id: Some(id), ..
            }
            | Self::Response { ref_id: id, .. }
            | Self::Receipt { ref_id: id, .. }
                if id.trim().is_empty() =>
            {
                Err(ArpError::Malformed("empty reference id".into()))
            }
            Self::PairAccept { accept } if !is_hex(&accept.token, 16) => {
                Err(ArpError::Malformed("invalid pairing token".into()))
            }
            _ => Ok(()),
        }
    }

    pub fn kind(&self) -> EnvelopeKind {
        match self {
            Self::Message { .. } => EnvelopeKind::Message,
            Self::Request { .. } => EnvelopeKind::Request,
            Self::Response { .. } => EnvelopeKind::Response,
            Self::Receipt { .. } => EnvelopeKind::Receipt,
            Self::Control { .. } => EnvelopeKind::Control,
            Self::PairAccept { .. } => EnvelopeKind::PairAccept,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub v: u32,
    /// Unix seconds when the sender created this payload.
    pub sent: u64,
    pub body: PayloadBody,
}

impl Payload {
    pub fn new(body: PayloadBody) -> Self {
        Payload {
            v: PROTOCOL_VERSION,
            sent: crate::util::now(),
            body,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        crate::util::canonical(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let p: Payload = serde_json::from_slice(bytes)?;
        if p.v != PROTOCOL_VERSION {
            return Err(ArpError::Malformed(format!("payload version {}", p.v)));
        }
        p.body.validate()?;
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_blank_references_and_malformed_pairing_tokens() {
        for body in [
            PayloadBody::Request {
                text: "question".into(),
                ref_id: Some("".into()),
                deadline: None,
            },
            PayloadBody::Response {
                ref_id: "  ".into(),
                text: "answer".into(),
            },
            PayloadBody::Receipt {
                ref_id: "\t".into(),
                note: None,
            },
            PayloadBody::PairAccept {
                accept: PairAccept {
                    token: "abc".into(),
                },
            },
        ] {
            assert!(body.validate().is_err());
            assert!(Payload::decode(&Payload::new(body).encode()).is_err());
        }
    }
}

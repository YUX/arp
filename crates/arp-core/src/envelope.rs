//! Wire envelope containing routing metadata, the ratchet header, an
//! Ed25519 signature and ciphertext.
//!
//! Binding rules:
//! - AEAD associated data = canonical(meta): id, conversation, endpoints,
//!   kind, timestamps. A ciphertext cannot be replayed into another
//!   conversation or role.
//! - The Ed25519 signature covers canonical(meta) || canonical(header) ||
//!   raw ciphertext, authenticating the sender under its pinned bundle.
//! - Verify the signature before invoking the ratchet. A field such as the
//!   previous chain length need not affect the current AEAD key.

use serde::{Deserialize, Serialize};

use crate::util::{canonical, is_hex, random_bytes, verify};
use crate::{ArpError, DeviceId, IdentityKeys, Result, PROTOCOL_VERSION};

/// Message vocabulary. Kept small deliberately (see research:
/// "message, request, response, receipt"). The kind is visible to the relay
/// as routing metadata; content stays inside the ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeKind {
    /// First message of a pairing: proves invite-token possession.
    PairAccept,
    Message,
    Request,
    Response,
    Receipt,
    Control,
}

pub use crate::ratchet::RatchetHeader as EnvelopeHeader;

/// Envelope metadata: signed, and used as AEAD associated data.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeMeta {
    pub v: u32,
    /// Globally unique message id (`msg_` + 16 random bytes hex). Used by the
    /// relay for dedup and by clients for acknowledgments.
    pub id: String,
    pub conv: String,
    pub from: String,
    pub to: String,
    pub kind: EnvelopeKind,
    /// Unix seconds.
    pub created: u64,
    /// Unix seconds; refuse to deliver or accept past this.
    pub exp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    #[serde(flatten)]
    pub meta: EnvelopeMeta,
    pub hdr: EnvelopeHeader,
    /// Ed25519 signature by the sender's identity key.
    pub sig: String,
    /// XChaCha20-Poly1305 ciphertext (with tag), hex.
    pub ct: String,
}

impl Envelope {
    pub fn new_message_id() -> String {
        format!("msg_{}", hex::encode(random_bytes(16)))
    }

    pub fn is_valid_id(id: &str) -> bool {
        id.strip_prefix("msg_").is_some_and(|s| is_hex(s, 16))
    }

    /// Sign the raw ciphertext without decoding the JSON transport representation.
    pub fn signed(
        meta: EnvelopeMeta,
        hdr: EnvelopeHeader,
        ciphertext: &[u8],
        identity: &IdentityKeys,
    ) -> Result<Self> {
        Self::validate_headers(&meta, &hdr)?;
        let mut bytes = Self::prefix(&meta, &hdr, ciphertext.len())?;
        bytes.extend_from_slice(ciphertext);
        Ok(Self {
            meta,
            hdr,
            sig: identity.sign(&bytes)?,
            ct: hex::encode(ciphertext),
        })
    }

    fn prefix(meta: &EnvelopeMeta, hdr: &EnvelopeHeader, ct_len: usize) -> Result<Vec<u8>> {
        if ct_len < 16 {
            return Err(ArpError::Malformed("missing ciphertext tag".into()));
        }
        let mut bytes = Vec::with_capacity(ct_len + 512);
        serde_json::to_writer(&mut bytes, meta)?;
        serde_json::to_writer(&mut bytes, hdr)?;
        Ok(bytes)
    }

    /// Bytes covered by the signature. Malformed ciphertext is never omitted.
    pub fn binding(&self) -> Result<Vec<u8>> {
        let len = self.ct.len() / 2;
        let mut bytes = Self::prefix(&self.meta, &self.hdr, len)?;
        let offset = bytes.len();
        bytes.resize(offset + len, 0);
        hex::decode_to_slice(&self.ct, &mut bytes[offset..])?;
        Ok(bytes)
    }

    /// AEAD associated data.
    pub fn aad(&self) -> Vec<u8> {
        canonical(&self.meta)
    }

    fn validate_headers(meta: &EnvelopeMeta, hdr: &EnvelopeHeader) -> Result<()> {
        if meta.v != PROTOCOL_VERSION
            || !Self::is_valid_id(&meta.id)
            || !meta
                .conv
                .strip_prefix("conv_")
                .is_some_and(|s| is_hex(s, 12))
            || !DeviceId::is_valid(&meta.from)
            || !DeviceId::is_valid(&meta.to)
            || meta.from == meta.to
            || meta.created >= meta.exp
            || meta.exp > i64::MAX as u64
            || !is_hex(&hdr.dh, 32)
            || hdr.n == u32::MAX
            || (meta.kind == EnvelopeKind::PairAccept && (hdr.n != 0 || hdr.pn != 0))
        {
            return Err(ArpError::Malformed("invalid v1 envelope".into()));
        }
        Ok(())
    }

    fn verified_binding(&self, key: &ed25519_dalek::VerifyingKey) -> Result<Vec<u8>> {
        Self::validate_headers(&self.meta, &self.hdr)?;
        if self.ct.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(ArpError::Malformed("noncanonical ciphertext".into()));
        }
        let bytes = self.binding()?;
        verify(key, &bytes, &self.sig)?;
        Ok(bytes)
    }

    pub fn verify_signature(&self, key: &ed25519_dalek::VerifyingKey) -> Result<()> {
        self.verified_binding(key).map(drop)
    }

    /// Authenticate first, then reuse the signature buffer for decryption.
    pub fn verified_ciphertext(&self, key: &ed25519_dalek::VerifyingKey) -> Result<Vec<u8>> {
        let mut bytes = self.verified_binding(key)?;
        bytes.drain(..bytes.len() - self.ct.len() / 2);
        Ok(bytes)
    }

    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.meta.exp
    }

    pub fn ciphertext_bytes(&self) -> Result<Vec<u8>> {
        Ok(hex::decode(&self.ct)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed() -> (IdentityKeys, Envelope) {
        let id = IdentityKeys::generate();
        let meta = EnvelopeMeta {
            v: 1,
            id: Envelope::new_message_id(),
            conv: format!("conv_{}", "12".repeat(12)),
            from: id.device_id().0,
            to: "dev_0000000000000001".into(),
            kind: EnvelopeKind::Message,
            created: 100,
            exp: 200,
        };
        let hdr = EnvelopeHeader {
            dh: id.bundle.dh_key.clone(),
            pn: 1,
            n: 2,
        };
        let envelope = Envelope::signed(meta, hdr, &[0xab; 32], &id).unwrap();
        (id, envelope)
    }

    #[test]
    fn authenticates_header_metadata_and_raw_ciphertext() {
        let (id, env) = signed();
        let key = id.bundle.verifying_key().unwrap();
        let expected = [canonical(&env.meta), canonical(&env.hdr), vec![0xab; 32]].concat();
        assert_eq!(env.binding().unwrap(), expected);
        assert_eq!(env.verified_ciphertext(&key).unwrap(), [0xab; 32]);
        let mut changed = env.clone();
        changed.hdr.pn += 1;
        assert!(changed.verify_signature(&key).is_err());
        let mut changed = env.clone();
        changed.meta.exp += 1;
        assert!(changed.verify_signature(&key).is_err());
        let mut changed = env;
        changed.ct.replace_range(..2, "00");
        assert!(changed.verify_signature(&key).is_err());
    }

    #[test]
    fn malformed_signed_inputs_fail_closed() {
        let (id, mut env) = signed();
        let key = id.bundle.verifying_key().unwrap();
        let ct = env.ct.clone();
        let prefix = [canonical(&env.meta), canonical(&env.hdr)].concat();
        env.sig = id.sign(&prefix).unwrap();
        for invalid in ["", "0", "ab", &"zz".repeat(16), &"a".repeat(33)] {
            env.ct = invalid.into();
            assert!(env.binding().is_err());
            assert!(env.verify_signature(&key).is_err());
        }
        env.ct = ct;
        env.meta.id = "msg_invalid".into();
        env.sig = id.sign(&env.binding().unwrap()).unwrap();
        assert!(env.verify_signature(&key).is_err());
        let mut json = serde_json::to_value(env).unwrap();
        json["extension"] = true.into();
        assert!(serde_json::from_value::<Envelope>(json).is_err());
    }
}

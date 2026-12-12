//! Signal-style double ratchet over X25519 + HKDF-SHA256 + XChaCha20-Poly1305.
//!
//! Session bootstrap without one-time prekeys: the initiator's first ratchet
//! key is an ephemeral X25519 pair; the responder's published static X25519
//! key (from the [`crate::PublicBundle`], pinned at pairing time) serves as the
//! initial "prekey". The responder completes the session by rotating to a
//! fresh ratchet key before its first send.
//!
//! Each root step binds the conversation ID. Root, chain and message keys
//! use distinct HKDF labels. This custom v1 scheme is not the Signal protocol.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XStaticSecret};

use crate::util::{checked_dh, decode_hex, hkdf, random_key};
use crate::{ArpError, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use zeroize::{Zeroize, Zeroizing};

/// Maximum message keys derived ahead within one chain (lost-message gap).
pub const MAX_SKIP_KEYS_PER_CHAIN: u32 = 512;
/// Maximum skipped message keys held across all chains.
pub const MAX_TOTAL_SKIP_KEYS: usize = 1024;

const INIT_SALT: &[u8] = b"arp/ratchet-init/v1";
const STEP_INFO: &[u8] = b"arp/ratchet-step/v1";
const CHAIN_INFO: &[u8] = b"arp/chain/v1";
const MSG_INFO: &[u8] = b"arp/msg/v1";

/// Ratchet header carried in the clear inside the envelope. Only key material
/// and counters — no content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RatchetHeader {
    /// Sender's current ratchet public key, hex.
    pub dh: String,
    /// Length of the sender's previous sending chain.
    pub pn: u32,
    /// Sender's counter in the current chain.
    pub n: u32,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// A sending chain exists or can be derived from a legacy bootstrap.
    Established,
    /// Responder before the first received header.
    AwaitingBootstrap,
}

type KeyBytes = [u8; 32];
type Skipped = BTreeMap<String, BTreeMap<u32, MessageKey>>;

#[derive(Serialize, Deserialize)]
#[serde(transparent)]
struct MessageKey(KeyBytes);

impl Drop for MessageKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Only fixed-size key material and counters are staged during authentication.
/// Existing skipped keys are never copied to process a message.
#[derive(Clone, Serialize, Deserialize)]
struct Chains {
    role: Role,
    #[serde(with = "crate::ser_hex32_opt")]
    root_key: Option<KeyBytes>,
    #[serde(with = "crate::ser_hex32")]
    dhs_secret: KeyBytes,
    #[serde(with = "crate::ser_hex32")]
    dhs_public: KeyBytes,
    #[serde(with = "crate::ser_hex32_opt")]
    dhr: Option<KeyBytes>,
    #[serde(with = "crate::ser_hex32_opt")]
    cks: Option<KeyBytes>,
    #[serde(with = "crate::ser_hex32_opt")]
    ckr: Option<KeyBytes>,
    ns: u32,
    nr: u32,
    pn: u32,
}

impl Drop for Chains {
    fn drop(&mut self) {
        self.root_key.zeroize();
        self.dhs_secret.zeroize();
        self.cks.zeroize();
        self.ckr.zeroize();
    }
}

/// Persist each successful state advance atomically with the associated
/// outbound ciphertext or inbound record. Preserve the flat v1 JSON layout.
#[derive(Serialize)]
pub struct RatchetState {
    conv: String,
    #[serde(flatten)]
    chains: Chains,
    skipped: Skipped,
    skipped_total: usize,
}

impl<'de> Deserialize<'de> for RatchetState {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        use serde::de::Error;
        #[derive(Deserialize)]
        struct Stored {
            conv: String,
            #[serde(flatten)]
            chains: Chains,
            skipped: Skipped,
            skipped_total: usize,
        }

        let mut state = Stored::deserialize(d)?;
        // Early v1 clients created a bucket for every DH step, even in order.
        state.skipped.retain(|_, keys| !keys.is_empty());
        let total: usize = state.skipped.values().map(BTreeMap::len).sum();
        if total != state.skipped_total || total > MAX_TOTAL_SKIP_KEYS {
            return Err(D::Error::custom("invalid skipped-key journal"));
        }
        let c = &state.chains;
        for (dh, keys) in &state.skipped {
            let dh = decode_hex::<32>(dh).map_err(D::Error::custom)?;
            // The active chain's highest authenticated counter (nr - 1)
            // was consumed. No chain can ever emit counter u32::MAX.
            let upper = if Some(dh) == c.dhr {
                c.nr.saturating_sub(1)
            } else {
                u32::MAX
            };
            if keys.last_key_value().is_some_and(|(&n, _)| n >= upper) {
                return Err(D::Error::custom("invalid skipped-key counter"));
            }
        }
        let valid = match c.role {
            Role::AwaitingBootstrap => {
                c.root_key.is_none()
                    && c.cks.is_none()
                    && c.ckr.is_none()
                    && c.dhr.is_none()
                    && c.ns == 0
                    && c.nr == 0
                    && c.pn == 0
                    && total == 0
            }
            Role::Established => {
                c.root_key.is_some()
                    && c.dhr.is_some()
                    && match (c.cks.is_some(), c.ckr.is_some()) {
                        // Initiator waiting for the first authenticated reply.
                        (true, false) => c.nr == 0 && c.pn == 0 && total == 0,
                        // Legacy responder before its first send.
                        (false, true) => c.nr > 0 && c.ns == 0 && c.pn == 0,
                        (true, true) => c.nr > 0,
                        (false, false) => false,
                    }
            }
        };
        if !valid {
            return Err(D::Error::custom("inconsistent ratchet state"));
        }
        Ok(Self {
            conv: state.conv,
            chains: state.chains,
            skipped: state.skipped,
            skipped_total: total,
        })
    }
}

impl std::fmt::Debug for RatchetState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RatchetState")
            .field("conv", &self.conv)
            .field("role", &self.chains.role)
            .field("ns", &self.chains.ns)
            .field("nr", &self.chains.nr)
            .finish_non_exhaustive()
    }
}

impl RatchetState {
    /// Bootstrap the sending chain with a fresh ephemeral X25519 pair.
    pub fn init_initiator(conv: &str, peer_static: &XPublicKey) -> Result<Self> {
        let ephemeral = XStaticSecret::from(*random_key());
        let mut state = Self::init_responder(conv, &ephemeral);
        let c = &mut state.chains;
        c.cks = Some(c.root_step(conv, peer_static.to_bytes())?);
        c.dhr = Some(peer_static.to_bytes());
        c.role = Role::Established;
        Ok(state)
    }

    /// Responder: the static key is used only for the initial receiving chain.
    pub fn init_responder(conv: &str, my_static: &XStaticSecret) -> Self {
        Self {
            conv: conv.into(),
            chains: Chains {
                role: Role::AwaitingBootstrap,
                root_key: None,
                dhs_secret: my_static.to_bytes(),
                dhs_public: XPublicKey::from(my_static).to_bytes(),
                dhr: None,
                cks: None,
                ckr: None,
                ns: 0,
                nr: 0,
                pn: 0,
            },
            skipped: BTreeMap::new(),
            skipped_total: 0,
        }
    }

    pub fn conversation(&self) -> &str {
        &self.conv
    }

    /// Explicit diagnostic. Recomputing a public key on every load would
    /// add an X25519 multiplication to each otherwise symmetric chain step.
    pub fn validate_keypair(&self) -> Result<()> {
        let secret = XStaticSecret::from(self.chains.dhs_secret);
        if XPublicKey::from(&secret).to_bytes() != self.chains.dhs_public {
            return Err(ArpError::Key("ratchet secret and public key differ".into()));
        }
        Ok(())
    }

    /// True for the initiator until it authenticates the first incoming message.
    pub fn awaiting_peer_reply(&self) -> bool {
        self.chains.role == Role::Established && self.chains.ckr.is_none()
    }

    /// True only after an initiator's first send and before any reply or
    /// further sends. The endpoint reserves that position for pair acceptance.
    pub fn sent_only_bootstrap(&self, peer_static: &XPublicKey) -> bool {
        let c = &self.chains;
        self.awaiting_peer_reply() && c.dhr == Some(peer_static.to_bytes()) && c.ns == 1
    }

    pub fn can_send(&self) -> bool {
        self.chains.role == Role::Established && self.chains.ns < u32::MAX
    }

    /// Advance only after encryption succeeds. A counter never wraps.
    pub fn encrypt(&mut self, plaintext: &[u8], ad: &[u8]) -> Result<(RatchetHeader, Vec<u8>)> {
        let mut c = self.chains.clone();
        if c.role == Role::AwaitingBootstrap {
            return Err(ArpError::Pairing(
                "responder cannot send before receiving the first message".into(),
            ));
        }
        if c.cks.is_none() {
            // A v1 responder saved before its first reply may still have the
            // original static key. Rotate it before deriving the sending key.
            c.rotate_send(&self.conv)?;
        }
        let n = c.ns;
        c.ns = n.checked_add(1).ok_or(ArpError::CounterExhausted)?;
        let key = chain_step(c.cks.as_mut().ok_or(ArpError::Decrypt)?);
        let ct = key.encrypt(plaintext, ad)?;
        let header = RatchetHeader {
            dh: hex::encode(c.dhs_public),
            pn: c.pn,
            n,
        };
        self.chains = c;
        Ok((header, ct))
    }

    /// Call only after authenticating the header under the peer's pinned key.
    /// Any failure leaves both chains and all previously skipped keys intact.
    pub fn decrypt(
        &mut self,
        header: &RatchetHeader,
        ciphertext: &[u8],
        ad: &[u8],
    ) -> Result<Vec<u8>> {
        let dh = decode_hex(&header.dh)?;
        let next = header.n.checked_add(1).ok_or(ArpError::CounterExhausted)?;
        let new_chain = self.chains.dhr != Some(dh);
        if let Some(keys) = self.skipped.get_mut(&header.dh) {
            if let Some(key) = keys.get(&header.n) {
                let pt = key.decrypt(ciphertext, ad)?;
                keys.remove(&header.n);
                if keys.is_empty() {
                    self.skipped.remove(&header.dh);
                }
                self.skipped_total -= 1;
                return Ok(pt);
            }
            // A retired DH chain can only supply a stored skipped key.
            if new_chain {
                return Err(ArpError::Decrypt);
            }
        }

        let total = self.check_skip_budget(header, new_chain)?;
        let mut c = self.chains.clone();
        let mut pending = BTreeMap::new();
        if new_chain {
            c.skip(header.pn, &mut pending)?;
            c.ckr = Some(c.root_step(&self.conv, dh)?);
            c.dhr = Some(dh);
            c.nr = 0;
            c.role = Role::Established;
        }
        c.skip(header.n, &mut pending)?;
        let key = chain_step(c.ckr.as_mut().ok_or(ArpError::Decrypt)?);
        let pt = key.decrypt(ciphertext, ad)?;
        c.nr = next;
        if new_chain {
            c.rotate_send(&self.conv)?;
        }

        self.chains = c;
        for (dh, mut keys) in pending {
            self.skipped.entry(dh).or_default().append(&mut keys);
        }
        self.skipped_total = total;
        Ok(pt)
    }

    /// Check both sides of a DH transition before deriving even the first
    /// skipped key. A deferred envelope may be presented repeatedly.
    fn check_skip_budget(&self, header: &RatchetHeader, new_chain: bool) -> Result<usize> {
        let c = &self.chains;
        if c.ckr.is_none() && (!new_chain || header.pn != 0) {
            return Err(ArpError::Decrypt);
        }
        let gaps = if new_chain {
            [
                header.pn.checked_sub(c.nr).ok_or(ArpError::Decrypt)?,
                header.n,
            ]
        } else {
            [0, header.n.checked_sub(c.nr).ok_or(ArpError::Decrypt)?]
        };
        let mut total = self.skipped_total;
        for gap in gaps {
            if gap > MAX_SKIP_KEYS_PER_CHAIN {
                return Err(ArpError::SkipGap(gap, MAX_SKIP_KEYS_PER_CHAIN));
            }
            total += gap as usize;
        }
        if total > MAX_TOTAL_SKIP_KEYS {
            return Err(ArpError::SkipBudget);
        }
        Ok(total)
    }
}

impl Chains {
    /// v1 root and chain are the two halves of HKDF(salt, DH || conv, STEP_INFO).
    fn root_step(&mut self, conv: &str, peer: KeyBytes) -> Result<KeyBytes> {
        let secret = XStaticSecret::from(self.dhs_secret);
        let shared = checked_dh(&secret, &XPublicKey::from(peer))?;
        let salt = self
            .root_key
            .as_ref()
            .map_or(INIT_SALT, |root| root.as_slice());
        let mut output = Zeroizing::new([0; 64]);
        hkdf(
            salt,
            &[shared.as_bytes(), conv.as_bytes()],
            STEP_INFO,
            &mut *output,
        );
        let mut root = [0; 32];
        let mut chain = [0; 32];
        root.copy_from_slice(&output[..32]);
        chain.copy_from_slice(&output[32..]);
        self.root_key = Some(root);
        Ok(chain)
    }

    fn rotate_send(&mut self, conv: &str) -> Result<()> {
        let dhs = XStaticSecret::from(*random_key());
        self.dhs_public = XPublicKey::from(&dhs).to_bytes();
        self.dhs_secret = dhs.to_bytes();
        self.cks = Some(self.root_step(conv, self.dhr.ok_or(ArpError::Decrypt)?)?);
        self.pn = self.ns;
        self.ns = 0;
        Ok(())
    }

    /// Derive a range already checked by RatchetState::check_skip_budget.
    fn skip(&mut self, until: u32, pending: &mut Skipped) -> Result<()> {
        if until == self.nr {
            return Ok(());
        }
        let chain = self.ckr.as_mut().ok_or(ArpError::Decrypt)?;
        let dh = hex::encode(self.dhr.ok_or(ArpError::Decrypt)?);
        let keys = pending.entry(dh).or_default();
        for n in self.nr..until {
            keys.insert(n, chain_step(chain));
        }
        self.nr = until;
        Ok(())
    }
}

fn chain_step(chain: &mut KeyBytes) -> MessageKey {
    let mut output = Zeroizing::new([0; 64]);
    hkdf(chain, &[chain], CHAIN_INFO, &mut *output);
    chain.copy_from_slice(&output[..32]);
    let mut key = MessageKey([0; 32]);
    key.0.copy_from_slice(&output[32..]);
    key
}

impl MessageKey {
    fn cipher(&self) -> (XChaCha20Poly1305, XNonce) {
        let mut output = Zeroizing::new([0; 56]);
        hkdf(&self.0, &[&self.0], MSG_INFO, &mut *output);
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&output[..32]));
        (cipher, XNonce::clone_from_slice(&output[32..]))
    }

    fn encrypt(&self, msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let (cipher, nonce) = self.cipher();
        cipher
            .encrypt(&nonce, Payload { msg, aad })
            .map_err(|_| ArpError::Encrypt)
    }

    fn decrypt(&self, msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let (cipher, nonce) = self.cipher();
        cipher
            .decrypt(&nonce, Payload { msg, aad })
            .map_err(|_| ArpError::Decrypt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ad_of(parts: &[&str]) -> Vec<u8> {
        parts.join("|").into_bytes()
    }

    fn setup() -> (RatchetState, RatchetState) {
        let b_static = XStaticSecret::from(*random_key());
        let b_pub = XPublicKey::from(&b_static);
        let sa = RatchetState::init_initiator("conv_test", &b_pub).unwrap();
        let sb = RatchetState::init_responder("conv_test", &b_static);
        (sa, sb)
    }

    const A2B: &[&str] = &["conv_test", "dev_a", "dev_b"];
    const B2A: &[&str] = &["conv_test", "dev_b", "dev_a"];

    #[test]
    fn basic_bidirectional_exchange() {
        let (mut sa, mut sb) = setup();
        let (h, ct) = sa
            .encrypt(b"hello bob", &ad_of(&[A2B[0], A2B[1], A2B[2], "m1"]))
            .unwrap();
        assert_eq!(
            sb.decrypt(&h, &ct, &ad_of(&[A2B[0], A2B[1], A2B[2], "m1"]))
                .unwrap(),
            b"hello bob"
        );
        let (h2, ct2) = sb
            .encrypt(b"hello alice", &ad_of(&[B2A[0], B2A[1], B2A[2], "m2"]))
            .unwrap();
        assert_eq!(
            sa.decrypt(&h2, &ct2, &ad_of(&[B2A[0], B2A[1], B2A[2], "m2"]))
                .unwrap(),
            b"hello alice"
        );
        let (h3, ct3) = sa
            .encrypt(b"again", &ad_of(&[A2B[0], A2B[1], A2B[2], "m3"]))
            .unwrap();
        assert_eq!(
            sb.decrypt(&h3, &ct3, &ad_of(&[A2B[0], A2B[1], A2B[2], "m3"]))
                .unwrap(),
            b"again"
        );
    }

    #[test]
    fn responder_cannot_send_before_receiving() {
        let (_, mut sb) = setup();
        assert!(sb.encrypt(b"x", b"").is_err());
        assert!(!sb.can_send());
    }

    #[test]
    fn initiator_waits_for_an_authenticated_reply() {
        let (mut a, mut b) = setup();
        assert!(a.awaiting_peer_reply());
        assert!(!b.awaiting_peer_reply());
        let (h, ct) = a.encrypt(b"first", b"").unwrap();
        b.decrypt(&h, &ct, b"").unwrap();
        a.encrypt(b"another", b"").unwrap();
        let (h, ct) = b.encrypt(b"reply", b"").unwrap();
        assert!(a.decrypt(&h, &ct, b"wrong").is_err());
        assert!(a.awaiting_peer_reply());
        a.decrypt(&h, &ct, b"").unwrap();
        assert!(!a.awaiting_peer_reply());
        a.validate_keypair().unwrap();
        b.validate_keypair().unwrap();
    }

    #[test]
    fn keypair_check_identifies_an_inconsistent_local_key() {
        let (a, _) = setup();
        let mut saved = serde_json::to_value(a).unwrap();
        saved["dhs_public"] = hex::encode([0; 32]).into();
        let state: RatchetState = serde_json::from_value(saved).unwrap();
        assert!(matches!(state.validate_keypair(), Err(ArpError::Key(_))));
    }

    #[test]
    fn out_of_order_within_chain() {
        let (mut sa, mut sb) = setup();
        let mut msgs = Vec::new();
        for i in 0..4 {
            let ad = ad_of(&[A2B[0], A2B[1], A2B[2], &format!("m{i}")]);
            msgs.push((sa.encrypt(format!("n{i}").as_bytes(), &ad).unwrap(), ad));
        }
        for idx in [2, 0, 3, 1] {
            let ((h, ct), ad) = &msgs[idx];
            let pt = sb.decrypt(h, ct, ad).unwrap();
            assert_eq!(pt, format!("n{idx}").as_bytes());
        }
    }

    #[test]
    fn out_of_order_across_dh_ratchet() {
        let (mut sa, mut sb) = setup();
        let m1 = sa
            .encrypt(b"1", &ad_of(&[A2B[0], A2B[1], A2B[2], "1"]))
            .unwrap();
        sb.decrypt(&m1.0, &m1.1, &ad_of(&[A2B[0], A2B[1], A2B[2], "1"]))
            .unwrap();
        let m2 = sb
            .encrypt(b"r1", &ad_of(&[B2A[0], B2A[1], B2A[2], "r1"]))
            .unwrap();
        sa.decrypt(&m2.0, &m2.1, &ad_of(&[B2A[0], B2A[1], B2A[2], "r1"]))
            .unwrap();
        // Alice now sends under a new chain (post receive-ratchet).
        let m3 = sa
            .encrypt(b"3", &ad_of(&[A2B[0], A2B[1], A2B[2], "3"]))
            .unwrap();
        let m4 = sa
            .encrypt(b"4", &ad_of(&[A2B[0], A2B[1], A2B[2], "4"]))
            .unwrap();
        assert_eq!(
            sb.decrypt(&m4.0, &m4.1, &ad_of(&[A2B[0], A2B[1], A2B[2], "4"]))
                .unwrap(),
            b"4"
        );
        assert_eq!(
            sb.decrypt(&m3.0, &m3.1, &ad_of(&[A2B[0], A2B[1], A2B[2], "3"]))
                .unwrap(),
            b"3"
        );
    }

    #[test]
    fn duplicate_decrypt_fails() {
        let (mut sa, mut sb) = setup();
        let ad = ad_of(&[A2B[0], A2B[1], A2B[2], "m"]);
        let (h, ct) = sa.encrypt(b"once", &ad).unwrap();
        assert!(sb.decrypt(&h, &ct, &ad).is_ok());
        assert!(sb.decrypt(&h, &ct, &ad).is_err());
    }

    #[test]
    fn tampered_ciphertext_or_ad_fails() {
        let (mut sa, mut sb) = setup();
        let ad = ad_of(&[A2B[0], A2B[1], A2B[2], "m"]);
        let (h, mut ct) = sa.encrypt(b"payload", &ad).unwrap();
        ct[0] ^= 1;
        assert!(sb.decrypt(&h, &ct, &ad).is_err());
        let (h2, ct2) = sa.encrypt(b"payload2", &ad).unwrap();
        let wrong = ad_of(&[A2B[0], A2B[1], A2B[2], "OTHER"]);
        assert!(sb.decrypt(&h2, &ct2, &wrong).is_err());
    }

    #[test]
    fn wrong_conversation_fails() {
        // Keep the DH keys and AAD identical to isolate the root KDF binding.
        let (mut a, mut b) = setup();
        let mut wrong =
            RatchetState::init_responder("conv_other", &XStaticSecret::from(b.chains.dhs_secret));
        let (h, ct) = a.encrypt(b"x", b"same").unwrap();
        assert!(wrong.decrypt(&h, &ct, b"same").is_err());
        assert_eq!(b.decrypt(&h, &ct, b"same").unwrap(), b"x");
    }

    #[test]
    fn state_persistence_roundtrip() {
        let (mut sa, mut sb) = setup();
        let m1 = sa
            .encrypt(b"1", &ad_of(&[A2B[0], A2B[1], A2B[2], "1"]))
            .unwrap();
        sb.decrypt(&m1.0, &m1.1, &ad_of(&[A2B[0], A2B[1], A2B[2], "1"]))
            .unwrap();
        // Restart both sides from serialized state.
        let sa_json = serde_json::to_string(&sa).unwrap();
        let sb_json = serde_json::to_string(&sb).unwrap();
        let mut sa2: RatchetState = serde_json::from_str(&sa_json).unwrap();
        let mut sb2: RatchetState = serde_json::from_str(&sb_json).unwrap();
        let m2 = sb2
            .encrypt(b"reply", &ad_of(&[B2A[0], B2A[1], B2A[2], "r"]))
            .unwrap();
        assert_eq!(
            sa2.decrypt(&m2.0, &m2.1, &ad_of(&[B2A[0], B2A[1], B2A[2], "r"]))
                .unwrap(),
            b"reply"
        );
        let m3 = sa2
            .encrypt(b"more", &ad_of(&[A2B[0], A2B[1], A2B[2], "2"]))
            .unwrap();
        assert_eq!(
            sb2.decrypt(&m3.0, &m3.1, &ad_of(&[A2B[0], A2B[1], A2B[2], "2"]))
                .unwrap(),
            b"more"
        );
    }

    #[test]
    fn stale_snapshot_cannot_read_post_ratchet_traffic() {
        let (mut sa, mut sb) = setup();
        let m1 = sa
            .encrypt(b"1", &ad_of(&[A2B[0], A2B[1], A2B[2], "1"]))
            .unwrap();
        sb.decrypt(&m1.0, &m1.1, &ad_of(&[A2B[0], A2B[1], A2B[2], "1"]))
            .unwrap();
        // Snapshot Alice's pre-ratchet state ("disk backup of old state").
        let stale_json = serde_json::to_string(&sa).unwrap();

        let m2 = sb
            .encrypt(b"r", &ad_of(&[B2A[0], B2A[1], B2A[2], "r"]))
            .unwrap();
        sa.decrypt(&m2.0, &m2.1, &ad_of(&[B2A[0], B2A[1], B2A[2], "r"]))
            .unwrap();
        let m3 = sa
            .encrypt(b"secret", &ad_of(&[A2B[0], A2B[1], A2B[2], "3"]))
            .unwrap();

        let mut stale: RatchetState = serde_json::from_str(&stale_json).unwrap();
        // The old sender snapshot cannot derive its own next sending chain
        // after replaying the responder's DH step: it rotates independently.
        stale
            .decrypt(&m2.0, &m2.1, &ad_of(&[B2A[0], B2A[1], B2A[2], "r"]))
            .unwrap();
        assert_ne!(stale.chains.dhs_public, sa.chains.dhs_public);
        let mut wrong_chain = stale.chains.cks.unwrap();
        assert!(chain_step(&mut wrong_chain)
            .decrypt(&m3.1, &ad_of(&[A2B[0], A2B[1], A2B[2], "3"]))
            .is_err());
        assert_eq!(
            sb.decrypt(&m3.0, &m3.1, &ad_of(&[A2B[0], A2B[1], A2B[2], "3"]))
                .unwrap(),
            b"secret"
        );
    }

    #[test]
    fn oversized_gap_fails_closed() {
        let (mut a, mut b) = setup();
        let (mut h, ct) = a.encrypt(b"x", b"").unwrap();
        h.n = MAX_SKIP_KEYS_PER_CHAIN + 1;
        assert!(matches!(
            b.decrypt(&h, &ct, b""),
            Err(ArpError::SkipGap(..))
        ));
        h.n = 0;
        assert_eq!(b.decrypt(&h, &ct, b"").unwrap(), b"x");
    }

    #[test]
    fn both_gaps_are_checked_before_the_dh_step() {
        let (mut a, mut b) = setup();
        let delayed = a.encrypt(b"late", b"").unwrap();
        let (h, ct) = a.encrypt(b"prompt", b"").unwrap();
        b.decrypt(&h, &ct, b"").unwrap();
        assert_eq!(b.skipped_total, 1);

        // A non-contributory key makes it observable whether the DH step ran.
        let mut transition = RatchetHeader {
            dh: hex::encode([0; 32]),
            pn: b.chains.nr + MAX_SKIP_KEYS_PER_CHAIN,
            n: MAX_SKIP_KEYS_PER_CHAIN,
        };
        assert!(matches!(
            b.decrypt(&transition, b"", b""),
            Err(ArpError::SkipBudget)
        ));
        transition.n += 1;
        assert!(matches!(
            b.decrypt(&transition, b"", b""),
            Err(ArpError::SkipGap(..))
        ));
        assert_eq!(b.decrypt(&delayed.0, &delayed.1, b"").unwrap(), b"late");
        transition.n -= 1;
        assert!(matches!(
            b.decrypt(&transition, b"", b""),
            Err(ArpError::Key(_))
        ));
        assert!(b.skipped.is_empty());
    }

    #[test]
    fn alternating_ordered_traffic_never_creates_skip_buckets() {
        let (mut a, mut b) = setup();
        for _ in 0..32 {
            let (h, ct) = a.encrypt(b"x", b"").unwrap();
            b.decrypt(&h, &ct, b"").unwrap();
            assert!(b.skipped.is_empty());
            std::mem::swap(&mut a, &mut b);
        }
    }

    #[test]
    fn legacy_responder_can_still_send_its_first_reply() {
        let (mut a, b) = setup();
        let (header, _) = a.encrypt(b"first", b"").unwrap();
        let mut legacy = serde_json::to_value(&b).unwrap();
        legacy["role"] = "Established".into();
        legacy["dhr"] = header.dh.into();
        legacy["root_key"] = hex::encode(a.chains.root_key.unwrap()).into();
        legacy["ckr"] = hex::encode(a.chains.cks.unwrap()).into();
        legacy["nr"] = 1.into();
        let mut restored: RatchetState = serde_json::from_value(legacy).unwrap();
        assert!(restored.can_send());
        let (h, ct) = restored.encrypt(b"reply", b"").unwrap();
        assert_ne!(h.dh, hex::encode(b.chains.dhs_public));
        assert_eq!(a.decrypt(&h, &ct, b"").unwrap(), b"reply");
    }

    #[test]
    fn bootstrap_matches_independent_v1_vectors() {
        // RFC 7748 §6.1 Alice and Bob. Ciphertexts computed independently
        // with Go crypto/ecdh, crypto/hkdf and x/crypto/chacha20poly1305.
        // Reproduce using HKDF-SHA256(salt, ikm, info, length):
        // C = HKDF(INIT_SALT, X25519(Alice, Bob) || "conv_test", STEP_INFO, 64)[32:]
        // For each n, C || M = HKDF(C, C, CHAIN_INFO, 64), then
        // key || nonce = HKDF(M, M, MSG_INFO, 56). Encrypt "hello arp"
        // with that 32-byte key and 24-byte nonce, using AAD "metadata".
        let bob = XStaticSecret::from(
            decode_hex::<32>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                .unwrap(),
        );
        let mut state = RatchetState::init_responder("conv_test", &bob);
        let mut header = RatchetHeader {
            dh: "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a".into(),
            pn: 0,
            n: 0,
        };
        for (n, hex_ct) in [
            "9d141ca5ee7279b9c457c1cee2cced3e94a5ae340bcf598d93",
            "1ea8413400e319f6dae1dbbd74654f3d1d6f7ba9056a23ea93",
            "ce930f5c89d5e8b8e6c3e6713883a627e62abd361ac782b381",
        ]
        .iter()
        .enumerate()
        {
            header.n = n as u32;
            let ct = hex::decode(hex_ct).unwrap();
            assert_eq!(
                state.decrypt(&header, &ct, b"metadata").unwrap(),
                b"hello arp"
            );
        }
        assert_eq!(
            hex::encode(state.chains.ckr.unwrap()),
            "401ef9951be67a65c40e2c6772e796b6f340472bee7f533c2b1113f6c239ab18"
        );
    }

    #[test]
    fn non_contributory_dh_is_never_used() {
        let (mut a, mut b) = setup();
        let (header, ct) = a.encrypt(b"ok", b"").unwrap();
        let before = serde_json::to_vec(&b).unwrap();
        for first in [0, 1] {
            let mut weak = [0; 32];
            weak[0] = first;
            assert!(matches!(
                RatchetState::init_initiator("conv_test", &XPublicKey::from(weak)),
                Err(ArpError::Key(_))
            ));
            let invalid = RatchetHeader {
                dh: hex::encode(weak),
                ..header.clone()
            };
            assert!(matches!(
                b.decrypt(&invalid, &ct, b""),
                Err(ArpError::Key(_))
            ));
            assert_eq!(serde_json::to_vec(&b).unwrap(), before);
        }
        assert_eq!(b.decrypt(&header, &ct, b"").unwrap(), b"ok");
        assert!(b.can_send());
    }

    #[test]
    fn failed_authentication_rolls_back_skips_and_dh_steps() {
        let (mut a, mut b) = setup();
        let (h, ct) = a.encrypt(b"first", b"").unwrap();
        let before = serde_json::to_vec(&b).unwrap();
        assert!(b.decrypt(&h, &ct, b"wrong").is_err());
        assert_eq!(serde_json::to_vec(&b).unwrap(), before);
        b.decrypt(&h, &ct, b"").unwrap();
        let old = a.encrypt(b"late", b"").unwrap();
        let (h, ct) = b.encrypt(b"reply", b"").unwrap();
        a.decrypt(&h, &ct, b"").unwrap();
        let new = a.encrypt(b"later", b"").unwrap();
        let (h, ct) = a.encrypt(b"latest", b"").unwrap();
        let before = serde_json::to_vec(&b).unwrap();
        assert!(b.decrypt(&h, &ct, b"wrong").is_err());
        assert_eq!(serde_json::to_vec(&b).unwrap(), before);
        assert_eq!(b.decrypt(&h, &ct, b"").unwrap(), b"latest");
        assert_eq!(b.skipped_total, 2);
        assert_eq!(b.skipped.len(), 2);
        let before = serde_json::to_vec(&b).unwrap();
        let mut b: RatchetState = serde_json::from_slice(&before).unwrap();
        assert!(b.decrypt(&old.0, &old.1, b"wrong").is_err());
        assert_eq!(serde_json::to_vec(&b).unwrap(), before);
        assert_eq!(b.decrypt(&old.0, &old.1, b"").unwrap(), b"late");
        assert_eq!(b.decrypt(&new.0, &new.1, b"").unwrap(), b"later");
        assert!(b.skipped.is_empty());
        assert_eq!(b.skipped_total, 0);
        assert!(b.decrypt(&old.0, &old.1, b"").is_err());
    }

    #[test]
    fn counter_exhaustion_does_not_advance_the_chain() {
        let (mut a, mut b) = setup();
        a.chains.ns = u32::MAX;
        assert!(!a.can_send());
        let before = serde_json::to_vec(&a).unwrap();
        assert!(matches!(
            a.encrypt(b"overflow", b""),
            Err(ArpError::CounterExhausted)
        ));
        assert_eq!(serde_json::to_vec(&a).unwrap(), before);
        let header = RatchetHeader {
            dh: hex::encode(a.chains.dhs_public),
            pn: 0,
            n: u32::MAX,
        };
        let before = serde_json::to_vec(&b).unwrap();
        assert!(matches!(
            b.decrypt(&header, b"", b""),
            Err(ArpError::CounterExhausted)
        ));
        assert_eq!(serde_json::to_vec(&b).unwrap(), before);
    }

    #[test]
    fn skip_budget_can_be_reclaimed_without_losing_in_order_traffic() {
        let (mut a, mut b) = setup();
        let mut send_batch = |n| {
            (0..n)
                .map(|_| a.encrypt(b"x", b"").unwrap())
                .last()
                .unwrap()
        };
        let first = send_batch(1);
        for count in [MAX_SKIP_KEYS_PER_CHAIN, MAX_SKIP_KEYS_PER_CHAIN + 1] {
            let (h, ct) = send_batch(count);
            b.decrypt(&h, &ct, b"").unwrap();
        }
        assert_eq!(b.skipped_total, MAX_TOTAL_SKIP_KEYS);
        let (h, ct) = send_batch(1);
        b.decrypt(&h, &ct, b"").unwrap();
        let (h, ct) = send_batch(2);
        assert!(matches!(b.decrypt(&h, &ct, b""), Err(ArpError::SkipBudget)));
        b.decrypt(&first.0, &first.1, b"").unwrap();
        assert_eq!(b.decrypt(&h, &ct, b"").unwrap(), b"x");
        assert_eq!(b.skipped_total, MAX_TOTAL_SKIP_KEYS);
    }

    #[test]
    fn persisted_state_compacts_legacy_empty_chains_and_checks_counts() {
        let (a, _) = setup();
        let mut value = serde_json::to_value(a).unwrap();
        value["skipped"][hex::encode([3; 32])] = serde_json::json!({});
        let restored: RatchetState = serde_json::from_value(value.clone()).unwrap();
        assert!(restored.skipped.is_empty());
        value["skipped_total"] = 1.into();
        assert!(serde_json::from_value::<RatchetState>(value.clone()).is_err());
        value["skipped_total"] = 0.into();
        value["root_key"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<RatchetState>(value).is_err());
    }

    #[test]
    fn impossible_persisted_counters_are_rejected() {
        let (mut a, mut b) = setup();
        let mut initial = serde_json::to_value(&a).unwrap();
        initial["pn"] = 1.into();
        assert!(serde_json::from_value::<RatchetState>(initial).is_err());

        a.encrypt(b"late", b"").unwrap();
        let (h, ct) = a.encrypt(b"prompt", b"").unwrap();
        b.decrypt(&h, &ct, b"").unwrap();
        let saved = serde_json::to_value(&b).unwrap();
        let key = saved["skipped"][&h.dh]["0"].clone();
        for (dh, n) in [
            (&h.dh, h.n),
            (&h.dh, b.chains.nr),
            (&hex::encode([42; 32]), u32::MAX),
        ] {
            let mut invalid = saved.clone();
            invalid["skipped"] = serde_json::json!({(dh): {(n.to_string()): key}});
            assert!(serde_json::from_value::<RatchetState>(invalid).is_err());
        }
        let mut missing_chain = saved;
        missing_chain["ckr"] = serde_json::Value::Null;
        missing_chain["nr"] = 0.into();
        assert!(serde_json::from_value::<RatchetState>(missing_chain).is_err());
    }
}

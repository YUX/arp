use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XStaticSecret};
use zeroize::Zeroize;

use crate::util::{
    canonical, checked_dh, decode_hex, is_hex, random_bytes, random_key, sha256, verify,
};
use crate::{ArpError, Result, PROTOCOL_VERSION};

/// Human-comparable identity fingerprint: SHA-256 over the canonical public
/// bundle, shown as 8 groups of 8 hex characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Fingerprint(pub String);

impl Fingerprint {
    /// The v1 transcript uses the two full hex fingerprints in sorted order.
    pub fn conversation_with(&self, other: &Self) -> String {
        let (a, b) = (self.0.as_bytes(), other.0.as_bytes());
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let digest = Sha256::new()
            .chain_update(b"arp/conv/v1|")
            .chain_update(lo)
            .chain_update(b"|")
            .chain_update(hi)
            .finalize();
        format!("conv_{}", hex::encode(&digest[..12]))
    }

    pub fn display(&self) -> String {
        self.0
            .as_bytes()
            .chunks(8)
            .map(|c| String::from_utf8_lossy(c).to_string())
            .collect::<Vec<_>>()
            .join(" ")
            .to_uppercase()
    }
}

/// Stable, derivable device identifier: `dev_` + first 16 hex chars of the
/// fingerprint. Derived from key material, never self-reported.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub String);

impl DeviceId {
    pub fn from_fingerprint(fp: &Fingerprint) -> Self {
        DeviceId(format!("dev_{:.16}", fp.0))
    }

    pub fn is_valid(device: &str) -> bool {
        device.strip_prefix("dev_").is_some_and(|s| is_hex(s, 8))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Public half of a device identity. The Ed25519 key signs bundles, invites,
/// and envelopes; the X25519 key bootstraps the first ratchet.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicBundle {
    pub v: u32,
    /// Ed25519 verifying key, 32 raw bytes hex.
    pub sig_key: String,
    /// X25519 static public key, 32 raw bytes hex.
    pub dh_key: String,
    pub created: u64,
    /// Signature over the canonical bundle with self_sig set to the empty string.
    pub self_sig: String,
}

impl PublicBundle {
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(hex::encode(sha256(&canonical(self))))
    }

    pub fn device_id(&self) -> DeviceId {
        DeviceId::from_fingerprint(&self.fingerprint())
    }

    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        Ok(VerifyingKey::from_bytes(&decode_hex(&self.sig_key)?)?)
    }

    pub fn x25519_public(&self) -> Result<XPublicKey> {
        Ok(XPublicKey::from(decode_hex::<32>(&self.dh_key)?))
    }

    /// Verify the publisher's signature binding these public keys. Anyone can
    /// replay a public bundle. Enrollment and pinning remain separate concerns.
    pub fn verify_self(&self) -> Result<()> {
        if self.v != PROTOCOL_VERSION {
            return Err(ArpError::Malformed(format!("bundle version {}", self.v)));
        }
        let verifying = self.verifying_key()?;
        let dh = self.x25519_public()?;
        let unsigned = PublicBundle {
            v: self.v,
            sig_key: self.sig_key.clone(),
            dh_key: self.dh_key.clone(),
            created: self.created,
            self_sig: String::new(),
        };
        verify(&verifying, &canonical(&unsigned), &self.self_sig)?;
        // A fixed clamped scalar suffices to reject low-order public keys
        // before enrollment. Each actual DH also checks its own result.
        checked_dh(&XStaticSecret::from([0; 32]), &dh)?;
        Ok(())
    }
}

/// Secret device identity. Never leaves the endpoint; never serialized into
/// envelopes, logs, or relay state.
#[derive(Serialize, Deserialize)]
pub struct IdentityKeys {
    /// Derive the verifying key once on load. Persist only the v1 seed.
    #[serde(rename = "signing_seed_hex", with = "signing_seed")]
    signing: SigningKey,
    /// 32-byte X25519 static secret, hex.
    #[serde(with = "crate::ser_hex32")]
    dh_secret_hex: [u8; 32],
    pub bundle: PublicBundle,
}

mod signing_seed {
    use ed25519_dalek::SigningKey;
    use serde::{Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(key: &SigningKey, s: S) -> Result<S::Ok, S::Error> {
        crate::ser_hex32::serialize(key.as_bytes(), s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SigningKey, D::Error> {
        let seed = Zeroizing::new(crate::ser_hex32::deserialize(d)?);
        Ok(SigningKey::from_bytes(&seed))
    }
}

impl Drop for IdentityKeys {
    fn drop(&mut self) {
        // Dalek's SigningKey zeroizes its seed on drop.
        self.dh_secret_hex.zeroize();
    }
}

// Manual Debug to avoid leaking secrets in traces.
impl std::fmt::Debug for IdentityKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityKeys")
            .field("device", &self.bundle.device_id().0)
            .finish_non_exhaustive()
    }
}

impl IdentityKeys {
    pub fn generate() -> Self {
        let signing = SigningKey::from_bytes(&random_key());
        let dh = XStaticSecret::from(*random_key());
        let dh_public = XPublicKey::from(&dh);
        let mut bundle = PublicBundle {
            v: PROTOCOL_VERSION,
            sig_key: hex::encode(signing.verifying_key().to_bytes()),
            dh_key: hex::encode(dh_public.as_bytes()),
            created: crate::util::now(),
            self_sig: String::new(),
        };
        let sig = signing.sign(&canonical(&bundle));
        bundle.self_sig = hex::encode(sig.to_bytes());
        IdentityKeys {
            signing,
            dh_secret_hex: dh.to_bytes(),
            bundle,
        }
    }

    /// Check both secret/public bindings before opening persistent state.
    pub fn validate(&self) -> Result<()> {
        self.bundle.verify_self()?;
        if self.signing.verifying_key() != self.bundle.verifying_key()?
            || XPublicKey::from(&self.dh_secret()?) != self.bundle.x25519_public()?
        {
            return Err(ArpError::Key(
                "identity keys do not match public bundle".into(),
            ));
        }
        Ok(())
    }

    pub fn signing(&self) -> Result<SigningKey> {
        Ok(self.signing.clone())
    }

    pub fn device_id(&self) -> DeviceId {
        self.bundle.device_id()
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.bundle.fingerprint()
    }

    pub fn dh_secret(&self) -> Result<XStaticSecret> {
        Ok(XStaticSecret::from(self.dh_secret_hex))
    }

    pub fn sign(&self, msg: &[u8]) -> Result<String> {
        Ok(hex::encode(self.signing.sign(msg).to_bytes()))
    }

    /// Stable conversation id for an ordered pair of fingerprints.
    pub fn conversation_with(&self, peer: &PublicBundle) -> String {
        self.fingerprint().conversation_with(&peer.fingerprint())
    }

    pub fn random_token_hex(n: usize) -> String {
        hex::encode(random_bytes(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_seed_roundtrips_and_signs_identically() {
        let id = IdentityKeys::generate();
        let seed = id.signing().unwrap().to_bytes();
        let legacy = serde_json::json!({
            "signing_seed_hex": hex::encode(seed),
            "dh_secret_hex": hex::encode(id.dh_secret().unwrap().as_bytes()),
            "bundle": id.bundle,
        });
        let restored: IdentityKeys = serde_json::from_value(legacy.clone()).unwrap();
        restored.validate().unwrap();
        assert!(serde_json::to_value(&restored).unwrap() == legacy);
        for message in [b"".as_slice(), b"first", b"second"] {
            let old = SigningKey::from_bytes(&seed).sign(message);
            assert_eq!(restored.sign(message).unwrap(), hex::encode(old.to_bytes()));
        }
    }

    #[test]
    fn bundle_roundtrip_and_fingerprint_stability() {
        let id = IdentityKeys::generate();
        let json = serde_json::to_string(&id.bundle).unwrap();
        let back: PublicBundle = serde_json::from_str(&json).unwrap();
        assert_eq!(id.bundle.fingerprint(), back.fingerprint());
        assert!(back.verify_self().is_ok());
        assert_eq!(id.bundle.device_id().0.len(), 20);
    }

    #[test]
    fn tampered_bundle_fails_self_verification() {
        let id = IdentityKeys::generate();
        let mut b = id.bundle.clone();
        b.dh_key = hex::encode([7u8; 32]);
        assert!(b.verify_self().is_err());
    }

    #[test]
    fn signed_low_order_keys_and_mismatched_secrets_are_rejected() {
        let id = IdentityKeys::generate();
        let mut bad = id.bundle.clone();
        bad.dh_key = hex::encode([0u8; 32]);
        bad.self_sig.clear();
        bad.self_sig = id.sign(&canonical(&bad)).unwrap();
        assert!(matches!(bad.verify_self(), Err(ArpError::Key(_))));

        for field in ["signing_seed_hex", "dh_secret_hex"] {
            let mut encoded = serde_json::to_value(&id).unwrap();
            let mut restored: IdentityKeys = serde_json::from_value(encoded.clone()).unwrap();
            restored.validate().unwrap();
            encoded[field] = hex::encode([1u8; 32]).into();
            restored = serde_json::from_value(encoded).unwrap();
            assert!(restored.validate().is_err());
        }
    }

    #[test]
    fn conversation_id_is_symmetric() {
        let low = Fingerprint("00".repeat(32));
        let high = Fingerprint("ff".repeat(32));
        assert_eq!(
            high.conversation_with(&low),
            "conv_db139c0d4dd9810c9b3d0c36"
        );
        let a = IdentityKeys::generate();
        let b = IdentityKeys::generate();
        assert_eq!(
            a.conversation_with(&b.bundle),
            b.conversation_with(&a.bundle)
        );
        assert_ne!(
            a.conversation_with(&b.bundle),
            a.conversation_with(&a.bundle)
        );
    }
}

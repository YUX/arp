use sha2::{Digest, Sha256};

use crate::{ArpError, Result};

/// Wire identifiers and fixed-size keys use canonical lowercase hex.
pub fn is_hex(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn decode_hex<const N: usize>(s: &str) -> Result<[u8; N]> {
    if !is_hex(s, N) {
        return Err(ArpError::Malformed(format!(
            "expected {N} bytes of lowercase hex"
        )));
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(s, &mut bytes)?;
    Ok(bytes)
}

pub fn verify(key: &ed25519_dalek::VerifyingKey, message: &[u8], signature: &str) -> Result<()> {
    let signature = ed25519_dalek::Signature::from_bytes(&decode_hex(signature)?);
    key.verify_strict(message, &signature)
        .map_err(|_| ArpError::Signature("invalid Ed25519 signature".into()))
}

/// Canonical byte encoding used for signatures and AEAD associated data.
///
/// `serde_json` serializes structs in declared field order, so this is stable
/// for a given `PROTOCOL_VERSION` and struct definition. Cross-implementation
/// canonicalization (e.g. a Go or Python client) must reproduce this exact
/// field order; the wire profile pins it.
pub fn canonical<T: serde::Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).expect("canonical serialization cannot fail for wire types")
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

/// HKDF-SHA256 extract+expand in one call.
pub fn hkdf(salt: &[u8], ikm: &[&[u8]], info: &[u8], okm: &mut [u8]) {
    let mut extract = hkdf::HkdfExtract::<Sha256>::new(Some(salt));
    for part in ikm {
        extract.input_ikm(part);
    }
    let (mut prk, hk) = extract.finalize();
    zeroize::Zeroize::zeroize(prk.as_mut_slice());
    hk.expand(info, okm)
        .expect("HKDF-SHA256 output length is valid");
}

/// Keep key generation independent of the crypto libraries' rand_core versions.
pub fn random_key() -> zeroize::Zeroizing<[u8; 32]> {
    use rand::RngCore;
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *seed);
    seed
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    use rand::RngCore;
    let mut buf = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}

/// Current unix time in seconds.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// RFC 7748 §6.1. Reject a non-contributory exchange before using any key.
pub fn checked_dh(
    secret: &x25519_dalek::StaticSecret,
    public: &x25519_dalek::PublicKey,
) -> Result<x25519_dalek::SharedSecret> {
    let shared = secret.diffie_hellman(public);
    if !shared.was_contributory() {
        return Err(ArpError::Key("non-contributory X25519 exchange".into()));
    }
    Ok(shared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_matches_rfc_5869_appendix_a1_with_split_input() {
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let mut out = [0; 42];
        hkdf(&salt, &[&[0x0b; 16], &[0x0b; 6]], &info, &mut out);
        assert_eq!(
            hex::encode(out),
            concat!(
                "3cb25f25faacd57a90434f64d0362f2a",
                "2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                "34007208d5b887185865"
            )
        );
    }
}

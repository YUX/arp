//! Encrypted copies of unread messages in the endpoint store. The device
//! identity stays outside SQLite. Anyone with the whole home can still read it.

use chacha20poly1305::{
    aead::{Aead, AeadCore, AeadInPlace, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{util::hkdf, ArpError, IdentityKeys, Result};

impl IdentityKeys {
    fn inbox_cipher(&self) -> Result<XChaCha20Poly1305> {
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf(
            b"arp/local-inbox/v1",
            &[self.dh_secret()?.as_bytes()],
            b"pending-message",
            &mut *key,
        );
        Ok(XChaCha20Poly1305::new((&*key).into()))
    }

    /// Use a fresh nonce on every write, independent of the wire ratchet.
    pub fn seal_pending(&self, id: &str, message: &[u8]) -> Result<Vec<u8>> {
        let cipher = self.inbox_cipher()?;
        let nonce = XChaCha20Poly1305::generate_nonce(&mut rand::rngs::OsRng);
        // v1 record layout: 24-byte nonce, ciphertext, 16-byte tag.
        let mut bytes = Vec::with_capacity(nonce.len() + message.len() + 16);
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(message);
        let tag = cipher
            .encrypt_in_place_detached(&nonce, id.as_bytes(), &mut bytes[nonce.len()..])
            .map_err(|_| {
                bytes.zeroize();
                ArpError::Encrypt
            })?;
        bytes.extend_from_slice(&tag);
        Ok(bytes)
    }

    pub fn open_pending(&self, id: &str, bytes: &[u8]) -> Result<Vec<u8>> {
        let (nonce, msg) = bytes.split_at_checked(24).ok_or(ArpError::Decrypt)?;
        self.inbox_cipher()?
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg,
                    aad: id.as_bytes(),
                },
            )
            .map_err(|_| ArpError::Decrypt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_records_match_v1_combined_ciphertext_and_tag() {
        let id = IdentityKeys::generate();
        for msg in [b"".as_slice(), b"unread message"] {
            let record = id.seal_pending("a", msg).unwrap();
            let (nonce, sealed) = record.split_at(24);
            let expected = id
                .inbox_cipher()
                .unwrap()
                .encrypt(XNonce::from_slice(nonce), Payload { msg, aad: b"a" })
                .unwrap();
            assert_eq!(sealed, expected);
            assert_eq!(id.open_pending("a", &record).unwrap(), msg);
        }
    }

    #[test]
    fn inbox_records_bind_message_and_endpoint() {
        let keys = IdentityKeys::generate();
        let sealed = keys.seal_pending("a", b"hello").unwrap();
        assert_ne!(sealed, keys.seal_pending("a", b"hello").unwrap());
        assert_eq!(keys.open_pending("a", &sealed).unwrap(), b"hello");
        assert!(keys.open_pending("b", &sealed).is_err());
        assert!(IdentityKeys::generate().open_pending("a", &sealed).is_err());
        assert!(keys.open_pending("a", &sealed[..8]).is_err());
    }
}

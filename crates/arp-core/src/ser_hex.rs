//! Fixed-size keys in local state retain their v1 JSON hex encoding.

use serde::{Deserialize, Deserializer, Serializer};
use zeroize::Zeroizing;

fn decode<E: serde::de::Error>(s: String) -> Result<[u8; 32], E> {
    let s = Zeroizing::new(s);
    let mut key = [0; 32];
    hex::decode_to_slice(s.as_str(), &mut key)
        .map_err(|_| E::custom("expected a 32-byte hex key"))?;
    Ok(key)
}

pub mod ser_hex32 {
    use super::*;

    pub fn serialize<S: Serializer>(key: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&Zeroizing::new(hex::encode(key)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        decode(String::deserialize(d)?)
    }
}

pub mod ser_hex32_opt {
    use super::*;

    pub fn serialize<S: Serializer>(key: &Option<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        match key {
            Some(key) => ser_hex32::serialize(key, s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        Option::<String>::deserialize(d)?.map(decode).transpose()
    }
}

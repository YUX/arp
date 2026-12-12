use thiserror::Error;

#[derive(Debug, Error)]
pub enum ArpError {
    #[error("bad key material: {0}")]
    Key(String),
    #[error("malformed wire object: {0}")]
    Malformed(String),
    #[error("signature verification failed: {0}")]
    Signature(String),
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed (wrong keys, tampering, or wrong conversation)")]
    Decrypt,
    #[error("message counter too far ahead (gap {0} > {1}); refusing to skip")]
    SkipGap(u32, u32),
    #[error("message chain counter exhausted")]
    CounterExhausted,
    #[error("too many skipped message keys held")]
    SkipBudget,
    #[error("expired at {0}")]
    Expired(u64),
    #[error("pairing error: {0}")]
    Pairing(String),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),
}

impl From<ed25519_dalek::ed25519::Error> for ArpError {
    fn from(e: ed25519_dalek::ed25519::Error) -> Self {
        ArpError::Key(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, ArpError>;

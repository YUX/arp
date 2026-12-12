//! Pairing invitations.
//!
//! An invite is a small signed file transferred out of band (the transfer
//! channel's authenticity is the owner's responsibility; fingerprints allow
//! an independent check). Possession of `token` — proven inside the encrypted
//! `pair.accept` message — is what admits the invitee, not any self-reported
//! name. A relay-hosted directory can never bootstrap this trust on its own.

use serde::{Deserialize, Serialize};

use crate::identity::{IdentityKeys, PublicBundle};
use crate::util::{canonical, is_hex, verify};
use crate::{ArpError, Result, PROTOCOL_VERSION};

/// Invite body without the signature (the signed portion).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteBody {
    pub v: u32,
    /// Base URL of the relay the inviter uses.
    pub relay: String,
    pub inviter: PublicBundle,
    /// Random 128-bit hex token: bearer proof of invite possession.
    pub token: String,
    /// Unix seconds after which the invite must be refused.
    pub exp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl std::fmt::Debug for InviteBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteBody")
            .field("inviter", &self.inviter.device_id())
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    #[serde(flatten)]
    pub body: InviteBody,
    /// Ed25519 signature by the inviter's identity key over canonical(body).
    pub sig: String,
}

impl Invite {
    pub fn create(
        identity: &IdentityKeys,
        relay: &str,
        ttl_secs: u64,
        note: Option<String>,
    ) -> Result<Self> {
        let body = InviteBody {
            v: PROTOCOL_VERSION,
            relay: relay.to_string(),
            inviter: identity.bundle.clone(),
            token: IdentityKeys::random_token_hex(16),
            exp: crate::util::now()
                .checked_add(ttl_secs)
                .filter(|exp| *exp <= i64::MAX as u64)
                .ok_or_else(|| ArpError::Malformed("invite TTL too large".into()))?,
            note,
        };
        let sig = identity.sign(&canonical(&body))?;
        Ok(Invite { body, sig })
    }

    /// Verify signature, self-consistency, and expiry. Does not check whether
    /// the token was already used — that is the inviter's local journal.
    pub fn verify(&self) -> Result<()> {
        if self.body.v != PROTOCOL_VERSION {
            return Err(ArpError::Malformed(format!(
                "invite version {}",
                self.body.v
            )));
        }
        if !is_hex(&self.body.token, 16) || self.body.exp > i64::MAX as u64 {
            return Err(ArpError::Malformed("invalid invite token or expiry".into()));
        }
        self.body.inviter.verify_self()?;
        verify(
            &self.body.inviter.verifying_key()?,
            &canonical(&self.body),
            &self.sig,
        )?;
        if crate::util::now() >= self.body.exp {
            return Err(ArpError::Expired(self.body.exp));
        }
        Ok(())
    }

    /// Check a token presented in a `pair.accept` against this invite.
    pub fn matches_token(&self, token: &str) -> bool {
        use subtle::ConstantTimeEq;
        is_hex(&self.body.token, 16)
            && token.len() == 32
            && self.body.token.as_bytes().ct_eq(token.as_bytes()).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_create_verify_and_expiry() {
        let id = IdentityKeys::generate();
        let inv = Invite::create(&id, "https://relay.example", 60, Some("hi".into())).unwrap();
        assert!(inv.verify().is_ok());
        assert!(inv.matches_token(&inv.body.token));
        assert!(!inv.matches_token("deadbeef"));

        let expired = Invite::create(&id, "https://relay.example", 0, None).unwrap();
        assert!(matches!(expired.verify(), Err(ArpError::Expired(_))));

        assert!(!format!("{inv:?}").contains(&inv.body.token));
        assert!(Invite::create(&id, "https://relay.example", i64::MAX as u64, None).is_err());
        let mut malformed = inv.clone();
        malformed.body.token = "00".into();
        malformed.sig = id.sign(&canonical(&malformed.body)).unwrap();
        assert!(!malformed.matches_token("00"));
        assert!(malformed.verify().is_err());

        let mut tampered = inv.clone();
        tampered.body.relay = "https://evil.example".into();
        assert!(tampered.verify().is_err());
    }
}

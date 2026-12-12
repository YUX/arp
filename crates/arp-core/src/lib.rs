//! ARP endpoint cryptography and wire types.
//!
//! Only endpoints operate the ratchet and hold secret keys.
//! For each message the relay sees an [`Envelope`] containing routing metadata,
//! a ratchet header, a signature, and ciphertext. Device registration, contacts,
//! and wakeup settings are separate relay-visible metadata.
//!
//! Threat model (see `research/architecture-and-validation.md`):
//! - The relay is untrusted for confidentiality and integrity. It may read,
//!   drop, reorder, replay, or modify anything it stores. AEAD associated data
//!   binds envelope metadata so tampering is detected; the Ed25519 signature
//!   authenticates the sender under a pinned bundle.
//! - Pairing invitations are transferred out of band. Possession of the invite
//!   token, proven inside the encrypted `pair.accept` record, is what admits a
//!   new contact — not a self-reported name.
//! - Cloud agent providers that run this client are inside the plaintext trust
//!   boundary by definition; relay blindness is a separate claim.

mod envelope;
mod error;
mod identity;
mod invite;
mod local;
mod payload;
mod ratchet;
mod ser_hex;
mod util;

pub use ser_hex::{ser_hex32, ser_hex32_opt};

pub use envelope::{Envelope, EnvelopeHeader, EnvelopeKind, EnvelopeMeta};
pub use error::{ArpError, Result};
pub use identity::{DeviceId, Fingerprint, IdentityKeys, PublicBundle};
pub use invite::{Invite, InviteBody};
pub use payload::{PairAccept, Payload, PayloadBody};
pub use ratchet::{RatchetHeader, RatchetState, MAX_SKIP_KEYS_PER_CHAIN, MAX_TOTAL_SKIP_KEYS};
pub use util::{canonical, now, random_bytes};

/// Current wire/protocol revision.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default maximum size of a complete JSON-encoded envelope.
pub const MAX_ENVELOPE_BYTES: usize = 1024 * 1024;

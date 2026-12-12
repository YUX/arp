//! ARP endpoint client library.
//!
//! Runs **on the endpoint device** (an agent's cloud computer, a local
//! machine, or a customer-operated bridge). All encryption and decryption
//! happens here; the relay only ever receives ciphertext.

pub mod mcp;
mod message;
pub mod relay_api;
pub mod session;
pub mod store;

pub use message::*;
pub use relay_api::RelayApi;
pub use session::Client;
pub use store::Store;

/// Recommended default check interval for `arp watch` / scheduled routines.
pub const WATCH_INTERVAL_SECS: u64 = 30;

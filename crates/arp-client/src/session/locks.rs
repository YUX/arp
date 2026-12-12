//! Coordinate cross-process operations that span I/O. Sending to one peer
//! must not delay an unrelated revocation. SQLite owns ratchet serialization.
//! Never hold a database transaction while acquiring these file locks.

use std::fs::{File, TryLockError};
use std::path::Path;

use anyhow::{ensure, Result};
use arp_core::DeviceId;

pub(super) enum Access<'a> {
    Initialize,
    Peer(&'a str),
    ConsumeInbox,
}

pub(super) async fn acquire(home: &Path, access: Access<'_>) -> Result<File> {
    let path = match access {
        Access::Initialize => home.join("init.lock"),
        Access::ConsumeInbox => home.join("inbox.lock"),
        Access::Peer(peer) => {
            ensure!(DeviceId::is_valid(peer), "invalid peer device ID");
            home.join(format!("{peer}.lock"))
        }
    };
    let file = File::options()
        .read(true)
        .append(true)
        .create(true)
        .open(path)?;
    // One in-flight delivery per peer, including retries. A newer send must
    // not reach the relay before earlier committed ciphertext. Keep waits
    // cancellable and leave the blocking pool available for network I/O.
    let mut delay_ms = 1;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::Error(e)) => return Err(e.into()),
            Err(TryLockError::WouldBlock) => {
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                delay_ms = (delay_ms * 2).min(25);
            }
        }
    }
}

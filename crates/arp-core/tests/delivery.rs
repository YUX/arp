//! Exercise the public ratchet as two independently persisted endpoints.
//! One message per turn arrives promptly. The rest may cross multiple DH steps.

use arp_core::{IdentityKeys, RatchetState};
use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};

#[test]
fn delayed_packets_survive_rotation_restart_and_failed_authentication() -> arp_core::Result<()> {
    let peer = IdentityKeys::generate();
    let mut endpoints = [
        RatchetState::init_initiator("conv", &peer.bundle.x25519_public()?)?,
        RatchetState::init_responder("conv", &peer.dh_secret()?),
    ];
    let mut order = StdRng::seed_from_u64(0x415250);
    let mut delayed = Vec::new();
    for turn in 0..24 {
        let sender = turn % 2;
        let receiver = 1 - sender;
        let length = order.gen_range(2..=10);
        let prompt = order.gen_range(0..length);
        for n in 0..length {
            let body = format!("{turn}/{n}").into_bytes();
            let (header, ciphertext) = endpoints[sender].encrypt(&body, b"meta")?;
            if n == prompt {
                assert_eq!(
                    endpoints[receiver].decrypt(&header, &ciphertext, b"meta")?,
                    body
                );
            } else {
                delayed.push((receiver, body, header, ciphertext));
            }
        }
        for state in &mut endpoints {
            *state = serde_json::from_slice(&serde_json::to_vec(&state)?)?;
        }
    }
    delayed.shuffle(&mut order);
    for (receiver, body, header, ciphertext) in delayed {
        let endpoint = &mut endpoints[receiver];
        assert!(endpoint.decrypt(&header, &ciphertext, b"wrong").is_err());
        assert_eq!(endpoint.decrypt(&header, &ciphertext, b"meta")?, body);
        assert!(endpoint.decrypt(&header, &ciphertext, b"meta").is_err());
    }
    for endpoint in endpoints {
        let saved = serde_json::to_value(endpoint)?;
        assert_eq!(saved["skipped_total"], 0);
        assert_eq!(saved["skipped"], serde_json::json!({}));
    }
    Ok(())
}

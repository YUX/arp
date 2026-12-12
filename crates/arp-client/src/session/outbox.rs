//! Commit the advanced ratchet together with the exact bytes to transmit.
//! Only after commit may the request leave the endpoint.

use crate::store::{Expiry, OutboxCounts};
use std::collections::VecDeque;

use anyhow::{ensure, Context, Result};
use arp_core::{
    now, Envelope, EnvelopeKind, EnvelopeMeta, Invite, PairAccept, Payload, PayloadBody,
    RatchetState, PROTOCOL_VERSION,
};

use super::{locks, Access, Client, ConversationRow, SendReport, SendStatus, DEFAULT_TTL_SECS};

#[derive(Default)]
pub(super) struct RetryReport {
    pub sent: usize,
    pub counts: OutboxCounts,
    pub warning: Option<String>,
}

impl Client {
    pub async fn accept_invite(&mut self, invite: &Invite) -> Result<String> {
        Ok(self.pair_with_status(invite).await?.0)
    }

    pub async fn pair_with_status(&mut self, invite: &Invite) -> Result<(String, SendReport)> {
        invite.verify().context("invite rejected")?;
        ensure!(
            invite.body.relay == self.config.relay,
            "invite belongs to a different relay"
        );
        let peer = &invite.body.inviter;
        let device = peer.device_id().0;
        ensure!(device != self.device_id(), "cannot pair with this endpoint");
        let registered = self.api.get_device(&device).await?;
        ensure!(
            registered.device_id == device && registered.bundle.fingerprint() == peer.fingerprint(),
            "relay bundle does not match the signed invitation"
        );
        let conv = self.identity.conversation_with(peer);
        let mut ratchet = RatchetState::init_initiator(&conv, &peer.x25519_public()?)?;
        let body = PayloadBody::PairAccept {
            accept: PairAccept {
                token: invite.body.token.clone(),
            },
        };
        let _guard = locks::acquire(&self.home, Access::Peer(&device)).await?;
        let (envelope, encoded) =
            self.seal_outgoing(&mut ratchet, &device, body, Some(invite.body.exp))?;
        let row = ConversationRow::paired(&self.identity, peer, &ratchet, registered.display_name)?;
        self.store.write(|db| {
            ensure!(
                db.get_conversation(&conv)?.is_none(),
                "already paired with this peer"
            );
            db.insert_conversation(&row)?;
            db.queue(&envelope, &encoded)?;
            Ok(())
        })?;
        // The contact change and first envelope are both durable, even if this call fails.
        self.update_contact(&device, true)
            .await
            .context("pairing queued locally, retry with sync")?;
        Ok((
            conv,
            self.deliver(&device, envelope.meta.id, encoded).await?,
        ))
    }

    /// An ID identifies a durable envelope, not a delivery receipt.
    pub async fn send(
        &mut self,
        conv: &str,
        body: PayloadBody,
        kind: EnvelopeKind,
    ) -> Result<String> {
        ensure!(kind == body.kind(), "envelope kind and payload must match");
        Ok(self.send_with_status(conv, body).await?.id)
    }

    pub async fn send_with_status(&mut self, conv: &str, body: PayloadBody) -> Result<SendReport> {
        ensure!(
            body.kind() != EnvelopeKind::PairAccept,
            "use the pairing API"
        );
        body.validate()?;
        // This first read selects a lock only. Re-read the complete session
        // under the SQLite writer before deriving any message keys.
        let peer = self
            .store
            .admitted_peer(conv)?
            .context("unknown conversation")?;
        let _guard = locks::acquire(&self.home, Access::Peer(&peer)).await?;
        let (meta, encoded, pending) = self.store.write(|db| {
            let row = db.get_conversation(conv)?.context("unknown conversation")?;
            ensure!(row.peer_device == peer, "conversation peer changed");
            let (_, mut ratchet) = row.session(&self.identity)?;
            let (envelope, encoded) = self.seal_outgoing(&mut ratchet, &peer, body, None)?;
            db.advance(conv, &serde_json::to_string(&ratchet)?)?;
            // A row with zero attempts may be the only copy after a crash.
            let pending = db.has_live_outbox(conv, envelope.meta.created)?;
            db.queue(&envelope, &encoded)?;
            Ok((envelope.meta, encoded, pending))
        })?;
        if pending {
            return Ok(SendReport {
                id: meta.id,
                status: SendStatus::Queued,
            });
        }
        self.deliver(&peer, meta.id, encoded).await
    }

    fn seal_outgoing(
        &self,
        ratchet: &mut RatchetState,
        peer: &str,
        body: PayloadBody,
        deadline: Option<u64>,
    ) -> Result<(Envelope, String)> {
        // Recovery checks and FIFO admission must agree on which entries
        // have expired, even when a send straddles a wall-clock second.
        let created = now();
        if body.kind() != EnvelopeKind::PairAccept {
            if let Some(reason) = self.recovery_issue(ratchet.conversation(), i64::MAX, created)? {
                anyhow::bail!("{reason}");
            }
        }
        let ttl = created
            .checked_add(DEFAULT_TTL_SECS)
            .context("invalid system time")?;
        let exp = deadline.unwrap_or(ttl).min(ttl);
        ensure!(exp > created, "invitation expired");
        let meta = EnvelopeMeta {
            v: PROTOCOL_VERSION,
            id: Envelope::new_message_id(),
            conv: ratchet.conversation().to_owned(),
            from: self.config.device_id.clone(),
            to: peer.to_owned(),
            kind: body.kind(),
            created,
            exp,
        };
        // Hex encoding alone doubles the ciphertext size. Reject obvious
        // oversize payloads before encryption, then check the exact signed size.
        let limit = self.store.envelope_limit()?;
        let plaintext = Payload::new(body).encode();
        ensure!(
            plaintext.len() < limit / 2,
            "payload too large for the {limit}-byte envelope limit"
        );
        let (hdr, ct) = ratchet.encrypt(&plaintext, &arp_core::canonical(&meta))?;
        let envelope = Envelope::signed(meta, hdr, &ct, &self.identity)?;
        let encoded = serde_json::to_string(&envelope)?;
        ensure!(encoded.len() <= limit, "envelope exceeds {limit} bytes");
        Ok((envelope, encoded))
    }

    async fn deliver(&self, peer: &str, id: String, encoded: String) -> Result<SendReport> {
        let repair = || format!("envelope {id} already queued locally, retry with sync");
        let status = match self.api.enqueue_encoded(peer, encoded).await {
            Ok(_) => {
                self.store.outbox_mark_sent(&id).with_context(repair)?;
                SendStatus::RelayAccepted
            }
            Err(error) => {
                self.store
                    .outbox_mark_error(&id, &error.to_string())
                    .with_context(repair)?;
                SendStatus::Queued
            }
        };
        Ok(SendReport { id, status })
    }

    /// Refuse to create or transmit more ciphertext after an unresolved
    /// bootstrap or a locally visible gap beyond the peer's safety limits.
    pub(super) fn recovery_issue(
        &self,
        conv: &str,
        before: i64,
        at: u64,
    ) -> Result<Option<&'static str>> {
        Ok(match self.store.expiry(conv, before, at)? {
            Some(Expiry::Gap) => {
                Some("expired sends exceed the ratchet gap limit, verify delivery and re-pair")
            }
            Some(Expiry::Budget) => {
                Some("expired sends exceed the skipped-key budget, verify delivery and re-pair")
            }
            Some(Expiry::Pairing) => {
                // A lost POST result can leave an expired handshake on disk
                // even after a valid reply proved that the peer received it.
                let Some(row) = self.store.get_conversation(conv)? else {
                    return Ok(None);
                };
                let (_, state) = row.session(&self.identity)?;
                state.awaiting_peer_reply().then_some(
                    "pairing expired without a verified reply, sync or revoke and re-pair",
                )
            }
            None => None,
        })
    }

    pub async fn flush_outbox(&mut self) -> Result<(usize, usize)> {
        let repair = self.repair_contacts().await;
        let report = self.retry_pending().await?;
        repair?;
        Ok((report.sent, report.counts.live))
    }

    pub(super) async fn retry_pending(&self) -> Result<RetryReport> {
        let mut report = RetryReport::default();
        let limit = self.store.envelope_limit()?;
        // One turn per conversation. Failed peers leave the round, allowing
        // unrelated mail to progress without loading every queued ID.
        let mut queues: VecDeque<_> = self
            .store
            .retry_queues()?
            .into_iter()
            .map(|queue| (queue, 0))
            .collect();
        while let Some((queue, after)) = queues.pop_front() {
            let _guard = locks::acquire(&self.home, Access::Peer(&queue.peer)).await?;
            let at = now();
            let Some((seq, id, encoded)) = self.store.next_queued(&queue, after, at)? else {
                continue;
            };
            let blocked = if encoded.len() > limit {
                Some(
                    "queued envelope exceeds the saved relay limit, check the relay and run doctor",
                )
            } else {
                self.recovery_issue(&queue.conv, seq, at)?
            };
            if let Some(reason) = blocked {
                report
                    .warning
                    .get_or_insert_with(|| format!("{}: {reason}", queue.conv));
                continue;
            }
            if self.deliver(&queue.peer, id, encoded).await?.status == SendStatus::RelayAccepted {
                report.sent += 1;
                if seq < queue.through {
                    queues.push_back((queue, seq));
                }
            }
        }
        report.counts = self.store.outbox_counts()?;
        Ok(report)
    }
}

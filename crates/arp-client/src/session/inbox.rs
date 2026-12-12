//! Separate relay acknowledgement from local consumption. Messages are
//! durably saved before acknowledging. Consumers can take a batch or peek
//! and explicitly acknowledge after doing their work.

use anyhow::{ensure, Context, Result};
use arp_core::{
    now, ArpError, Envelope, EnvelopeKind, Payload, PayloadBody, PublicBundle, RatchetState,
};
use std::collections::HashMap;

use super::{
    locks, Access, Client, ConversationRow, InboxReport, IncomingMessage, RejectedEnvelope,
};
use crate::{
    message::view_of,
    relay_api::{DeviceResponse, FetchedMessage},
};

/// Only bad remote input is terminal. Storage, local state and network errors
/// must leave the relay envelope available for another attempt.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Rejected(&'static str);

#[derive(Default)]
struct Acknowledgements {
    ids: Vec<String>,
    last_seq: i64,
}

impl Client {
    /// Fetch one page without consuming the resulting local inbox.
    pub async fn sync_inbox(&mut self, limit: i64) -> Result<InboxReport> {
        let cursor = self.store.cursor()?;
        // A restored relay can reuse old sequence numbers. Start at zero
        // except when looking past an authenticated but deferred page.
        let limit = limit.clamp(1, 200);
        let after = self.store.scan_after()?;
        let mut page = self.api.fetch(after, limit, 0).await?;
        if after > 0 && page.messages.is_empty() {
            page = self.api.fetch(0, limit, 0).await?;
        }
        let mut report = InboxReport {
            received: vec![],
            rejected: vec![],
            deferred: vec![],
            next_cursor: cursor,
            warning: None,
        };
        let mut ack = Acknowledgements::default();

        // Amortize FULL commits over small batches. Bound both item and byte
        // counts so one large page cannot monopolize the SQLite writer.
        let mut items = page.messages.into_iter().peekable();
        while let Some(item) = items.next() {
            let envelope = &item.envelope;
            let meta = &envelope.meta;
            let pairing = meta.kind == EnvelopeKind::PairAccept;
            let device = if pairing
                && meta.to == self.device_id()
                && !envelope.is_expired(now())
                && !self.store.seen(&meta.id)?
                && self.store.has_valid_invite()?
            {
                Some(
                    self.api
                        .get_device(&meta.from)
                        .await
                        .context("looking up pairing device")?,
                )
            } else {
                None
            };
            let mut size = envelope.ct.len();
            self.store.write(|_| {
                self.accept_incoming(item, device, &mut report, &mut ack)?;
                if !pairing {
                    for _ in 1..16 {
                        let Some(item) = items.next_if(|next| {
                            next.envelope.meta.kind != EnvelopeKind::PairAccept
                                && size + next.envelope.ct.len() <= 256 * 1024
                        }) else {
                            break;
                        };
                        size += item.envelope.ct.len();
                        self.accept_incoming(item, None, &mut report, &mut ack)?;
                    }
                }
                Ok(())
            })?;
        }

        // Keep the scan position separate from the acknowledged high-water
        // mark. A page containing only deferred records makes no ACK request.
        match self.api.ack(&ack.ids).await {
            Ok(_) => {
                let scan = if report.deferred.is_empty() {
                    0
                } else {
                    page.next_cursor
                };
                if ack.last_seq > cursor || scan != after {
                    self.store.finish_page(ack.last_seq, after, scan)?;
                }
                report.next_cursor = cursor.max(ack.last_seq);
            }
            Err(e) => report.warning = Some(format!("relay acknowledgement pending: {e}")),
        }
        if let Err(e) = self.repair_contacts().await {
            report.warn(format!("contact update pending: {e}"));
        }
        Ok(report)
    }

    /// The transaction owns the authoritative replay check, ratchet advance,
    /// and encrypted unread record. Failure rolls the whole batch back.
    fn accept_incoming(
        &self,
        item: FetchedMessage,
        device: Option<DeviceResponse>,
        report: &mut InboxReport,
        ack: &mut Acknowledgements,
    ) -> Result<()> {
        let envelope = item.envelope;
        let id = &envelope.meta.id;
        if !self.store.seen(id)? {
            match self.receive(&envelope, device) {
                Ok(message) => {
                    let sealed = self
                        .identity
                        .seal_pending(id, &serde_json::to_vec(&message)?)?;
                    self.store.record_incoming(id, &sealed)?;
                    report.received.push(message);
                }
                Err(e)
                    if matches!(
                        e.downcast_ref::<ArpError>(),
                        Some(ArpError::SkipGap(..) | ArpError::SkipBudget)
                    ) =>
                {
                    report.deferred.push(RejectedEnvelope {
                        id: id.clone(),
                        from_device: envelope.meta.from,
                        reason: format!("{e}. Sync again to look for missing messages"),
                    });
                    return Ok(());
                }
                Err(e) if e.is::<Rejected>() => {
                    // An invalid signature cannot reserve an ID in the
                    // durable journal and suppress a later authentic copy.
                    report.rejected.push(RejectedEnvelope {
                        id: id.clone(),
                        from_device: envelope.meta.from,
                        reason: e.to_string(),
                    });
                }
                Err(e) => return Err(e),
            }
        }
        ack.last_seq = item.seq;
        ack.ids.push(envelope.meta.id);
        Ok(())
    }

    pub async fn inbox(&mut self, limit: i64) -> Result<InboxReport> {
        self.consume_inbox(limit, |_| Ok(())).await
    }

    pub async fn peek_inbox(&mut self, limit: i64) -> Result<InboxReport> {
        let report = self.refresh_inbox(limit).await?;
        self.read_pending(limit, report)
    }

    /// Keep the messages unread if the consumer fails, e.g. a broken CLI pipe.
    /// Serialize local output and consumption only after network I/O.
    pub async fn consume_inbox(
        &mut self,
        limit: i64,
        emit: impl FnOnce(&InboxReport) -> Result<()>,
    ) -> Result<InboxReport> {
        let report = self.refresh_inbox(limit).await?;
        let _reader = locks::acquire(&self.home, Access::ConsumeInbox).await?;
        let report = self.read_pending(limit, report)?;
        emit(&report)?;
        let ids: Vec<_> = report.received.iter().map(|m| m.id.clone()).collect();
        self.ack_inbox(&ids)?;
        Ok(report)
    }

    async fn refresh_inbox(&mut self, limit: i64) -> Result<InboxReport> {
        match self.sync_inbox(limit).await {
            Err(e) if self.store.pending_count()? > 0 => Ok(InboxReport {
                received: vec![],
                rejected: vec![],
                deferred: vec![],
                next_cursor: self.store.cursor()?,
                warning: Some(format!("showing local inbox, sync failed: {e}")),
            }),
            result => result,
        }
    }

    fn read_pending(&self, limit: i64, mut report: InboxReport) -> Result<InboxReport> {
        // SQLite determines order and visibility, even if a different reader
        // consumed a message during synchronization. Reuse freshly verified
        // messages instead of decrypting and decoding them a second time.
        let mut fresh: HashMap<_, _> = report
            .received
            .drain(..)
            .map(|m| (m.id.clone(), m))
            .collect();
        self.store
            .for_each_pending(limit.clamp(1, 200), |id, sealed| {
                let message = match fresh.remove(id) {
                    Some(message) => message,
                    None => {
                        let bytes = self
                            .identity
                            .open_pending(id, sealed)
                            .context("opening local inbox record")?;
                        let message: IncomingMessage = serde_json::from_slice(&bytes)?;
                        ensure!(message.id == id, "local inbox id mismatch");
                        message
                    }
                };
                report.received.push(message);
                Ok(())
            })?;
        Ok(report)
    }

    pub fn ack_inbox(&self, ids: &[String]) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        self.store.remove_pending(ids)
    }

    /// Runs under one SQLite write lock. Input checks precede state
    /// changes, including consumption of a one-use pairing token.
    fn receive(
        &self,
        envelope: &Envelope,
        device: Option<DeviceResponse>,
    ) -> Result<IncomingMessage> {
        let meta = &envelope.meta;
        if envelope.is_expired(now()) {
            return Err(Rejected("expired").into());
        }
        if meta.to != self.device_id() {
            return Err(Rejected("wrong recipient").into());
        }
        let (peer, display, mut ratchet) = if meta.kind == EnvelopeKind::PairAccept {
            let dev = device.ok_or(Rejected("no valid pending invite or device"))?;
            dev.bundle
                .verify_self()
                .map_err(|_| Rejected("invalid peer bundle"))?;
            if dev.device_id != meta.from
                || dev.bundle.device_id().0 != meta.from
                || self.identity.conversation_with(&dev.bundle) != meta.conv
            {
                return Err(Rejected("invalid pairing identity").into());
            }
            let ratchet = RatchetState::init_responder(&meta.conv, &self.identity.dh_secret()?);
            (dev.bundle, dev.display_name, ratchet)
        } else {
            let row = self
                .store
                .get_conversation(&meta.conv)?
                .ok_or(Rejected("no conversation with sender"))?;
            if row.peer_device != meta.from {
                return Err(Rejected("wrong peer").into());
            }
            let (peer, ratchet) = row.session(&self.identity)?;
            (peer, row.display, ratchet)
        };
        let ciphertext = envelope
            .verified_ciphertext(&peer.verifying_key()?)
            .map_err(|_| Rejected("invalid signed envelope"))?;
        let bytes = ratchet
            .decrypt(&envelope.hdr, &ciphertext, &envelope.aad())
            .map_err(|err| match err {
                ArpError::SkipGap(..) | ArpError::SkipBudget => anyhow::Error::new(err),
                _ => Rejected("decryption failed").into(),
            })?;
        let payload = Payload::decode(&bytes).map_err(|_| Rejected("invalid payload"))?;
        if payload.body.kind() != meta.kind {
            return Err(Rejected("inconsistent payload kind").into());
        }
        if let PayloadBody::PairAccept { accept } = &payload.body {
            self.accept_pair(&accept.token, &peer, &ratchet, &display)?;
        } else {
            self.store
                .advance(&meta.conv, &serde_json::to_string(&ratchet)?)?;
        }

        Ok(IncomingMessage {
            id: meta.id.clone(),
            conv: meta.conv.clone(),
            from_device: meta.from.clone(),
            from_display: display,
            kind: meta.kind,
            sent: payload.sent,
            body: view_of(payload.body),
        })
    }

    /// An invitation can cross another invitation before either side syncs.
    /// In that case both endpoints have initiated. Keep the lower fingerprint
    /// as initiator and the higher as responder. Never replace an active chain.
    fn accept_pair(
        &self,
        token: &str,
        peer: &PublicBundle,
        responder: &RatchetState,
        display: &str,
    ) -> Result<()> {
        let conv = responder.conversation();
        let existing = self.store.get_conversation(conv)?;
        if let Some(row) = &existing {
            let (_, current) = row.session(&self.identity)?;
            if row.pinned_fingerprint != peer.fingerprint().0
                || !current.sent_only_bootstrap(&peer.x25519_public()?)
            {
                return Err(
                    Rejected("existing conversation, refusing to reset its ratchet").into(),
                );
            }
        }
        // A crossed invite still requires a fresh, single-use authorization.
        if !self.store.consume_pending_invite(token)? {
            return Err(Rejected("no valid pending invite").into());
        }
        if let Some(row) = existing {
            if self.identity.fingerprint().0 > row.pinned_fingerprint {
                self.store
                    .advance(conv, &serde_json::to_string(responder)?)?;
            }
        } else {
            let row = ConversationRow::paired(&self.identity, peer, responder, display.to_owned())?;
            self.store.insert_conversation(&row)?;
        }
        Ok(())
    }
}

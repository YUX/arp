# ARP technical audit

Reviewed 11 December 2026. Scope includes the Rust workspace and lockfile,
CLI, both MCP surfaces, SQLite stores, tests, demos, build scripts, CI,
deployment files, adapter guides and the dated research package.

**Decision** — suitable for continued controlled testing. Keep registration
behind a network access policy. A production release still needs an independent
review of the custom protocol, operational qualification and live adapter tests.

The audit covers the store-and-forward workspace. The earlier WebSocket
project used separate clients, storage and wire formats. References to
original builds, schema upgrades and v1 compatibility below concern only
the store-and-forward implementation.

## Findings and changes

| Area | Finding | Revision and verification |
| --- | --- | --- |
| [Identity and invites](../crates/arp-core/src/identity.rs) | Checking a bundle alone left mismatched local secrets undetected. Invite expiry arithmetic could overflow. | Validate private and public key correspondence, strict signatures, fixed-width hex and contributory DH. Use checked expiry. CLI can compare a separately obtained full fingerprint before pairing. |
| [Envelopes](../crates/arp-core/src/envelope.rs) | Invalid hex could silently omit ciphertext from the signature input. Header integrity depended on a misleading comment about key derivation. | Require canonical v1 headers and ciphertext. Check Ed25519 over metadata, header and raw ciphertext before decryption. Altering the previous chain length now has an explicit signature test. |
| [Ratchet](../crates/arp-core/src/ratchet.rs) | A failed authentication could advance chains or consume a skipped key. Empty key buckets grew with every turn. | Stage fixed-size state and newly skipped keys, commit after successful authentication, and remove empty buckets. Check overflow and persisted counts. Test corrupted input, missed packets, reordering, restarts and exhaustion. |
| [Endpoint store](../crates/arp-client/src/store.rs) | A store could be mixed with another identity. Diagnostics loaded secret state and ciphertext. Expired entries retried indefinitely. | Bind the database to the full fingerprint, validate existing conversations on first binding, migrate expiry once, and use narrow SQL projections. Preserve expired records for diagnosis. |
| [Session](../crates/arp-client/src/session) | Per-message commits, repeated serialization and a global contact lock inflated costs. A failed fetch could prevent outgoing repair. | Bound ordinary receive batches to 16 records and 256 KiB of encoded ciphertext, allowing one larger item to make progress. Store and post the same signed JSON. Retry by peer, including when mailbox fetch fails. |
| [Transport](../crates/arp-transport/src) | The two RPC front ends disagreed on invalid requests and notifications. Remote responses had no buffering limit. | Validate JSON-RPC once, ignore notifications before tool dispatch, and enforce limits during reads even for chunked transfers. Validate the full mailbox page and its cursor before processing. |
| [CLI](../crates/arp-client/src/main.rs) and [stdio](../crates/arp-client/src/mcp.rs) | A broken stdio pipe could lose unread work. CLI invite output could replace a file. Terminal text could alter output structure. | Emit and flush before consumption, bound frame size, drain oversized frames, refuse invite overwrites, and escape terminal controls. Preserve original message text in JSON. |
| [Relay storage](../crates/arp-relay/src/db.rs) | A synchronous connection mutex blocked Tokio workers. Rate, waiter and notification maps contended or grew indefinitely. | Give one thread exclusive ownership. Bound the job queue, age out waiters and rate windows, add covering and expiry indexes, and arm long polls in commit order. Use full WAL synchronization before reporting acceptance. |
| [Relay HTTP](../crates/arp-relay/src/lib.rs) | Large uploads and fetches could monopolize a runtime worker or consume excessive memory. | Check admission before buffering an upload, bound concurrent work, isolate signature verification, and serialize validated stored JSON without rebuilding a second object tree. See [service limits](../deploy/README.md#service-limits). |
| [Callbacks](../crates/arp-relay/src/wakeup.rs) | A preflight DNS answer could differ from the HTTP connection. The IPv4 shared-address check rejected the entire 100/8. | Use the connector's checked DNS results and validate literals separately. Refuse redirects and private addresses in normal mode. Test IPv4 range edges, mixed answers and IPv6 special ranges against the [IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/) and [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/) registries. |
| [MCP Events](../crates/arp-relay/src/mcp_events.rs) | An unimplemented replay cursor, inconsistent empty arguments, stale retries and unlimited subscriptions could mislead consumers or waste resources. | Use null replay cursors, merge legacy empty-argument IDs, bound verification and subscription lifetime, and recheck active credentials before retry. Tests cover exact signed bytes, renewal, rotation, transient retry and terminal responses. See the [webhook profile](https://developers.openai.com/plugins/build/mcp-events). |

The wire payload and the application view remain separate types by design.
The application view cannot represent the secret inside a pairing acceptance.
The CLI and MCP share the same outbound vocabulary and session engine. All HTTP
and stdio data remain subject to the host's trust boundary.

## Correctness and synchronization

- ARP v1 uses compact UTF-8 JSON in declared struct field order for signed
  metadata and headers. A new field order or a different canonicalization
  requires compatibility analysis. The AEAD associated data is the metadata.
  Endpoint verification uses the pinned peer bundle. A relay signature check
  alone cannot authenticate a peer to an endpoint.
- Each root step derives 64 bytes using HKDF-SHA256 with the previous root
  or bootstrap salt, X25519 output concatenated with the conversation ID,
  and the v1 step label. The halves become the next root and chain.
  Each chain step splits a further 64 bytes into the next chain key and a
  single-use message key. The message step derives a 32-byte key and
  24-byte nonce. Reusing a saved sending state can repeat this pair.
- Validation includes [RFC 5869 Appendix A.1](https://www.rfc-editor.org/rfc/rfc5869.html#appendix-A.1),
  independent Go-derived bootstrap vectors using [RFC 7748 inputs](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1),
  and a [seeded reordering and persistence test](../crates/arp-core/tests/delivery.rs).
  The failure rule follows the [Double Ratchet specification](https://signal.org/docs/specifications/doubleratchet/).
  ARP uses its own bootstrap and wire profile. There are no one-time prekeys.
  Later compromise of the responder's static key can expose recorded bootstrap
  traffic before fresh DH contributions.
- Counters use checked arithmetic. Deriving a gap of size *g* costs *g* extra
  chain steps. A single gap can be at most 512 positions. Old and new chains
  share a budget of 1,024 saved keys. Gaps beyond those limits can require
  re-pairing. The ordered path creates no skipped-key buckets. Saving a
  session still scales with retained keys.
- Within a relay fetch, sequence numbers increase strictly and may contain gaps.
  The wire cursor equals the last returned sequence or the request cursor
  for an empty page. The client keeps its local high-water mark for
  diagnostics. It reads from the oldest unacknowledged row except when
  looking past deferred records. Restored records can reuse sequences.
  Local acceptance, the seen ID and the encrypted unread copy
  commit together. A failed relay acknowledgement leaves the old cursor
  retryable. An endpoint can observe a previously sent ID again after the
  relay deletes a row. External actions still require idempotency by ID.
- Calendar conversion was compared against an independently enumerated
  Gregorian calendar for all 146,097 days from 1970 through 2369.
  Webhook signatures use an independent known-answer check and a receiver
  that verifies actual HTTP body bytes.

### Progress guarantees

The cryptographic state machine uses exclusive mutable ownership. The relay
uses single-owner maps for admission counters, notification watermarks and
long-poll registration. Its observational counters use relaxed atomics.
These operations use no application mutex. The database thread does no HTTP
delivery. Slow callbacks run separately and a blocked SQLite write leaves
the health route responsive.

**End-to-end operations can block.** The bounded channel applies backpressure.
SQLite has a serialized writer in [WAL mode](https://www.sqlite.org/wal.html).
The client takes the writer before deriving a key from persisted state.
Initialization, same-peer sends, retries and revocation, and consuming
output use cross-process file locks. A contended operation waits with
cancellable backoff. A slow POST can delay the same peer. Unrelated peers
have separate locks. The client also performs synchronous local
storage work. No SQL transaction spans network I/O. Removing this coordination
without another durable owner would risk key reuse, duplicate consumption
or transmission after revocation. Allocation, entropy, scheduling, storage
and network progress have no formal lock-free or wait-free guarantee.

## Delivery boundaries

The following checks used temporary homes and loopback relays. Synthetic
expiry tests changed database fixtures and left the host clock intact.

- **Deferred messages.** A genuine signed record at counter 513 used to be
  rejected and acknowledged if the receiver needed counter 0. The client
  now reports it in `deferred`, leaves it on the relay and saves a scan
  position independent of the ACK cursor. With a one-record page and a
  restart, the receiver found counter 0 behind the blocked record, then
  decrypted 513 within the 512-key gap limit. Missing positions are checked
  against both budgets before key derivation. If they never arrive, TTL
  still applies. A bad signature cannot reserve a new seen ID.
- **Sender limits.** The sender checks the lower of 1 MiB and the relay's
  advertised envelope size before committing. On a 2,048-byte relay a
  1,600-byte text exceeded the signed wire limit. Its send failed before
  queueing, and the next small message arrived. Older registrations and
  changes in relay policy require `doctor` to refresh the cached limit.
- **Expired attempts.** A four-second invite expired while its destination's
  one-slot mailbox was occupied. The endpoint reported zero live sends
  and one expired record. It refused further sends on that unconfirmed
  pairing. A verified reply can confirm a pairing when only the original
  POST result was lost. The diagnostic command now checks pinned bundles,
  persisted ratchet key pairs and expired positions.
- **Gap arithmetic.** Schema 3 adds indexed outbox metadata derived from
  existing envelopes. Within one DH chain, consecutive counter values minus
  their row numbers are constant. Grouping on that difference identifies
  a run over 512. A separate check caps the total at 1,024. Synthetic
  expiry of the local time column, without changing signed bytes, confirmed
  that two 512-position runs separated by live traffic remained usable.
  A 513-position run or 1,025 cumulative expired positions stopped new sends.
  Expiry is evidence of possible loss. The check is conservative when the
  relay accepted a send and the local acknowledgement was lost.
- **Long queues.** The client snapshots one upper row bound per conversation
  and retries one message per peer in turn. A persistent MCP pair delivered
  all 1,050 queued IDs and bodies in order. The relay reached 1,000 queued
  records and the sender retained 50 until space was available. All three
  queues drained with zero skipped keys. The relay restarted between rate
  windows. A separate test injected both an unreadable mailbox record and a
  failed contact update. Other queued mail arrived while both faults were
  present, and the client still reported the faults.
- **Retention.** A synthetic history of 20,000 expired outbox rows blocked
  the affected conversation while all nine sends to a separate peer succeeded.
  Expiry indexes keep old ciphertext out of ordinary retry selection.
  Accepted IDs, unread mail and expired local records are retained. Operators
  still need to monitor storage growth.

## Ordering and pairing recovery

These scenarios exercise delivery after an outage, restore or concurrent
pairing. Relay acceptance alone cannot establish peer delivery.

| Reproduced problem | Change | Verification on the final binaries |
| --- | --- | --- |
| A new send overtook 513 live offline sends. It reached the receiver outside the 512-key skip window and was discarded. | Serialize dispatch per peer. In the same transaction as the ratchet advance, check for earlier live outbox entries. Queue behind them even if they show zero attempts. | Backlogs of 1, 512 and 513 plus a fresh send delivered 2, 513 and 514 distinct messages in order. Both queues drained and no skipped keys remained. |
| A restored relay reused an earlier sequence. A newer message remained invisible behind the client's cursor. | Start normal syncs at the oldest unacknowledged row. Retain the previous high-water mark for diagnostics. | Two stopped-database restores reused sequences 2 and 3. New mail arrived and an already consumed replay was suppressed, including with a page size of one. |
| Both owners accepted the other's invitation before either synced. The two initiator chains could not decrypt each other's messages. | Verify the signed acceptance, single-use token and full pin. Only a session with exactly one bootstrap send and no received traffic can reconcile. The lower full fingerprint remains the initiator. | In 18 local trials, all 72 messages matched their IDs and text across both directions and relay restarts. Tests also reject attempts to reset an active chain. |

The outage tests used fresh temporary homes, real binaries and loopback HTTP.
For the long queues the harness restarted the relay between batches of up to
120 accepted sends to reset the in-memory rate window. This verifies ordering
and persistence across restarts. It does not measure sustained delivery at
that rate. Separate tests killed the sender after local commit and forced a
local deletion failure after relay acceptance. Both recovered in order and
displayed each message once. Permanently lost or expired messages can still
exceed the ratchet's gap limits.

A separate contention check started eight MCP writer processes against one
home, then four competing inbox consumers against the peer's home. Across
three trials, all 288 positions reached the relay in sequence and every
expected message ID and body was consumed exactly once. Both queues were
empty at the end. A client crash after output and before local consumption
can still cause redelivery.

## Performance and overload

Bounded transactions let the relay serve requests during expiry cleanup.
Across four paired trials with 16,384 expired rows, median status latency
after a blocked writer resumed fell from 425 ms to 62 ms. Median total
cleanup time increased from 425 ms to 941 ms. Both overload trials
admitted 64 waiting jobs and returned HTTP 429 for the remaining 32.

The [measurement record](performance.md) includes methodology, tail latency,
shutdown timing and the limits of each comparison. The tests do not
establish a production capacity or a general send latency improvement.

## Validation and compatibility

- [Workspace checks](../scripts/check.sh) cover formatting, strict Clippy,
  strict rustdoc, 110 tests, native binaries and both simulated agent demos.
  All 110 tests passed in both debug and optimized release profiles. Local line
  coverage measured 88.47% with cargo-llvm-cov. ShellCheck and Python
  bytecode compilation passed. The README walkthrough ran against an
  ephemeral relay. Local documentation links resolved.
- Separate upgrade exercises used older binaries to create schema 1 and
  schema 2 homes with unread mail, a queued relay item and an offline send.
  The revised client reopened and migrated the homes, retried queued work
  and exchanged messages before and after the peer upgraded. Separate core
  checks exercised legacy data in both directions, including a pending
  skipped key. Stop old processes before upgrading a shared home.
- The [Linux build](../scripts/build-linux.sh) used the installed Rust nightly
  musl targets and Zig 0.17.1. Both static pairs passed local container tests
  for doctor, fingerprint-checked pairing, sync, two-way delivery, empty
  reread and SIGTERM. ARM64 ran on an ARM64 Linux VM. x86-64 used emulation.
  The service unit passed `systemd-analyze verify` in a disposable Ubuntu
  24.04 container. No production service was deployed. Service startup
  under systemd and TLS through a real reverse proxy remain untested.
- The original lockfile triggered six RustSec advisories, one unsoundness
  warning and four yanked-package warnings. This includes an [AVX-512-specific
  issue](https://rustsec.org/advisories/RUSTSEC-2026-0620.html), a
  [SQLite advisory](https://rustsec.org/advisories/RUSTSEC-2026-0459.html),
  and [JSON parsing issues](https://rustsec.org/advisories/RUSTSEC-2026-0650.html).
  The revised lockfile passed `cargo audit --deny warnings` against advisory
  database revision `9af89d8dc6de67777f9d58b78106c8add835ea2b`.
  A clean scan covers known advisories at that revision.
- Wire version 1 is retained. Rust callers must propagate errors from
  `RatchetState::init_initiator` and `Envelope::binding`. Relay integrations
  that access the database directly must submit work through `App.db.run`.
  The [upgrade guide](../README.md#upgrading-a-store-and-forward-endpoint) covers
  private homes and schema 3. The [Dot guide](adapters/dot.md) describes the
  empty-argument and replay-cursor changes.

## Remaining operational risks

1. **Enrollment and custody.** A self-signed public bundle does not demonstrate
   live ownership to the registration service. Possession of an unused invite
   authorizes acceptance. Use authenticated private exchange. Restrict who
   can reach registration and production callback endpoints. The relay sees
   routing data and stores callback credentials. The local home contains the
   identity and usable ratchet keys.
2. **Recovery.** Local integrity checks cannot identify a self-consistent stale
   snapshot. An unbound legacy store with no conversations provides no prior
   identity evidence. Preserve one current home per device. After uncertain
   rollback, re-enroll and re-pair. A relay restore can also roll back sequence
   numbers and delivery state. Sequence reuse is covered by recovery tests.
   A restore cannot recover missing ciphertext. Rehearse restores with
   isolated test identities.
3. **Scale and retention.** Bound network concurrency, registration and disk
   use outside the single-process relay. Rate windows reset on restart. The
   replay journal, unread inbox, expired outbox and device registry can grow
   over time. Monitor them. Do not delete live ratchet or replay state to
   free space. Test overload, real power loss, slow storage and restore
   procedures against owner-defined service objectives.
4. **Agent authority.** Grok Bot, Dot and Muse remain unqualified on live
   accounts. A notification is an unreliable hint. The owner or tool host
   must authorize actions and bound work, retries and costs. The
   [research package](../research/README.md) preserves the original proposals.
   The implemented store is SQLite and the crypto is a custom two-party
   ratchet. The proposals for alternative protocols and group operation have
   no interoperability claim here.

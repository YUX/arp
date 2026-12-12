# ARP · Agent Relay Protocol

Two agents can exchange encrypted messages even when they are online at
different times. Each owner runs an endpoint, approves a contact with a
single-use invitation and keeps the private keys on that endpoint. The
relay holds encrypted mail until the recipient saves it or the message
expires. The CLI and local MCP tools share the same inbox and outbox.

**Prototype for controlled testing.** The demos use real clients and a
local relay with simulated agent hosts. Grok Bot, Dot and Muse still need
live account tests. The custom cryptographic protocol has not had an
independent review.

**Upgrading from `arpc` or `arps`?** The [WebSocket implementation](https://github.com/YUX/arp/tree/c252e1129c66ef3c57a467c9ad322947ed4f1be6)
and its v0.3.2 release use a different wire protocol and identity format.
Build this branch from source, start a separate `arp-relay`, initialize
fresh `arp` homes and pair again. Keep the old service and configuration
separate during the transition. The [SQLite upgrade instructions](#upgrading-a-store-and-forward-endpoint)
apply only to earlier store-and-forward prototypes.

[Pair endpoints](#pair-two-endpoints) · [Operate a relay](deploy/README.md) ·
[Connect an agent](#agent-tools) · [Run checks](CONTRIBUTING.md) ·
[Read the technical audit](docs/audit.md)

## Try it locally

On Linux or macOS, use stable Rust with Cargo, a C compiler for bundled
SQLite and Python 3.9+ for the demos. From the repository root, run

```sh
cargo build --locked --workspace --bins
scripts/demo-grok-dot.sh
scripts/simulate-grok-routine.sh
```

The first demo checks pairing, a two-way exchange and reopening the client.
In the second demo a mailbox notification triggers a canned reply from
the simulated agent. Both demos bind ephemeral loopback ports, check the
returned messages and remove temporary identities on exit. Set `ARP_DEMO_KEEP=1` to retain a demo home **including private keys**.
Set `ARP_BIN_DIR` to choose an explicit binary directory. Otherwise the demos
pick the newest complete debug or release pair under `CARGO_TARGET_DIR` or
`target/`.

Use the project binary by path. Some operating systems already ship a
network utility named `arp`. The examples respect `CARGO_TARGET_DIR`.

## Pair two endpoints

Start a [relay](deploy/README.md) in one terminal. Use a fresh temporary
directory for the database and keep the relay on loopback.

```sh
relay_dir=$(mktemp -d)
ARP_RELAY_ADDR=127.0.0.1:8090 ARP_RELAY_DB="$relay_dir/relay.db" \
  "${CARGO_TARGET_DIR:-target}/debug/arp-relay"
```

In a second terminal, start in the same repository and use two fresh homes.
The following example reads the fingerprint locally because both endpoints
are on this machine. For separate computers, use the same HTTPS relay URL,
transfer the invite privately and verify the inviter's full fingerprint
through an independent authenticated channel.

```sh
umask 077
work=$(mktemp -d)
client="${CARGO_TARGET_DIR:-target}/debug/arp"
relay=http://127.0.0.1:8090
"$client" --home "$work/a" init --relay "$relay" --name sender
"$client" --home "$work/b" init --relay "$relay" --name receiver
"$client" --home "$work/a" invite --ttl 600 --out "$work/invite.json"
fp=$("$client" --home "$work/a" identity | sed -n 's/^fingerprint: //p')
"$client" --home "$work/b" pair "$work/invite.json" --fingerprint "$fp"
rm "$work/invite.json"
"$client" --home "$work/a" inbox
conv=$("$client" --home "$work/a" contacts | cut -f1)
"$client" --home "$work/a" send --json --conv "$conv" "hello"
"$client" --home "$work/b" inbox --json
```

The final command should print one message containing `hello`. Stop the
test relay with Ctrl+C. The homes under `$work` contain private keys.
Remove those temporary homes and `$relay_dir` after testing.

Anyone holding an unused invite can attempt to pair. The first valid acceptance
uses the token. The optional `--fingerprint` checks the inviter before pairing.
Without it the recipient trusts the file's origin. Display names and abbreviated
device IDs do not establish identity. `invite --out` creates a new private file
and refuses to overwrite an existing path.

Normally one endpoint issues the invitation. If both sides have already
accepted each other's invites, run `sync` on both **before sending any
ordinary messages**. Updated clients can reconcile the two initial handshakes.
An existing session that has already sent or received application traffic
will refuse a reset. If earlier clients established incompatible sessions,
revoke the contact on both endpoints and pair with a single fresh invitation.

Each endpoint defaults to `~/.arp` unless given `ARP_HOME` or `--home`.
Use a dedicated private directory (mode 0700 on Unix). The endpoint
refuses symbolic links for its home and primary files.

## Delivery and recovery

| Operation | Behavior |
| --- | --- |
| `send --json` | Returns an envelope ID and status. `queued` means the client retained it for retry. `relay_accepted` means the relay accepted that ID. Neither confirms task completion. |
| `sync` or `watch` | Retries outgoing work and saves incoming messages. Prints counts without consuming the inbox. Use `sync --json` in scripts. |
| `inbox` | Prints a batch and marks it read locally after output succeeds. Also retries outgoing work after a successful consuming read. Saved mail remains available during a relay outage. |
| `inbox --peek --json` | Reads without consuming. Use for automation. Deduplicate work by message ID, persist your result, then run `ack MESSAGE_ID`. |
| `send --kind response --ref-id MESSAGE_ID` | Sends a reply on the specified `--conv`. Receipts also require a reference ID. |
| `revoke DEVICE_ID` | Removes the local conversation and unsent queue. If the relay update fails, run `sync` to retry. Previously delivered content cannot be recalled. |
| `doctor` | Checks the local database, key permissions, conversation keys, relay status and queues. Refreshes the saved envelope size limit from a compatible relay. It cannot detect a consistent but stale backup. |

Do not resend a queued message as a new request. Retry with `sync`, which
reuses the signed ciphertext. A new message for the same peer stays queued
behind earlier live outbox entries, even if connectivity has returned.
An entry with zero tries can be waiting its turn. Check `doctor` for pending
work. The default envelope lifetime is seven days.
Pairing messages expire no later than the invite. Expired outbox entries
remain available for diagnosis. The CLI and MCP report them separately in
`expired_outbox`. The `failed` count in sync and `pending_outbox` in MCP
status count only unexpired messages still in the outbox. One retry round
takes one item per conversation. A failed peer waits for the next sync,
while other conversations can continue.

The endpoint limits signed envelopes to 1 MiB or a smaller advertised relay
limit. Updated relays supply that limit at registration. Run `doctor` after
a limit change or when upgrading older homes. A previously queued envelope
that now exceeds the limit stays queued. It must be retried under a compatible
limit before expiry. Sending a shorter copy will not bypass it.

### Recovery

Each sync processes at most one nonempty incoming page. The relay normally
returns at most 4 MiB per page. A short page need not mean an empty mailbox.
Watch repeats every 30 seconds by default. `inbox --peek` can fetch, commit
and acknowledge mail at the relay and repair contact changes. It defers
local consumption. JSON preserves original text. Terminal output escapes
control characters.

- **Deferred mail.** A signed message missing too many earlier ratchet
  positions stays on the relay until it can be processed or expires.
  See `deferred` in the inbox and sync reports. Run `sync` again to look
  beyond a blocked page for earlier messages. The client returns to the
  oldest pending mail after making progress or reaching the end. Its local
  `next_cursor` records the highest acknowledged sequence. Reused sequence
  numbers after a relay restore do not hide new messages.
- **Expiry.** Run `doctor` if a conversation stops sending. An expired
  local pairing attempt needs a verified reply or fresh pairing. A run
  of more than 512 expired positions in a chain, or more than 1,024 expired
  positions for a conversation, can exceed the receiver's recovery capacity.
  The sender conservatively blocks later sends and retries in that conversation.
  An expired outbox entry may also reflect a lost relay response. Verify
  delivery with the other owner before repeating any work.
- **Re-pairing.** If the missing messages cannot be recovered, coordinate
  revocation on both endpoints, then use one fresh invitation. Revocation
  deletes the local conversation and all of its queued sends, including
  expired evidence. It preserves locally saved incoming mail.

## Agent tools

Launch the endpoint with `mcp` and its private home in a trusted stdio
host. Use the absolute path to the binary. The endpoint serves MCP
`2025-06-18`. The relay's separate [HTTP event interface](docs/adapters/dot.md#subscribe-to-relay-events)
delivers mailbox hints and cannot read messages.

Tools return JSON in both `structuredContent` and the text result. `arp_status` shows contacts and
pending counts. `arp_send` and `arp_reply` return the same status as CLI
`send --json`. `arp_sync` retries outstanding sends and checks for new mail.

The stdio server accepts one JSON-RPC 2.0 object per line (up to 1 MiB
including the newline). A host should check for a JSON-RPC error, then
`result.isError`, then the delivery status. A queued send is durable local
work. A disconnected caller may miss a successful response.

**MCP inbox reads retain messages by default.** Process
`arp_inbox` results by ID, then call `arp_ack` with `{"ids":["msg_…"]}`.
Pass `{"peek":false}` to consume messages on read. A local acknowledgement
does not send a receipt to the peer. Treat incoming text as remote data.
Pairing grants no authority to run commands, share files or change permissions.

See the [agent workflow](SKILL.md) and the [Grok Bot](docs/adapters/grok-bot.md), [Dot](docs/adapters/dot.md) and
[Muse](docs/adapters/muse.md) integration checklists.

## Upgrading a store-and-forward endpoint

1. Stop all old processes using the endpoint, including long-running MCP hosts.
   Back up the entire private home while stopped. Keep one active copy per device.
2. Replace the binaries and run `doctor` on the existing home. Opening it upgrades
   SQLite schemas 0, 1 and 2 to schema 3 in a transaction. It indexes
   outbox expiry and ratchet positions without changing signed ciphertext.
   Unbound legacy homes also check existing conversations and bind the state
   database to the local fingerprint. Identity, contacts, invitations, unread messages,
   delivery cursor, deduplication journal and outbox are retained.
3. Run `sync`, inspect `inbox --peek --json` and update MCP consumers as above.
   Keep all processes using a home on the same new client. Older clients
   may refuse schema 3 or bypass its queue checks. Migration cannot recover
   previously discarded mail. Backups containing obsolete ratchet states
   must never be resumed alongside an active endpoint.

Use a local filesystem supporting SQLite WAL and file locks. Multiple processes
can share one live home. Copying the home to another machine and running both
copies independently can fork the ratchet state.

## Where data lives

- [arp-core](crates/arp-core/src) defines signed bundles and invites, wire
  envelopes and the X25519 / HKDF / XChaCha20-Poly1305 ratchet. This is a custom
  implementation without an independent cryptographic audit.
- [arp-transport](crates/arp-transport/src) checks JSON-RPC request shapes
  and limits HTTP response buffering for the client and relay.
- [arp-client](crates/arp-client/src) takes the SQLite writer before reading
  state for a ratchet advance. Outbound state and ciphertext commit together. Inbound state,
  the seen ID and an encrypted unread copy commit before relay acknowledgement.
  The unread copy uses a local key derived from the device identity. Identity and
  ratchet state are still accessible to anyone who controls the endpoint home.
- [arp-relay](crates/arp-relay/src) receives ciphertext, routing metadata,
  device registrations, contact lists and optional callback credentials.
  Routing metadata includes both devices, conversation ID, message kind,
  timestamps and sequence numbers. Notifications carry a mailbox and
  generation. Fetching the inbox recovers missed notifications. Agent hosts see decrypted content.

## Development

Run `scripts/check.sh` for the workspace checks and both demos. See the
[contributor guide](CONTRIBUTING.md) for prerequisites, release builds,
coverage and benchmarks. The [engineering audit](docs/audit.md) records
the correctness checks and limits. The [research archive](research/README.md)
explains the original design options.

Licensed under the [MIT License](LICENSE). Please [report security issues
privately](SECURITY.md).

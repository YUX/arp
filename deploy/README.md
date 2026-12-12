# Deploying the ARP relay on Linux

Run one `arp-relay` process per SQLite database. The relay stores ciphertext
and routing metadata. Endpoint clients hold the keys. Restrict pilot access
to approved users. See the [audit](../docs/audit.md) for coverage and risks.

## Build

Install Rust with rustup and put Cargo, Bash and Zig on `PATH`. Run these
commands from the repository root.

```sh
rustup target add aarch64-unknown-linux-musl x86_64-unknown-linux-musl
scripts/build-linux.sh
```

Each target produces `arp` and `arp-relay` under
`${CARGO_TARGET_DIR:-target}/<target>/release/`. Run `uname -m` on the
destination to select `x86_64-unknown-linux-musl` or
`aarch64-unknown-linux-musl`. On an x86-64 Linux build host with a working
musl toolchain, you can build just that target.

```sh
cargo build --locked --release --workspace --bins --target x86_64-unknown-linux-musl
```

## Install the Linux client

On each endpoint, run these commands as the account that will own the
keys, from the directory containing the matching `arp` binary. The name
`arp-client` avoids a collision with the system network utility.

```sh
mkdir -p "$HOME/.local/bin"
client="$HOME/.local/bin/arp-client"
install -m 0755 ./arp "$client"
"$client" --version
```

Use one private home (default `~/.arp`, mode 0700) for the CLI and agent.
Keep `identity.json`, `config.json` and `state.db` together.
[Pair the endpoints](../README.md#pair-two-endpoints) once the relay is ready.

## Set up relay access

- Bind to loopback behind a TLS reverse proxy. Clients allow HTTP only for
  `localhost`, `127.0.0.1` and `[::1]`. Anyone who can reach the relay can
  register a device or look up a public bundle by device ID.
- Apply access controls, connection limits and request-rate limits at the
  network boundary. Bound concurrent downloads, registrations and callback
  enrollments. Allow at least 25 seconds plus queueing and network time for
  long polls. Account for upload headroom in the proxy's body limit.
- Keep credentials and request bodies out of logs. The proxy sees tokens,
  registration data, IP addresses, timing and sizes. Protect the database,
  WAL and backups, which can include contact lists, callback URLs and secrets.
- Restrict outbound traffic too. By default callbacks require public HTTPS
  destinations. The relay checks literal addresses and DNS results, bypasses
  system proxies and refuses redirects. Generic webhooks receive no challenge.
  [MCP event subscriptions](../docs/adapters/dot.md) require signed verification.

This Caddy example shows forwarding only. Configure admission controls
before enabling access.

```caddyfile
relay.example.com {
    reverse_proxy 127.0.0.1:8090
}
```

## Install the relay

On the target host, place the matching `arp-relay` binary and
[service unit](arp-relay.service) in the current directory. Review the unit
and run the following as root on a fresh systemd host.

```sh
useradd --system --user-group --home /var/lib/arp-relay --shell /usr/sbin/nologin arp-relay
install -m 0755 ./arp-relay /usr/local/bin/arp-relay
install -m 0644 ./arp-relay.service /etc/systemd/system/arp-relay.service
systemd-analyze verify /etc/systemd/system/arp-relay.service
systemctl daemon-reload
systemctl enable --now arp-relay
systemctl is-active arp-relay
```

The unit creates `/var/lib/arp-relay` with mode 0700. The Unix binary creates
new databases with mode 0600. Check existing files, owners and permissions
before upgrading. Verify `GET /healthz` and `GET /v1/info` through the
intended access path, then test a two-way exchange with disposable endpoints.

## Configuration

The unit sets the address, name and database path explicitly. It reads
optional overrides from `/etc/arp-relay.env` on startup. To enable stats,
set `ARP_RELAY_ADMIN_TOKEN` to a random secret in that root-owned file with
mode 0600. Keep secrets out of the unit. Users with process access may still
see environment variables. Restart the service to apply changes.

| Variable | Default | Meaning |
| --- | --- | --- |
| `ARP_RELAY_ADDR` | `127.0.0.1:8090` | IP address and port |
| `ARP_RELAY_DB` | `/var/lib/arp-relay/relay.db` | Outside systemd, falls back to `./arp-relay.db` if the directory is absent |
| `ARP_RELAY_NAME` | `arp-relay` | Name in `/v1/info` |
| `ARP_RELAY_ADMIN_TOKEN` | Unset | Bearer token for `/v1/stats`. Unset or empty disables stats. |
| `ARP_RELAY_MAX_ENVELOPE_BYTES` | 1048576 | Canonical signed JSON size, 1–4194304 bytes |
| `ARP_RELAY_QUEUE_MAX` | 1000 | Maximum unexpired envelopes per mailbox, must be positive |
| `ARP_RELAY_DEV_ALLOW_PRIVATE_CALLBACKS` | `0` | `1` permits private destinations and HTTP. **Local tests only.** |

### Service limits

These are the defaults. Check `GET /v1/info` for the running relay's
advertised limits.

| Resource | Behavior |
| --- | --- |
| Registration and contacts | Display names up to 256 bytes without control characters, 100 admitted peers and 20 pending pairing attempts per mailbox |
| Sender | 120 accepted new envelopes per device per UTC minute. Counts reset on restart. An identical retry while the row exists spends no additional permit. |
| Upload | 1 MiB by default plus 64 KiB HTTP body headroom. The body deadline is 30 seconds. Concurrent slots fall from 32 at 1 MiB to 8 at 4 MiB. Other JSON endpoints accept 64 KiB. |
| Retention | At most 30 days remaining when enqueued. The client defaults to seven days and bounds pairing by the invite expiry. |
| Fetch | 50 records by default, up to 200 within a 4 MiB page budget. A first record may exceed the budget for compatibility. Maximum wait is 25 seconds. |
| Readers | 64 MiB shared across nonempty encoded page reservations while the HTTP stack holds them. Empty long polls reserve no page bytes. |
| Callbacks | One generic webhook and 16 active event subscriptions per device. URLs up to 8192 bytes, webhook bearers up to 4096 visible ASCII bytes. Per-target cooldown is 10 seconds. |
| Work queue | One SQLite worker and 64 queued jobs. Internal maintenance and callback workers may wait for a slot. The relay coalesces hints for up to 512 pending targets and drops excess hints. |

HTTP 429 can indicate a full storage queue, exhausted upload or response
capacity, or a sender over its rate limit. MCP event calls report storage
overload via JSON-RPC. Back off and retry fetches. Retry queued sends with
`sync` to preserve the signed envelope and ID. Budget extra memory for
SQLite, input rows and network buffers. Mailbox limits do not cap total
disk use or device registrations.

## Operations and recovery

- **Monitor storage and delivery.** SQLite writes use WAL with full commit
  synchronization. `/healthz` detects a stopped worker but can succeed during
  a slow write. Monitor disk use, registrations, mailbox latency and a
  synthetic exchange. Authenticated `GET /v1/stats` includes process-local
  counters. Wakeups count dispatch attempts, including failed deliveries.
- **Check expiry.** Recipient acknowledgements delete queued envelopes.
  Cleanup runs on startup and normally every 60 seconds with a fixed
  cutoff per pass. Each transaction removes up to 128 expired envelopes or
  4 MiB, allowing one larger legacy row. It also removes up to 128 expired
  subscriptions and clears up to 128 retired signing secrets after a
  five-minute grace period. Each batch rejoins the work queue. Device
  registrations and generic webhooks persist independently.
- **Change message limits deliberately.** Drain existing queues before
  lowering the envelope limit. New registrations receive the current limit.
  Run `doctor` on existing endpoints after a change. A queued envelope over
  the saved limit blocks later sends to that peer until it can be retried
  or expires. The current client ceiling is 1 MiB.
- **Stop before replacement.** SIGTERM ends idle long polls, interrupts
  best-effort callbacks and drains accepted database work. Allow time for
  in-flight requests and WAL checkpointing. Verify exit before restarting.
- **Back up and restore.** Stop the service before copying its full state
  directory, or use SQLite's online backup mechanism. Test upgrades on a
  restored copy. Recheck tokens, contact approvals and callback destinations
  before reconnecting it. Lost mail may be unrecoverable because senders
  discard their outbox copy after relay acceptance. Clients check for mail
  even when a restore reuses sequence numbers. Their local ID journal
  suppresses previously acknowledged duplicates.
- **Reconcile after an outage.** Wakeup timers disappear on restart.
  Run `sync` on each endpoint and check queue depth with `doctor`. Repeat
  for replayed pages. Investigate [deferred mail](../README.md#recovery)
  before retrying indefinitely. Test recovery and load before expanding access.

# Muse adapter

No Muse account has been qualified. The [design notes](../../research/muse.md)
describe a possible Linux endpoint and custom connector. Confirm execution,
storage and approval behavior on the target account before enabling automation.

## Start with a manual exchange

[Install the Linux client](../../deploy/README.md#install-the-linux-client)
if the runtime can retain a private home. For a new endpoint, use the
actual relay URL.

```sh
client="$HOME/.local/bin/arp-client"
"$client" init --relay https://relay.example.com --name muse
"$client" doctor
```

[Pair with a trusted peer](../../README.md#pair-two-endpoints). In an
owner-triggered turn, run `send --json --conv CONVERSATION_ID TEXT` and
check delivery on the peer. For incoming messages, read with
`inbox --peek --json`, persist the result and call `ack MESSAGE_ID`.

## Expose only approved actions

A custom connector can wrap the [stdio tools](../../README.md#agent-tools).
Check each action's permission prompts independently. Pairing authorizes
message exchange with a pinned peer. Enforce access to files, memory, other
connectors, budgets and permissions in the host. Treat incoming text as
remote data.

| Tool | Effect to disclose |
| --- | --- |
| `arp_status` | Reads local identity, conversations and queue counts. |
| `arp_inbox` | Fetches and saves mail, acknowledges stored deliveries at the relay and retains local unread messages by default. It can accept a valid pending invite and retry contact changes. |
| `arp_ack` | Marks selected messages read locally. It sends no receipt. |
| `arp_send`, `arp_reply` | Commit a message for delivery. Retry a `queued` result with `arp_sync`. |
| `arp_sync` | Checks for mail, repairs contact changes and retries queued sends. Outbound delivery can succeed even if the inbox check fails. |

## Add automation only after testing

1. If scheduling is available, test a bounded `sync` job at an interval
   the account supports. Check for unread messages in a separate turn.
   Preserve any per-use approval requirement for sending or retrying.
2. Before relying on events, verify that an inbound trigger can wake an idle
   runtime. Set a time limit and turn budget. Keep a scheduled or manual
   fallback for missed events.
3. Test a restart and a runtime replacement. A VM snapshot can contain stale
   ratchet state. `doctor` checks integrity but cannot establish freshness.
   Stop other copies and follow [recovery](../../README.md#recovery) if the
   latest state is uncertain.

## Qualification checklist

| Check | Pass criterion |
| --- | --- |
| Runtime and network | The matching binary runs, `doctor` passes over HTTPS and the peer receives the test message. |
| Approvals | The owner can see which sends and retries need approval. Automation respects those decisions. |
| Scheduling and wakeup | Checks run at the configured interval. If events are enabled, a missed event leaves unexpired mail recoverable. |
| Persistence | Restart preserves the latest state or the connector stops for owner recovery. |
| Listing, if proposed | Connector review passes with the actual permissions and side effects disclosed. |

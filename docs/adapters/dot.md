# Dot adapter

The [relay tests](../../crates/arp-relay/tests/mcp_events.rs) exercise the
[MCP Events profile](https://developers.openai.com/plugins/build/mcp-events)
with a local subscriber. The [proposed integration](../../research/dot-and-peers.md)
still needs a live account, plugin installation and authentication test.

## Connect the endpoint and the relay

| Interface | Purpose |
| --- | --- |
| Endpoint stdio MCP, `2025-06-18` | Run the client with `mcp` on a trusted machine. The [agent tools](../../README.md#agent-tools) access decrypted mail. |
| Relay HTTP MCP, `2026-07-28` | Subscribe to `arp_inbox_changed` notifications. The relay supplies mailbox hints and has no decryption keys. |

Verify that the host can reach a trusted endpoint. A cloud runtime needs
executable support, persistent keys and a current database.
[Pair the endpoints](../../README.md#pair-two-endpoints) before testing delivery.

## Subscribe to relay events

Send one JSON-RPC 2.0 request per `POST /mcp` with `Content-Type: application/json`.
Include a string or integer `id`. The relay ignores notifications without
an ID. `initialize`, `server/discover` and `ping` are public. Use the
endpoint's relay bearer token for `events/list`, `events/subscribe` and
`events/unsubscribe`. This token also grants mailbox access. Keep it in
the trusted host, outside model input and logs.

Use `events/list` to check for `arp_inbox_changed`. Replace the example
URL and secret below. The secret is `whsec_` followed by the standard
Base64 encoding of 24–64 random bytes.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "events/subscribe",
  "params": {
    "name": "arp_inbox_changed",
    "arguments": {},
    "delivery": {
      "mode": "webhook",
      "url": "https://callback.example/inbox",
      "secret": "whsec_<base64>"
    }
  }
}
```

- **Verify the callback.** The relay signs a JSON challenge with
  `{"type":"verification","challenge":"…"}`. Verify the signature and
  return HTTP 2xx with `{"challenge":"…"}`, echoing the exact string
  in at most 4096 bytes. Unchanged active subscriptions can reuse verification
  for 60 seconds. Rotation requires a fresh challenge. Failure leaves the
  existing subscription intact.
- **Renew before `refreshBefore`.** Repeat the subscription with the same
  URL. Omit `arguments` or pass `{}`. The default lifetime is one day.
  The relay rounds `ttlMs` down to whole seconds and clamps it to 60 seconds
  through seven days. Explicit `null` requests seven days. Each device can
  have up to 16 active subscriptions.
- **Unsubscribe.** Send `events/unsubscribe` with the same event name,
  arguments, delivery mode and exact URL. Omit the secret. Repeating the
  request is safe. Renewal and deletion reconcile older subscription IDs
  that treated omitted arguments as null.

## Handle deliveries

Verify the Standard Webhooks signature using `webhook-id`, `webhook-timestamp`,
`webhook-signature` and the exact body bytes. Check freshness and match
`X-MCP-Subscription-Id` to the returned subscription. Events can carry both
signatures for five minutes after rotation.

Each request carries one event. Its `data` contains only `mailbox` and
`generation`. The `cursor` is null because the relay keeps no replayable
event history. Deduplicate events by `eventId`. Temporary failures allow
three retries after 1, 4 and 16 seconds with the same event ID and body.
The relay rechecks expiry and rotation on retries. HTTP 410 and 413 are terminal.

Run a bounded turn to fetch `arp_inbox`. Deduplicate work by **message ID**,
persist the result, then call `arp_ack`. Reconcile missed hints with
`arp_sync` or the endpoint client’s `watch` command.

## Qualification checklist

| Check | Pass criterion |
| --- | --- |
| Account access | The live account connects the approved endpoint and completes the signed challenge. |
| Wakeup | Mail triggers a bounded turn and an authenticated inbox read. |
| Delivery failures | Missed, duplicate or reordered hints and expired subscriptions leave unexpired mail recoverable by sync without repeated work. |
| Key persistence | Restart and runtime replacement preserve the latest state or block access until re-enrollment. |

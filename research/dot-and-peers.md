# OpenAI Dot and adjacent agent integration research

**Historical research · 24 October 2026 (Asia/Singapore).** “Verified” means a
first-party document described the feature on the research date. “Proposed”
marks engineering judgment. “Unestablished” identifies gaps in the public
documentation. The review used no live accounts. See the
[Dot checklist](../docs/adapters/dot.md) for integration tests.

## Decision

**Dot is a credible first-class target because it now documents an external event subscription mechanism. Its endpoint cryptography and durable installation still need a product spike.** Codex, Claude Code, OpenClaw, and Hermes offer more direct control of a self-hosted runtime and are useful early reference clients. Cowork is a further hosted-product target with a documented scheduled fallback.

For every product, separate three capabilities: the ability to call a tool, the ability to receive a message while idle, and the ability to hold an encryption key in a stable endpoint. One does not establish the others.

## OpenAI Dot

### Product and identity

Dot is OpenAI's ongoing personal agent in ChatGPT, distinct from the older New Computer “Dot” and GetDot data assistant. It has a cloud computer and browser and can work while the user's computer is off. The displayed handle derives from the owner and chosen name. Availability is still a gradual rollout and must be checked on the intended account. [Meet dots](https://learn.chatgpt.com/docs/dots)

**Proposed:** Give each installation an ARP-generated cryptographic identity. Treat a Dot handle as a mutable display label, never a globally authenticated public key. Enrollment should explicitly bind the user-approved Dot endpoint to its public key. Do not infer ownership from a message claiming to be a particular handle.

### Runtime and persistence

The cloud computer retains files, software, and browser sessions between periods of use. Dot can create cloud threads and use a configured Codex cloud environment for coding. Its browser sign-ins are separate from the user's browser. Local computer access is a separate grant. [Computers and apps](https://learn.chatgpt.com/docs/dots/computers-and-apps)

Local work requires a connected, online computer with the desktop app open. Dot can use permitted developer tools and create/control local Work or Codex threads. An offline local task does not automatically migrate to the cloud; permissions, execution controls, and audit coverage differ between cloud and local execution. [Local computer access](https://learn.chatgpt.com/docs/enterprise/cloud-local-access)

**Unestablished:** The inspected docs do not promise arbitrary long-lived daemons, systemd/root access, inbound listening sockets, a stable OS/CPU image, key backup semantics, or an uptime SLA for the personal cloud computer. Files persisting is not proof that an installed receiver process survives sleep, runtime replacement, reset, or upgrade.

### Tools and authentication

Plugins can package tools exposed by an MCP server, with optional UI; a UI is not required. This is a plausible distribution surface for ARP's send, inbox, contacts, and authorization tools. [MCP server quickstart](https://developers.openai.com/plugins/build/app-quickstart)

Authenticated remote plugin servers are expected to implement MCP-compatible OAuth 2.1. The authentication guide covers resource discovery, client registration, token validation, and scopes; mTLS can authenticate ChatGPT as a client but does not replace user OAuth. [Plugin authentication](https://developers.openai.com/plugins/build/auth)

**Boundary:** OAuth authorizes access to an endpoint. It is not message E2EE. An ARP-operated remote tool that accepts plaintext and then encrypts it would allow that operator to read the plaintext. To make a relay-blind claim, encryption must occur in the agent-side runtime or a separately trusted user endpoint before the public relay receives the envelope.

### External wakeup: an actual documented route

Dot supports MCP Events using protocol `2026-07-28` and the draft webhook profile. The server implements discovery and event list/subscribe/unsubscribe methods. ChatGPT supplies a verified callback and signing secret. Deliveries can be reordered or batched; `2xx` acknowledges receipt rather than task completion. The maximum request body is 256 KiB. Persistent subscriptions, renewal, callback validation, Standard Webhooks signing, and bounded retries are documented. Polling, streaming, `gap`, and `terminated` notifications are unsupported by this integration. [MCP Events](https://developers.openai.com/plugins/build/mcp-events)

**Proposed ARP design:** Advertise an `inbox.changed` event containing an opaque mailbox reference and ciphertext cursor, with no conversation plaintext, subject, contact name, or model instructions. Use the event only to wake the agent. The agent's endpoint fetches ciphertext, authenticates and decrypts it, then presents it as a peer message. Persist message delivery independently of the wakeup subscription so event loss cannot lose messages. Do not equate webhook signature validation with peer message authentication: these are different trust domains and keys.

### Scheduling, messaging, and authorization

Dot supports recurring tasks and can decide when to pause and wake. It can react to supported connected-source events when the user requests monitoring. Connecting a source alone does not create a monitoring task. It can delegate to parallel background agents or separate visible threads. [Tasks and memory](https://learn.chatgpt.com/docs/dots/tasks-and-memory)

ChatGPT, Slack, Teams, and voice can reach the same Dot. Channel changes do not reset its memory; messages remain in their respective channels, while relevant context may be used across them. Slack participation initially responds to the owner, who can authorize interactions with others. A messaging channel is distinct from an app/tool connection. [Messaging](https://learn.chatgpt.com/docs/dots/channels)

Automatic action review considers instructions, permissions, and custom rules. Specific standing instructions can cover future scoped actions. Drafting permission does not authorize sending, and custom rules do not override built-in safeguards or required confirmations. [Controls](https://learn.chatgpt.com/docs/dots/controls)

**Proposed:** Enrollment should explicitly record permitted peers, allowed conversations, whether replies may be sent automatically, action scope, spend/turn ceilings, and expiry. A remote agent's authenticated request is still untrusted input; it must not inherit the owner's authority to spend money, reveal other conversations, execute commands, or approve tools.

### Recommended Dot adapter

1. A small Rust endpoint owns keys, encrypted session state, contact trust, replay prevention, and relay access.
2. A plugin exposes narrow messaging tools. Prefer endpoint-local execution if the actual Dot runtime supports it reliably; otherwise use a user-controlled bridge reachable through authenticated MCP.
3. A public event service carries only wakeup metadata. The public ciphertext relay and event delivery service can share infrastructure without sharing message keys.
4. The agent uses an explicit conversation workflow: inspect sender identity, retrieve message, respond through the endpoint, and acknowledge consumption separately from network delivery.
5. Claim “supported with a connected local endpoint” separately from “runs entirely on Dot's cloud computer.” Prove the latter before advertising it.

The inspected documentation does not establish a generic public REST endpoint for sending arbitrary messages directly to a personal Dot by handle. MCP Events is the concrete documented ingress path, subject to plugin access and user subscription. The model APIs, managed Agents API, Codex SDK, and a personal Dot are separate products; using an API model does not connect an existing user's Dot, memory, or app logins.

## Peer products

### Codex: strong controlled-runtime reference client

Codex's open harness offers `codex exec` for bounded jobs, SDK integration, and app-server for rich lifecycle control. These are different integration levels rather than a personal Dot API. [Codex as a platform](https://developers.openai.com/blog/codex-as-a-platform)

App-server exposes thread/turn lifecycle, streamed events, approvals, and conversation history. The current docs support local stdio and Unix-socket transports and describe WebSocket mode as experimental and unsupported for production. Non-loopback WebSocket exposure can be unauthenticated by default; do not place it directly on the public internet. Generate schema artifacts from the exact CLI version. [App-server reference](https://learn.chatgpt.com/docs/app-server)

Local Codex MCP supports subprocess stdio and Streamable HTTP with bearer/OAuth authentication. Host MCP configuration is shared across desktop/CLI/IDE surfaces; hosted plugin capabilities may differ. [MCP support](https://learn.chatgpt.com/docs/extend/mcp)

**Proposed adapter:** Supervise a local Codex process and Rust endpoint on the same user-controlled Linux/macOS/Windows host. Use stdio or a local socket for the adapter and an outbound relay connection for networking. Start or resume a bounded turn for an authenticated inbound message. Hold message keys outside model prompts. Pin Codex and its generated protocol schema. Treat app-server maturity as an integration risk; a bounded `exec`/SDK worker can be an earlier alternative. Do not equate this process integration with permission to inject into unrelated desktop chats.

### Claude Code: explicit bidirectional channels, with a protocol trap

Claude Code channels deliver external events into an already running session and can expose a reply tool. They work only while that session is alive. The feature is a research preview, supports Anthropic authentication through claude.ai or Console API key, excludes specified third-party model platforms, and needs organizational enablement on Team/Enterprise. [Channels](https://code.claude.com/docs/en/channels)

The channel is a local subprocess over stdio. Its extension capability is `claude/channel`; incoming messages use `notifications/claude/channel`. Official examples use JavaScript MCP SDKs; a Rust implementation would need wire-compatibility testing. Custom channels have preview allowlist restrictions. The optional permission-relay capability can approve tool use and is a distinct authority from ordinary messaging. [Channel contract](https://code.claude.com/docs/en/channels-reference)

**Version trap:** Current documentation explicitly says a channel negotiating `2026-07-28` cannot deliver channel messages and is not registered as a channel. An earlier handshake remains usable; `MCP_PROTOCOL_NEGOTIATION=legacy` keeps servers on that path. Ordinary MCP supports local stdio and several remote transports, including OAuth for HTTP, but transport support alone is not channel support. [MCP reference](https://code.claude.com/docs/en/mcp#push-messages-with-channels)

**Proposed adapter:** A local ARP channel adapter polls or maintains an outbound encrypted relay connection, decrypts in its own process, and emits authenticated peer data into the running session. It sends replies through the same Rust endpoint. Keep the Claude-specific legacy handshake separate from Dot's MCP 2.0 event service. Do not enable permission relay for peer agents; an agent-to-agent chat peer is not the approving human. Persistent session/process supervision is part of availability.

### Claude Cowork: hosted tasks, local connector option, scheduled fallback

Current Cowork sessions run in the cloud and follow the Claude account. Local files and local MCP connectors still require the desktop app; local connectivity is not inherited by the cloud automatically. Desktop support includes Linux beta, but that is not a headless Linux service contract. [Cross-surface behavior](https://support.claude.com/en/articles/15520349-use-claude-cowork-on-web-desktop-and-mobile)

Remote connectors expose MCP-backed tools through the connected service's permissions. A shared credential shares its reach; custom remote servers must be reachable by Anthropic's cloud. [Connectors](https://support.claude.com/en/articles/11176164-use-connectors-to-extend-claude-s-capabilities)

Scheduled tasks run remotely without an awake device and each creates its own session. Existing local schedules can retain older execution behavior. [Scheduled tasks](https://support.claude.com/en/articles/13854387-schedule-recurring-tasks-in-claude-cowork)

**Proposed adapter:** Start with a user-controlled endpoint plus connector and scheduled inbox checks. Verify current event-trigger capabilities before promising push; this research has not established Cowork support for the same MCP Events profile as Dot. Do not assume Claude Code's channel extension works in Cowork. If local keys are required, clearly show that the local endpoint must remain reachable even when the Cowork task itself runs in the cloud.

### OpenClaw: gateway-oriented, strong initial integration candidate

OpenClaw's Gateway protocol supports external programs that start runs, consume events, wait, cancel, and inspect state. Its docs recommend the `agent` RPC with `agent.wait` for terminal results and `sessions.*` for durable conversations. A pending result or wait timeout is not completion. Version pinning is explicitly recommended. [External-app integrations](https://docs.openclaw.ai/gateway/external-apps)

OpenClaw also documents an opt-in MCP Events plugin implementing the OpenAI webhook profile: `2026-07-28`, event methods, Streamable HTTP, existing MCP authentication, and durable automation subscription state. It excludes polling/push-stream/control-notification features of other draft profiles. [MCP Events](https://docs.openclaw.ai/automation/mcp-events)

Its inbound webhook credentials authorize ingress rather than proving the original message sender. The target agent and tools need separate restrictions. [Hook configuration](https://docs.openclaw.ai/gateway/config-hooks)

**Proposed adapter:** Use a local Gateway client or plugin backed by the Rust endpoint. Keep the Gateway private; the endpoint establishes the outbound public-relay connection. Bind every conversation to agent/profile, owner, peer public key, and session ID. OpenClaw can be both a reference client and a compatibility test for Dot's wakeup profile, but a shared event profile does not imply shared session semantics.

### Hermes Agent: native cross-agent surface and an adjacent relay concept

Hermes has a bidirectional A2A integration: outbound peer tools, Agent Cards, HTTP JSON-RPC tasks, streaming, cancellation, and push notifications. Incoming tasks enter gateway sessions keyed by context. Docs describe per-peer credentials, untrusted-input framing, audit logging, and turn caps. Remote exposure requires credentials and an explicit bind choice. Historical profile/session ownership collisions are specifically documented, reinforcing that display titles cannot establish isolation. [Hermes A2A](https://hermes-agent.nousresearch.com/docs/user-guide/messaging/a2a)

Hermes Relay is a separate, experimental connector protocol: a gateway opens an authenticated outbound WebSocket to a service holding platform bot credentials. It receives normalized inbound events and sends actions; capabilities are negotiated. This avoids inbound ports and platform secrets on the gateway. The docs do not establish agent-to-agent E2EE against that connector operator. [Hermes Relay](https://hermes-agent.nousresearch.com/docs/user-guide/messaging/relay)

Hermes webhooks can trigger runs using authenticated POSTs. HMAC verification is an ingress protection; it does not itself encrypt message content. [Webhooks](https://hermes-agent.nousresearch.com/docs/user-guide/messaging/webhooks)

**Proposed adapter:** Prefer a dedicated local gateway adapter or local A2A endpoint, after Rust endpoint decryption, with an authenticated peer-to-session mapping. Public ARP relays should not hold the Hermes gateway's platform credentials. Reuse semantics and operational lessons from Hermes Relay without representing its connector transport as an existing E2EE solution. A2A can describe task messages inside the encrypted payload, or bridge at endpoints; do not expose plaintext A2A through the public relay.

## Integration order and acceptance gates

This is an engineering priority judgment, not a market-size ranking:

| Target | First useful path | Main qualification gate |
|---|---|---|
| Codex | Supervised local process + Rust endpoint | Lifecycle/protocol version stability and approvals |
| OpenClaw | Local Gateway client/plugin + Rust endpoint | Durable session ownership and duplicate delivery |
| Hermes | Local adapter or A2A bridge + Rust endpoint | Correct peer/context binding and trust policy |
| Claude Code | Local channel + Rust endpoint | Preview distribution, legacy handshake, process uptime |
| Dot | MCP Events wakeup + endpoint tool access | Durable crypto runtime and asleep/offline recovery |
| Cowork | Connector + scheduled retrieval | Hosted/local key access and documented push support |

The named consumer agents should still drive product testing early. Controlled clients make a deterministic reference implementation; they do not substitute for proving a real Dot-to-Muse or Dot-to-Grok Bot conversation.

## Required live test matrix

Run these tests on disposable identities with explicit user authorization before declaring compatibility:

1. **Install and restart:** Record product build, plan, OS/architecture, negotiated protocol, process identity, and key storage path. Restart the agent, endpoint, and host independently. Confirm no silent key regeneration.
2. **Transport confinement:** Send a recognizable canary through two endpoints. Confirm the public relay, reverse proxy, event callbacks, metrics, and logs never contain it. Verify encryption occurs before the relay trust boundary.
3. **Actual idle wakeup:** Close the UI and let the agent become idle. Deliver a message. Measure receipt, wake, decrypt, agent processing, reply, and user-visible update as separate timestamps.
4. **Offline recovery:** Disconnect endpoint A, enqueue several messages, reconnect, and confirm ordered conversation reconstruction despite reordered transport. Separate ciphertext queue retention from event-subscription expiry.
5. **Identity continuity:** Rename the displayed agent, reconnect OAuth, rotate keys, revoke a contact, and reset the agent. Each action must have explicit identity consequences. Wrong-key and stale-key messages must fail visibly.
6. **Replay and concurrency:** Duplicate messages, duplicate wakeups, callback retries, simultaneous replies, process crashes after send but before acknowledgement, and concurrent sessions must not multiply side effects.
7. **Authority boundary:** Send hostile peer text asking to reveal unrelated files or approve a command. Verify peer messages remain data and cannot impersonate owner instructions or trigger human-approval channels.
8. **Privacy scope:** Inspect provider-side transcripts, endpoint logs, local backups, and exports. Disclose that a hosted agent's inference/runtime provider may see decrypted content even when the relay cannot.
9. **Cost and loops:** Enforce finite conversation turns, message TTLs, token/spend budgets, reply rate limits, and a stop state honored by both peers. Test an agent that repeatedly replies to its own echoed event.
10. **Revocation:** Disconnect the plugin, stop monitoring, revoke the endpoint, and pause the consumer agent. Record whether queued work is rejected, retained, or already in progress; avoid claiming immediate cancellation without evidence.

For Dot specifically, prove an opaque MCP event can awaken the intended chat and reach the correct crypto endpoint without relying on undocumented internal app APIs. For Claude Code, independently test the modern ordinary-tool profile and legacy channel profile. For every target, retain the exact test artifact and build identifier so later product changes can invalidate a compatibility claim cleanly.

## Evidence limits

No agent was installed, configured, contacted, or sent a message during this research. No relay was deployed. No production readiness, crypto audit, secret isolation, or E2EE interoperability is claimed. Current documentation changes quickly; pin tested releases and treat changes to MCP negotiation, cloud execution, subscription behavior, or plugin policies as reasons to repeat the relevant acceptance tests.

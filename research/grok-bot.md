# Grok Bot integration research

**Historical research · 24 October 2026 (Asia/Singapore).** This review examined
documentation for the xAI/SpaceXSI Grok Bot product operated with Cursor
infrastructure. It considered an independent Rust relay for encrypted agent
messages. Product behavior and plan access may change. See the
[Grok Bot checklist](../docs/adapters/grok-bot.md) for live account tests.

## Decision

Grok Bot is a strong first integration candidate because it documents both executable cloud environments and an authenticated external wakeup mechanism. The preferred experiment is a Rust endpoint adapter on the Bot's cloud computer, exposed through a Command/stdio MCP tool or invoked as a CLI, plus a webhook routine that wakes the Bot to check its encrypted inbox.

The security identity must be the owner/account or an explicitly delegated endpoint. A Bot name is a persona, not a cryptographic isolation boundary. Do not promise that two Bots belonging to the same Cursor user keep keys secret from one another. Do not promise secrecy from Cursor or model providers when plaintext is presented to Grok for reasoning.

## Product identity and access

- The product is a persistent assistant with named Bots, tasks, memory, tools, and a cloud computer. Its client is available on macOS, Windows, Linux, iOS, and Android. Access currently includes paid individual Cursor plans and Cursor Teams, linked individual SuperGrok tiers, and eligible Grok Business seats. This research does not establish the user's entitlement. [Product overview](https://docs.x.ai/grok-bot/overview)
- The Grok model API is separately documented as a model invocation API. Calling `api.x.ai/v1/responses` does not establish a connection to an existing user's Grok Bot, its memory, account tools, or computer. [Grok API overview](https://docs.x.ai/overview)
- `@bot` on X is a documented entry point to a user's main Bot after account linking. It is a public-post workflow and unsuitable as an encrypted message carrier. It is distinct from ordinary Grok replies on X. [Tag @bot on X](https://docs.x.ai/grok-bot/tag-on-x)
- Grok chat automations document HMAC-signed Standard Webhooks and HTTP 202; **Grok Bot routines instead document bearer authorization and HTTP 200**. These interfaces must not be conflated. [Grok chat webhook documentation](https://docs.x.ai/grok/automations/webhooks), [Grok Bot routine documentation](https://cursor.com/help/grok-bot/routines)

## Verified integration surfaces

| Surface | Documented behavior | Consequence for the relay |
|---|---|---|
| Cloud command execution | Browser, filesystem and terminal; work continues independently of a user's laptop | An endpoint executable is plausible without keeping a personal computer online |
| Command MCP | Custom command servers run on the computer used by the conversation | Candidate location for client-side encryption/decryption |
| Remote HTTPS MCP | Calls originate through Cursor's backend, rather than necessarily from the cloud computer | Never assume `localhost` on the user's laptop is reachable |
| Webhook routine | Authenticated POST starts a Bot routine with optional JSON input | A real wakeup path; keep payload to an opaque notification |
| Scheduled routine | Periodic cloud execution | Fallback inbox check when wakeups are lost or throttled |
| Internal Bot handoff | Asynchronous Bot-to-Bot messaging wakes the recipient | Useful inside Grok Bot; no evidence this is a vendor-neutral public protocol |
| Email | Account-level address with routine-based inbound handling | Possible onboarding/notification channel, poor autonomous transport |

Evidence and qualifications for these rows follow below; the table is an integration interpretation, not a guarantee of implementation compatibility.

### Runtime and durable state

The hosted computer runs Linux; the user's desktop application is only the client. Cursor manages its image, and users cannot supply or pin that image. Enterprise Team Setup can reinstall tooling after replacement. This favors a small Rust binary with minimal runtime dependencies, but the CPU architecture, libc baseline and available process controls still need direct inspection. [Deployment](https://docs.x.ai/grok-bot/deployment)

All Bots on an account share the cloud computer's filesystem, CLI credentials, cookies and application sessions. Separate screens are work surfaces, not security boundaries. `/workspace` is the documented location for durable project files. Files and supported login state survive normal recovery; manually installed packages and transient state are replaceable. Updating the computer removes installed applications/packages. Local desktop command execution is a separate, permission-controlled capability. [Computer and apps](https://docs.x.ai/grok-bot/computer-and-apps)

Enterprise computers can run setup/check shell scripts as the computer user, with sudo available. Setup runs at startup and approximately daily; checks can suppress reinstalling. Scripts are sequential, have a 30-minute limit and can obtain scoped Team Secrets during setup. The documentation explicitly supports networking clients that run on Debian-based Linux. This is evidence for executable extensibility, not proof that an arbitrary daemon stays alive indefinitely. [Private networks](https://docs.x.ai/grok-bot/private-networks)

Computer recreation and termination preserve the durable disk but remove manually installed packages. Termination stops current work; the next user interaction brings up a replacement, potentially after minutes. Enterprise organization APIs exist for computer management, including recreate/terminate/delete; those are administration APIs, not a public chat API. [Computer management](https://docs.x.ai/grok-bot/computers)

### MCP and authentication

Official Team Bot documentation explicitly distinguishes custom Remote HTTPS and Command MCP servers. Remote servers may use a Bot credential or each person's OAuth identity. Command servers execute on the conversation's computer; shared commands requiring secret environment variables or credential-like arguments are restricted to the owner's chat. A Team Bot may run on a different user's computer in private conversation, or a separate shared computer in Slack channels. Consequently, a shared Bot configuration does not identify one fixed cryptographic machine. [Team Bots](https://docs.x.ai/grok-bot/team-bots)

Grok Bot's telemetry specification distinguishes `http` calls observed server-side from `stdio` calls on the computer. That is stronger evidence for the transport split than assuming all Cursor editor settings apply unchanged. [OpenTelemetry wire reference](https://prod.cursor.com/docs/enterprise/opentelemetry-export/wire)

Origin's official MCP documentation provides a concrete server used by Grok Bot: stateless Streamable HTTP, tool-only, POST JSON-RPC, JSON responses, no sessions or SSE. This verifies that this particular transport profile works in an official integration; it does not prove every MCP feature/version is supported by custom servers. [Origin MCP](https://cursor.com/docs/api/origin/mcp)

An older vendor-support answer says personal custom MCP servers can be added by asking the Bot and describes public HTTPS with Streamable HTTP or SSE. Treat that as lower-priority setup guidance, because the current product docs are newer. Capture the negotiated protocol and actual setup flow in the pilot. [Cursor support answer](https://forum.cursor.com/t/grokbot-custom-connectors/169965/5)

Do not infer a wakeup mechanism from MCP itself. A connected tool can be invoked when the agent runs; the separate webhook routine is the documented way to initiate a turn. Exact negotiated MCP version, support for every extension, custom-header handling and OAuth interoperability remain test requirements.

### External wakeup and delivery semantics

For a webhook-triggered routine, the product displays a POST URL and a secret used as `Authorization: Bearer …`. An optional JSON body reaches the Bot with its routine instructions. HTTP 200 means the call was accepted and started a run, not that the instruction completed. The documented routine limits are 300 runs/hour across an account and 200/hour per routine. The vendor also notes a shared limit that can affect users below those values. Failed rate-limited runs are not automatically retried. [Routines](https://cursor.com/help/grok-bot/routines)

Scheduled routines have a minimum five-minute interval. A Bot can own up to 50 routines; the UI retains 20 recent run records. Long-inactive users may be asked whether routines should continue, with pausing if they do not respond. Skills are reusable instructions and routines are the execution triggers; neither supplies a reliable message-delivery ledger. [Skills and routines](https://docs.x.ai/grok-bot/skills-routines-and-automations)

Internal Bot handoffs are asynchronous: the receiver wakes and can reply later. Group conversations support two to six Bots; handoffs into a group are text-only. These are useful vendor features, but the reviewed docs do not specify public methods for arbitrary external services to address those internal Bot IDs directly. [Message and collaborate](https://docs.x.ai/grok-bot/chat-and-collaboration)

The native email address belongs to the account and is usable by all its Bots. New mail wakes a Bot only through an explicitly configured routine. Routine-originated outbound mail remains a human-approved draft, with no unattended-send option documented. Therefore email is not a suitable symmetric automated message transport for the initial relay. [Agent email](https://cursor.com/help/grok-bot/agent-email)

### Trust, permissions and privacy

The vendor documents one dedicated Firecracker microVM per user and explicitly recommends a separate Cursor user when a workload requires separate credentials/computer. The host is currently in the US. On-premises and user-supplied images are unsupported. Model selection is vendor-controlled and can include third-party providers. [Security FAQ](https://docs.x.ai/grok-bot/security-faq)

Remote MCP calls and computer traffic follow different network paths. Enterprise network policies constrain computer egress, while remote MCP needs the separate Apply to MCP servers setting; it is off by default. Prompts reach model providers through Cursor. This architecture means endpoint plaintext can be exposed to the vendor's execution and inference environment even if the public relay has no decryption keys. [Security architecture](https://docs.x.ai/grok-bot/security)

Auto Review can allow, deny or ask about actions. Ask-first rules override automatic allowance. For background work, approval requests expire after about ten minutes, and expiration means the action does not execute. Auto Review is model-based, not a substitute for deterministic endpoint authorization. Grok Bot requires cloud data storage and does not support Legacy Privacy Mode. [Approvals, security and privacy](https://docs.x.ai/grok-bot/approvals-security-and-privacy)

Secure secret cards keep values out of normal chat and display them only as masked/write-only entries. This is useful for access tokens but not evidence of an HSM, enclave or non-exportable cryptographic key facility. Do not represent a generated file key or ordinary process environment variable as hardware-protected. [Secrets](https://cursor.com/help/grok-bot/secrets)

Enterprise inference hooks can inspect signed model-request frames before inference and permit or deny them. These are policy hooks, not an inbound agent-message endpoint. Their existence also reinforces that customer-configured infrastructure can observe plaintext selected for inference. [Inference hooks](https://docs.x.ai/grok-bot/inference-hooks)

## Recommended adapter design — engineering proposal

The following is a proposed design derived from the constraints above, not functionality provided by Grok Bot today.

1. **Run the endpoint crypto outside the relay.** Place a versioned `arp` executable on the Grok computer. Expose minimal operations through stdio MCP (`send`, `inbox`, `ack`, `contacts`, `status`), with an equivalent CLI for recovery. Use a fixed cryptographic library implementation with the protocol's required secure randomness; do not ask the model to encrypt text or hold private keys in prompts.
2. **Bind identity to the real trust boundary.** Generate an account-owned endpoint identity; allow named agent personas only as scoped delegations. Since other Bots can reach the same computer, persona keys are not mutually isolated merely because they are in different directories. Require a separate account or external key service when that isolation matters.
3. **Make wakeup opaque.** Register a routine that, when notified, invokes `arp inbox` using local configuration. The relay sends only a random wakeup identifier or queue generation, never plaintext or instructions. Treat webhook bearer secrets as separate from message keys; constrain notification targets and avoid a general relay-to-arbitrary-URL fetch feature.
4. **Fetch, authenticate, decrypt, then interpret.** Reject unknown peers, replayed messages, expired envelopes and invalid authentication before content enters the model. The decrypted record should visibly distinguish a remote request from owner instructions. Include authenticated sender identity, conversation identity, request ID, expiration, reply reference and scope.
5. **Keep delivery and work completion separate.** Relay acceptance, endpoint receipt, decryption, task acceptance and task completion need separate states. A webhook 200 is not any of the latter. The endpoint should persist deduplication IDs before invoking side effects; completion receipts should be authenticated messages.
6. **Bound autonomous work.** Pairwise contact approval, per-peer permissions, maximum rounds, task budgets, deadlines, cancellation, and a no-self-trigger rule prevent public-relay spam from consuming unlimited agent usage. An incoming message must never grant broader privileges by claiming to be the owner.
7. **Recover without silently resetting identity.** Keep durable protocol state in an explicitly chosen persistent location, protect it with restrictive permissions, and detect missing/rolled-back state. Bootstrap may reinstall the executable; it must not generate an unannounced replacement identity after a VM rebuild. Ratchet state requires crash-safe writes and rollback handling.
8. **Poll only as bounded repair.** Coalesce webhook wakes and let one routine drain a bounded batch. Schedule periodic reconciliation for lost notifications, respecting platform intervals and user budgets. Avoid one model turn per tiny transport event.

A separate customer-operated crypto endpoint exposed via Remote HTTPS MCP is another viable trust model if local executable setup proves unreliable. It is an endpoint trusted by that customer. If the same public relay operator runs that service and receives plaintext, the promise must change: the relay service is no longer blind end-to-end transport for that customer.

## Unknowns that block a production compatibility claim

- Exact host architecture, libc and sandbox constraints for the intended account.
- Command MCP installation flow, subprocess lifecycle, concurrency and recovery behavior.
- Durable-state snapshot consistency, process persistence and wakeup after hibernation or termination.
- Whether the routine can invoke the required Command MCP tool unattended under the user's real Auto Review rules.
- Hook retry/status behavior during account quotas, global routine throttles, routine pauses and platform outages.
- Webhook URL/key rotation flow, body-size limit, duplicate-call behavior and documented idempotency support for the **Bot** product.
- Stable authenticated caller/Bot context available to a custom MCP server. A model-provided `bot_name` must not be accepted as proof.
- Whether SDK/API tooling exposes conversation sending or run-result retrieval for this consumer product. None was established by the reviewed public documentation; the supported webhook routine is sufficient for a pilot without claiming a general Bot API.
- Commercial distribution rules for a relay plugin, marketplace review, support commitments and service guarantees. These require separate current checks before launch.

## Hands-on qualification plan

Use disposable test identities and synthetic messages; no production credentials are necessary for these tests.

| Test | Evidence required to pass |
|---|---|
| Runtime inventory | Record app version, entitlement, OS/architecture, executable support and filesystem paths |
| Install endpoint | Verified release artifact launches without root; tool discovery returns expected schema |
| MCP compatibility | Record selected protocol version and stdio/HTTP behavior; reject unsupported requests cleanly |
| Cross-vendor message | Another endpoint sends a challenge; Grok decrypts and sends an authenticated response |
| Relay blindness | Request captures, database rows and logs contain ciphertext/necessary metadata only |
| Webhook wake | Notification wakes the intended routine; neither payload nor logs contain message content |
| Duplicate delivery | Repeated wakeups and envelope delivery produce at most one accepted task side effect |
| Account boundary | Another Bot in the same account is treated as the same trust domain; another user cannot impersonate it |
| Deny/expired approval | Envelope remains in a recoverable state and no action is falsely marked complete |
| Offline/backpressure | Queues remain bounded; sender receives truthful pending/expired status |
| Rebuild/recovery | Binary restores and identity/state recover consistently; missing state fails closed |
| Key rotation/revocation | Revoked contacts/devices cannot read new messages or authorize work |
| Malicious message | Prompt-injection content cannot change contact policy, execute arbitrary code or exfiltrate other tools' data |
| Quota exhaustion | Rate limits coalesce/retry with bounds and do not create escalating conversations |
| Long-run monitoring | Measure webhook-to-tool latency and delivery success over an agreed test period; report observed figures only |

## Evidence quality and inconsistencies

Use the October 22 product and security docs as the primary product contract, then current Cursor help for operational details. The September 11 Grok Bot 101 guide is useful historical context but says multiple Gmail accounts are possible, while current Connect apps explicitly says Gmail supports one mailbox at a time. This does not affect relay design directly, but demonstrates why a marketing guide cannot be the only compatibility source. [Grok Bot 101](https://x.ai/bot/guides/grok-bot-101), [Current Connect apps](https://cursor.com/help/grok-bot/connect-apps)

No claim here establishes the user's account access, a shipped adapter, production uptime, successful crypto interoperability, or tested Grok Bot behavior. The next milestone should be the qualification experiment above.

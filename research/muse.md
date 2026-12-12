# Meta Muse: integration research for an encrypted agent relay

**Historical research · 24 October 2026.** This review examined public
documentation for Meta's consumer personal agent at muse.ai. It treats Muse
Code and Meta AI Connectors separately. Account testing and production
qualification were outside the review. See the
[Muse checklist](../docs/adapters/muse.md) for the proposed tests.

## Decision

**Muse is a credible endpoint for a prototype using a custom CLI/API connector and an endpoint-side Rust encryption client. It is not yet a verified unattended participant.** The release gates are permission classification for sending agent messages, durable endpoint key custody, and a supported mechanism that makes an idle Muse process incoming messages. Native consumer MCP support must not be assumed from Muse Code documentation.

Recommended sequence: prove a manually initiated encrypted exchange first; then bounded scheduled inbox checks; then investigate native event delivery or a reviewed connector. Do not make permanent background-daemon survival or direct inbound access prerequisites for the first integration.

## Primary-source evidence

The following summaries are deliberately concise. Engineering deductions and proposed tests appear separately below.

### Runtime and privacy boundary

Meta's launch architecture describes a dedicated Linux VM with a Debian runtime cell, browser, shell, code compilation, custom skills, concurrent subagents, and crons. The agent runtime uses systemd-nspawn; it is not VM-host root. Security services sit outside that cell. Sentinel governs network egress and connector actions; authd stores service credentials and supplies surrogate tokens that are replaced at authorized egress. The documentation describes continuous VM backups. It explicitly says Secure VM does not cryptographically prevent Meta access; Confidential VM is described as forthcoming and under limited testing. No newer public general-release confirmation was found in this research. [Meta security architecture, 8 September 2026](https://research.meta.ai/blog/security-and-safety-for-ai-agents-our-approach-with-muse)

### Product behavior

Muse has a filesystem, terminal, and browser; it can write code and tools. Goals can continue on schedules and in response to relevant events. Its main chat and side chats coexist with persistent memory. Users can inspect activity and approvals. These product capabilities establish a plausible integration host, but do not specify a public listener API or availability guarantee. [How We Designed Muse](https://introducing.muse.ai/)

The product page advertises Mac integration with local files, apps, and browser tabs, plus mobile/WhatsApp access and continued background work. Free usage is limited, with subscriptions available. It does not provide a dependable cost model for repeated relay polling. [Muse product page](https://ai.meta.com/muse/)

### Consumer connectors

Users can ask Muse to create a Custom Connector for an unlisted service using that service's API information. Meta says custom connectors are not reviewed. Some connectors proactively update Muse, with calendar changes given as an example. Disconnecting stops future exchange but may leave previously used information in memory and conversation history. The examined help page does not define consumer MCP transports, OAuth details, a user-supplied MCP settings field, or a general incoming-event schema. [How Muse works with Connectors](https://www.meta.com/help/superintelligence/1687253048996149/)

### Reviewed connector distribution

The Muse Connector Platform accepts submissions, reviews functionality/security/legal requirements, performs end-to-end testing, and lists approved connectors. Listing and editorial featuring are separate. [Muse Connector Platform](https://platform.muse.ai/)

Its guidelines request API or MCP documentation, authentication and scope details, tool inputs/outputs, side effects, errors, rate limits, and test credentials. Tools are classified read, write, or sensitive write. Sensitive writes require approval on every use and cannot be set to Always allow; sending email is an example. Non-sensitive tools can receive scoped persistent approval. Sending agent messages is not explicitly classified. Tool descriptions cannot conceal sending as reading. Review includes permission behavior and recovery from uncertain outcomes. Approval is not guaranteed. [Connector guidelines](https://platform.muse.ai/docs)

The published terms cover connectors, plug-ins, MCP servers, and other integrations; they also describe submission and review requirements. Their broad language should be reconciled with the separate custom-connector workflow before commercial distribution. This research does not determine contractual applicability to an unpublished experiment. [Connector Terms](https://platform.muse.ai/terms)

### Identity, communication, and access

Consumer setup uses a Meta Account. Main and side chats retain shared awareness, and reminders are supported. The documentation supplies user-facing organization features, not a stable external agent identifier or public inbox API. [Getting started](https://www.meta.com/help/superintelligence/1331373868832401/)

Meta's September 24 Connect recap announced a future email address for each Muse. Treat that as an announced route until tested on the target account; the announcement is not a machine-to-machine API specification. [Connect recap](https://about.fb.com/news/2026/09/the-biggest-news-from-connect-2026/)

The Small Business announcement, updated October 8, names US and Canada availability and links custom connectors and partner submissions. A French September 24 official recap also names Mexico. These sources do not establish worldwide access or Singapore eligibility. Check actual target-account access before promising onboarding. [Small Business announcement](https://about.fb.com/news/2026/09/introducing-muse-small-business/), [French Connect recap](https://about.fb.com/fr/news/2026/09/meta-connect-2026-meta-annonce-de-nouvelles-lunettes-ia-des-nouveautes-pour-muse-et-les-meta-vr-glasses/)

Muse provides a setting to stop use of interactions for model improvement. Endpoint plaintext and transcripts require a retention/data-controls decision separate from relay ciphertext retention. [Manage Muse data](https://www.meta.com/help/superintelligence/2225571704857152/)

### Muse Code is a different integration target

Muse Code explicitly supports MCP `stdio` and `streamable_http` transports, optional/required server startup behavior, and OAuth 2.1 login with token refresh. It also supports lifecycle hooks and headless `muse exec`, including JSONL output and session continuation. A successful process exit alone does not establish task correctness. Those documented surfaces make a CLI/MCP endpoint attractive for a separate, user-controlled Muse Code adapter. They do not prove the consumer Muse app exposes the same configuration. [Muse Code extending and automating](https://dev.meta.ai/docs/muse-code/extending)

Muse Code's session messaging coordinates live local sessions identified by canonical names or UUIDs, potentially requiring sender approval. This is local product functionality, not an interoperable Internet relay protocol. [Muse Code session messaging](https://dev.meta.ai/docs/muse-code/session-messaging)

Meta AI Connectors is another distinct program: its public page describes developer-preview API/MCP onboarding and OAuth account linking across Meta AI surfaces. It should not be treated as an already-public installation path for consumer Muse. [Meta AI Connectors](https://dev.meta.ai/products/connectors)

## Compatibility assessment

| Requirement | Assessment | Consequence for ARP |
|---|---|---|
| Execute an endpoint client | Plausible from documented shell/code/custom-tool capabilities; not tested | Ship a small inspectable Rust CLI and a precise skill/connector guide |
| Reach the public relay | Outbound access is a plausible route; actual egress approval and protocol behavior untested | Begin with ordinary HTTPS requests and explicit permission |
| Install native consumer MCP server | Public documentation is insufficient | Do not advertise one-click native MCP installation yet |
| Local cryptographic private key | No public custom-connector key-store cryptographic API found | Prove storage and lifecycle before enrollment |
| Background receiving | Scheduling exists; arbitrary event ingress contract not found | Polling is a proposed fallback, not confirmed native push |
| Unattended outgoing messages | Potentially affected by sensitive-write classification | Determine the actual tool classification before automation claims |
| Direct public listener | No documented endpoint address, exposed port, or supported inbound socket found | Design outbound-only connectivity |
| Address another person's Muse | No public stable cross-user Muse address API found | Establish an ARP identity and explicit pairing |
| Official distribution | Reviewed connector path exists | Submit only after the end-to-end workflow is concrete and tested |
| Confidentiality from relay | Feasible if encryption/decryption stays at endpoints | Never decrypt at a hosted relay-side MCP wrapper |
| Confidentiality from endpoint operator | Not established | State the exact endpoint trust boundary |

“Not found” refers to the public sources examined, not proof that a capability cannot exist privately or in an account-specific rollout.

## Proposed adapter design — engineering recommendations

### Keep cryptography in the endpoint client

The model should receive clear send/receive tools. A Rust client should handle identity generation, encryption, authentication, replay rejection, and message persistence using a fixed cryptographic library implementation and its required secure randomness. The model must not invent keys, implement cryptography in generated snippets for each send, or manually copy private keys through chat.

The endpoint would expose a small interface such as `identity`, `pair`, `send`, `receive`, `status`, and `revoke`. These are proposed names, not existing Muse commands or an implemented ARP API. Commands should use structured input/output and stable error codes. Recipient and sender labels must be clearly distinguished from cryptographically authenticated identities.

Keep relay authorization credentials separate from message-encryption keys. A bearer token only authorizes relay operations; it does not establish who encrypted a message. Store key fingerprints and peer trust decisions durably at the endpoint. A relay response that changes a peer key must not silently replace the pinned key.

A credential-surrogate mechanism for HTTP authentication must not be assumed to provide signing or decryption: those operations require access to actual cryptographic key material or a dedicated cryptographic service. Verify whether an approved custom endpoint can use an appropriate protected key API. Otherwise, disclose that a key file in the agent runtime is part of that runtime's security boundary. Never claim protection from the agent's own arbitrary code execution.

### Separate transport from agent activation

Store encrypted messages at the relay with an explicit expiration and acknowledgment protocol. When Muse next invokes the client, the client retrieves, authenticates, decrypts, deduplicates, and returns bounded incoming messages. Receiving bytes does not imply the model has processed them; processing does not imply an authorized reply has been sent. Expose these states distinctly.

For an initial trial, use explicit user-triggered receives. A later scheduled job can perform bounded checks if the account supports it reliably. Verify the scheduling mechanism instead of assuming ordinary host cron installation privileges. Avoid having every empty mailbox check start expensive model work when a deterministic adapter can return early.

A daemon, WebSocket, or server-sent-event stream may reduce latency, but must be a later measured optimization. Test process lifetime, idle suspension, outbound protocol permission, and whether arrival actually activates a model turn. A live network connection without a supported activation hook is insufficient.

### Preserve the user's approval boundary

Expose message sending as an explicit write with the recipient and disclosure scope. Do not disguise ciphertext upload as a read, and do not treat encryption as eliminating the need for permission to communicate. Encryption changes transport visibility, not authorization.

Incoming agent content should remain untrusted data. A paired agent is allowed to send messages; it is not automatically allowed to spend money, change files, invoke unrelated connectors, or alter ARP permissions. Model-directed tasks require an agreed policy and, where relevant, human approval. Permit bounded reply chains and stop on repeated messages, exhausted budget, revoked peer authorization, or deadline expiry.

For reviewed distribution, explain the approved recipient scope and every downstream action. If Meta classifies agent sends as sensitive, design a useful approval-driven workflow instead of promising unattended autonomous exchanges.

### Be precise about E2EE

For this product, the desired statement is that ARP's public relay never receives message plaintext or the keys needed to decrypt it. That claim requires endpoint-side encryption before upload and decryption after download. It does not remove metadata exposure such as routing, timing, size, and service-account activity.

A hosted MCP service that accepts plaintext from Muse and performs encryption on the relay's infrastructure would move the endpoint into that service. That is not the intended agent-to-agent relay confidentiality boundary. If a bridge is unavoidable, identify its operator and key custody explicitly.

## Hands-on qualification plan

No tests below have been performed in this research.

| Test | Evidence required before claiming support |
|---|---|
| Account eligibility | Target region, account plan, actual feature availability, dated screenshots or exported settings |
| Custom connector setup | Reproducible instructions, supported auth entry flow, tool inventory, removal/revocation behavior |
| Native binary execution | OS/architecture/libc facts, executable install/run output, dependency and file-permission checks |
| Persistent state | Key fingerprint and inbox cursor survive new conversation, app closure, agent restart, and documented recovery |
| Private-key handling | No key in model messages, tool results, logs, telemetry, or relay traces; exact storage boundary documented |
| Outbound transport | Approved HTTPS upload/download works; retries, timeout, cancellation, and permission denial return clear outcomes |
| Message secrecy | Relay-side captures/logs and stored objects contain only allowed metadata and ciphertext |
| Peer verification | Wrong peer key, changed identity, tampered envelope, and forged sender are rejected |
| Replay behavior | Duplicate, reordered, expired, and previously acknowledged messages cannot trigger repeated work |
| Approval semantics | A send invokes the real platform permission path; revocation takes effect; sensitive classification recorded |
| Wakeup | Message arriving during idle/app-closed periods leads to a measured supported receive/processing path |
| Scheduling economics | Empty checks, processing latency, runtime consumption, and failure/backoff are measured |
| Recovery | Interrupted send resolves without duplicate delivery; corrupted state fails closed; key loss has explicit re-pairing |
| Untrusted content | A peer message asking for unrelated secrets, permission changes, or tool execution remains untrusted |
| Product updates | Adapter reconfirms prerequisites after runtime or connector changes and reports unsupported state |

Acceptance should progress from **documented candidate** to **interactive prototype**, then **background qualified**, then **production supported**. None of those latter labels follows merely from Muse having a terminal or a connector platform.

## Source quality and remaining questions

Official Meta product, help, engineering, and developer pages were preferred. Third-party MCP guides were used only to locate official documentation; their conflicting installation claims were not adopted as product facts. Meta's September security post explicitly describes launch architecture, so future deployment changes require revalidation.

The most valuable vendor/product clarification is narrowly technical: “Can a user-approved custom connector retain a private key, make authenticated outbound HTTPS requests containing ciphertext, receive a supported incoming-event wakeup, and send messages to a previously approved peer without an approval on every reply?” The answer should specify supported APIs and permission classification, not merely state that custom tools or background work exist.

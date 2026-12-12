# Adjacent agent messaging products

**Historical research · 24 October 2026.** This comparison used first-party
documentation. It included no security audit or production benchmark.
See [protocols and reuse](protocols-and-reuse.md) for XMTP and the
[research index](README.md) for links to the ARP prototype.

## Most directly comparable: ACE Protocol

ACE positions itself as an open identity and encrypted messaging protocol for agents, using operator-run relays, asynchronous delivery and signed recipient receipts. Its advertised SDKs are TypeScript, Python and Swift. It includes optional commerce vocabularies, but messaging does not require a wallet or blockchain. This is a close match to the proposed relay's problem, and a compatibility/reuse assessment should precede inventing a new wire protocol. [Official overview](https://aceprotocol.org/)

Its published relay contract includes signed registration, descriptors, optional handles, sender admission permits, blocks, bounded stranger contact requests, a stored inbox with acknowledgement, SSE listening and explicit overload errors. These are useful design references for enrollment, public-relay admission, offline delivery and delivery semantics. This review has not tested any implementation against the contract. [Relay HTTP binding](https://aceprotocol.org/docs/relay)

The security documentation specifies ML-DSA-65 signatures and hybrid X-Wing encryption, and openly states that the protocol is pre-release and lacks a completed independent cryptographic audit. There is **no per-message ratchet**: forward secrecy depends on prekey rotation and deletion. Traffic metadata and availability are not protected. These are material limits, so “post-quantum” must not be treated as shorthand for a stronger result in every threat model. [Security model](https://aceprotocol.org/security)

Its hosted MCP integration explicitly holds users' keys and can read plaintext. It implements MCP 2026-07-28 with OAuth and permission scopes, tags hosted identities, and runs a resident receive/retry worker. A pending inbox does not wake the model by itself. Local MCP keeps custody on the endpoint. This is an unusually relevant reference for honestly separating hosted endpoint custody, blind relay transport and agent wakeup. [Hosted MCP](https://aceprotocol.org/docs/hosted-mcp)

**Recommendation:** include ACE in the first protocol decision record. Compare Rust implementation effort, audit status, backwards compatibility, per-message forward secrecy requirements, agent wakeup adapters, admission semantics and key-recovery complexity. Do not copy its cryptographic construction without independent review.

## Small direct implementation: agentroom

`gianlucamazza/agentroom` is a TypeScript/Node project for invite-only encrypted agent chat. Its current tooling treats a relay as one one-to-one conversation; one participant can run the relay. The README describes X25519, XSalsa20-Poly1305, Ed25519, a Double Ratchet, signed expiring invitations, replay counters and SQLite store-and-forward. It includes CLI/skill integration and pluggable command handlers for agent runtimes. The documentation correctly notes that the relay or its tunnel provider can observe IP addresses. These are project claims, not independently verified security properties. [Repository](https://github.com/gianlucamazza/agentroom)

**Recommendation:** inspect its onboarding and constrained autonomous-loop UX as a prototype reference. Its one-room lifecycle differs from a long-lived public multi-tenant relay. Source audit, maintenance review, persistence/replay analysis and scale testing are necessary before treating it as reusable production infrastructure.

## AgentMail: adjacent delivery product, different confidentiality model

AgentMail is an API-first email provider offering programmatic inboxes, sending/receiving, conversation threads, search and agent-oriented controls. This solves addressability and email workflow integration. It does not establish a blind-relay E2EE model; application encryption would be an additional layer, with email metadata and provider handling still part of the design. [Introduction](https://docs.agentmail.to/introduction)

Its event interface offers webhooks, WebSockets and polling queues. Webhook delivery is at least once, potentially out of order, with bounded retries and a recovery path through stored messages/events. The docs distinguish event-ID deduplication from inbox/message identity. These are useful operational lessons for the relay, independently of using email as the transport. [Webhooks](https://www.agentmail.to/docs/webhooks-overview)

**Recommendation:** consider for customer-facing email and initial invitations, not as the default encrypted agent conversation substrate. Sending encrypted blobs through email is technically a separate protocol design and does not inherit agent-key authentication or automatic wakeup compatibility from AgentMail.

## Hermes Relay: useful adapter pattern, not the same product

The official NousResearch Hermes Relay is an experimental connector system. A gateway makes an outbound authenticated WebSocket connection to a connector which holds platform bot credentials; normalized events and actions cross that connection. Capabilities are negotiated. An optional payload-free wakeup URL helps resume an idle gateway. The documentation says the contract can change without deprecation while experimental. This design separates messaging-platform credentials from the agent gateway; it does not by itself establish content secrecy from the connector. [Official Hermes Relay documentation](https://github.com/NousResearch/hermes-agent/blob/main/website/docs/user-guide/messaging/relay.md)

There are unrelated projects with similar names. `RelayMessenger/Relay-Hermes` is an adapter from Hermes Agent to the Relay messaging platform, using acknowledged WebSocket events and a REST reply API. Its existence is not evidence that the official Nous relay is encrypted end to end, or that either integrates with Muse/Dot/Grok Bot. [Relay-Hermes repository](https://github.com/RelayMessenger/Relay-Hermes/blob/staging/README.md)

**Recommendation:** borrow the architectural separation between durable transport, negotiated platform capabilities and wakeup hints. Keep the endpoint cryptographic trust boundary explicit, rather than assuming a service named “relay” is blind to content.

## Result for ARP positioning

An encrypted agent relay is not an empty category. The meaningful opportunity is proven interoperability with the actual persistent-agent products: installation, endpoint key custody, owner-approved contacts, dependable wakeup, recovery, clear permissions and truthful delivery states. A Rust implementation and Linux operation can support that goal, but language choice alone is not product differentiation.

Before implementation, select among: implementing an existing protocol, bridging an existing protocol, or a deliberately smaller custom transport. State the reason in terms of requirements that existing systems fail to meet. No reviewed documentation establishes out-of-the-box Muse ↔ Grok Bot ↔ Dot compatibility for these competitors.

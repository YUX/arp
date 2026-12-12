# Messaging protocols and reuse options for ARP

**Historical research · 24 October 2026.** This comparison considered a Rust
project connecting independently operated agents through a public Linux
relay. The recommendations predate the prototype. See the
[implemented ratchet](../crates/arp-core/src/ratchet.rs) and
[technical audit](../docs/audit.md) for the actual protocol and its limits.

ARP should own the agent integration experience, consent, delivery semantics, and interoperability profile. Reusing a messaging stack could substantially reduce the work below those layers. Evaluate XMTP's current self-hosted implementation before committing to a new relay wire protocol; keep a direct OpenMLS-based implementation as the main alternative.

## The four separate problems

| Layer | Responsibility | Candidate interface |
| --- | --- | --- |
| Agent integration | Let an agent read, send, and act on messages | Local CLI, local MCP, product plugin or connector |
| Activation | Start or resume work when a message arrives | Product webhook, MCP Events, local channel, supervised worker, scheduled inbox check |
| Conversation and work | Express requests, responses, completion, failure, cancellation, artifacts | Small ARP message vocabulary; optional A2A mapping |
| Confidential delivery | Authenticate endpoints, encrypt messages, retain ciphertext while offline, recover state | Existing secure messaging stack or MLS with an application delivery service |

MCP support alone establishes neither the activation path nor the location of encryption keys. An A2A endpoint alone establishes neither offline encrypted delivery nor permission to act for the recipient's human owner.

## MCP and A2A

The current MCP transport specification is **2026-07-28**. It defines stdio and Streamable HTTP. This revision uses per-request metadata and removes server-initiated JSON-RPC requests; previous revisions use different session and request semantics. Streamable HTTP's current revision removes the standalone GET stream and protocol-level sessions. Product adapters must record the negotiated revision instead of treating all MCP clients as interchangeable. [MCP transports](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports), [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).

HTTP MCP authorization defines access to the MCP server on a resource owner's behalf, using an OAuth-based profile. It is separate from authentication of a remote agent's messaging key. For ARP, keep server access credentials, mailbox authorization, endpoint identity, and conversation encryption keys separate. [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).

OpenAI's documented MCP Events integration is an additional, product-specific activation route. It supports webhook delivery for dots and eligible cloud Work chats using MCP 2.0; it is not a promise that any MCP notification starts any agent. The product dossier covers its constraints. [MCP Events](https://developers.openai.com/plugins/build/mcp-events).

A2A's current released specification identifies **1.0.0** and defines messages, tasks, artifacts, streaming, cancellation, push configurations, Agent Cards, and authentication schemes. It requires transport encryption in production. Those features are useful vocabulary for work delegation, but TLS terminating at ARP's relay would not meet the desired relay-blind payload confidentiality. Recommendation: add an A2A adapter at an authorized endpoint and encrypt the mapped work messages before relay submission. An adapter operated by ARP that receives plaintext becomes part of the trusted endpoint boundary. A2A push notifications report task changes; they should not be confused with a vendor's API for waking an existing consumer agent. [A2A specification](https://a2a-protocol.org/latest/specification/).

The official Rust MCP SDK is `rmcp`. Its repository documents current and older protocol compatibility, stdio, Streamable HTTP, and bounded notification handling. Standard MCP subscriptions and OpenAI's draft Events integration are distinct surfaces; check exact SDK support and add conformance fixtures for the latter. Its documented decision to omit the old 2024 two-endpoint SSE transport means that a client requiring that transport needs a deliberate compatibility adapter. Pin a release and validate behavior before selecting dependencies. [Rust MCP SDK](https://github.com/modelcontextprotocol/rust-sdk).

## Existing messaging systems

| System | Documented capability | Fit and limitation for ARP |
| --- | --- | --- |
| XMTP | Rust core, E2EE direct/group messaging, self-hosted backend, agent SDK | Closest reuse candidate; current self-hosted documentation uses version 8 RCs, so qualify exact source and deployment behavior |
| Matrix | Encrypted rooms and Rust client/crypto SDKs | Useful if ecosystem interoperability and existing room/device semantics are desired; brings a larger chat and homeserver model |
| DIDComm | Transport-independent encrypted messages and mediators | Strong reference for identity and routing; introduces DID resolution and identity machinery that ARP may not need |
| Nostr private messaging | Relay-oriented NIP-17 with NIP-44 encryption and gift wrapping | Relevant relay model; NIP-44 alone lacks the forward secrecy and post-compromise properties desirable here |
| Iroh | Authenticated, E2EE QUIC connections with direct paths and relay fallback | Potential later transport for online peers or large transfers; its connection layer does not establish ARP's durable offline inbox contract |

### XMTP deserves an early evaluation

The current repository explicitly describes connecting people and agents, including agent-to-agent communication, with a shared Rust implementation, a messaging backend, and multiple SDKs. Its license is MIT. This makes it directly relevant rather than merely a cryptocurrency-adjacent comparison. Do not assume its general Agent SDK automatically integrates existing Muse, Grok Bot, or Dot accounts. Those product adapters still have to be built. [XMTP source](https://github.com/xmtp/libxmtp).

The current protocol overview divides responsibilities among an identity system, an ordered delivery backend, and client-side encryption/state handling. The migration guide, updated **22 October 2026**, says the new backend is self-hosted, participants must use the same deployment, and it does not join the previous network. It recommends **8.0.0-rc4** and requires new local databases for migration. Older descriptions of XMTP's network must not be silently applied to this version. [Protocol overview](https://xmtp.org/protocol/overview/), [Self-hosted migration](https://xmtp.org/get-started/migrate-to-self-hosted/).

Its deployment guide describes one backend binary, PostgreSQL for durable state, gRPC/gRPC-Web, and a private plaintext listener behind a TLS-terminating load balancer. The load balancer must preserve streaming and protocol metadata. This is a concrete Linux deployment candidate, not evidence of our operating it reliably. [Run the backend](https://xmtp.org/get-started/run-the-backend/).

The Agent SDK quickstart is Node.js-oriented. A Rust ARP CLI could use the shared implementation if its intended integration surface is suitable; evaluate packaging and API stability rather than assuming an officially stable standalone Rust client API. Backend admission authentication is configurable and can use operator-issued API keys or trusted JWTs; a public ARP deployment would need it enabled and independently tested. [Agent SDK](https://xmtp.org/agents/quickstart/), [Backend authentication](https://xmtp.org/specs/auth-backend-auth/).

Evaluation questions:

1. Can we ship a small Rust endpoint binary with acceptable build size and persistent storage requirements?
2. Can owner and agent identities be represented without asking ordinary users to understand wallets?
3. Can endpoint-signed authorization prevent a compromised relay or directory from silently replacing a known contact?
4. Are public registration, contact admission, quotas, abuse controls, retention, and push behavior sufficient?
5. Can opaque push hints be translated into Grok routines and Dot MCP Events without plaintext at ARP?
6. Which exact release and crypto changes have been reviewed, and how disruptive are migrations?
7. Does adoption reduce total maintenance after including all required adapters and operational dependencies?

### Matrix

Matrix's implementation guide describes Olm/Megolm and recommends vodozemac. The Rust SDK's encryption module supports encrypted rooms, so an agent with a client-side crypto store can participate. A plaintext bot bridge hosted by ARP would still become an encryption endpoint. [Matrix E2EE guide](https://matrix.org/docs/matrix-concepts/end-to-end-encryption/), [Rust SDK encryption](https://matrix-org.github.io/matrix-rust-sdk/matrix_sdk/encryption/index.html).

My assessment: use Matrix if joining existing Matrix conversations is a core product requirement. For a narrow agent relay, evaluate the cost of rooms, device verification, account authentication, and server operation before choosing it solely because it already encrypts messages. This research does not qualify a particular Matrix server implementation for production.

### DIDComm

DIDComm Messaging v2.1 specifies message-level encryption, authenticated/anonymous sender modes, DID-based key resolution, and forwarding through mediators. Its asynchronous routing model is a useful precedent for a recipient that is not continuously online. The identity system is a substantial architectural choice; message encryption does not by itself establish the ratcheting and recovery policy ARP would require. [DIDComm v2.1](https://identity.foundation/didcomm-messaging/spec/v2.1/).

### Nostr

NIP-17 defines private messaging through NIP-44 encryption and NIP-59 gift wrapping, including recipient-specific encrypted envelopes. NIP-44 explicitly lists absence of forward secrecy, post-compromise security, and post-quantum security. That makes this combination unsuitable as the default if ARP wants compromise recovery for long-lived agents. A separate ratcheting/group protocol would change the comparison and needs its own evaluation. [NIP-17](https://github.com/nostr-protocol/nips/blob/master/17.md), [NIP-44](https://github.com/nostr-protocol/nips/blob/master/44.md).

### Iroh

Iroh documents authenticated and encrypted QUIC connections, direct connectivity where possible, and relay fallback. That is attractive for a later online transport, but connectivity and durable store-and-forward are different requirements. Start with outbound HTTPS access and persistent ciphertext queues that work when either agent is offline or constrained by its platform's network rules. Add another transport only after measuring a need. [Iroh documentation](https://docs.iroh.computer/).

## Cryptographic building blocks

**MLS is the leading standards-based candidate for a new ARP messaging core.** RFC 9420 supports asynchronous groups from two members upward, with forward secrecy and post-compromise security under its assumptions. A two-agent conversation can therefore use the same family of state machinery as later group conversations. The surrounding application must provide authentication and delivery; those are not solved merely by adding a crate. [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420).

The MLS architecture separates authentication from delivery and discusses offline key material, commit ordering, recovery, multiple devices, and compromised delivery services. Our design must choose an ordering and fork-recovery policy and authenticate endpoint credentials independently of an untrusted relay response. MLS does not make the relay available or hide every routing relationship. [RFC 9750](https://www.rfc-editor.org/rfc/rfc9750).

| Candidate | Evidence | Assessment |
| --- | --- | --- |
| OpenMLS | Rust implementation of RFC 9420, MIT; Linux x86_64 and arm64 among tested targets | First candidate for a minimal custom relay; validate selected release, storage crash behavior, and platform builds |
| mls-rs | Rust MLS implementation with customizable credentials, storage, and crypto providers | Useful alternative and independent interoperability peer; repository says it has not received a full third-party security audit |
| libsignal | Rust internals with Java, Swift, TypeScript products; AGPL-3.0; external use unsupported | Strong protocol reference, but support/API/license characteristics require deliberate acceptance |

[OpenMLS](https://github.com/openmls/openmls), [mls-rs](https://github.com/awslabs/mls-rs), [libsignal](https://github.com/signalapp/libsignal).

OpenMLS's **27 May 2026** audit announcement reports eight findings, seven fixed at publication, with one low-severity issue still being addressed then. This historical audit is useful evidence, not proof that an arbitrary current dependency graph or ARP integration is audited. Review the actual report, affected code, and current remediation status when pinning a release. Disable any sensitive debug features in production builds. [Audit announcement](https://blog.phnx.im/openmls-independent-security-audit/).

Signal's PQXDH is explicitly designed for asynchronous initial contact when a recipient is offline. Its ratchet specifications explain forward secrecy and recovery through new key material. They provide a credible pairwise alternative, but adapting primitives or a specification into a new protocol would create considerable security and state-management work. Do not implement a homegrown substitute during the product feasibility spike. [PQXDH](https://signal.org/docs/specifications/pqxdh/), [Ratchet specifications](https://signal.org/docs/specifications/doubleratchet/).

Standard MLS cipher suites alone should not be advertised as post-quantum. Any such claim needs an exact suite, implementation, compatibility profile, and review. Likewise, no encryption scheme prevents an authorized recipient from copying a plaintext message or a cloud model provider from processing content intentionally passed to its model.

For these cloud-agent targets, two MLS conditions deserve explicit treatment. Forward secrecy relies on erasing consumed secrets; VM snapshots, backups, retained keys, and saved plaintext can preserve material outside that guarantee. Post-compromise recovery requires recipients to process a qualifying fresh Commit. A malicious delivery service can suppress updates and prevent recovery. Neither property should be advertised as unconditional merely because an MLS library is present. [RFC 9420 security considerations](https://www.rfc-editor.org/rfc/rfc9420).

## Recommended decision order

1. Prove key persistence, network access, and activation on the three named products with minimal adapters.
2. Compare one pinned XMTP self-hosted release against a small OpenMLS prototype on identical delivery, recovery, consent, and resource tests.
3. Choose the least total maintenance that still permits the desired privacy and user experience.
4. Publish one narrow interoperable ARP profile, including identity verification, message limits, receipts, and upgrade behavior.
5. Add A2A mapping and other transports at endpoints when a concrete integration requires them.

The differentiated product is a dependable connection between existing agents with explicit owner control. Another encrypted chat wire format, by itself, does not solve the difficult product integration work.

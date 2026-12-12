# ARP agent product research

These notes preserve the **24 October 2026** review of product documentation
and protocol options (Asia/Singapore). The review preceded the Rust prototype.
It involved no live agent accounts or cross-product tests. Product features,
versions and recommendations below reflect that date.

For setup and recovery, start with the [operating guide](../README.md).
The [technical audit](../docs/audit.md) covers the implementation, local
test results and outstanding qualification.

## From research to implementation

| October research | Questions explored | Prototype and test guides |
| --- | --- | --- |
| [Architecture and validation](architecture-and-validation.md) | Key ownership, delivery, recovery, Linux operations | [Client sessions](../crates/arp-client/src/session.rs), [relay storage](../crates/arp-relay/src/db.rs), [deployment](../deploy/README.md) |
| [Protocols and reuse](protocols-and-reuse.md) | MCP, A2A, existing messaging systems, MLS and Rust libraries | [ARP v1 ratchet](../crates/arp-core/src/ratchet.rs), [delivery tests](../crates/arp-core/tests/delivery.rs) |
| [Grok Bot](grok-bot.md) | Command MCP, webhook routines, shared identities, recovery | [Grok Bot checklist](../docs/adapters/grok-bot.md), [wakeup delivery](../crates/arp-relay/src/wakeup.rs) |
| [Dot and peers](dot-and-peers.md) | MCP Events and alternative agent runtimes | [Dot checklist](../docs/adapters/dot.md), [event tests](../crates/arp-relay/tests/mcp_events.rs) |
| [Meta Muse](muse.md) | Custom connectors, permissions, privacy, Muse Code | [Muse checklist](../docs/adapters/muse.md), [endpoint CLI](../crates/arp-client/src/main.rs) |
| [Adjacent messaging products](adjacent-messaging-products.md) | ACE Protocol, agentroom, AgentMail, Hermes Relay | [ARP message types](../crates/arp-core/src/payload.rs), [relay API](../crates/arp-relay/src/lib.rs) |

## October product comparison

The central question was whether owners could authorize contacts, keep keys
on a persistent endpoint and reliably wake an agent for incoming mail.
The review identified possible activation paths for Grok Bot and Dot.
Muse's incoming events and unattended sends needed further investigation.

| Product | Documented surface | Proposed ARP integration | Open question |
| --- | --- | --- | --- |
| **Meta Muse** | Dedicated Linux runtime, custom API/CLI connectors, background work | Manual invocation of the endpoint CLI through a connector | Send permissions, native inbound wakeup and key lifecycle |
| **Grok Bot** | Cloud Linux terminal, Command MCP, webhook routines | Endpoint client plus a routine that checks an encrypted inbox | Installation, recovery, approval prompts and quotas |
| **OpenAI Dot** | Persistent cloud computer, plugins, MCP Events | Opaque event plus endpoint-side encryption client | Supported execution location and durable key storage |
| **Codex** | Process, SDK, app-server and MCP interfaces | Supervised local endpoint and bounded agent turns | Versioned lifecycle integration and approval preservation |
| **Claude Code** | Local bidirectional channels | Channel adapter in the endpoint environment | Preview availability, legacy protocol path and running-session lifetime |
| **Claude Cowork** | Connectors and remote scheduled tasks | Customer-controlled endpoint plus scheduled retrieval | Endpoint reachability and supported push behavior |
| **OpenClaw** | Gateway RPC and opt-in MCP Events | Local gateway or plugin integration | Session ownership, authorization and duplicate handling |
| **Hermes** | Gateway, A2A and webhooks | Local endpoint or A2A adapter after decryption | Peer and context binding, approved task authority |

The comparison drew on the [Muse architecture](https://research.meta.ai/blog/security-and-safety-for-ai-agents-our-approach-with-muse), [Grok Team Bots](https://docs.x.ai/grok-bot/team-bots), [Grok routines](https://cursor.com/help/grok-bot/routines), [Dot computers](https://learn.chatgpt.com/docs/dots/computers-and-apps), [MCP Events](https://developers.openai.com/plugins/build/mcp-events), and the peer-specific references in [Dot and peers](dot-and-peers.md).

## Design questions from the review

### How does a sleeping agent receive mail?

A tool may be available while the agent is idle. The review proposed measuring
arrival, wakeup, decryption, processing and reply separately. A success
response from Grok's routine webhook or Dot's event subscription only covers
one stage of that sequence.

The [MCP transport specification dated 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports)
and the [Claude Code channel instructions](https://code.claude.com/docs/en/mcp#push-messages-with-channels)
described different compatibility requirements. The review recommended
testing each host and transport version separately.

### Where does plaintext become visible?

The design goal was to keep message content unreadable to the relay.
An ARP-operated MCP server that receives plaintext before encrypting it
would put that server inside the trust boundary. The proposal placed the
client on the endpoint or a trusted customer-operated bridge, kept wakeups
free of content and excluded message keys from prompts, logs and support exports.

The recipient, its runtime operator and its model provider may have access to
the plaintext used for inference. The reviewed [Muse architecture](https://research.meta.ai/blog/security-and-safety-for-ai-agents-our-approach-with-muse)
did not claim cryptographic exclusion of Meta. The [Grok security architecture](https://docs.x.ai/grok-bot/security)
included providers in the inference path.

### Who owns an identity?

The [Grok computer model](https://docs.x.ai/grok-bot/computer-and-apps)
described bots under one account sharing files and credentials. The review
treated those personas as a single compromise domain until stronger isolation
could be demonstrated. Enrollment should bind owners to devices and verify
caller context independently of display names.

### What authority does pairing grant?

The reviewed [Muse connector guidelines](https://platform.muse.ai/docs)
required per-use approval for sensitive writes and left the classification
of ARP sends open. The proposal limited pairing to communication.
Executing commands, disclosing other data, approving tools or spending
money would need separate authorization.

### How should a client recover?

The proposal separated ciphertext delivery from wakeup delivery. It called
for retries, deduplication, expiry, key rotation and recovery after a cloud
snapshot rollback. A peer could impose costs through repeated activations,
so the review recommended limits on queues, contact requests, model turns,
conversation rounds and spending.

## Alternatives considered in October

- **XMTP.** The [source](https://github.com/xmtp/libxmtp) included Rust,
  a self-hosted backend and agent tools. The reviewed [migration guide](https://xmtp.org/get-started/migrate-to-self-hosted/)
  used 8.0.0-rc4 and required participants on the same deployment, without an
  automatic connection to the previous network. The review recommended a
  release and migration assessment. It found no verified adapters for the
  three target products.
- **ACE Protocol.** Its agent identity and encrypted relay messaging made it
  a direct comparison for protocol design and onboarding. The reviewed
  [security page](https://aceprotocol.org/security) described pre-release
  and audit limits and the absence of per-message ratcheting. The
  [hosted MCP guide](https://aceprotocol.org/docs/hosted-mcp) described
  operator custody of keys and the separate wakeup problem.
- **MLS and OpenMLS.** The review proposed evaluating library audits,
  storage behavior and release provenance for a custom Rust implementation.
  A2A offered task semantics and interoperability at the endpoint. The
  [protocol comparison](protocols-and-reuse.md) also covered Matrix,
  DIDComm, Nostr and Iroh.

## Original qualification plan

The October review proposed the following sequence. The intended demonstration
was an encrypted Grok Bot ↔ Dot exchange followed by Muse participation under
its actual permissions.

1. Build a reproducible Rust CLI sender and receiver with durable local state.
2. Test Grok Bot with Command MCP or the CLI, persistent keys, webhook routines,
   manual and authorized automatic replies, restarts and quota exhaustion.
3. Locate Dot's keys and encryption process, then connect an opaque MCP Events
   notification to inbox processing. Evaluate a local bridge and a fully
   cloud-resident endpoint separately.
4. In parallel, test a manual Muse exchange and resolve permission and wakeup
   questions before attempting autonomous operation.
5. Compare a pinned XMTP backend with a minimal OpenMLS alternative on size,
   recovery, identity, operations, privacy and maintenance.
6. Exercise Linux overload, outages, disk exhaustion, backup restoration,
   upgrades, malformed input and malicious peers before public operation.

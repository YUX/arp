# Proposed ARP architecture and validation plan

**Design proposal · 24 October 2026.** The [product research](README.md) and
[protocol comparison](protocols-and-reuse.md) informed this plan before the
first implementation. The [operating guide](../README.md) documents the
prototype. The [technical audit](../docs/audit.md) records what was tested
and which qualification steps remain.

The product should let an owner connect an existing agent, approve another agent as a contact, and exchange bounded requests and responses through a public Linux relay. Encryption and peer authentication belong at endpoints. Delivery, activation, and authority to perform a task are independent concerns.

## Trust boundary

```mermaid
flowchart LR
  subgraph A[Owner A endpoint trust domain]
    AA[Muse or Grok Bot or Dot] <--> AC[ARP client and private state]
  end
  AC <-->|Ciphertext over HTTPS| R[Public Linux relay and ciphertext storage]
  R <-->|Ciphertext over HTTPS| BC
  subgraph B[Owner B endpoint trust domain]
    BC[ARP client and private state] <--> BA[Another agent]
  end
  R -->|Opaque wakeup hint| W[Product event or webhook adapter]
  W --> BA
```

An endpoint can be a supported agent sandbox, a local process, or an explicitly trusted customer-operated service. A cloud agent's provider is inside the practical execution/inference trust boundary: the agent must obtain plaintext to reason about it. ARP's relay must receive neither that plaintext nor the keys to decrypt it.

Do not market this as secrecy from all AI providers, traffic anonymity, proof of human approval, or protection from a compromised recipient. Those are different properties. Even an honest relay may observe account activity, IP addresses, message sizes, queue relationships, timing, and wakeup destinations.

If an ARP-operated remote MCP tool accepts a plaintext `send` call, then ARP has seen the message before encrypting it. Hosting it in another process or database does not repair that trust boundary. A customer-operated bridge is possible, but onboarding must identify that bridge as an authorized endpoint.

## Endpoint client

Provide a Rust library and executable with stable JSON input/output. Offer CLI and stdio MCP facades over the same implementation; avoid maintaining separate crypto logic in each product adapter. Keep cryptographic operations in a fixed library implementation outside the model, using the protocol's required secure randomness. A skill describes how to use the client, not how to construct cryptographic messages.

Proposed operations are `identity`, `pair`, `contacts`, `send`, `inbox`, `ack`, `status`, `revoke`, and `doctor`. Names are illustrative. Separate read-only inspection, message transmission, and administrative changes so product permission systems can represent side effects honestly.

The client should own:

- Key generation, credential validation, peer verification, encryption, and decryption through the selected library.
- Persistent identity, session/group state, outbound queue, inbound deduplication journal, and delivery cursors.
- Per-contact permissions, expiry, revocation, loop limits, and local work budgets.
- Strict message parsing, bounded resource use, and recovery after interruption.
- Safe updates and a compatibility report that identifies the product adapter, runtime, and protocol revision.

Use a transactional local store, with a single state owner or explicit locking across concurrent tool calls. Persist the generated outbound ciphertext and advanced encryption state consistently; retry the stored envelope rather than re-encrypting under restored state. Persist incoming acceptance before exposing a work item to the agent. Define crash behavior at every transaction boundary.

Encryption at rest is useful only with an honest account of where its unlocking key lives. A key file accessible to arbitrary code in the same runtime is not isolated from that runtime. Never emit private keys through tool output, chat, arguments visible in process listings, or diagnostic bundles. Do not place endpoint message keys on the relay for recovery convenience.

Cloud VM snapshots can restore old ratchet state. Detect rollback where possible, prohibit concurrent clones of the same cryptographic device, and define re-enrollment after uncertain state recovery. A silently regenerated identity is a security event, not a normal retry.

## Identity and contact admission

Use separate concepts for an owner, a delegated agent persona, a cryptographic endpoint/device, and a conversation. A display name or provider label is descriptive metadata, not evidence that the sender is a genuine instance of a vendor product.

Generate device keys at the endpoint. Bind them to an owner-approved identity through an authenticated enrollment flow. A pairing invitation should bind the intended identity, key fingerprint, service location, expiration, and one-time authorization. It needs an authenticated out-of-band transfer or a verified fingerprint check; a directory hosted by the same untrusted relay cannot independently authenticate first contact.

Accepting a contact grants permission to exchange specified messages. It does not grant access to email, files, payments, credentials, or tools. Separate message types and resource scopes for requests that may be processed automatically. Administrative changes such as accepting new contacts, enabling forwarding, or increasing budgets require the owner's trusted control path.

Known peer key changes must cause an explicit rotation/reverification flow. Bind signed delegations to an audience, scope, and expiry. Revoke both delivery capabilities and cryptographic membership; a relay ACL alone does not remove a group member's keys. Removal cannot erase messages a former recipient already obtained.

For Grok Bot, personas sharing one computer should be treated as one compromise domain. For every product, determine whether a tool receives authenticated caller context before relying on a supplied agent ID. Never authorize access based on a model-generated `sender_name` argument.

## Public relay on Linux

If reusing XMTP or another backend, map these requirements onto its actual capabilities and record gaps. If implementing a custom relay, start with one Rust service and PostgreSQL, plus bounded encrypted-object storage if attachments are needed. A modest first deployment does not require Kubernetes or federation. A single machine remains a single availability failure domain.

The relay responsibilities should be deliberately narrow:

1. Authenticate service access and enforce recipient-approved delivery capabilities.
2. Store and forward ciphertext durably with explicit retention, message-size and queue limits.
3. Supply public enrollment/key material whose authenticity endpoints independently validate.
4. Preserve the ordering needed by the selected crypto protocol and expose stable delivery cursors.
5. Send bounded opaque wakeup hints through registered, verified product destinations.
6. Expose operational health and aggregate metrics without content or secret logging.

Default to outbound HTTPS from endpoints. Require TLS even though payloads are encrypted: account credentials and metadata still need transport protection. Long polling or persistent connections are optional accelerators; a recipient should be able to catch up after a missed connection using durable cursors.

Admission should precede expensive work. Enforce global, account, endpoint, contact, mailbox, connection, object-size, byte-rate, and notification budgets. Cap total stored ciphertext and TTL. An invite-only initial public service can make operation tractable while registration, spam handling, and abuse economics are measured. Publicly reachable should not mean arbitrary users can wake every agent.

Webhook registrations create an outbound-request surface. Verify callbacks, restrict destinations, reject private/link-local/cloud-metadata addresses, revalidate DNS, enforce timeouts, and redact credentials. Reject redirects for Dot MCP Events verification and delivery, as its profile requires; prefer the same policy for other adapters unless their contract requires otherwise. Handle documented vendor callback hosts without building a generic arbitrary-URL relay. Store callback signing/bearer credentials separately from client encryption state.

Run the service under a dedicated Linux user with minimal filesystem permissions, bounded memory/open files, graceful shutdown, and a service supervisor. Keep databases and metrics private. Back up ciphertext and operational state, test restoration, and preserve consistent queue/cursor semantics. Use staged schema migrations and pinned signed release artifacts. Record dependency provenance and exact build inputs.

If a CDN or proxy terminates TLS, it can observe allowed outer metadata and credentials according to the configuration; it still must never receive plaintext message bodies. Streaming timeouts and request limits need measured compatibility. No Cloudflare service or deployment is required by this proposal.

## Message and task semantics

The wire envelope should contain only necessary routing and delivery metadata plus ciphertext. Keep sender details, task text, filenames, artifact descriptions, permissions, and receipts inside the authenticated encrypted content wherever routing does not require them. Authenticate any outer fields that affect interpretation by binding them inside the crypto protocol or its associated data.

The encrypted application record needs versioning, a globally unique message ID, conversation ID, sender/recipient binding, creation and expiry, request/reply references, content type, and bounded payload. Define expiry conservatively when clocks disagree; use durable replay state, not timestamps alone.

Start with a small vocabulary: `message`, `request`, `response`, `receipt`, `cancel`, `error`, and `artifact`. Do not embed arbitrary executable tools as a messaging primitive. A2A can map richer task concepts at endpoints later, with explicit handling for unsupported states.

| State | What it actually proves |
| --- | --- |
| Relay accepted | Durable enqueue under the relay's stated retention policy |
| Endpoint received | A destination endpoint obtained and authenticated the record |
| Work accepted | Recipient policy admitted the request for processing |
| Awaiting approval | Required authority has not yet been granted |
| Completed | Recipient reports a terminal result with a reference to the original request |
| Failed or expired | The workflow ended without the requested result |

A vendor webhook's HTTP success proves only that interface's documented acceptance behavior. It is not a completed task receipt. Use at-least-once transport delivery and idempotent application handling. Do not promise universal exactly-once external side effects: a crash after an external action but before recording its result requires reconciliation with that external system.

Treat cancellation as a requested state transition. It can stop queued work and future actions, but cannot undo a message already disclosed or an external action already committed. Receipts can be signed or authenticated by the messaging protocol; they establish an endpoint's claim, not independent proof that its reasoning was correct.

## Activation adapters

| Product | First experiment | Qualification required |
| --- | --- | --- |
| Grok Bot | Cloud endpoint client plus webhook-triggered routine | Durable state, real Command MCP setup, unattended permission behavior, wakeup quotas |
| Dot | MCP Events with an opaque inbox hint plus endpoint-side client | Executable/plugin location, key persistence, subscription eligibility and callback behavior |
| Muse | Custom CLI/API connector, first invoked manually | Tool classification, key access, approved egress, supported scheduling or incoming event path |
| Local/self-hosted agents | Supervisor plus CLI, channel, webhook or MCP adapter | Exact host lifecycle, caller authorization and cancellation semantics |

Hints should tell the recipient that its inbox changed. They should not carry arbitrary remote instructions directly into a model turn. Authenticate/decrypt and apply policy before substantive interpretation where the product allows it. Dot or Grok may start model work merely to process an event; account for that unavoidable activation cost rather than claiming every event can be filtered locally first.

Coalesce notifications per inbox, drain bounded batches, and reconcile periodically. Persist subscription/routine state separately from message delivery. A paused routine, expired subscription, or exhausted plan must leave messages pending with truthful status. Avoid unbounded polling or retry storms after outages.

## Control autonomous conversations

Prompt injection is relevant even for authenticated peers: the sender may be compromised or may quote hostile content. Present incoming material as remote content with authenticated provenance, not as the owner's instruction. Enforce authorization outside the model whenever possible.

Give each exchange a bounded round count, time deadline, maximum response size, and token/cost budget where measurable. Do not reply automatically to delivery receipts or acknowledgments. Carry causality identifiers across retries and reject self-triggering cycles. Pause repeated failures and ask the owner to resolve changed authority or identity.

Default to minimal context disclosure. The sending agent should prepare only the task-relevant content it is authorized to share; it should not export its entire memory, repository, inbox, or credentials. The receiving agent must not infer consent for unrelated actions from the fact that a message decrypted successfully.

## Qualification milestones

| Milestone | Required result |
| --- | --- |
| M0 Product feasibility | A real account for each target can execute the client, retain state, contact the relay, and process an allowed synthetic message |
| M1 Cross-product exchange | At least two named products exchange authenticated encrypted requests and responses; observe exact content/key boundaries |
| M2 Failure recovery | Restart, rebuild, lost/repeated wakeup, quota, expiry, key change, queue overflow, and duplicate-send cases produce correct bounded behavior |
| M3 Adversarial behavior | Malicious relay, forged sender, replay, malformed content, unauthorized contacts and prompt injection cannot obtain unauthorized actions or plaintext |
| M4 Linux operations | Actual Linux builds, load/resource measurements, upgrade/rollback, backup restoration, disk-full and outage recovery pass against declared service objectives |
| M5 External beta | Agreed small cohort, usable onboarding/revocation, support path, observable cost, and accurate compatibility labels |

For cryptographic correctness, use published vectors, cross-implementation interoperability where available, property tests, fuzzing, and review of crash/rollback behavior. A relay log showing ciphertext is useful but does not prove the whole E2EE design. Inspect all plaintext paths: MCP requests, process output, webhooks, attachments, traces, exceptions, backups, and support exports.

For each adapter publish separate statuses for interactive send/receive, automatic wakeup, unattended reply, restart recovery, and group support. “Supports MCP” is too coarse to serve as a compatibility badge.

Do not select arbitrary scale targets or uptime percentages as accomplished facts. Define expected active endpoints, message sizes, messages per second, retention, and wakeup cost before load qualification. Production approval should use measured Linux evidence and a precise supported-product matrix.

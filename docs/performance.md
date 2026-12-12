# ARP performance measurements

These results come from successive local store-and-forward builds on
11 December 2026. The baseline was a working copy taken before the audit.
None of the comparisons use the [legacy WebSocket source](https://github.com/YUX/arp/tree/c252e1129c66ef3c57a467c9ad322947ed4f1be6).
Read each table as a separate paired experiment. Workloads, dependencies
and host load changed between rounds.

The [benchmark instructions](../CONTRIBUTING.md#measure-loopback-delivery)
cover the endpoint tests. The other results used one-off local fixtures.
See the [audit](audit.md) for correctness checks, design limits and the
remaining work before deployment.

## State size, durability and batching

Local optimized arm64 macOS builds used stable Rust 1.100.1. The baseline
was the unmodified source snapshot taken before editing. It passed the
original 46 tests and both demos. The revised column below describes the
first revision, before the recovery and performance follow-up.

| Workload | Baseline | Revised |
| --- | ---: | ---: |
| Initiator JSON after 500 alternating round trips | 35,549 B | 550 B |
| CPU for 1,000 saves and reloads of that state | 99.45 ms | 3.54 ms |
| Health response during a blocked SQLite writer | 409.79 ms | 0.49 ms |
| Fetch 50 small messages | 0.93 ms | 0.43 ms |
| Fetch 18 large messages, 2.37 MB | 4.68 ms | 4.54 ms |
| Sync 80 messages of 128 bytes | 36.62 ms | 17.37 ms |
| Sync 32 messages of 32 KiB | 79.87 ms | 42.40 ms |
| Send a 128-byte message | 1.90 ms | 2.20 ms |
| Send a 32 KiB message | 4.91 ms | 4.08 ms |

**Interpretation.** The state-size reduction is deterministic for this
no-loss workload. The health probe demonstrates isolation from one blocked
writer. Sync was faster in 17 of 20 small batches and 19 of 20 large batches.
Small sends were faster in only 10 of 20 trials. The relay now incurs a full
WAL sync on acceptance. Large-page p95 varied in both directions across the
two runs. Its median across trials rose from 12.74 to 22.41 ms. The host was
busy throughout and the comparison includes dependency changes. These samples
cannot establish a general latency improvement, throughput guarantee or
production capacity.

- **Core.** Medians of five alternating build comparisons using process CPU.
  One bootstrap, 5,000 consecutive ten-byte messages, then 500 alternating
  round trips. Raw encrypt/decrypt CPU ranges overlapped.
- **Relay.** Two baseline/revised/revised/baseline runs, identical signed
  mailbox fixtures within each run, one Tokio worker and keep-alive HTTP.
  Median of four trial medians for each fetch size. For the 12 contention
  probes per build, start a write under an external SQLite writer, verify it
  is pending, and release the external lock after a further 350 ms.
- **Endpoint.** Twenty paired loopback trials in alternating order using
  [the benchmark](../scripts/benchmark.py), new homes, four warm-up messages
  and two persistent stdio clients per trial. The timer for each send includes
  the RPC round trip. Sync includes inbound verification, storage and relay
  acknowledgement. Separate consuming reads verify IDs, order and plaintext.
  Values are medians across trials, with a per-trial median for send time.

## Page serialization and delivery order

This historical comparison measures the second revision against the first. The runs used
the same optimized native toolchain and locked dependencies. Shared-host
load varied. Compare each row within this table only.

| Workload | First revision | Second revision | Pairs favoring second |
| --- | ---: | ---: | ---: |
| Relay CPU per 2.37 MB fetch, one reader | 3.23 ms | 2.84 ms | 12/12 |
| Relay CPU per 2.37 MB fetch, four readers | 3.33 ms | 2.69 ms | 12/12 |
| Relay CPU per 3.95 MB fetch, four readers | 5.47 ms | 4.48 ms | 10/12 |
| Wall time per 2.37 MB fetch, four readers | 7.58 ms | 6.24 ms | 10/12 |
| p95 wall time per 2.37 MB fetch, four readers | 12.58 ms | 17.29 ms | 7/12 |
| Send 128 bytes | 1.51 ms | 1.52 ms | 11/24 |
| Send 32 KiB | 3.13 ms | 3.10 ms | 10/24 |
| Sync 80 messages of 128 bytes | 11.07 ms | 10.86 ms | 12/24 |
| Sync 32 messages of 32 KiB | 35.13 ms | 34.79 ms | 13/24 |

The relay reserves up to 64 MiB across outstanding nonempty page buffers,
sizes each response once and validates borrowed JSON as it serializes. The
reservation follows the bytes until the HTTP stack releases them. Input
rows and network buffers can consume more memory. Saturation returns 429.
Tests cover release on serialization error, cancellation by dropping the
response and retention through the last shared byte slice.

Relay tests used two sets of six alternating pairs with a single Tokio
worker, one or four keep-alive readers and five warmups per reader. Each set
used one signed fixture verified by decryption. All 56,832 timed responses
matched the expected pages. CPU is process user plus system time divided
by requests. The table reports medians of trial statistics. For four readers,
2.37 MB p95 rose in the first set and fell in the repeat. No uniform improvement
in tail latency is established.

The client reuses its signing key, computes the peer fingerprint once per
session check, seals local records in a single buffer and borrows stored
ciphertext on reads. The endpoint comparison used 24 paired trials of the
same CLI and MCP workload as the first revision. Send latency was mixed.
Median trial p95 increased from 2.02 to 2.32 ms for small messages and from
4.34 to 5.37 ms for 32 KiB messages. The ordered outbox and full durability
checks remain enabled. These results support a large-page CPU improvement
and provide no reliable evidence of faster sends.

## Expired mail, overload and shutdown

The previous column is the second revision. The current column includes
bounded cleanup, queue admission and interruptible long polls.

With one Tokio worker and a held SQLite writer, both overload trials queued
64 of 96 status requests. The other 32 received HTTP 429. The previous build
held all 96 until the writer resumed. Health checks and post-overload probes
returned 200 throughout.

| Median across four paired release trials | Previous | Current |
| --- | ---: | ---: |
| Status response after releasing the writer | 425 ms | 62 ms |
| Time to clear all 16,384 expired records | 425 ms | 941 ms |

Each trial used a copy of the same database with synthetic 1,024-byte expired
rows. The revised worker yielded between bounded transactions. Status returned
before cleanup finished in all four trials. More commits increased total
cleanup time. Uncontrolled host load limits the precision of these timings.

With a 25-second long poll active, SIGTERM to process exit measured
24.77–24.84 seconds before and 5–18 ms after. The three baseline processes ran
concurrently and the three revised processes ran serially. All polls returned
valid empty pages and all six databases passed SQLite checks. Shutdown now
interrupts waiting polls and best-effort callback tasks and drains accepted
database work. Active HTTP transfers and storage can still delay exit.

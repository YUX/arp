"""Measure loopback delivery using real relay storage and persistent MCP clients."""

import argparse
import json
import math
import os
import select
import statistics
import subprocess
import tempfile
import time
from contextlib import contextmanager, redirect_stdout
from pathlib import Path

from demo import find_binaries, local_relay, pair


@contextmanager
def endpoint(arp, home):
    with subprocess.Popen(
        [arp, "--home", home, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        text=True, encoding="utf-8",
    ) as child:
        sequence = 0

        def call(name, **arguments):
            nonlocal sequence
            sequence += 1
            request = {"jsonrpc": "2.0", "id": sequence, "method": "tools/call",
                       "params": {"name": name, "arguments": arguments}}
            child.stdin.write(json.dumps(request) + "\n")
            child.stdin.flush()
            if not select.select([child.stdout], [], [], 30)[0]:
                raise RuntimeError(f"Timeout during {name}")
            response = json.loads(child.stdout.readline())
            if response.get("id") != sequence or response.get("result", {}).get("isError") is not False:
                raise RuntimeError(f"Invalid response to {name}")
            return response["result"]["structuredContent"]

        try:
            yield call
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()


def measure(send, receive, conv, count, size):
    elapsed = []
    ids = []
    text = "x" * size
    for _ in range(count):
        start = time.perf_counter_ns()
        report = send("arp_send", conv=conv, text=text)
        elapsed.append((time.perf_counter_ns() - start) / 1e6)
        if report["status"] != "relay_accepted":
            raise RuntimeError("Delivery queued, benchmark invalid")
        ids.append(report["id"])

    start = time.perf_counter_ns()
    report = receive("arp_sync")
    sync_ms = (time.perf_counter_ns() - start) / 1e6
    if report["received"] != count or report["rejected"] or report.get("warning"):
        raise RuntimeError("Incomplete sync, benchmark invalid")
    messages = receive("arp_inbox", peek=False)["received"]
    if (len(set(ids)) != count or [m["id"] for m in messages] != ids
            or any(m["text"] != text for m in messages)):
        raise RuntimeError("IDs, order or content mismatch")
    return {"messages": count, "text_bytes": size, "sync_ms": round(sync_ms, 3),
            "send_median_ms": round(statistics.median(elapsed), 3),
            "send_p95_ms": round(sorted(elapsed)[math.ceil(0.95 * count) - 1], 3)}


def trial(binaries):
    arp = binaries / "arp"
    with tempfile.TemporaryDirectory(prefix="arp-bench-") as tmp:
        work = Path(tmp)
        with local_relay(binaries / "arp-relay", work, False) as url:
            with redirect_stdout(None):
                conv = pair(arp, work, url)
            with endpoint(arp, work / "grok-bot") as send, endpoint(arp, work / "dot") as receive:
                measure(send, receive, conv, 4, 64)
                return [measure(send, receive, conv, n, size) for n, size in [(80, 128), (32, 32768)]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--baseline", type=Path, help="previous release binary directory")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("rounds must be positive")
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
    variants = [("current", find_binaries())]
    if args.baseline:
        variants.insert(0, ("baseline", args.baseline.resolve()))
    for index in range(args.rounds):
        for name, binaries in variants:
            print(json.dumps({"round": index + 1, "build": name, "results": trial(binaries)}),
                  flush=True)
        variants.reverse()


if __name__ == "__main__":
    main()

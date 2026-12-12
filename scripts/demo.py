"""Local ARP demos. All identities, messages and callbacks belong to this run."""

import argparse
import json
import os
import re
import secrets
import select
import signal
import sqlite3
import subprocess
import tempfile
from contextlib import closing, contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def find_binaries():
    root = Path(__file__).resolve().parent.parent
    target = Path(os.environ.get("CARGO_TARGET_DIR", root / "target"))
    override = os.environ.get("ARP_BIN_DIR")
    candidates = [Path(override)] if override else [target / "debug", target / "release"]
    names = ("arp", "arp-relay")
    built = [d for d in candidates if all(os.access(d / n, os.X_OK) for n in names)]
    if not built:
        raise SystemExit(
            f"Missing arp or arp-relay in {', '.join(map(str, candidates))}. "
            "Run cargo build --locked --workspace --bins or set ARP_BIN_DIR."
        )
    return max(built, key=lambda d: min((d / n).stat().st_mtime for n in names)).resolve()


def run(arp, home, *args, input_text=None):
    # A new process on every call exercises reopening the persisted endpoint.
    return subprocess.check_output(
        [arp, "--home", home, *args], input=input_text, text=True, timeout=15
    )


def receive(arp, home, sender, text=None):
    report = json.loads(run(arp, home, "inbox", "--json"))
    if report["rejected"] or len(report["received"]) != 1:
        raise RuntimeError(f"Expected one accepted message for {home.name}, got {report}")
    message = report["received"][0]
    kind = "pair_accept" if text is None else "message"
    if (message["from_display"], message["kind"], message.get("text")) != (sender, kind, text):
        raise RuntimeError(f"Unexpected delivery for {home.name}: {message}")
    print(f"  {sender} → {home.name}   {text or '[pairing completed]'}")
    return message["conv"]


def exchange(arp, work, conv):
    grok, dot = work / "grok-bot", work / "dot"
    request = "dot: summarize the deploy plan and flag blockers"
    run(arp, grok, "send", "--conv", conv, request)
    # Inspect the actual queued record before the recipient acknowledges it.
    with closing(sqlite3.connect(work / "relay.db")) as db:
        [(raw,)] = db.execute("SELECT envelope FROM messages").fetchall()
        ciphertext = bytes.fromhex(json.loads(raw)["ct"])
        if not ciphertext or request in raw:
            raise RuntimeError("Expected an encrypted envelope at the relay")
        print(f"  Relay queued {len(ciphertext)} bytes of ciphertext.")
    receive(arp, dot, "grok-bot", request)
    reply = "grok: plan is green — 3 steps, no blockers"
    run(arp, dot, "send", "--conv", conv, reply)
    receive(arp, grok, "dot", reply)
    followup = "dot: confirming after restart — still confidential"
    run(arp, grok, "send", "--conv", conv, followup)
    receive(arp, dot, "grok-bot", followup)


class Routine(BaseHTTPRequestHandler):
    timeout = 5

    def do_POST(self):
        if self.path != "/routine":
            self.send_error(404)
            return
        if self.headers.get("Authorization") != f"Bearer {self.server.bearer}":
            self.send_error(401)
            return
        self.server.wakeup = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


def routine(arp, work, conv):
    grok, dot = work / "grok-bot", work / "dot"
    mailbox = run(arp, dot, "contacts").split("\t")[1]
    ping = "grok: ping — are you awake?"
    with HTTPServer(("127.0.0.1", 0), Routine) as server:
        server.timeout = 10
        server.wakeup = None
        server.bearer = secrets.token_hex(24)
        hook = {"url": f"http://127.0.0.1:{server.server_port}/routine", "bearer": server.bearer}
        run(arp, grok, "wakeup", "--stdin", input_text=json.dumps(hook))
        run(arp, dot, "send", "--conv", conv, ping)
        server.handle_request()
        event = server.wakeup
        if not event:
            raise RuntimeError("No wakeup received")
        if (set(event) != {"v", "mailbox", "generation"} or event["v"] != 1
                or event["mailbox"] != mailbox or event["generation"] < 1):
            raise RuntimeError("Unexpected wakeup payload")
        print(f"  [routine] woke by relay: {json.dumps(event)}")

    # Respond only after verifying that the expected peer sent our test message.
    receive(arp, grok, "dot", ping)
    reply = "routine ack: received your message, grok-bot is awake"
    run(arp, grok, "send", "--conv", conv, reply)
    receive(arp, dot, "grok-bot", reply)


@contextmanager
def local_relay(binary, work, callbacks):
    env = dict(
        os.environ,
        ARP_RELAY_ADDR="127.0.0.1:0",
        ARP_RELAY_DB=str(work / "relay.db"),
        ARP_RELAY_DEV_ALLOW_PRIVATE_CALLBACKS="1" if callbacks else "0",
        RUST_LOG="arp_relay=info",
    )
    for key in ("ARP_RELAY_ADMIN_TOKEN", "ARP_RELAY_MAX_ENVELOPE_BYTES", "ARP_RELAY_QUEUE_MAX"):
        env.pop(key, None)
    with subprocess.Popen([binary], env=env, stdout=subprocess.PIPE, text=True) as relay:
        try:
            # Wait for a successful bind before starting clients. The OS picks a free port.
            if not select.select([relay.stdout], [], [], 10)[0]:
                raise RuntimeError("Timed out waiting for the relay to listen")
            line = relay.stdout.readline()
            match = re.search(r"listening on (127\.0\.0\.1:[1-9][0-9]*)", line)
            if not match:
                raise RuntimeError(f"Expected a bound relay address, got {line!r}. Rebuild arp-relay.")
            yield "http://" + match[1]
        finally:
            relay.terminate()
            try:
                relay.wait(timeout=5)
            except subprocess.TimeoutExpired:
                relay.kill()


def pair(arp, work, url):
    grok, dot = work / "grok-bot", work / "dot"
    for home in (grok, dot):
        run(arp, home, "init", "--relay", url, "--name", home.name)
    invite = work / "invite.json"
    run(arp, grok, "invite", "--ttl", "600", "--out", invite)
    run(arp, dot, "pair", invite)
    invite.unlink()
    return receive(arp, grok, "dot")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["exchange", "routine"])
    options = parser.parse_args()
    binaries = find_binaries()
    arp = binaries / "arp"
    keep = os.environ.get("ARP_DEMO_KEEP") == "1"
    print(f"Local {options.mode} demo using {binaries} (simulated agents)")
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
    if keep:
        temp = nullcontext(tempfile.mkdtemp(prefix="arp-"))
    else:
        temp = tempfile.TemporaryDirectory(prefix="arp-")
    with temp as directory:
        work = Path(directory)
        if keep:
            print(f"Keeping demo state including private keys in {work}")
        with local_relay(binaries / "arp-relay", work, options.mode == "routine") as url:
            conv = pair(arp, work, url)
            if options.mode == "exchange":
                exchange(arp, work, conv)
            else:
                routine(arp, work, conv)
    print("Demo completed and all expected messages verified.")


if __name__ == "__main__":
    # Run context-manager cleanup even when a parent process terminates this demo.
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    main()

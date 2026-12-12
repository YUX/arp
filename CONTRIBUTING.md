# Contributing to ARP

Use a current stable Rust toolchain with Clippy and rustfmt, a C compiler
for bundled SQLite, and Python 3.9 or later on Linux or macOS. The demos
use the Python standard library. No agent account or service token is
required. Start at the repository root.

```sh
git clone https://github.com/YUX/arp.git
cd arp
scripts/check.sh
```

[The check script](scripts/check.sh) runs formatting, Clippy, rustdoc,
workspace tests, a native build and both loopback demos. Set
`CARGO_TARGET_DIR` to choose a build directory. Keep the workspace lockfile
in version control and use `--locked` when reproducing results.

## Test a change

- Run `cargo test --locked -p arp-core` for ratchet and wire changes. Check
  stored data and signatures against earlier fixtures before changing field
  order, serialization or key derivation.
- Run `cargo test --locked -p arp-client --test e2e` for pairing, migration,
  retries and recovery. Exercise both CLI and stdio output when changing
  consumption or acknowledgement.
- Run `cargo test --locked -p arp-relay` for storage, callbacks and MCP
  Events. Keep database work separate from network waits.
- For a user-visible change, include a regression test and update the
  [operating guide](README.md) or [deployment instructions](deploy/README.md).
  Keep experimental integration proposals under [research](research/README.md).

[CI](.github/workflows/ci.yml) checks Linux and macOS. For the additional
Linux checks, install ShellCheck, cargo-deny, cargo-llvm-cov and the
`llvm-tools-preview` Rust component.

```sh
shellcheck scripts/*.sh scripts/zig-*
cargo deny --locked check
cargo llvm-cov --locked --workspace --summary-only --fail-under-lines 50
```

For dependency changes, review the lockfile diff. With cargo-audit and
cargo-machete installed, run `cargo audit --deny warnings` and
`cargo machete --with-metadata` as additional checks.

## Measure loopback delivery

```sh
cargo build --locked --release --workspace --bins
ARP_BIN_DIR="${CARGO_TARGET_DIR:-target}/release" python3 scripts/benchmark.py --rounds 5
```

Add `--baseline /path/to/previous/bin` for alternating paired runs. Both
directories must contain compatible `arp` and `arp-relay` binaries. Each
trial opens fresh temporary homes, starts a local relay and warms up two
persistent MCP processes. The script checks IDs, order and message bodies.
It emits one JSON line per build and round. The timers include local IPC,
storage and loopback HTTP. Compare like workloads on the same host and
record its load. See the [measurement notes](docs/performance.md).

## Submit a change

Keep keys, invite exports, endpoint homes, relay databases and callback
credentials outside the checkout. Review `git diff --cached` for sensitive
data. Include the checks you ran and any untested platforms in the pull
request. [Report security issues privately](SECURITY.md).

Contributions are licensed under the [MIT License](LICENSE).

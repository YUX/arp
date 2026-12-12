#!/bin/sh
# Run from any directory. Only the demos require Python 3.
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="${RUSTDOCFLAGS:-} -D warnings" cargo doc --locked --workspace --no-deps
cargo test --locked --workspace
cargo build --locked --workspace --bins
export ARP_BIN_DIR="${CARGO_TARGET_DIR:-target}/debug"
scripts/demo-grok-dot.sh
scripts/simulate-grok-routine.sh

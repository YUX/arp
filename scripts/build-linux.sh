#!/bin/sh
# Zig supplies the musl C toolchain and linker for each Rust target.
set -eu
cd "$(dirname "$0")/.."
export CC_x86_64_unknown_linux_musl="$PWD/scripts/zig-cc"
export AR_x86_64_unknown_linux_musl="$PWD/scripts/zig-ar"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$PWD/scripts/zig-cc-x86_64-linux-musl"
export CC_aarch64_unknown_linux_musl="$PWD/scripts/zig-cc"
export AR_aarch64_unknown_linux_musl="$PWD/scripts/zig-ar"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$PWD/scripts/zig-cc-aarch64-linux-musl"

exec cargo build --locked --release --workspace --bins \
    --target aarch64-unknown-linux-musl --target x86_64-unknown-linux-musl "$@"

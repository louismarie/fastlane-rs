#!/usr/bin/env bash
set -euo pipefail

cargo build --locked --release -p fastlane_rs-cli -p fastlane_rs-parity
BIN="${CARGO_TARGET_DIR:-target}/release/fastlane-rs"

echo "==> Benchmarking $BIN on parity fixtures"
"$BIN" --version
"${CARGO_TARGET_DIR:-target}/release/fastlane_rs-parity" bench

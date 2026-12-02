#!/usr/bin/env bash
set -euo pipefail

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"

echo "=== [judge_e2e] 1/4: Running fb-cli end-to-end platform tests ==="
cargo test -p fb-cli -- --nocapture

echo "=== [judge_e2e] 2/4: Running fieldbench --smoke walking skeleton ==="
cargo run -p fb-cli -- --smoke

echo "=== [judge_e2e] 3/4: Running fb-wasm native test suite ==="
cargo test -p fb-wasm -- --nocapture

echo "=== [judge_e2e] 4/4: Checking fb-wasm wasm32-unknown-unknown compilation ==="
cargo check -p fb-wasm --target wasm32-unknown-unknown

echo "JUDGE_SUMMARY:9-subcommand fieldbench CLI + 32 CLI/E2E tests + fb-wasm native & wasm32 OK"

#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-6}" cargo build -p fb-wasm --target wasm32-unknown-unknown --release
mkdir -p web/pkg
wasm-bindgen --target web --out-dir web/pkg target/wasm32-unknown-unknown/release/fb_wasm.wasm
ls -lh web/pkg/

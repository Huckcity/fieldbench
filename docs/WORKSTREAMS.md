# Fieldbench Workstreams

| Stream | Directory Owned | Branch / Worktree | Judge | Last Judged Score | Status |
|---|---|---|---|---|---|
| `spine` | `Cargo.toml`, `crates/fb-core`, `docs/`, `bench/`, `.github/` | `main` (`ce78942`) | `bench/scoreboard` | 9/9 `fb-core` + CLI smoke + WASM32 PASS | done |
| `ws-schema` | `crates/fb-schema`, `bench/oracle_schema.py` | merged to `main` | `bench/judge_schema.sh` | 74/74 + 100% `cantools 45.3.0` parity (7,859 assertions) | done |
| `ws-codec` | `crates/fb-codec`, `bench/oracle_codec.py` | merged to `main` | `bench/judge_codec.sh` | 122/122 + 967 oracle checks (`crccheck`/`cantools`/`python-can`/`asammdf`) | done |
| `ws-diag` | `crates/fb-diag` | merged to `main` | `bench/judge_diag.sh` | 100/100 (UDS ISO 14229, 64KB flash, 56 OBD-II PIDs, XCP, 1k fuzz) | done |
| `ws-sim` | `crates/fb-sim` | merged to `main` | `bench/judge_sim.sh` | 96/96 (ISO 11898 arb, Restbus E2E, 9 faults, FBS VM, 14 CAPL, EV-600) | done |
| `ws-assert` | `crates/fb-assert` | merged to `main` | `bench/judge_assert.sh` | 95/95 + 550 STL formulas / 39,543 pts O(N) vs O(N²) 0 mismatches | done |
| `ws-license-live` | `crates/fb-license`, `crates/fb-live` | merged to `main` | `bench/judge_hub.sh` | 85/85 (40 Ed25519/Stripe guard + 45 SocketCAN/SLCAN/UDP/TCP/Replay) | done |
| `ws-wasm` | `crates/fb-wasm` | merged to `main` | `bench/judge_e2e.sh` | 40/40 + 2.3 MiB release WASM verified in Chrome & Node | done |
| `ws-sdk-docs` | `sdk/`, `editors/`, `apps/`, `docs/` | merged to `main` | unittest + node --test | 22/22 Python SDK + 15/15 TS SDK + VS Code ext + Tauri shell + 4 docs | done |
| `ws-hub` | `crates/fb-hub`, `bench/judge_hub.sh` | merged to `main` | `bench/judge_hub.sh` | 61/61 security/isolation/WS/Stripe/legal (146/146 combined) | done |
| `ws-web` | `web/` | merged to `main` | `node web/test_web.mjs` + Playwright | 74/74 web/WCAG/CSP + Playwright 1280px & 390px (0 err, 0 overflow) | done |
| `ws-cli` | `crates/fb-cli`, `bench/judge_e2e.sh` | merged to `main` | `bench/judge_e2e.sh` | 32/32 CLI/E2E (72/72 combined) + 240k-input release fuzz (0 panics) | done |

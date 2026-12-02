# Fieldbench Status

**Current Milestone:** M2 Shipped (`v0.2.0` — Full 7-Engine Platform, CLI, WASM Workbench, Hosted Hub, SDKs, VS Code Extension, Tauri Desktop Shell, Stripe Sandbox Proven)
**Last Updated:** 2026-12-02

## Final Verified Scoreboard (All Green on `main`)
- **Production LOC:** `67,136+` (Rust: `57,591+`, Web/SDK: `9,545+`; Rust test/judge LOC: `21,571+`)
- **Automated Test Suite:** **825 passed, 0 failed** (`714` Cargo tests + `74` Web/WCAG/CSP tests + `22` Python SDK tests + `15` TypeScript SDK tests)
- **Lint & WASM32:** `cargo fmt --all --check` PASS · `cargo clippy --workspace --all-targets -- -D warnings` 0 warnings · `wasm32-unknown-unknown` release build clean (`2.31 MiB`)
- **Differential & Mathematical Oracles:**
  - `cantools 45.3.0`: 100% parity across 12 DBC/KCD/SYM/ARXML matrices (94 messages, 580 signals, **7,859 assertions**)
  - `crccheck` (600) + `cantools` (274) + `python-can` (45 incl. binary zlib BLF) + `asammdf` (48 incl. binary MDF 4.10): **967 checks, 0 mismatches**
  - STL O(N) Lemire/Donzé vs independent O(N²) oracle: **550 randomized formulas, 39,543 evaluation points, 0 mismatches** (`tol < 1e-10`)
- **Adversarial Multi-Parser Fuzzing (`--release`):** **240,000 hostile inputs** across 16 parser groups, **0 panics, 0 OOMs**
- **Release Binary Throughput:** **10.39M frames/s** (`81.77M signals/s`) streaming decode · **821× real-time** 6-ECU EV-600 simulation · **9.77M frames/s** BLF read · **26.15M frames/s** MF4 write · **12 ms** 15-rule STL suite over 60 s
- **Playwright Desktop (1280×800) & Mobile (390×844):** 0 console errors, 0 page errors, 0 px horizontal overflow across all 7 views + `/terms`, `/privacy`, `/refunds`; WCAG 2.1 contrast 5.88:1–16.78:1
- **Stripe ALGD Tests Sandbox Proof (`acct_1UKdiKRCupACf0ZE`):**
  - Sandbox payment links created (`Pro $490/yr`, `Team $1,990/yr`, `Site $6,900/yr`)
  - Paid Pro link live in Playwright with `4242` card → redirected to `/claim?session_id=cs_test_...` → minted real Ed25519 `FB1-...` key → single-use reload blocked → unlocked `PRO` in browser WASM → verified `valid: true, tier: "pro"` in `target/release/fieldbench license verify` → unlocked Pro-gated binary MF4 export → canceled subscription via CLI → `stripe listen` delivered `[200]` webhook → `/api/v1/billing/status` flipped `active: false, tier: "free"`

## Resume Instructions (Next Session — M3)
1. Read `docs/CHARTER.md` and `docs/STATUS.md`, run `python3 bench/scoreboard`.
2. After Adam approves `fieldbench.dev` domain & live Stripe objects: provision Cloudflare DNS + Fly.io `fb-hub` deployment, switch Stripe payment links to live mode (`FIELDBENCH_ALLOW_LIVE_STRIPE=1` + production Ed25519 signing seed in `secrets`), register in `Huckcity/factory` `estate/estate.json` & Lookout.
3. M3 backlog: native Linux SocketCAN kernel `AF_CAN` live socket binding, FlexRay/SOME-IP-SD ARXML communication matrix parsing, VS Code Marketplace & PyPI/npm/crates.io registry publishing, signed Tauri desktop releases.

## Approvals Owed by Adam (Batched)
1. Domain registration: **`fieldbench.dev`** (verified available via Google RDAP 404).
2. Live Stripe products, recurring prices ($490/yr Pro, $1,990/yr Team, $6,900/yr Site + $590 perpetual Pro), payment links, and webhook endpoint on ALGD shared (`acct_1UKO7rISCz7PyaP9`) or a dedicated Fieldbench account.
3. Hosting approval for `fb-hub` (Fly.io app + SQLite volume) and optional code-signing / marketplace accounts (PyPI, npm, VS Code Marketplace, crates.io) + posting launch drafts (`docs/LAUNCH_DRAFTS.md`).

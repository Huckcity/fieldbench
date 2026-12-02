# Fieldbench Scoreboard

**Last full run:** `2026-12-02 03:28:54Z`  
**Production LOC:** `67,682` (Rust: `58,125`, Web/SDK: `9,557`; Rust test/judge LOC: `21,587`)  
**Total Cargo assertions/tests passed:** `714` (failed: `0`)

| Component | Status | Tests Passed | Failed | Time (s) | Judge Summary |
|---|---:|---:|---:|---:|---|
| `fb-core` | **PASS** | 9 | 0 | 1.33 | 9 passed, 0 failed |
| `fb-schema` | **PASS** | 74 | 0 | 3.44 | cantools 45.3.0 oracle 100% parity across 12 format matrices (94 messages, 580 signals, 7859 assertions passed) |
| `fb-codec` | **PASS** | 122 | 0 | 2.98 | oracle_passed=967 (crccheck=600, cantools=274, python-can=45, asammdf=48) |
| `fb-diag` | **PASS** | 100 | 0 | 2.65 | ISO 14229-1 UDS + 64KB ISO-TP Flash + 56-PID OBD-II + XCP DAQ + Sequencer + 1000-corpus Fuzz: 100 passed, 0 failed |
| `fb-sim` | **PASS** | 96 | 0 | 2.40 | 96 passed, 0 failed (ISO 11898-1 arbitration, bus-load conservation, Restbus E2E, 9 fault kinds, FBS VM + 14 CAPL scripts, EV-600 twin) |
| `fb-assert` | **PASS** | 95 | 0 | 1.77 | 95 passed, 0 failed | 550 randomized formulas, 39543 points checked, 0 mismatches (tol < 1e-10) | 1500 fuzz inputs (0 panics) |
| `fb-hub+live+license` | **PASS** | 146 | 0 | 9.73 | 146 passed, 0 failed (Ed25519 licensing + live-key guard + SocketCAN/SLCAN/UDP/TCP/Replay + multi-tenant Hub + WebSocket + Stripe claim/webhook + ALGD legal) |
| `e2e-platform` | **PASS** | 72 | 0 | 13.87 | 9-subcommand fieldbench CLI + 32 CLI/E2E tests + fb-wasm native & wasm32 OK |

## Run History

| Timestamp | Prod LOC | Rust Tests Passed | Failed | All Green |
|---|---:|---:|---:|---|
| `2026-12-02 00:19:49Z` | 1,722 | 9 | 0 | NO |
| `2026-12-02 00:20:35Z` | 1,722 | 9 | 0 | YES |
| `2026-12-02 00:57:43Z` | 43,104 | 496 | 0 | YES |
| `2026-12-02 01:41:33Z` | 67,136 | 714 | 0 | YES |
| `2026-12-02 01:53:43Z` | 67,579 | 714 | 0 | YES |
| `2026-12-02 03:28:54Z` | 67,682 | 714 | 0 | YES |

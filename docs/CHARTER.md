# Fieldbench Charter

**Product:** Fieldbench (`fieldbench.dev`, domain verified available)
**Category leader challenged:** **Vector CANoe / CANalyzer** (€5,000–€35,000/seat/yr, Windows-only, hardware-dongle locked, proprietary CAPL), plus Intrepid Vehicle Spy ($2,500–$8,000/seat) and PEAK PCAN-Explorer (€600–€1,500/seat).

## 1. The Opportunity & Moat

Automotive, EV, robotics, UAV, marine (NMEA 2000), agricultural/heavy-machinery (SAE J1939), and industrial automation (CANopen) engineers live in a world of Windows-only, USB-dongle-locked €15k/seat incumbents with no headless CI story.

Fieldbench replaces that stack with one unified, cross-platform (Linux, macOS, Windows, Browser WASM), Git-native, CI-native bus engineering platform built on a single Rust Intermediate Representation (`fb-core`):

- **Schema & Database Engine (`fb-schema`)**: DBC, KCD, SYM, AUTOSAR ARXML, LIN LDF, ODX/CDD diagnostics, J1939 PGN/SPN registry, static bit-overlap/schedulability linter, and CI breaking-change schema diff.
- **Wire Codec, E2E, Transport & Binary Log Engine (`fb-codec`)**: Bit-exact Intel/Motorola packing across CAN 2.0 & 64-byte CAN-FD, AUTOSAR E2E CRC Profiles (P01/P02/P04/P05/P06/P07/P11), ISO 15765-2 (ISO-TP), SAE J1939-21 (BAM/CMDT/DM1), SOME/IP & DoIP, and native readers/writers for ASC, BLF, ASAM MDF4 (MF4), TRC, Candump, PCAPNG, CSV/JSONL, plus a mipmapped columnar signal store.
- **Diagnostics & Calibration Engine (`fb-diag`)**: Full ISO 14229-1 UDS client + virtual ECU server (sessions, S3 timeout, security seed/key lockout, DIDs, DTCs, IOControl, RoutineControl, RequestDownload/TransferData firmware flashing), OBD-II (SAE J1979) PID decoder, XCP-on-CAN calibration/DAQ, and declarative diagnostic test sequencer.
- **Deterministic Bus Simulator, Restbus & Scripting Engine (`fb-sim`)**: Microsecond discrete-event multi-bus simulator with exact ISO 11898-1 bitwise CAN arbitration, bit-stuffing air-time physics, TEC/REC Bus-Off state machine, automatic Restbus synthesis (with E2E CRC + alive counters), programmable fault injection, sandboxed bytecode scripting VM (`fbs`) + CAPL-subset transpiler, and a built-in 6-ECU EV Powertrain digital twin (`EV-600`).
- **Temporal Assertion, Regression & Compliance Engine (`fb-assert`)**: Quantitative Signal Temporal Logic (STL/MTL) parser & fast O(N) Lemire evaluator (verified against an independent O(N²) oracle), edge/jitter/E2E/bus-load predicates, trace regression differ, and JUnit / SARIF 2.1 / interactive HTML compliance report generators.
- **Live Hardware Bridge, Offline Licensing & Hosted Team Hub (`fb-live`, `fb-license`, `fb-hub`)**: SocketCAN / vcan / SLCAN / UDP-CAN / Replay transports, 60Hz WebSocket frame multiplexer, offline Ed25519 signed licence keys, multi-tenant Axum + SQLite Team Trace Hub with Stripe billing, shareable trace & assertion permalinks, and security/isolation enforcement.
- **Surfaces (`fb-cli`, `fb-wasm`, Workbench Web/Tauri App, SDKs, VS Code Extension)**: Full 7-view industrial-instrument Workbench running the entire engine natively in WebAssembly + live Hub backend, cross-platform CLI, Python/TypeScript SDKs, Tauri desktop shell, and VS Code DBC/STL extension.

**Why clones don't kill it:** A single DBC parser or log viewer is easy to copy. Seven formally verified, spec-compliant engines sharing one data model — coupled to an interactive WebAssembly oscilloscope/bit-matrix/restbus/UDS/STL workbench, CAPL migration path, and headless CI assertion runner — is a deep platform moat.

## 2. Buyers & Self-Serve Pricing

| Tier | Price (self-serve) | Included |
|---|---|---|
| **Free / Community** | $0 | Open CLI DBC linter & trace decoder (up to 100k frames), zero-install browser WASM viewer/plotter, open `fb-core` IR types |
| **Pro** | **$490 / seat / year** (or **$590 perpetual** offline Ed25519 key) | Unlimited trace sizes, MF4/BLF/ARXML export, Restbus & Virtual Bus simulator, CAPL transpiler, UDS/OBD-II/XCP diagnostics + flashing, STL temporal assertion engine, desktop + browser workbench |
| **Team** | **$1,990 / year** (5 seats) | Everything in Pro + headless CI/HIL runners, JUnit/SARIF/HTML compliance reports, Hosted Team Trace Hub with shareable permalinks & regression diffing |
| **Site / Enterprise** | **$6,900 / year** | Unlimited seats at one organisation, self-hosted Team Hub, fleet HIL CI runners, custom E2E/protocol plugins |

## 3. Verification Philosophy: Assertion-First Engineering

Rather than relying on scraping giant external file corpora, every Fieldbench subsystem is gated by **formal specification assertions, mathematical invariants, differential spot-oracles (`cantools`, `python-can`, `asammdf`), deterministic fault-injection proofs, and parser fuzzing**:

| Component | Owner Directory | Judge Command | Primary Assertion Metric | Target | Milestone |
|---|---|---|---|---|---|
| `fb-core` | `crates/fb-core` | `cargo test -p fb-core` | Core IR invariant & determinism tests | 100% pass (≥25 assertions) | Spine |
| `fb-schema` | `crates/fb-schema` | `bench/judge_schema.sh` | Format round-trip, bit-overlap oracle, Tindell-Davis bounds, `cantools` differential match, 0-panic fuzz | 100% pass (≥60 assertions, 100% cantools parity) | M1 |
| `fb-codec` | `crates/fb-codec` | `bench/judge_codec.sh` | 10k+ bit-pack invertibility, AUTOSAR E2E CRC vectors, ISO-TP & J1939 state-machine matrix, ASC/BLF/MF4/TRC/PCAPNG lossless round-trips + `python-can`/`asammdf` differential check, >500k frames/s decode | 100% pass (≥100 assertions, 100% E2E/ISO-TP/J1939 conformance) | M1 |
| `fb-diag` | `crates/fb-diag` | `bench/judge_diag.sh` | ISO 14229-1 UDS service & NRC conformance matrix, S3/security lockout, 64KB ISO-TP flash transfer, OBD-II PIDs, XCP DAQ | 100% pass (≥80 assertions) | M1 |
| `fb-sim` | `crates/fb-sim` | `bench/judge_sim.sh` | ISO 11898-1 arbitration priority proof, bus-load & bit-stuffing conservation, determinism bit-identity, Restbus E2E continuity, fault injection proofs, FBS VM & CAPL transpiler suite | 100% pass (≥70 assertions) | M1 |
| `fb-assert` | `crates/fb-assert` | `bench/judge_assert.sh` | STL robustness soundness, De Morgan & temporal duality, O(N) Lemire vs O(N²) oracle exact agreement across 500+ randomized formulas, trace regression diff, JUnit/SARIF validation | 100% pass (≥80 assertions, 0 oracle mismatches) | M1 |
| `fb-live` + `fb-license` + `fb-hub` | `crates/fb-live`, `crates/fb-license`, `crates/fb-hub` | `bench/judge_hub.sh` | Ed25519 sign/verify/tamper/expiry, live-key family guard, multi-tenant isolation & security suite, WebSocket frame streaming, Stripe sandbox checkout + claim + webhook cancel | 100% pass (≥50 security/billing assertions + real 4242 sandbox E2E) | M2 |
| **End-to-End Platform** | `crates/fb-cli`, `crates/fb-wasm`, `web/` | `bench/judge_e2e.sh` | Full 6-ECU EV-600 HIL twin (normal + injected faults + UDS flash/DTC recovery + MF4/BLF capture + 30+ STL assertions) + WASM browser Workbench Playwright assertions (1280px & 390px, WCAG contrast, interactive plots/UDS/STL) | 100% pass, 0 console/page errors, ≥4.5:1 contrast | M2 |

## 4. Milestone Plan & Gates

- **Spine**: Cargo workspace, frozen `fb-core` IR & contracts, CI workflows (Linux/macOS/Windows), `bench/scoreboard`, reference oracle venv (`cantools`, `python-can`, `asammdf`), walking skeleton passing end-to-end.
  - *Gate*: `cargo check --workspace` green, `bench/scoreboard` runs and emits `docs/SCOREBOARD.md`.
- **M1 (Core Platform Engines — v0.1.0)**: All 5 core engines (`fb-schema`, `fb-codec`, `fb-diag`, `fb-sim`, `fb-assert`) implemented, integrated, and passing 100% of their assertion & differential judges + parser fuzzing + CLI (`fieldbench`).
  - *Gate*: Every Wave 1 scoreboard row green with 0 regressions and 0 panics under fuzzing. If any secondary format (e.g. LDF or XCP) blocks the gate, isolate it to M1.1 rather than delaying core CAN/FD/UDS/STL/MF4/BLF.
- **M2 (Full Workbench, Hosted Hub, Licensing & Release — v0.2.0)**: `fb-live`, `fb-license`, `fb-hub`, `fb-wasm`, full 7-view industrial Workbench UI, product/comparison/legal site, Python/TS SDKs, VS Code extension, Tauri desktop shell, Playwright visual + functional verification, real Stripe ALGD Tests sandbox E2E purchase & CLI unlock, public GitHub release + Pages demo.
  - *Gate*: Full scoreboard 100% green on final release binaries; Playwright desktop+mobile verified; Stripe 4242 sandbox purchase issues working Ed25519 key accepted by `fieldbench license verify` and webhook cancel revokes hub access.

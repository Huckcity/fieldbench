# Fieldbench

**Replace the $15,000 CAN dongle. Decode, simulate, diagnose, and gate bus regressions in CI — and locally in your browser.**

Fieldbench is a cross-platform (Linux, macOS, Windows, WebAssembly), Git-native, CI-native vehicle, robotics, and industrial bus engineering platform built on a unified Rust Intermediate Representation (`fb-core`). It challenges dongle-locked, Windows-only incumbents (**Vector CANoe / CANalyzer**, **Intrepid Vehicle Spy**, **PEAK PCAN-Explorer**) with seven formally verified engines sharing one data model.

- **Live Browser Workbench (100% local WASM — zero upload):** [https://fieldbench.dev/](https://fieldbench.dev/)
- **Guides & Tools:** [vs Vector CANoe](https://fieldbench.dev/vs-vector-canoe/) · [Online DBC Viewer](https://fieldbench.dev/dbc-viewer/) · [BLF & MF4 Viewer](https://fieldbench.dev/blf-mf4-viewer/) · [CI & STL Guide](https://fieldbench.dev/can-ci-stl/)
- **Packages & Releases:** [CLI Binaries (Linux/macOS/Windows)](https://github.com/Huckcity/fieldbench/releases/latest) · [VS Code Extension (`fieldbench.fieldbench`)](https://marketplace.visualstudio.com/items?itemName=fieldbench.fieldbench) · `pip install fieldbench-sdk` · `npm install fieldbench-sdk` · Rust crates `fb-core`, `fb-schema`, `fb-codec`, `fb-diag`, `fb-sim`, `fb-assert`
- **Documentation:** [Reference Manual](docs/MANUAL.md) · [Vector CANoe Migration Guide](docs/MIGRATION_CANOE.md) · [Reproducible Benchmarks](docs/BENCHMARKS.md) · [Security Architecture](docs/SECURITY.md)

![Fieldbench Trace & Oscilloscope Workbench with STL Violation Bands and Merged CAN-FD Bit-Occupancy Matrix](docs/assets/workbench-preview.png)

---

## Seven Engines, One Data Model

| Engine / Crate | What It Does | Independent Verification |
|---|---|---|
| `fb-core` | Frozen shared IR for schemas, frames, UDS/OBD/XCP, simulation, STL verdicts, licensing | 9 unit invariant tests |
| `fb-schema` | Parsers & writers for **DBC, KCD, SYM, AUTOSAR 4.3 ARXML, LIN LDF, ODX-D/CDD**, 25-PGN / 108-SPN **J1939** registry, 15-rule static linter (`FB001`–`FB015`), 64-byte Bit-Occupancy Matrix, **Tindell-Davis** WCRT schedulability, semantic breaking-change CI diff | **74 tests** + **`cantools 45.3.0` 100% parity across 12 format matrices** (94 messages, 580 signals, **7,859 assertions**) |
| `fb-codec` | Branchless `u128` Intel/Motorola bit-exact CAN 2.0 / CAN-FD codec, all 7 **AUTOSAR R22-11 E2E** profiles (P01/02/04/05/06/07/11), **ISO 15765-2 (ISO-TP)**, **SAE J1939-21** (BAM/CMDT/DM1-2), **SOME/IP & DoIP**, native readers & writers for **ASC, BLF (zlib), ASAM MDF4 (MF4 `##DT`/`##DZ`), TRC, Candump, PCAPNG, CSV, JSONL**, hierarchical mipmap `SignalStore` | **122 tests** + **967 differential oracle checks** (`crccheck` 600, `cantools` 274, `python-can` 45 incl. binary BLF, `asammdf` 48 incl. binary MDF4) |
| `fb-diag` | Full **ISO 14229-1 UDS** client & stateful virtual ECU server (17 services, 19 responses, full NRC matrix, S3 timeout, security lockout, ISO §9.4.2 zero-seed, **64 KB ISO-TP firmware flashing** with BSC 255→0 rollover & CRC-32), **56-PID SAE J1979 OBD-II**, **19-command ASAM XCP** calibration & DAQ streaming, declarative diagnostic sequencer | **100 tests** (full ISO 14229 conformance matrix + 64 KB flash over Classic CAN & CAN-FD + 1,000-PDU fuzz) |
| `fb-sim` | Nanosecond discrete-event multi-bus simulator with exact **ISO 11898-1 bitwise CAN arbitration**, bit-stuffing air-time & 100 ms sliding peak bus-load, TEC/REC Bus-Off state machine, automatic **Restbus** synthesis with E2E, 9 deterministic **Fault Injection** modes, fuel-bounded bytecode **`fbs` scripting VM**, **Vector CAPL (`.can`) transpiler**, built-in 6-ECU **EV-600** powertrain digital twin | **96 tests** (arbitration proofs, <0.01% bus-load conservation, 10s bit-identical determinism, 14 real CAPL scripts transpiled & executed) |
| `fb-assert` | **Signal Temporal Logic (STL/MTL)** quantitative robustness parser & fast **O(N) Lemire + Donzé-Ferrère-Maler** evaluator, bus predicates (`cycle_jitter`, `cycle_period`, `bus_load`, `frame_present`, `alive_ok`), root-cause blame tree, trace regression diff, **JUnit XML / SARIF 2.1 / interactive HTML+SVG / Markdown** compliance reports | **95 tests** + **550 randomized STL formulas across 39,543 evaluation points** vs independent O(N²) oracle (**0 mismatches**, `tol < 1e-10`) |
| `fb-live` + `fb-license` + `fb-hub` | **SocketCAN** 16B/72B kernel ABI, **Lawicel SLCAN**, CRC-16 **UDP/TCP-CAN** bridges, **Replay** & pre/post **TriggerRecorder**; offline **Ed25519** signed licence keys (`FB1-...`) + 4-family Stripe live-key guard; multi-tenant **Axum + SQLite** Team Trace Hub, 20 Hz WebSocket telemetry, Stripe Checkout claim/webhooks, ALGD LTD legal pages | **146 tests** (40 license + 45 live + 61 hub security/isolation/WS/billing) + **real Stripe ALGD Tests sandbox 4242 purchase → Ed25519 key → CLI verify → webhook cancel** |
| `fb-cli` + `fb-wasm` + `web/` + SDKs | 9-subcommand **`fieldbench`** CLI, 2.3 MiB **WebAssembly** engine, 7-view **Industrial Workbench UI** (dual-cursor Canvas oscilloscope, 64-byte Bit Matrix, live EV-600 twin, UDS flasher, STL lab), **Python SDK**, **TypeScript SDK**, **VS Code** extension, **Tauri v2** desktop shell | **72 CLI/WASM tests** + **74 Web/WCAG/CSP tests** + **37 Python/TS SDK tests** + Playwright 1280px & 390px visual audit (0 errors, 0 overflow) |

---

## Verified Release Benchmarks & Adversarial Fuzzing

Measured directly from the compiled `--release` binary (`cargo run --release -p fb-cli --example fuzz_and_bench`):

| Measurement | Result |
|---|---|
| **Adversarial Multi-Parser Fuzzing** (16 parser groups: DBC, KCD, SYM, ARXML, LDF, ODX/CDD, ASC, Candump, TRC, BLF, MF4, PCAPNG, SOME/IP+DoIP, UDS+OBD+XCP, FBS+CAPL, STL+FBT) | **240,000 hostile inputs · 0 panics · 0 OOMs** |
| **Streaming CAN / CAN-FD Decode (`CompiledDatabase`)** | **10.39M frames/sec** (**81.77M signals/sec**) |
| **6-ECU EV-600 Discrete-Event Simulation (60.0 s vehicle time, 27,001 frames)** | **73 ms** (**821× real-time**) |
| **Binary Vector BLF (zlib, 27,001 frames)** | Write **954k frames/s** · Read **9.77M frames/s** |
| **Binary ASAM MDF4 (MF4, 27,001 frames)** | Write **26.15M frames/s** · Read **5.50M frames/s** |
| **STL O(N) Quantitative Suite (15 rules over 60 s / 6,001 grid steps)** | **12 ms total** (**0.8 ms / rule**) |
| **Total Automated Suite (`./bench/scoreboard` + web + SDKs)** | **825 tests passed, 0 failed** (714 Cargo + 74 Web + 22 Python + 15 TS) |

Reproduce every number locally:
```bash
python3 bench/scoreboard
cargo run --release -p fb-cli --example fuzz_and_bench
node web/test_web.mjs
```

---

## Honest Comparison vs. Incumbents

| Capability | Fieldbench | Vector CANoe / CANalyzer | PEAK PCAN-Explorer | SavvyCAN |
|---|---|---|---|---|
| **Price** | Free Community / **$490/yr Pro** / **$1,990/yr Team** / **$6,900/yr Site** | €5,000–€35,000/seat + annual maintenance | €600–€1,500/seat | Free (OSS) |
| **Platforms** | Linux, macOS, Windows, **Browser WASM**, Headless CI | Windows only (+ USB dongle) | Windows only | Linux, macOS, Windows |
| **Schema Formats** | DBC, KCD, SYM, ARXML 4.3, LDF, ODX/CDD, J1939 + Tindell-Davis WCRT | DBC, ARXML, LDF, Fibex, ODX, CDD | SYM, DBC | DBC |
| **Log Formats** | ASC, BLF (zlib), ASAM MDF4, TRC, Candump, PCAPNG, CSV, JSONL | ASC, BLF, MF4 | TRC | CSV, ASC, CRTD, GVRET |
| **Scripting & Migration** | Sandboxed `fbs` VM + **CAPL `.can` transpiler** | Proprietary CAPL | VBScript / Macros | JS scripts |
| **Diagnostics** | ISO 14229-1 UDS + 64 KB ISO-TP Flash + 56-PID OBD-II + XCP DAQ | Full UDS/CDD/ODX/XCP | Add-on | Basic UDS |
| **CI / Temporal Verification** | Quantitative STL/MTL + JUnit / SARIF 2.1 / HTML+SVG / Trace Diff | vTESTstudio (separate paid add-on) | None | None |

---

## Quickstart

```bash
# Build CLI
cargo build --release --bin fieldbench

# Run the 1-command 6-ECU EV-600 end-to-end showcase (DBC/ARXML, MF4/BLF/ASC, 15-rule STL, 64KB UDS flash, HTML/JUnit/SARIF reports)
./target/release/fieldbench demo --out-dir ./ev600-demo

# Lint a DBC & run Tindell-Davis WCRT schedulability
./target/release/fieldbench schema lint ./ev600-demo/ev600.dbc

# Evaluate an STL safety suite in CI (exit 0 = PASS, exit 2 = FAIL)
./target/release/fieldbench assert run ./ev600-demo/ev600_safety.fbt \
  --db ./ev600-demo/ev600.dbc --trace ./ev600-demo/ev600_normal.blf \
  --junit report.xml --sarif report.sarif --html report.html

# Transpile a Vector CAPL script to Fieldbench Script
./target/release/fieldbench sim transpile-capl gateway.can -o gateway.fbs

# Build browser WASM & launch the full Workbench + Team Trace Hub locally
bash scripts/build-wasm.sh
node web/build.mjs
./target/release/fieldbench serve --bind 127.0.0.1:8787 --static web/dist
```

---

## Pricing & Licensing

Fieldbench uses an open-core / dual-licensing model ([LICENSE.md](LICENSE.md)):
- **Community (Free):** Apache-2.0 core engine crates, browser WASM trace/DBC viewer & oscilloscope, CLI schema linter & trace decoder (up to 100,000 frames).
- **Pro ($490/seat/yr or $1,290 perpetual offline Ed25519 key):** Unlimited traces, binary MF4/BLF/ARXML export, Restbus & virtual bus simulator, Vector CAPL transpiler, UDS/OBD-II/XCP diagnostics + flashing, STL assertion engine + 1-seat CLI CI reports (JUnit/SARIF/HTML), desktop + browser workbench.
- **Team ($1,990/yr, 5 seats):** Everything in Pro for 5 engineers & CI runners + Hosted Team Trace Hub with shareable permalinks, baselines & regression diffing.
- **Site / Enterprise ($6,900/yr):** Unlimited seats, self-hosted Team Hub, fleet HIL CI runners, custom E2E/protocol plugins.

Offline keys (`FB1-...`) are cryptographically signed with Ed25519 and verified 100% locally with zero phone-home telemetry.

---

## Honest Limitations

- **CAPL transpiler scope:** Covers core event-driven CAPL (`variables`, `msTimer`, `on start`/`timer`/`message`/`signal`/`stopMeasurement`, `output`, `setTimer`, `this.byte/word/dword`, `$Msg::Sig`, `testStepPass`/`Fail`). Vector-proprietary Win32 DLL bindings (`#pragma library`), CANoe Panel COM APIs, and `sysvar` namespaces are emitted as structured transpiler warnings rather than silently dropped.
- **Hardware adapters:** Native Linux SocketCAN ABI codecs, sysfs discovery, Lawicel SLCAN serial framing, and CRC-16 UDP/TCP CAN bridges are implemented; proprietary Windows-only vendor DLLs (Vector XL-API, PEAK PCAN-Basic, Kvaser CANlib) are not bundled and should be bridged via UDP/TCP-CAN or SLCAN.
- **ARXML / ODX coverage:** Targets AUTOSAR 4.x CAN/CAN-FD system extracts and ODX-D service/DID/DTC/routine layers; FlexRay/Ethernet SOME/IP-SD ARXML communication matrices and SecOC MACs are planned for future milestones.
- **MDF4 scope:** Supports ASAM MDF 4.10 raw `CAN_DataFrame` and decoded physical channels (`##DT` & `##DZ` zlib deflate/transpose); unsorted/fragmented `##DL` chains with non-standard vendor extensions and FlexRay/LIN MDF4 bus logging blocks are not yet covered.

---

*Built and operated by **ALGD LTD** (`support@fieldbench.dev`).*

# Fieldbench Verification & Benchmark Reproduction Guide

Every correctness and performance claim made for Fieldbench is backed by an executable judge script in `bench/`. There are no synthetic marketing charts and no unverified assertions.

This document records the exact verified results from `docs/SCOREBOARD.md`, the mathematical invariants and external industry reference oracles (`cantools`, `crccheck`, `python-can`, `asammdf`) checked by each judge, exact commands to reproduce every number locally, and honest scope limitations.

---

## 1. Prerequisites for Full Reproduction

1. **Rust toolchain** (stable + `wasm32-unknown-unknown` target for `fb-wasm`):
   ```bash
   rustup target add wasm32-unknown-unknown
   ```
2. **Python differential oracle environment** (`.tools/venv` or system Python with reference libraries):
   ```bash
   python3 -m venv .tools/venv
   .tools/venv/bin/pip install cantools==45.3.0 crccheck python-can asammdf numpy
   ```
3. **Full scoreboard command** (runs all judges in sequence and updates `docs/SCOREBOARD.md`):
   ```bash
   ./bench/scoreboard
   ```

---

## 2. Verified Scoreboard Summary

Recorded on `main` (`2026-12-02 00:57:43Z`, `43,104` production Rust LOC + `13,500` Rust test/judge LOC, `496` Cargo tests passed, `0` failed, `0` Clippy warnings with `-D warnings`, clean `wasm32-unknown-unknown` compilation across core engines):

| Subsystem | Judge Command | Rust Tests | External / Oracle Proof | Wall Time |
|---|---|---:|---|---:|
| `fb-core` | `cargo test -p fb-core` | 9 pass / 0 fail | Deterministic `SplitMix64`, Motorola/Intel bit sawtooth, ISO 11898 bit air-time, J2012 DTC, monotonic license matrix | 0.78 s |
| `fb-schema` | `bench/judge_schema.sh` | 74 pass / 0 fail | `cantools 45.3.0` differential oracle: **100% parity across 12 format matrices (94 messages, 580 signals, 7,859 assertions)** + Tindell-Davis WCRT + 0-panic fuzz | 2.40 s |
| `fb-codec` | `bench/judge_codec.sh` | 122 pass / 0 fail | **967 independent oracle checks**: `crccheck` (600), `cantools` (274), `python-can` (45 incl. binary zlib BLF & FD64), `asammdf` (48 incl. binary MDF4 `##DT`/`##DZ`) | 2.95 s |
| `fb-diag` | `bench/judge_diag.sh` | 100 pass / 0 fail | ISO 14229-1 UDS + NRC matrix, S3 timeout & security lockout, **64 KB ISO-TP flash transfer** + CRC-32 verify, 56-PID OBD-II, XCP DAQ, 1,000-corpus PDU fuzz | 2.50 s |
| `fb-sim` | `bench/judge_sim.sh` | 96 pass / 0 fail | ISO 11898-1 bitwise arbitration proof, bus-load conservation, bit-identical determinism, Restbus E2E, 9 fault kinds, FBS VM + 14 CAPL scripts, EV-600 twin | 2.28 s |
| `fb-assert` | `bench/judge_assert.sh` | 95 pass / 0 fail | **550 randomized STL formulas, 39,543 evaluation points**, fast $O(N)$ Lemire/Donzé vs independent $O(N^2)$ reference oracle: **0 mismatches (`tol < 1e-10`)** + 1,500 parser fuzz inputs (0 panics) | 1.67 s |
| `fb-hub` + `fb-live` + `fb-license` | `bench/judge_hub.sh` | Wave 2 | Ed25519 sign/verify/tamper/expiry, live Stripe key guard, multi-tenant Hub isolation, WebSocket streaming, Stripe sandbox checkout/webhook | 4.27 s |
| End-to-End Platform | `bench/judge_e2e.sh` | Wave 2 | CLI smoke + WASM32 build + EV-600 HIL twin + Playwright browser verification | 3.23 s |

---

## 3. Judge-by-Judge Breakdown & Exact Reproduction Commands

### 3.1 Engine 1 — Schema & Database (`bench/judge_schema.sh`)

```bash
./bench/judge_schema.sh
```

What this verifies:
1. `cargo test -p fb-schema`: 74 tests covering DBC, KCD, SYM, ARXML, LDF, ODX/CDD round-trips, all 15 static lint rules (`FB001`–`FB015`), mux-aware bit overlap detection, Tindell-Davis fixed-priority WCRT bounds (including unschedulable overload proofs), breaking-change schema diffs, and zero-panic fuzzing on malformed inputs.
2. `bench/oracle_schema.py`: Builds `schema_oracle_bridge` and runs bidirectional differential parity against **`cantools 45.3.0`**:
   - Forward (`fb-schema` -> DBC/KCD/SYM/ARXML -> `cantools`) on both the EV-600 6-ECU database and a synthetic torture database (non-byte-aligned Motorola/Intel, signed/unsigned, IEEE-754 Float32/64, 29-bit CAN-FD, multiplexed branches, negative offsets, value tables).
   - Forward (`fb-schema` built-in 26-PGN J1939 registry -> DBC -> `cantools`).
   - Reverse (`cantools` -> DBC/KCD/SYM -> `fb-schema`).
   - Exact count checked: **94 messages, 580 signals, 7,859 field-level assertions, 0 mismatches**.

### 3.2 Engine 2 — Wire Codec, E2E, Transport & Binary Logs (`bench/judge_codec.sh`)

```bash
./bench/judge_codec.sh
```

What this verifies:
1. `cargo test -p fb-codec`: 122 tests covering bit-pack/unpack invertibility across classic CAN and 64-byte CAN-FD, AUTOSAR E2E Profiles P01/P02/P04/P05/P06/P07/P11 state machines, ISO 15765-2 (ISO-TP) single/multi-frame & FlowControl state machine, SAE J1939 BAM/CMDT/DM1, SOME/IP + SD + DoIP codecs, lossless round-trips for ASC/BLF/MF4/TRC/Candump/PCAPNG/CSV/JSONL, and `SignalStore` O(log N) min/max mipmap pyramids.
2. `bench/oracle_codec.py`: Builds `codec_oracle_bridge` and runs **967 independent differential checks**:
   - **`crccheck` (600 checks):** 120 payloads (including official `"123456789"` check vector `0x4B`/`0xDF`/`0x29B1`/`0x1697D06A`/`0x995DC9BBDF1939FA`) across all 5 AUTOSAR CRCs.
   - **`cantools` (274 checks):** Classic 8 B mixed Intel/Motorola, IEEE-754 Float32/64, 64-byte CAN-FD full-span layouts, and 120 randomized 8..64 B signals verified bidirectionally byte-for-byte.
   - **`python-can` (45 checks):** Bidirectional read/write interoperability for ASC, Candump, TRC v2.1, and real binary BLF (uncompressed, zlib-compressed, and `CAN_FD_MESSAGE_64`).
   - **`asammdf` (48 checks):** Bidirectional read/write interoperability for binary ASAM MDF 4.10 (`##DT` uncompressed and `##DZ` zlib-compressed) raw CAN bus frames and physical decoded signal channel groups.

### 3.3 Engine 3 — Diagnostics & Calibration (`bench/judge_diag.sh`)

```bash
./bench/judge_diag.sh
```

What this verifies (`100 passed, 0 failed`):
- Complete ISO 14229-1 service & NRC conformance matrix (`0x10`–`0x85`, NRCs `0x10`–`0x7F`).
- Stateful `S3Server` 5,000 ms inactivity session fallback to Default (`0x01`).
- `SecurityAccess` (`0x27`) wrong-key tracking, `NRC 0x36` lockout, and 10,000 ms `NRC 0x37` penalty timer.
- End-to-end **64 KB firmware flash over ISO-TP** (`RequestDownload 0x34` -> multi-block `TransferData 0x36` with mod-256 block sequence wrap -> `RequestTransferExit 0x37` -> `RoutineControl 0xFF01` IEEE CRC-32 verification + corrupted-block rejection).
- 56-PID SAE J1979 OBD-II decoder/responder and ASAM MCD-1 XCP-on-CAN calibration + dynamic DAQ/ODT DTO streaming.
- 1,000-corpus randomized malformed PDU fuzz test (0 panics).

### 3.4 Engine 4 — Deterministic Simulator, Restbus, FBS VM & CAPL (`bench/judge_sim.sh`)

```bash
./bench/judge_sim.sh
```

What this verifies (`96 passed, 0 failed`):
- **ISO 11898-1 bitwise arbitration proof:** Lower CAN IDs strictly win simultaneous bus contention; standard 11-bit frames beat extended 29-bit frames with matching base ID (`IDE` dominant bit).
- **Bus-load & bit-stuffing conservation:** Exact worst-case air-time accounting matches `BusLoadStats` totals.
- **Bit-identical determinism:** Repeated runs with the same `SplitMix64` seed produce byte-for-byte identical frame timelines and timestamps across runs.
- **Restbus E2E continuity & 9 fault injection kinds:** `DropEveryN`, `DropProb`, `FlipBit`, `CorruptCrc`, `FreezeCounter`, `DelayMs`, `OverrideSignal`, `SpoofFrame`, `BusOff` (with TEC/REC state transitions).
- **FBS bytecode VM & CAPL transpiler:** Fuel-limit enforcement on infinite loops (`max_steps_per_event`), plus 14 real-world Vector CAPL scripts transpiled, compiled, and executed end-to-end (including Win32 DLL warning diagnostics).
- **EV-600 6-ECU digital twin:** Coupled physics across `NormalDriveCycle`, `HardBrakingRegen`, `ThermalOverload`, and `FaultedBmsCrc`.

### 3.5 Engine 5 — Temporal Assertions & Compliance (`bench/judge_assert.sh`)

```bash
./bench/judge_assert.sh
```

What this verifies (`95 passed, 0 failed`):
- **STL algebraic & duality proofs:** Sign soundness, De Morgan laws, temporal dualities ($\neg \mathbf{G} \varphi \equiv \mathbf{F} \neg \varphi$, $\neg \mathbf{H} \varphi \equiv \mathbf{O} \neg \varphi$).
- **$O(N)$ vs $O(N^2)$ Equivalence Proof:** Evaluates **550 randomized nested STL/MTL formulas across 39,543 time points** comparing the fast $O(N)$ Lemire monotonic-deque + Donzé–Ferrère–Maler block-decomposition evaluator directly against an independent naive $O(N^2)$ reference oracle implementing the mathematical nested-loop definition. Result: **0 mismatches at tolerance `< 1e-10`**.
- **Bus predicates & trace regression diff:** `rise`, `fall`, `deriv`, `cycle_jitter`, `cycle_period`, `bus_load`, `frame_present`, `frame_count`, `alive_ok`, `TraceDiffReport`, plus JUnit XML, SARIF 2.1, and HTML report generation.
- **Parser fuzzing:** 1,500 randomized/malformed STL and `.fbt` fuzz inputs with strict recursion cap (`MAX_PARSE_DEPTH = 64`): **0 panics**.

### 3.6 SDK & Extension Verification

```bash
python3 -m unittest discover -s sdk/python/tests -v
node --test sdk/ts/tests/sdk.test.mjs
```

---

## 4. Honest Scope & Known Limitations

We prefer explicit boundaries over inflated claims:

1. **Single-workstation timing:** Wall-clock judge run times in Section 2 were measured on the development Linux x86_64 workstation in debug/test builds (`cargo test`), not release-optimized microbenchmarks. Throughput benchmarks (`>500k frames/s` decode) depend on CPU clock, signal count per frame, and `--release` compilation.
2. **ASAM MDF 4.10 subset:** `fb-codec` implements standard CAN bus-logging (`CAN_DataFrame`) and decoded physical signal channel groups with `##DT` and zlib `##DZ` blocks (verified bidirectionally against `asammdf`). Exotic MDF4 features such as unsorted variable-length signal data (`##SD`/`##DL` chained VLSD attachments), encrypted/custom transposition blocks, or FlexRay/MOST MDF4 extensions are outside the current scope.
3. **AUTOSAR ARXML subset:** `fb-schema` targets CAN / CAN-FD `CAN-FRAME-TRIGGERING`, `I-SIGNAL-I-PDU`, `MULTIPLEXED-I-PDU`, and `COMPU-METHOD` definitions (verified against `cantools`). Full AUTOSAR System Extract semantics (FlexRay slot scheduling, SecOC freshness managers, PDU Router multi-hop gateway graphs) are not modeled.
4. **Vector CAPL transpiler:** Covers the portable bus-logic subset (variables, functions, timers, message/signal handlers, byte/signal I/O, C control flow). Proprietary Win32 `.dll` `#pragma library` calls, Vector XL hardware API calls, and interactive CANoe panels emit structured warnings and require manual porting.
5. **Browser WASM memory bounds:** Running the Workbench inside a browser tab is constrained by the browser's single-tab WebAssembly linear memory ceiling (practical interactive sweet spot: captures up to several hundred megabytes; multi-gigabyte fleet captures should be analyzed with the native `fieldbench` CLI or `fb-hub` backend).
6. **Hardware interfaces:** Native kernel SocketCAN (`can0`/`vcan0`) is Linux-only. macOS and Windows users connect via SLCAN serial adapters, UDP-CAN network bridges, or the built-in EV-600 virtual bus.

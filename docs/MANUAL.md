# Fieldbench Reference Manual

**Version:** `0.2.0` · **Targets:** Linux, macOS, Windows, Browser WASM (`wasm32-unknown-unknown`)  
**Core Architecture:** One Rust Intermediate Representation (`fb-core`) shared across CLI (`fieldbench`), WebAssembly Workbench (`fb-wasm`), Tauri Desktop (`fieldbench-desktop`), Team Trace Hub (`fb-hub`), and Python/TypeScript SDKs.

---

## 1. Architecture at a Glance

```
                   +-------------------------------------------+
                   |             fb-core (Frozen IR)           |
                   | BusDatabase · BusFrame · SignalSeries ·   |
                   | AssertionSuiteReport · DiagExchange       |
                   +---------------------+---------------------+
                                         |
     +-------------+-------------+-------+-------+-------------+-------------+
     |             |             |               |             |             |
 fb-schema     fb-codec       fb-diag         fb-sim       fb-assert    fb-license
 DBC/KCD/SYM   Bits/E2E/      UDS 14229       ISO 11898    STL/MTL      Ed25519
 ARXML/LDF/    ISO-TP/J1939/  OBD-II/XCP      Restbus/     O(N) Lemire  Offline
 ODX/Lint/     SOME-IP/DoIP/  Virtual ECU     Faults/FBS/  JUnit/SARIF  Keys &
 Tindell-Davis BLF/MF4/ASC    256KB Flash     CAPL/EV-600  HTML/Diff    Guard
     |             |             |               |             |             |
     +-------------+-------------+-------+-------+-------------+-------------+
                                         |
         +---------------+---------------+---------------+---------------+
         |               |                               |               |
    fieldbench CLI   fb-wasm (Browser)             fb-hub (Axum)    SDKs & VS Code
    (CI / HIL)       & Tauri Desktop               SQLite + WS      Python / TS
```

Every engine is deterministic (using `SplitMix64` PRNG and integer nanosecond timestamps) and compiles cleanly to both native targets and `wasm32-unknown-unknown`.

---

## 2. CLI Reference (`fieldbench`)

All structured commands support `--json` for machine parsing and return non-zero exit codes when strict lint checks, breaking schema diffs, or STL assertions fail.

### 2.1 `fieldbench schema` — Bus Database Engine (`fb-schema`)

| Command | Purpose | Key Flags |
|---|---|---|
| `fieldbench schema info <file>` | Print protocol, bitrate, ECU nodes, message/signal/E2E counts. | `--json` |
| `fieldbench schema lint <file>` | Run static checks `FB001`–`FB015` (overlaps, DLC, scaling, mux, WCRT). | `--json`, `--strict` (fail on warnings) |
| `fieldbench schema schedulability <file>` | Compute Tindell-Davis worst-case response times (`wcrt_us`) and bus load. | `--json`, `--bitrate <bps>` |
| `fieldbench schema layout <file> <msg>` | Render the 8×8 or 64×8 wire bit-occupancy matrix with MSB/LSB markers. | `--json` |
| `fieldbench schema convert <in> -o <out>` | Losslessly convert between DBC, KCD, SYM, ARXML, LDF, ODX, CDD-JSON, JSON. | `--to <fmt>` |
| `fieldbench schema diff <base> <cand>` | Classify wire-breaking vs non-breaking database changes for CI PR gates. | `--json`, `--fail-on-breaking` |

```bash
fieldbench schema lint powertrain.dbc --json --strict
fieldbench schema diff main.dbc feature.dbc --fail-on-breaking
fieldbench schema convert powertrain.dbc -o powertrain.arxml --to arxml
```

### 2.2 `fieldbench trace` — Wire Codec & Binary Log Engine (`fb-codec`)

| Command | Purpose | Key Flags |
|---|---|---|
| `fieldbench trace stats <file>` | Frame counts, duration, channels, average/peak 100 ms bus load, ID histogram. | `--schema <db>`, `--json` |
| `fieldbench trace decode <file>` | Decode CAN/CAN-FD frames to physical signals and verify AUTOSAR E2E CRCs. | `--schema <db>`, `--filter <id>`, `--json` |
| `fieldbench trace convert <in> -o <out>` | Convert between ASC, BLF, MF4, TRC, Candump, PCAPNG, CSV, JSONL. | `--schema <db>`, `--to <fmt>` |
| `fieldbench trace diff <base> <cand>` | Compute per-signal RMSE/max-abs-diff, cycle jitter drift, and STL margin delta. | `--schema <db>`, `--suite <fbt>`, `--json` |

```bash
fieldbench trace stats bench_run.blf --schema ev600.dbc --json
fieldbench trace convert bench_run.blf -o bench_run.mf4 --schema ev600.dbc
fieldbench trace diff golden.blf candidate.blf --schema ev600.dbc --suite safety.fbt --json
```

### 2.3 `fieldbench sim` — Deterministic Bus Simulator, Restbus & CAPL (`fb-sim`)

| Command | Purpose | Key Flags |
|---|---|---|
| `fieldbench sim run` | Run Restbus + fault injection + optional `.fbs` script or built-in `EV-600` twin. | `--schema <db>`, `--scenario <name>`, `--script <fbs>`, `--duration-ms <ms>`, `--seed <u64>`, `-o <trace>`, `--json` |
| `fieldbench sim transpile-capl <file.can>` | Transpile Vector CAPL subset to sandboxed `.fbs` and emit structured warnings. | `-o <file.fbs>`, `--json` |

Built-in EV-600 scenarios (`--scenario`):
- `NormalDriveCycle` — coupled torque, RPM, speed, drag, SoC, and thermal profile.
- `HardBrakingRegen` — hard brake step (>50%) verifying brake-light response and torque cutoff.
- `ThermalOverload` — high-current thermal climb exercising pack temperature ceiling and derating.
- `FaultedBmsCrc` — injected E2E CRC corruption and alive-counter freeze on `0x100`/`0x200`.
- `Interactive` — step-by-step live control loop for the Workbench UI.

### 2.4 `fieldbench diag` — ISO 14229-1 UDS, OBD-II & XCP (`fb-diag`)

| Command | Purpose | Key Flags |
|---|---|---|
| `fieldbench diag session` | Switch UDS session (`0x10`), unlock SecurityAccess (`0x27`), read/write DIDs (`0x22`/`0x2E`), inspect/clear DTCs (`0x19`/`0x14`). | `--ecu <name>`, `--transport <virtual\|socketcan\|slcan>`, `--json` |
| `fieldbench diag flash <fw.bin>` | Execute full ISO-TP firmware download (`0x10 0x02` -> `0x27` -> `0x31 0xFF00` -> `0x34` -> `0x36` -> `0x37` -> `0x31 0xFF01` CRC-32 verify). | `--ecu <name>`, `--base-addr 0x08000000`, `--security-level 1`, `--can-fd`, `--json` |
| `fieldbench diag sequence <seq.json>` | Run declarative diagnostic test sequence with pass/fail assertions. | `--ecu <name>`, `--json` |

### 2.5 `fieldbench assert` — STL/MTL Compliance Runner (`fb-assert`)

| Command | Purpose | Key Flags |
|---|---|---|
| `fieldbench assert run <trace>` | Evaluate `.fbt` or JSON STL assertion suite and export compliance artifacts. | `--suite <fbt>`, `--schema <db>`, `--dt-ms <ms>`, `--junit <xml>`, `--sarif <json>`, `--html <html_file>`, `--json` |
| `fieldbench assert check <suite.fbt>` | Syntax-check and pretty-print an `.fbt` assertion suite without a trace. | `--json` |

Exit codes: `0` = all assertions `pass`; `1` = one or more `fail` or `inconclusive` verdicts; `2` = parse/IO/CLI invocation error.

### 2.6 `fieldbench live`, `serve`, `license`, `demo`

| Command | Purpose |
|---|---|
| `fieldbench live capture --iface can0 -o out.blf` | Capture live SocketCAN / vcan / SLCAN / UDP-CAN traffic with trigger recording. |
| `fieldbench serve --bind 127.0.0.1:8080 --data-dir ./hub-data` | Start the multi-tenant Axum + SQLite Team Trace Hub and 60 Hz WebSocket bridge. |
| `fieldbench license status [--json]` | Show active license tier, seat count, expiry, and enabled features. |
| `fieldbench license verify <KEY> [--json]` | Verify an offline Ed25519 license key with zero network calls. |
| `fieldbench demo` | Generate the EV-600 database, run a deterministic simulation, and evaluate the 15-assertion EV-600 safety suite. |

---

## 3. Supported Formats & Protocol Layers

### 3.1 Bus & Diagnostic Database Formats (`fb-schema`)

| Format | Extensions | Read | Write | Notes |
|---|---|:---:|:---:|---|
| Vector DBC | `.dbc` | Yes | Yes | Standard & extended 29-bit IDs, CAN-FD (`VFrameFormat`), `SG_MUL_VAL_` extended mux, `SIG_VALTYPE_` IEEE-754 Float32/64, `VAL_`, `CM_`, `BA_`, `BO_TX_BU_`, `SIG_GROUP_`. |
| Kayak KCD | `.kcd` | Yes | Yes | XML bus/message/signal/multiplex/label-set round-trip. |
| PEAK SYM | `.sym` | Yes | Yes | v5/v6 sections (`{SEND}`, `{RECEIVE}`, `{SENDRECEIVE}`, `Var=`, `Mux=`, `Enum=`). |
| AUTOSAR ARXML | `.arxml` | Yes | Yes | 4.x `CAN-FRAME-TRIGGERING`, `I-SIGNAL-I-PDU`, `MULTIPLEXED-I-PDU`, `COMPU-METHOD`, CAN-FD framing. |
| LIN LDF | `.ldf` | Yes | Yes | LIN 2.x `Nodes`, `Signals`, `Frames`, `Schedule_tables`, `Signal_encoding_types`. |
| ASAM ODX / CDD | `.odx`, `.odx-d`, `.cdd` | Yes | Yes | Diagnostic layers, DIDs, DTCs, routines attached to `BusDatabase.diag`. |
| SAE J1939 | Built-in registry | Yes | Export DBC | 26 standard PGNs/SPNs (EEC1, EEC2, ET1, CCVS1, LFE1, DM1, etc.), 29-bit priority/PGN/SA/DA helpers. |
| Fieldbench JSON | `.json` | Yes | Yes | Canonical lossless serialization of `fb_core::BusDatabase`. |

**Wire Bit-Ordering Convention (Exact DBC / ISO 11898):**
- **Little-endian / Intel (`@1`):** `start_bit` is the LSB bit index (`byte * 8 + bit_in_byte`); bits advance monotonically `start_bit + i` toward MSB.
- **Big-endian / Motorola sawtooth (`@0`):** `start_bit` is the MSB bit index; bits descend within the byte (`bit -> bit - 1`) and wrap at `bit == 0` to `(byte + 1, 7)`.

### 3.2 Trace & Measurement Log Formats (`fb-codec`)

Format auto-detection inspects binary magic headers (`LOGG`, `MDF     `, PCAPNG SHB `0x0A0D0D0A`) first, then ASCII content headers, then filename extension.

| Format | Extensions | Read | Write | Implementation Notes |
|---|---|:---:|:---:|---|
| Vector BLF | `.blf` | Yes | Yes | Native binary container (`LOGG`), zlib-compressed & uncompressed `LOG_CONTAINER`, `CAN_MESSAGE`, `CAN_MESSAGE2`, `CAN_FD_MESSAGE`, `CAN_FD_MESSAGE_64`. |
| ASAM MDF 4.10 | `.mf4`, `.mdf` | Yes | Yes | Native binary `##ID`/`##HD`/`##DG`/`##CG`/`##CN`/`##DT`/`##DZ` (zlib), both raw `CAN_DataFrame` bus logs and physical decoded signal channel groups. |
| Vector ASC | `.asc` | Yes | Yes | Classic CAN and CAN-FD (`CANFD`), extended IDs (`x`), Rx/Tx, error frames. |
| PEAK TRC | `.trc` | Yes | Yes | Format versions v1.0, v1.1, v2.0, v2.1 (including CAN-FD `FD`/`FB`). |
| SocketCAN Candump | `.log`, `.candump` | Yes | Yes | `candump -L` classic (`#`) and CAN-FD (`##<flags>`) notation. |
| PCAPNG | `.pcapng` | Yes | Yes | `LINKTYPE_CAN_SOCKETCAN = 227`, classic and CAN-FD frames. |
| CSV / JSONL | `.csv`, `.jsonl` | Yes | Yes | Raw frames CSV, wide-table decoded physical CSV, newline-delimited `BusFrame` JSON. |

### 3.3 AUTOSAR E2E, Transport & Ethernet Codecs (`fb-codec`)

- **AUTOSAR R22-11 E2E Profiles:** `Profile01`, `Profile02`, `Profile04`, `Profile05`, `Profile06`, `Profile07`, `Profile11`.
  - Exact CRC implementations verified against `crccheck` and official `"123456789"` check vectors:
    - CRC-8 SAE J1850 (`0x1D`, init `0xFF`, xorout `0xFF` -> `0x4B`) — P01, P11
    - CRC-8 H2F (`0x2F`, init `0xFF`, xorout `0xFF` -> `0xDF`) — P02
    - CRC-16 CCITT-FALSE (`0x1021`, init `0xFFFF`, xorout `0x0000` -> `0x29B1`) — P05, P06
    - CRC-32 P4 (`0xF4ACFB13`, reflected, init `0xFFFFFFFF`, xorout `0xFFFFFFFF` -> `0x1697D06A`) — P04
    - CRC-64 ECMA (`0x42F0E1EBA9EA3693`, reflected, init `0xFFFFFFFFFFFFFFFF`, xorout `0xFFFFFFFFFFFFFFFF` -> `0x995DC9BBDF1939FA`) — P07
- **ISO 15765-2 (ISO-TP):** Single Frame (SF), First Frame (FF incl. 32-bit escape >4095 B), Consecutive Frame (CF mod-16 SN), Flow Control (CTS/WAIT/OVFLW, BS, STmin), classic CAN 8 B and CAN-FD up to 64 B DLC padding.
- **SAE J1939-21:** BAM broadcast and RTS/CTS CMDT multi-packet transport (`TP.CM` / `TP.DT`), plus DM1/DM2 active/previously-active DTC lamp and SPN/FMI/OC codecs.
- **Automotive Ethernet:** SOME/IP header & payload, SOME/IP-SD service discovery entries/options, and ISO 13400-2 DoIP routing activation & diagnostic messages.

---

## 4. Static Schema Linter (`FB001`–`FB015`) & Schedulability

`fb-schema::lint_database` checks 15 deterministic rules on every bus database:

| Code | Severity | Rule |
|---|---|---|
| `FB001` | Error | Mux-aware signal bit overlap within a message (ignores mutually exclusive branches under the same multiplexor). |
| `FB002` | Error | Signal bit length outside `1..=64` or signal bit positions overflow message `dlc` bytes. |
| `FB003` | Error | Duplicate CAN `(id, extended)` assignment within the database. |
| `FB004` | Error | Duplicate signal name inside the same message. |
| `FB005` | Error | Standard CAN ID exceeds 11-bit max (`0x7FF`) or extended ID exceeds 29-bit max (`0x1FFFFFFF`). |
| `FB006` | Error | Invalid DLC: classic CAN `> 8`, or CAN-FD not in `{0..8, 12, 16, 20, 24, 32, 48, 64}`. |
| `FB007` | Error | Zero or non-finite scaling `factor` or non-finite `offset`. |
| `FB008` | Error | Inverted physical range (`min > max`). |
| `FB009` | Warning | Declared physical `[min, max]` is narrower than representable raw bit bounds. |
| `FB010` | Error | Multiplexed signal references a missing parent multiplexor signal. |
| `FB011` | Error | IEEE-754 `Float32` signal with `bit_length != 32` or `Float64` with `bit_length != 64`. |
| `FB012` | Warning | Undeclared transmitter/receiver ECU node or declared `BU_` node with zero references. |
| `FB013` | Warning | Worst-case cyclic bus utilization exceeds `70.0%` automotive headroom threshold. |
| `FB014` | Error | Message misses deadline under Tindell-Davis fixed-priority WCRT (`wcrt_us > period_ms * 1000`). |
| `FB015` | Warning | `VAL_` enumeration key lies outside the signal's representable signed/unsigned raw bounds. |

**Worst-Case Air-Time & WCRT:** Classic CAN worst-case stuffed bit count is computed per ISO 11898-1: `47 + 8n + floor((34 + 8n - 1) / 4)` for 11-bit IDs (135 bits = 270.0 us at 500 kbps for an 8-byte frame) and `67 + 8n + floor((54 + 8n - 1) / 4)` for 29-bit IDs. Fixed-priority response time solves the Tindell-Davis recurrence `R_i = B_i + C_i + sum_{j in hp(i)} ceil((R_i + tau_bit) / T_j) * C_j` where `B_i` is the maximum lower-priority blocking frame air time.

---

## 5. Signal Temporal Logic (STL/MTL) Reference (`fb-assert`)

### 5.1 `.fbt` Suite Grammar

```fbt
# Comments start with '#', '//', or /* ... */
suite "EV-600 Powertrain & Chassis Safety"
description "HIL compliance checks"

assert "Pack Thermal Ceiling" [unit="°C", severity="critical"]:
  description "HV battery pack temperature must remain at or below 60.0 °C"
  always (BMS_PackStatus.PackTemp <= 60.0)

assert "Brake Light Activation Latency" [unit="bool", severity="critical"]:
  always (rise(Chassis_Pedals.BrakePedal > 0.2) -> eventually[0ms, 50ms] (Chassis_Lights.BrakeLight == 1))
```

### 5.2 Formal STL/MTL Grammar

```ebnf
formula       := implies_expr
implies_expr  := or_expr ( ("->" | "implies") implies_expr )?
or_expr       := and_expr ( ("or" | "||") and_expr )*
and_expr      := unary_formula ( ("and" | "&&") unary_formula )*

unary_formula := ("not" | "!") unary_formula
               | "true" | "false"
               | ("always" | "eventually" | "historically" | "once") interval? "(" formula ")"
               | ("until" | "since") interval? "(" formula "," formula ")"
               | ("rise" | "fall") "(" formula ")"
               | "frame_present" "(" can_id ")"
               | "alive_ok" "(" can_id "," string_lit ")"
               | "(" formula ")"
               | expr cmp_op expr

interval      := "[" duration "," duration "]"
duration      := number ("ns" | "us" | "ms" | "s")
cmp_op        := "<" | "<=" | ">" | ">=" | "==" | "!="

expr          := term ( ("+" | "-") term )*
term          := unary_expr ( ("*" | "/") unary_expr )*
unary_expr    := "-" unary_expr | primary_expr
primary_expr  := number | duration | signal_ref | "(" expr ")"
               | "abs" "(" expr ")"
               | "min" "(" expr "," expr ")"
               | "max" "(" expr "," expr ")"
               | "deriv" "(" expr ")"
               | "cycle_jitter" "(" can_id ")"
               | "cycle_period" "(" can_id ")"
               | "bus_load" "(" channel_u8 ")"
               | "frame_count" "(" can_id ")"

signal_ref    := ident ("." ident)?
```

### 5.3 Quantitative Robustness Semantics

Rather than binary pass/fail only, `fb-assert` computes the **signed quantitative robustness** $\rho(\varphi, x, t) \in \mathbb{R}$ on a uniform resampled grid ($\Delta t$ default `10 ms`, configurable via `--dt-ms`):

- **Signed margin:** $\rho > 0$ implies **PASS** with margin $+\rho$ in physical units; $\rho < 0$ implies **FAIL** by $|\rho|$.
- **Atomic comparisons:**
  - $\rho(a \le b, t) = b(t) - a(t)$ and $\rho(a \ge b, t) = a(t) - b(t)$
  - $\rho(a == b, t) = \varepsilon - |a(t) - b(t)|$ (default $\varepsilon = 10^{-6}$)
- **Boolean connectives:**
  - $\rho(\neg \varphi, t) = -\rho(\varphi, t)$
  - $\rho(\varphi \land \psi, t) = \min(\rho(\varphi, t), \rho(\psi, t))$
  - $\rho(\varphi \lor \psi, t) = \max(\rho(\varphi, t), \rho(\psi, t))$
  - $\rho(\varphi \to \psi, t) = \max(-\rho(\varphi, t), \rho(\psi, t))$
- **Temporal operators:**
  - $\rho(\mathbf{G}_{[a,b]}\varphi, t) = \inf_{\tau \in [t+a, t+b]} \rho(\varphi, \tau)$ — evaluated in $O(N)$ via **Lemire's monotonic deque**.
  - $\rho(\mathbf{F}_{[a,b]}\varphi, t) = \sup_{\tau \in [t+a, t+b]} \rho(\varphi, \tau)$ — evaluated in $O(N)$ via **Lemire's monotonic deque**.
  - Bounded `until[a,b]` and `since[a,b]` — evaluated in $O(N)$ via **Donzé–Ferrère–Maler block decomposition**, mathematically verified against an independent $O(N^2)$ nested-loop oracle (`0` mismatches across 550 randomized formulas / 39,543 points, tolerance $< 10^{-10}$).
- **Violation Extraction & Root-Cause Blame:** Every contiguous region where $\rho(t) < 0$ is emitted as a `ViolationInterval { start_ns, end_ns, min_robustness, worst_time_ns, blame }` by walking the evaluated AST at `worst_time_ns`.

---

## 6. Fieldbench Script (`fbs`) Reference (`fb-sim`)

`fbs` is a deterministic, bytecode-compiled, fuel-bounded scripting VM designed for Restbus simulation, reactive test nodes, and transpiled Vector CAPL.

### 6.1 Event Handlers & Declarations

```fbs
let alive = 0;
const MAX_TORQUE = 350.0;

fn clamp_torque(req) {
    return clamp(req, -MAX_TORQUE, MAX_TORQUE);
}

on start {
    set_timer("watchdog", 100);
}

every 10ms {
    set_signal("VCU_DriveCmd", "TorqueCmd", clamp_torque(120.0));
    set_signal("VCU_DriveCmd", "AliveCounter", alive);
    alive = (alive + 1) & 0x0F;
    output("VCU_DriveCmd");
}

on message 0x200 {
    let temp = get_signal("BMS_PackStatus.PackTemp");
    assert(temp <= 60.0, "BMS pack temperature exceeded ceiling");
}

on signal BMS_PackStatus.FaultFlag {
    if this_signal() == 1.0 {
        set_signal("VCU_DriveCmd", "TorqueCmd", 0.0);
        output("VCU_DriveCmd");
    }
}

on timer watchdog {
    log("Watchdog tick at ", now_ms(), " ms");
}

on stop {
    log("Simulation complete");
}
```

### 6.2 Built-in Function Table

| Category | Functions |
|---|---|
| **Clock & Context** | `now_ms()`, `now_ns()`, `this_id()`, `this_dlc()`, `this_channel()`, `this_byte(idx)`, `this_signal()` |
| **Signal & Frame I/O** | `get_signal("Msg.Sig")`, `get_signal("Msg", "Sig")`, `set_signal("Msg", "Sig", val)`, `set_byte(idx, val)`, `set_msg_byte(msg, idx, val)`, `set_msg_dlc(msg, dlc)`, `output(msg?)`, `send_raw(id, b0..b7)`, `send_raw_ext(id, b0..b7)`, `send_raw_fd(id, b0..b63)` |
| **Timers** | `set_timer(name, delay_ms)`, `cancel_timer(name)` |
| **Math & Formatting** | `abs(x)`, `min(a, b)`, `max(a, b)`, `clamp(x, lo, hi)`, `sin(x)`, `cos(x)`, `sqrt(x)`, `floor(x)`, `ceil(x)`, `round(x)`, `int(x)`, `float(x)`, `str(x)`, `hex(n)` |
| **Logging & Verification** | `log(...)`, `assert(cond, msg?)` |

### 6.3 Sandbox Limits (`FbsConfig` Defaults)

- `max_steps_per_event`: `200,000` bytecode instructions per handler invocation
- `max_call_depth`: `64` nested function frames
- `max_tx_per_event`: `256` transmitted CAN frames per event
- `max_logs`: `10,000` log entries
- Zero filesystem, network, or OS FFI syscalls — identical execution on Linux, macOS, Windows, and Browser WASM.

---

## 7. UDS ISO 14229-1, OBD-II & XCP Reference (`fb-diag`)

### 7.1 UDS Service Matrix

| SID | Positive | Service | Virtual ECU & Client Support |
|---|---|---|---|
| `0x10` | `0x50` | `DiagnosticSessionControl` | Default (`0x01`), Programming (`0x02`), Extended (`0x03`), SafetySystem (`0x04`); `P2=50ms`, `P2*=5000ms`, `S3Server=5000ms` auto-fallback. |
| `0x11` | `0x51` | `ECUReset` | Hard (`0x01`), KeyOffOn (`0x02`), Soft (`0x03`), RapidPowerShutDown (`0x04`/`0x05`); resets session & security lock. |
| `0x14` | `0x54` | `ClearDiagnosticInformation` | Group mask (`0xFFFFFF` clears all stored DTCs, snapshots, extended data). |
| `0x19` | `0x59` | `ReadDTCInformation` | Status mask filtering, DTC count, snapshot records, extended data records, SAE J2012 formatting (`P0123-45`). |
| `0x22` | `0x62` | `ReadDataByIdentifier` | Single and multi-DID reads; standard (`0xF186`/`0xF18C`/`0xF190`/`0xF191`/`0xF195`) + EV-600 BMS (`0xD001`–`0xD030`) & Inverter (`0xE001`–`0xE011`) DIDs. |
| `0x23` | `0x63` | `ReadMemoryByAddress` | ALFID decoding over 256 KB flash (`0x08000000`) & 16 KB RAM (`0x20000000`). |
| `0x27` | `0x67` | `SecurityAccess` | Pluggable `SecurityAlgo` (default `XorRotateSecurityAlgo`, levels `0x01`/`0x03`/`0x05`), invalid-key tracking, `NRC 0x36` lockout + `10,000 ms` `NRC 0x37` delay timer. |
| `0x28` | `0x68` | `CommunicationControl` | Enable/disable Rx/Tx normal & NM messages. |
| `0x2E` | `0x6E` | `WriteDataByIdentifier` | Session- and security-gated writes (`NRC 0x33` if locked, `NRC 0x7F` if wrong session). |
| `0x2F` | `0x6F` | `InputOutputControlByIdentifier` | ReturnControlToECU, ResetToDefault, FreezeCurrentState, ShortTermAdjustment. |
| `0x31` | `0x71` | `RoutineControl` | Start/Stop/RequestResults (`0x0201` SelfTest, `0x0202` CellBalancing, `0x0301` ResolverCal, `0xFF00` EraseMemory, `0xFF01` CheckDependencies CRC-32). |
| `0x34` | `0x74` | `RequestDownload` | Programming session + security check; negotiates `maxNumberOfBlockLength`. |
| `0x36` | `0x76` | `TransferData` | Strict mod-256 block sequence counter (`1..255, 0, 1..`); wrong sequence returns `NRC 0x73`. |
| `0x37` | `0x77` | `RequestTransferExit` | Finalizes download buffer and returns IEEE CRC-32. |
| `0x3D` | `0x7D` | `WriteMemoryByAddress` | Calibration RAM writes with bounds validation. |
| `0x3E` | `0x7E` | `TesterPresent` | Refreshes `S3Server` timer; supports `suppressPosRspMsgIndicationBit` (`0x80`). |
| `0x85` | `0xC5` | `ControlDTCSetting` | On (`0x01`) / Off (`0x02`) DTC recording control. |

### 7.2 OBD-II & XCP-on-CAN

- **OBD-II (SAE J1979):** 56 standard PID definitions (`STANDARD_OBD_PIDS`), supported-PID bitmask encoder/decoder, SAE J2012 DTC parser/formatter, and virtual responder on `0x7DF`/`0x7E0`/`0x7E8`.
- **XCP-on-CAN (ASAM MCD-1):** Master and Virtual Slave supporting `CONNECT` (`0xFF`), `DISCONNECT`, `GET_STATUS`, `SET_MTA`, `UPLOAD`, `SHORT_UPLOAD`, `DOWNLOAD`, `BUILD_CHECKSUM` (CRC-32 `0x09`), dynamic DAQ/ODT allocation (`FREE_DAQ`, `ALLOC_DAQ`, `ALLOC_ODT`, `ALLOC_ODT_ENTRY`, `SET_DAQ_PTR`, `WRITE_DAQ`, `SET_DAQ_LIST_MODE`, `START_STOP_DAQ_LIST`, `START_STOP_SYNCH`), and cyclic DTO `BusFrame` streaming.

---

## 8. Offline Ed25519 Licensing (`fb-license`)

Fieldbench licenses are self-contained Ed25519-signed tokens verified **100% offline** — no USB dongle, no FlexLM server, and no cloud phone-home required in air-gapped labs or CI runners.

| Tier | Price | Features Unlocked |
|---|---|---|
| **Free / Community** | $0 | Open CLI DBC linter & trace decoder (up to 100k frames), zero-install browser WASM viewer/plotter, open `fb-core` IR types. |
| **Pro** | $490/seat/yr ($1,290 perpetual) | `unlimited_trace`, `mf4_blf_export`, `restbus_sim`, `capl_transpile`, `uds_flash`, `stl_assertions`, `ci_reports` (1-seat JUnit/SARIF/HTML). |
| **Team** | $1,990/yr (5 seats) | All Pro features for 5 seats + `team_hub` (Hosted/Self-Hosted Trace Hub + permalinks + multi-run diffing). |
| **Site / Enterprise** | $6,900/yr | Unlimited seats at one org + `fleet_hil` runners + self-hosted Hub. |

Configure a key in CI via environment variable or file:
```bash
export FIELDBENCH_LICENSE="FB1.<base64url-claims>.<base64url-ed25519-sig>"
fieldbench license status --json
```

---

## 9. CI/CD Integration (GitHub Actions & GitLab CI)

### 9.1 GitHub Actions (Schema Gate + STL Compliance + SARIF Code Scanning)

```yaml
name: Bus Schema & HIL Compliance
on: [pull_request, push]

jobs:
  fieldbench-gate:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - name: Lint DBC & check breaking changes
        run: |
          fieldbench schema lint bus/ev600.dbc --strict
          fieldbench schema diff origin/main:bus/ev600.dbc bus/ev600.dbc --fail-on-breaking
      - name: Run deterministic HIL twin & STL compliance suite
        env:
          FIELDBENCH_LICENSE: ${{ secrets.FIELDBENCH_LICENSE }}
        run: |
          fieldbench sim run --scenario HardBrakingRegen --duration-ms 15000 -o run.blf
          fieldbench assert run run.blf \
            --schema bus/ev600.dbc \
            --suite tests/ev600_safety.fbt \
            --junit reports/hil-junit.xml \
            --sarif reports/hil.sarif \
            --html reports/hil-report.html
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: reports/hil.sarif
      - name: Archive HTML & JUnit artifacts
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: fieldbench-hil-reports
          path: reports/
```

### 9.2 GitLab CI

```yaml
hil_bus_assertions:
  image: debian:bookworm-slim
  variables:
    FIELDBENCH_LICENSE: $FIELDBENCH_LICENSE
  script:
    - fieldbench schema lint bus/ev600.dbc --strict
    - fieldbench assert run captures/nightly.mf4 --schema bus/ev600.dbc --suite tests/ev600_safety.fbt --junit hil-junit.xml --html hil-report.html
  artifacts:
    when: always
    reports:
      junit: hil-junit.xml
    paths:
      - hil-report.html
```

# Migrating from Vector CANoe / CANalyzer to Fieldbench

Vector CANoe and CANalyzer have been the bench standard for 25 years. They are also Windows-only, USB-dongle-locked (€5,000–€35,000/seat/yr), opaque binary configs (`.cfg`/`.tse`), and painful to run inside Linux CI pipelines.

This guide maps real CANoe workflows onto Fieldbench, documents exact **CAPL -> FBS** transpiler coverage from `crates/fb-sim/src/capl.rs`, and states plainly what does **not** translate automatically (Win32 DLLs, CANoe panel COM hooks).

---

## 1. Workflow Mapping: CANoe vs. Fieldbench

| Vector CANoe / CANalyzer | Fieldbench Equivalent | Key Practical Difference |
|---|---|---|
| **CANdb++ Editor** (`.dbc`) | `fieldbench schema` + Workbench Bit-Matrix | Git-friendly diff (`schema diff --fail-on-breaking`), automated `FB001`–`FB015` linting, Tindell-Davis WCRT schedulability, plus KCD/SYM/ARXML/LDF/ODX conversion. |
| **Trace & Graphics Window** (`.blf`/`.asc`/`.mf4`) | Workbench Oscilloscope & `fieldbench trace` | Runs natively in Browser WASM and Linux/macOS/Windows desktop; reads/writes binary `.blf` and ASAM `.mf4` directly with O(log N) min/max mipmap zoom. |
| **Interactive Generator (IG) / Restbus** | `fieldbench sim run` + Restbus Panel | Deterministic discrete-event ISO 11898-1 bitwise arbitration, bit-stuffing air time, automatic E2E Profile 01–11 CRC/counter synthesis, 9 programmable fault kinds. |
| **CAPL Browser** (`.can`) | `fieldbench sim transpile-capl` -> `.fbs` | Sandboxed, fuel-bounded bytecode VM (`fbs`) with zero OS dependencies; executes identically in Linux CI and Browser WASM. |
| **vTESTstudio / TFS** (XML/CAPL tests) | Signal Temporal Logic (`.fbt`) + `fieldbench assert` | Quantitative robustness margins (`+8.42 °C`, `-14.2 ms`), exact violation intervals, JUnit XML + SARIF 2.1 + self-contained HTML reports. |
| **Diagnostics Console** (`.cdd`/`.odx`) | Workbench UDS Console + `fieldbench diag` | Full ISO 14229-1 client + stateful virtual ECU (S3 timeout, SecurityAccess lockout, 256 KB ISO-TP flash, OBD-II, XCP DAQ). |
| **Vector Hardware Config + Dongle** | SocketCAN / vcan / SLCAN / UDP-CAN + Ed25519 key | No kernel-locked license dongles; Linux native `can0`/`vcan0` + offline Ed25519 key in CI secrets. |

---

## 2. CAPL -> Fieldbench Script (`fbs`) Transpiler Matrix

Run the transpiler directly from the CLI or VS Code extension (`Fieldbench: Transpile Vector CAPL (.can) to FBS`):

```bash
fieldbench sim transpile-capl legacy_bms_node.can -o bms_node.fbs --json
```

The JSON report (`CaplTranspileReport`) lists exact counts of translated handlers, variables, functions, timers, and messages, plus line-numbered `warnings` for any Vector-proprietary hooks.

### 2.1 Supported Constructs (Verified Against `crates/fb-sim/src/capl.rs`)

| Vector CAPL Construct | Generated `fbs` Output | Notes |
|---|---|---|
| `variables { int x = 0; float k = 1.5; const byte c = 4; }` | `let x = 0;`, `let k = 1.5;`, `const c = 4;` | Supports `int`, `long`, `int64`, `dword`, `word`, `byte`, `qword`, `float`, `double`, `char`, `unsigned`/`signed`, `short`. |
| `msTimer tCycle;` / `timer tSec;` | Tracked timer symbols | `setTimer(tCycle, 10)` -> `set_timer("tCycle", 10);`; `timer` seconds auto-scaled to ms. |
| `message 0x100 mCmd = { dlc = 8 };` / `message CAN1.VCU_DriveCmd m;` | Mapped message target + `set_msg_dlc(...)` in `on start` | Channel prefix (`CAN1.`) stripped cleanly; supports 11-bit, 29-bit `0x...x`, and symbolic names. |
| `on start { ... }` / `on preStart { ... }` | `on start { ... }` | Runs at $t = 0\text{ ns}$ before bus traffic. |
| `on stopMeasurement { ... }` / `on preStop { ... }` | `on stop { ... }` | Runs at simulation end after draining timers. |
| `on timer tCycle { ... }` | `on timer tCycle { ... }` | Re-arm inside handler via `set_timer("tCycle", period_ms)` or convert to `every 10ms { ... }`. |
| `on message 0x200` / `on message BMS_Status` / `on message *` | `on message 0x200` / `on message BMS_Status` / `on message *` | Supports wildcard `*`, hex/dec IDs, and symbolic DBC names. |
| `on signal Msg::Sig` / `on signal_update` / `on signal_change` | `on signal Msg.Sig { ... }` | `::` normalized to `.`; current value accessible via `this_signal()`. |
| `this.id`, `this.dlc`, `this.byte(i)` | `this_id()`, `this_dlc()`, `this_byte(i)` | Exact current-frame accessors inside `on message`. |
| `this.byte(i) = v;` / `m.byte(i) = v;` / `m.dlc = n;` | `set_byte(i, v);` / `set_msg_byte(target, i, v);` / `set_msg_dlc(target, n);` | Stages payload bytes before `output(...)`. |
| `m.Sig = v;` / `$Msg::Sig = v;` | `set_signal("Msg", "Sig", v);` | Encodes physical value directly via DBC signal definition. |
| `$Msg::Sig` (read) | `get_signal("Msg.Sig")` | Reads latest decoded physical value. |
| `output(m);` | `output(target);` | Emits CAN/CAN-FD frame onto virtual bus with automatic E2E CRC if configured. |
| `setTimer(t, ms);` / `cancelTimer(t);` | `set_timer("t", ms);` / `cancel_timer("t");` | Deterministic nanosecond event queue. |
| `write("fmt %d", x);` | `log(...)` | Captured into `SimSummary.script_logs`. |
| `if/else`, `while`, `for`, `switch/case/default`, `break`, `continue`, `return` | Native `fbs` control flow (`switch` lowered to `if/else if` chain) | Includes `++`/`--`, `+=`/`-=`/`*=`/`/=`/`%=`, bitwise `& \| ^ ~ << >>`, C casts `(byte)x`/`(float)x`. |
| User functions `int calc(int a, float b) { ... }` | `fn calc(a, b) { ... }` | Full recursion up to `max_call_depth = 64`. |

### 2.2 Before / After Example: Cyclic Heartbeat + Fault Watchdog

**Legacy CAPL (`vcu_heartbeat.can`):**
```c
variables {
  msTimer tTx;
  message VCU_DriveCmd mDrive = { dlc = 8 };
  byte alive = 0;
}

on start {
  setTimer(tTx, 10);
}

on timer tTx {
  mDrive.TorqueCmd = 120.0;
  mDrive.AliveCounter = alive;
  alive = (alive + 1) & 0x0F;
  output(mDrive);
  setTimer(tTx, 10);
}

on message 0x200 {
  if ($BMS_PackStatus::PackTemp > 60.0) {
    mDrive.TorqueCmd = 0.0;
    output(mDrive);
    write("Thermal cutoff triggered");
  }
}
```

**Transpiled Fieldbench Script (`vcu_heartbeat.fbs`):**
```fbs
// Transpiled from Vector CAPL to Fieldbench Script (fbs)
let alive = 0;

on start {
    set_msg_dlc("VCU_DriveCmd", 8);
}

on start {
    set_timer("tTx", 10);
}

on timer tTx {
    set_signal("VCU_DriveCmd", "TorqueCmd", 120.0);
    set_signal("VCU_DriveCmd", "AliveCounter", alive);
    alive = ((alive + 1) & 0xF);
    output("VCU_DriveCmd");
    set_timer("tTx", 10);
}

on message 0x200 {
    if (get_signal("BMS_PackStatus.PackTemp") > 60.0) {
        set_signal("VCU_DriveCmd", "TorqueCmd", 0.0);
        output("VCU_DriveCmd");
        log("Thermal cutoff triggered");
    }
}
```

---

## 3. Unsupported Constructs & Honest Win32 Caveats

Fieldbench **will not** execute proprietary Win32 DLLs inside its deterministic sandbox. When the transpiler encounters any of the following, it emits an explicit line-numbered `CaplWarning` rather than silently dropping behavior:

| CAPL Feature | What the Transpiler Emits | Recommended Migration Path |
|---|---|---|
| `#pragma library("SeedKey.dll")` / `#include "foo.dll"` | Warning: Win32 DLL hook not executable in sandboxed FBS | Port seed/key math to `fb-diag::SecurityAlgo` (Rust) or pre-compute in Python SDK test harness; for standard XOR/AES/CMAC algorithms, configure natively in `fb-diag`. |
| `sysSetVariable*` / `sysGetVariable*` / `putValue` / `getValue` | Warning + stub comment | Replace CANoe System/Environment Variables with `fbs` global `let` state, DBC virtual test signals, or `Ev600Controls` / Python SDK stimulus inputs. |
| `on envVar X` / `on sysvar Ns::Var` / `on key 'a'` | Converted to callable helper `fn on_key_97()` + warning | Invoke explicitly from test harness or trigger via a deterministic timer/signal event in headless CI. |
| `TestWaitForTimeout` / `TestWaitForMessage` | Warning: blocking CAPL Test Feature Set call unsupported in non-blocking event VM | Move pass/fail timing checks out of imperative CAPL sleeps into declarative `.fbt` STL assertions (`always (rise(A) -> eventually[0ms, 50ms] (B))`). |
| `canSetChannelOutput` / `canSetChannelMode` / `canSetChannelBitrate` | Warning: Vector XL hardware control call | Configure nominal/data bitrates in `SimConfig` or Linux `ip link set can0 type can bitrate 500000 dbitrate 2000000 fd on`. |
| `openFileWrite` / `filePutString` / `fileClose` | Warning: sandboxed VM has no filesystem I/O | Use `log(...)` (captured in `SimSummary.script_logs`) or capture the bus trace directly to `.blf`/`.mf4`/`.csv` via `-o`. |
| C array initializers `byte lut[4] = {1,2,3,4};` | Simplified to scalar `0` + warning | Replace small lookup tables with an `fn lut(i)` helper using `if/else if`. |

---

## 4. Migrating vTESTstudio / TFS Checks to `.fbt` STL Suites

Imperative vTESTstudio / CAPL test modules mix stimulus, arbitrary `TestWaitForTimeout` sleeps, and fragile boolean checks. Splitting **stimulus** (`fbs` / Restbus / real HIL) from **temporal specification** (`.fbt`) eliminates timing flakiness and exposes quantitative safety margin trends across firmware builds:

**Before (CAPL TFS snippet):**
```c
// Fragile: only verifies one manual brake press, no safety margin reported
testStep("BrakeLight", "Wait for brake light after pedal > 20%");
if (TestWaitForSignalMatch(Chassis_Lights::BrakeLight, 1, 50) != 1) {
  testStepFail("Brake light did not turn on within 50ms");
}
```

**After (`.fbt` STL assertion — checks EVERY brake event across a 2-hour trace):**
```fbt
assert "Brake Light Activation Latency" [unit="bool", severity="critical"]:
  description "Brake light must illuminate within 50 ms of every brake pedal press > 20%"
  always (rise(Chassis_Pedals.BrakePedal > 0.2) -> eventually[0ms, 50ms] (Chassis_Lights.BrakeLight == 1))
```

In CI, `fieldbench assert run` checks every rising edge in the entire capture and emits JUnit XML, GitHub SARIF 2.1, and a self-contained HTML compliance report with exact violation timestamps and root-cause blame.

---

## 5. Hardware & OS Migration Checklist

1. **Databases:** Copy existing `.dbc`, `.arxml`, `.ldf`, `.odx` files directly into Git and run `fieldbench schema lint <file> --strict`.
2. **Existing Logs:** Open existing Vector `.blf`, `.asc`, and ASAM `.mf4` captures directly — no conversion step required.
3. **Live Adapters:**
   - **PEAK PCAN-USB / PCAN-USB FD, Kvaser Leaf/Hybrid, Vector VN16xx (via SocketCAN driver or Linux kernel `gs_usb` / `peak_usb` / `kvaser_usb`):** Use Linux SocketCAN (`can0`) directly with zero proprietary Windows drivers.
   - **USB-Serial CANable / Lawicel:** Use `slcan` transport (`SLCAN`).
   - **Headless CI (no hardware):** Use `fieldbench sim run` or Linux `vcan0` virtual CAN.
4. **CAPL Scripts:** Run `fieldbench sim transpile-capl` on every `.can` file, resolve any `CaplWarning` lines (especially DLL seed/key and `TestWaitFor*`), and move pass/fail checks into `.fbt`.
5. **CI Gate:** Add `fieldbench schema diff --fail-on-breaking` + `fieldbench assert run --junit --sarif` to your PR workflow and remove the Windows CANoe build agent.

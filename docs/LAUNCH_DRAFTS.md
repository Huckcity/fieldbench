# Fieldbench Launch Drafts (Ready for Adam to Post)

> Operator-only outbound posts — drafted ready to copy/paste once `fieldbench.dev` and live Stripe links are switched on.

---

## 1. Show HN

**Title:**
`Show HN: Fieldbench – Open-core Rust + WebAssembly CAN/CAN-FD, UDS, Restbus and STL bench`

**Body:**
Hi HN,

Automotive, EV, robotics, and industrial firmware teams routinely pay €5k–€35k/seat for Windows-only, USB-dongle-locked bus tools (Vector CANoe / CANalyzer) just to inspect DBCs, plot BLF/MF4 logs, run Restbus simulations, flash ECUs over UDS, and check timing regressions.

I built **Fieldbench** to move that whole bench into one cross-platform Rust engine that runs natively on Linux/macOS/Windows, in headless CI, and directly inside a browser tab via WebAssembly:

- **Zero-install browser demo (runs 100% locally in WASM):** https://huckcity.github.io/fieldbench/
- **Source & CLI:** https://github.com/Huckcity/fieldbench

What's inside (7 engines sharing one IR):
1. **Schema engine (`fb-schema`)**: DBC, KCD, SYM, AUTOSAR 4.3 ARXML, LIN LDF, ODX/CDD, 25-PGN J1939 registry, 15-rule linter (`FB001`–`FB015`), 64-byte CAN-FD bit-occupancy matrix, Tindell-Davis worst-case response-time schedulability, and CI breaking-change schema diff. Cross-checked against `cantools 45.3.0` with 100% parity across 12 format matrices (7,859 field assertions).
2. **Wire codec & binary logs (`fb-codec`)**: `u128` branchless Intel/Motorola CAN/CAN-FD codec (**10.4M frames/s** release streaming decode), all 7 AUTOSAR R22-11 E2E CRC profiles, ISO 15765-2 ISO-TP, SAE J1939 BAM/CMDT/DM1, SOME/IP & DoIP, and native readers/writers for ASC, binary zlib BLF, binary ASAM MDF4 (`##DT`/`##DZ`), TRC, Candump, and PCAPNG — verified against `crccheck`, `cantools`, `python-can`, and `asammdf` (967 checks).
3. **Diagnostics (`fb-diag`)**: ISO 14229-1 UDS client + virtual ECU server (17 services, full NRC matrix, S3 timeout, security lockout, 64 KB ISO-TP flashing with BSC 255→0 rollover & CRC-32), 56-PID OBD-II, XCP-on-CAN DAQ, and declarative diagnostic sequencer.
4. **Deterministic Bus Simulator & CAPL Transpiler (`fb-sim`)**: Discrete-event ISO 11898-1 bitwise arbitration, Restbus synthesis, 9 fault injection modes, fuel-bounded bytecode scripting VM (`fbs`), Vector CAPL `.can` transpiler, and a built-in 6-ECU EV-600 powertrain digital twin (**821× real-time**).
5. **Signal Temporal Logic Assertions (`fb-assert`)**: Quantitative STL/MTL robustness evaluator (fast O(N) Lemire + Donzé-Ferrère-Maler verified against an independent O(N²) oracle across 550 randomized formulas / 39,543 points with 0 mismatches), bus jitter/load/alive predicates, trace regression diff, and JUnit / SARIF 2.1 / HTML+SVG reports.
6. **Live bridge, Hub & Offline Ed25519 Licensing**: SocketCAN/SLCAN/UDP/TCP/Replay transports + Axum/SQLite Team Trace Hub.

Every parser group (16 total) passed a 240,000-input release adversarial fuzz sweep with 0 panics.

Honest caveats: CAPL transpilation covers core event/message/timer/signal logic and warns on Vector Win32 DLL hooks; proprietary Windows vendor drivers (XL-API / PCAN-Basic) aren't bundled (use SocketCAN, SLCAN, or the UDP/TCP CAN bridge).

Open-source Apache-2.0 core + free browser viewer/CLI (up to 100k frames); commercial offline Ed25519 Pro ($490/yr), Team ($1,990/yr), and Site ($6,900/yr) tiers for unlimited traces, binary MF4/BLF export, Restbus/CAPL/UDS/STL CI runners, and Team Hub.

Would love feedback from anyone doing EV, robotics, or HIL work — especially on weird DBC/ARXML/MF4 edge cases or CAPL patterns you rely on.

---

## 2. r/embedded & r/automotiveengineering / ROS / Embedded Rust Forum Post

**Title:**
`Built a cross-platform Rust + WebAssembly CAN-FD / UDS / BLF / MF4 / Restbus & STL assertion workbench (Fieldbench)`

**Body:**
Sharing **Fieldbench** — a single-binary Rust CLI + browser WASM workbench designed for teams who want CAN/CAN-FD schema linting, 64-byte bit-occupancy matrices, BLF/MF4 oscilloscope plotting, ISO 14229 UDS diagnostics/flashing, Restbus simulation, CAPL transpilation, and headless CI temporal assertions (JUnit + SARIF) on Linux/macOS/Windows without a €15k Windows dongle.

You can try the full 6-ECU EV-600 twin, load your own `.dbc`/`.arxml`/`.blf`/`.mf4`/`.asc` locally (files never leave your browser), run a 64 KB ISO-TP CAN-FD flash, and test STL safety assertions directly in WebAssembly:
- Live WASM bench: https://huckcity.github.io/fieldbench/
- Repo + reproducible benchmarks: https://github.com/Huckcity/fieldbench

Measured release numbers (`./bench/scoreboard` & `fuzz_and_bench`):
- 10.39M frames/s streaming decode (81.77M signals/s)
- 100% `cantools` parity across 12 DBC/KCD/SYM/ARXML matrices (7,859 assertions)
- 967 bidirectional `crccheck` / `cantools` / `python-can` / `asammdf` checks (real binary zlib BLF & MDF 4.10)
- 550 randomized STL formulas (39,543 points) matching an O(N²) reference oracle with 0 mismatches
- 240,000 hostile fuzz inputs across 16 parser groups with 0 panics

Happy to answer questions about the ISO 11898-1 arbitration engine, MDF4/BLF binary codecs, Tindell-Davis WCRT, or the O(N) STL robustness evaluator.

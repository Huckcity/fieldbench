# Fieldbench Launch & Distribution Kit (Hold for Adam's OK to Post)

> Ready-to-publish founder-voice distribution drafts shaped by the 5-seat Growth Roundtable. **Do not post externally without Adam's explicit go-ahead.**
> All live pages (`https://fieldbench.dev/`, `/vs-vector-canoe/`, `/dbc-viewer/`, `/blf-mf4-viewer/`, `/can-ci-stl/`), 1200×630 `og-card.png`, `pip install fieldbench-sdk`, `npm install fieldbench-sdk`, crates.io packages, and live Stripe checkout links are verified and ready.

---

## Priority Order (Highest Leverage First)

1. **Show HN** — fastest path to high-intent EV, robotics, and firmware leads + GitHub stars + backlinks.
2. **`r/embedded` & `r/automotiveengineering`** — direct practitioners searching for DBC bit-matrix viewers, local BLF/MF4 plotters, and CANoe CI alternatives.
3. **ROS Discourse & Embedded Rust (`r/rust` / This Week in Rust)** — Linux/SocketCAN robotics and Rust teams needing headless CAN-FD CI assertions.

---

## 1. Show HN (Primary Launch Post)

**URL:** `https://fieldbench.dev/`  
**Title:** `Show HN: Fieldbench – Local WASM & Linux CI workbench for CAN-FD, DBC, BLF/MF4, UDS & STL`

**First Comment (Founder Note):**

Hi HN,

Automotive, EV, and robotics firmware teams routinely pay $5,500–$38,000/seat for Windows-only, USB-dongle-locked tools (Vector CANoe / CANalyzer) just to inspect DBC bit layouts, open binary BLF/MF4 captures, run Restbus simulations, flash ECUs over UDS, and check timing regressions.

I built **Fieldbench** to run that entire bus bench natively on Linux, macOS, Windows, headless CI, and directly inside a browser tab via WebAssembly — with **zero file upload**:

- **Live local WASM workbench (drop your own `.dbc`/`.arxml`/`.blf`/`.mf4`, or click "Trigger Fault Demo"):** https://fieldbench.dev/
- **Source (Apache-2.0 core crates) & native CLI releases:** https://github.com/Huckcity/fieldbench
- **Python & TS SDKs:** `pip install fieldbench-sdk` · `npm install fieldbench-sdk`

What's actually running inside the 2.3 MiB WASM bundle and native CLI:

1. **Schema Studio (`fb-schema`)**: DBC, KCD, SYM, AUTOSAR 4.3 ARXML, LIN LDF, ODX/CDD, 25-PGN J1939 registry, merged CAN-FD 64-byte wire bit-matrix, 15-rule static linter (`FB001`–`FB015`), Tindell-Davis worst-case response-time schedulability, and CI breaking-change diff. Cross-checked against `cantools 45.3.0` with 100% parity across 12 format matrices (7,859 field assertions).
2. **Codec & Binary Logs (`fb-codec`)**: Branchless `u128` Intel/Motorola codec (**10.4M frames/s** native decode), all 7 AUTOSAR R22-11 E2E CRC profiles, ISO-TP, J1939 BAM/CMDT, SOME/IP & DoIP, and native readers/writers for ASC, zlib BLF (CAN-FD 64B), ASAM MDF 4.10 (`##DT`/`##DZ`), TRC, Candump, and PCAPNG — verified via 967 checks against `crccheck`, `cantools`, `python-can`, and `asammdf`.
3. **Diagnostics (`fb-diag`)**: ISO 14229-1 UDS client + stateful Virtual ECU (17 services, NRC matrix, S3 timeout, `0x27` lockout, multi-block ISO-TP firmware flash with BSC 255→0 wrap & CRC-32), 56-PID OBD-II, and XCP DAQ.
4. **Deterministic Bus Simulator & CAPL Transpiler (`fb-sim`)**: Nanosecond ISO 11898-1 bitwise arbitration, Restbus E2E synthesis, 9 deterministic fault modes, fuel-bounded `fbs` bytecode VM, Vector CAPL `.can` transpiler, and a built-in 6-ECU EV-600 powertrain digital twin (**821× real-time**, 60 s simulated in 73 ms).
5. **Signal Temporal Logic Assertions (`fb-assert`)**: Fast O(N) Lemire/Donzé quantitative STL/MTL evaluator (**12 ms for 15 rules** over 60 s; 550 randomized formulas / 39,543 points checked against an independent O(N²) oracle with 0 mismatches at `tol < 1e-10`), emitting JUnit XML, SARIF 2.1, and HTML compliance reports.

All 16 parser groups passed a 240,000-input release fuzz sweep with 0 panics. Every benchmark is reproducible locally via `./bench/scoreboard` on GitHub.

**Honest boundaries upfront:**
- CAPL transpilation covers portable event-driven bus logic (`variables`, `msTimer`, `on start/timer/message/signal`, `output`, `$Msg::Sig`, `testStepPass/Fail`) and emits line-numbered warnings on Vector Win32 `#pragma library` DLLs and COM panels.
- Native Linux SocketCAN, Lawicel SLCAN, and CRC-16 UDP/TCP CAN bridges are included; proprietary Windows vendor DLLs (Vector XL-API / PEAK PCAN-Basic) are not bundled.
- MDF4 & ARXML cover CAN/CAN-FD system extracts and standard `##DT`/`##DZ` blocks (FlexRay/MOST/SecOC MACs are not yet covered).

**Business model:** Apache-2.0 core Rust crates + free browser WASM viewer/evaluator and free CLI (up to 100k frames). Paid offline Ed25519 keys ($490/yr Pro or $1,290 perpetual; $1,990/yr Team 5 seats + Hub) unlock unlimited traces, binary BLF/MF4 export, Restbus/CAPL/UDS/STL CLI automation, and JUnit/SARIF/HTML CI reports — zero USB dongles, zero phone-home.

If you drop a weird real-world DBC, ARXML, BLF, or MF4 file into the browser tab and hit an edge case, I'd genuinely love to hear about it.

---

## 2. `r/embedded` & `r/automotiveengineering`

**Title:** `I built a free, zero-upload browser WASM viewer for DBC/ARXML bit-matrices and binary BLF/MF4 traces (plus Linux CLI for CI)`

**Body:**

Sharing **Fieldbench** — a local-only WebAssembly CAN/CAN-FD workbench + native Linux/macOS/Windows CLI I built because I got tired of booting a Windows VM and chasing USB dongles just to inspect a `.dbc` bit layout, plot a `.blf`/`.mf4` capture, or run regression checks in CI.

Two direct tools you can test on your own NDA files right now (everything runs 100% locally in WASM — watch your browser's Network tab, zero bytes are uploaded):

- **Online DBC / ARXML Viewer + 64-Byte Bit Matrix + Static Linter:** https://fieldbench.dev/dbc-viewer/
- **Online Vector BLF & ASAM MF4 Viewer + Dual-Cursor Oscilloscope:** https://fieldbench.dev/blf-mf4-viewer/
- **GitHub (Apache-2.0 core crates + native CLI binaries):** https://github.com/Huckcity/fieldbench

What's built in:
- Merged CANdb++-style bit-occupancy matrix showing Intel vs Motorola byte order, MSB/LSB spans, mux branches, 15 lint rules (`FB001`–`FB015`), and Tindell-Davis worst-case response times.
- Native binary zlib BLF (including 64-byte CAN-FD), ASAM MDF 4.10 (`##DT`/`##DZ`), ASC, TRC, Candump, and PCAPNG decoding with AUTOSAR E2E CRC checking per frame.
- Built-in 6-ECU EV-600 powertrain sample twin so you can click **Trigger Fault Demo** immediately and see STL temporal violation bands plotted right on the oscilloscope.
- Native CLI for headless GitHub Actions / GitLab CI (`fieldbench schema lint`, `fieldbench assert run --junit --sarif`).

Honest scope note: supports Linux SocketCAN, SLCAN, and UDP/TCP-CAN bridges (no bundled Windows XL-API / PCAN-Basic DLLs), and CAPL transpilation covers portable message/timer/signal logic while flagging Win32 DLL pragmas with line numbers.

Core Rust crates, browser viewer, and CLI up to 100k frames are free; paid offline Ed25519 keys ($490/yr Pro) unlock unlimited trace sizes, binary BLF/MF4 export, and commercial CI/Restbus features. Happy to answer questions on the `u128` codec, MDF4 parser, or STL evaluator.

---

## 3. ROS Discourse / Embedded Rust (`r/rust` / This Week in Rust)

**Title:** `Fieldbench: 67k-LOC Rust + WASM CAN-FD / DBC / BLF / MF4 / UDS / STL workbench (10.4M frames/s, Apache-2.0 core crates)`

**Body:**

Sharing **Fieldbench** — an open-core Rust + WebAssembly bus engineering platform for robotics, EV, and embedded Linux teams using SocketCAN / CAN-FD.

All six core engines are published on crates.io under Apache-2.0 (`fb-core`, `fb-schema`, `fb-codec`, `fb-diag`, `fb-sim`, `fb-assert`), alongside `pip install fieldbench-sdk`, `npm install fieldbench-sdk`, a single-binary CLI, and a zero-upload browser WASM workbench:

- **Live WASM Bench:** https://fieldbench.dev/
- **Headless CI & STL Guide (with GitHub Actions YAML):** https://fieldbench.dev/can-ci-stl/
- **Repo & Reproducible Oracle Suite:** https://github.com/Huckcity/fieldbench

Engineering highlights that may interest Rust / ROS folks:
- **Differential oracle testing over mocks:** `fb-schema` verified against `cantools 45.3` (7,859 assertions, 100% parity across 12 DBC/KCD/SYM/ARXML matrices); `fb-codec` verified against `crccheck`, `cantools`, `python-can`, and `asammdf` (967 checks including binary zlib BLF and MDF 4.10 `##DZ`); `fb-assert` O(N) Lemire/Donzé STL evaluator verified against an independent O(N²) oracle across 550 randomized formulas (39,543 points, 0 mismatches at `tol < 1e-10`).
- **Release throughput (`cargo run --release -p fb-cli --example fuzz_and_bench`):** `10.4M frames/s` (`81.8M signals/s`) decode, `821× real-time` 6-ECU ISO 11898-1 arbitration sim, `25.7M f/s` MDF4 write, `12 ms` for a 15-rule STL safety suite, and `240,000` adversarial fuzz inputs across 16 parser groups with 0 panics.
- **SocketCAN + CI native:** Native 16B/72B Linux SocketCAN ABI codecs, SLCAN, UDP/TCP CAN bridge, and headless JUnit/SARIF compliance reporting.

Would love feedback on the Rust crate APIs (`fb-schema` / `fb-codec` / `fb-assert`) and any ROS 2 / SocketCAN workflows you'd want streamlined.

---

## 4. High-Intent Directory & Awesome-List PR Checklist (Hold for Adam's OK)

- [ ] `awesome-automotive` / `awesome-vehicle-security` / `awesome-embedded-rust` PRs (1-line factual entry linking `https://github.com/Huckcity/fieldbench` and `https://fieldbench.dev/`)
- [ ] AlternativeTo listing: submit Fieldbench as cross-platform alternative to **Vector CANoe**, **Vector CANalyzer**, **PEAK PCAN-Explorer**, and **Intrepid Vehicle Spy**
- [ ] GitHub repo topics check on `Huckcity/fieldbench`: `can-bus`, `can-fd`, `dbc`, `arxml`, `mdf4`, `blf`, `uds`, `iso-14229`, `autosar`, `automotive`, `socketcan`, `rust`, `webassembly`, `signal-temporal-logic`, `canoe-alternative`
- [ ] VS Code Marketplace submission for `editors/vscode/` (Bucket 3 approval)
- [ ] Google Search Console verification for `sc-domain:fieldbench.dev` + submit `https://fieldbench.dev/sitemap.xml` (Bucket 3 approval)

---

## 5. 30-Second Screencast / GIF Demo Script (For HN / LinkedIn / GitHub README)

1. `0:00–0:06` — Open `https://fieldbench.dev/` showing live EV-600 oscilloscope + merged `VCU_DriveCmd` bit-matrix already running locally in WASM (`100% LOCAL · ZERO UPLOAD`).
2. `0:06–0:13` — Click **Trigger Fault Demo** → oscilloscope jumps straight to Thermal Overload with crisp translucent rose STL violation interval (`10/15 STL FAIL`).
3. `0:13–0:20` — Click a `BMS_PackStatus` row → inline 16-byte CAN-FD Bit Matrix updates live; switch to **Bit Matrix & Schema** showing full `PackVoltage · 16b LE` spans.
4. `0:20–0:27` — Switch to **STL Assertion Lab** → click `Pack Thermal Ceiling (-4.400 degC)` failing row → jumps straight back to the zoomed oscilloscope fault cursor.
5. `0:27–0:30` — End card: `fieldbench.dev · Free Browser WASM Viewer · Pro $490/yr Offline Key`.

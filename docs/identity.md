# Fieldbench Visual & Voice Identity

```identity
name: Fieldbench
archetype: Hardware Test Bench / Digital Oscilloscope & Logic Analyzer
palette:
  chassis_bg: "#0D1014"      # anodized dark aluminum chassis
  panel_bg: "#141920"        # recessed instrument bay
  surface_bg: "#1B222C"      # elevated module face
  border_hairline: "#2A3441" # precision 1px graticule hairline
  ink_primary: "#ECF1F6"     # high-contrast LCD readout white (14.8:1 on chassis)
  ink_muted: "#9AA8B8"       # etched silkscreen legend (7.1:1 on panel)
  accent_amber: "#F59E0B"    # phosphor amber (primary trigger / active focus; dark text #0D1014 = 9.4:1)
  signal_cyan: "#22D3EE"     # CH1 oscilloscope trace
  signal_emerald: "#34D399"  # PASS / E2E valid / bus healthy
  signal_rose: "#FB7185"     # FAIL / NRC / bus error / STL violation
  signal_violet: "#A78BFA"   # CH3 / UDS diagnostics
typography:
  display: "'Space Grotesk', 'IBM Plex Sans', system-ui, sans-serif"
  body: "'IBM Plex Sans', system-ui, sans-serif"
  mono: "'JetBrains Mono', 'IBM Plex Mono', ui-monospace, monospace"
signature_detail: "Live 8x8 / 64-byte CAN Bit-Occupancy Matrix & Dual-Cursor Oscilloscope Ribbon with stenciled bus-channel header (`CH0 · CAN-FD 500k/2M · 120Ω TERM`)."
voice: "Terse, empirical, lab-notebook direct — like Tektronix, Saleae, and a senior HIL engineer talking across the bench."
```

## Reasoning

Fieldbench's buyer sits beside a 48V/800V bench power supply, a Kvaser/PEAK adapter, a terminal running `candump`, and a Windows VM forced open solely for Vector CANoe. They hate fluffy SaaS gradients, rounded pastel cards, and "supercharge your workflow" marketing copy. They trust instruments: tabular numerals that don't jitter as frames scroll, 1px hairline graticules, high-contrast silkscreen labels, exact timestamps in microseconds, hex bytes aligned on monospaced grids, and pass/fail badges backed by quantitative robustness margins.

## Signature Detail

Every view shares a continuous **Instrument Bus Strip** (`CH0 · CAN-FD 500k/2M · 120Ω TERM · 31.4% LOAD · 0 ERR`) and the Workbench's defining interactive visual is the **Bit-Occupancy Matrix + Synchronized Oscilloscope**: clicking any message renders its exact 64-bit / 512-bit wire layout with Intel/Motorola bit-order flow arrows and live signal values, synchronized directly with dual-cursor waveform plots and shaded STL violation intervals.

## Voice Do / Don't Pairs

| Context | Say (Fieldbench) | Never say |
|---|---|---|
| Hero headline | **Replace the $15,000 CAN dongle. Decode, simulate, and gate bus regressions in CI.** | *Supercharge your modern automotive workflow with next-gen AI analytics.* |
| Empty trace state | **No frames captured. Load an ASC, BLF, MF4, or Candump log, or start the EV-600 virtual bus.** | *Oops! Nothing here yet! Get started by uploading your first file!* |
| STL assertion pass | **PASS · margin +8.42 °C · 0 violations across 60.000 s (18,420 frames)** | *Awesome! Everything looks great!* |
| STL assertion fail | **FAIL · margin -14.2 ms at t=12.418 s · BrakeLight lagged BrakePedal > 0.2** | *Uh oh, something went wrong with your check.* |
| UDS negative response | **NRC 0x33 · securityAccessDenied · unlock level 0x01 via 0x27 before 0x2E write** | *Access error — please check your permissions.* |
| License gate | **Pro feature · MF4 export and Restbus simulation require an offline Ed25519 key ($490/yr).** | *Upgrade to unlock magical pro features!* |

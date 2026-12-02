use fb_assert::{AssertionSpec, AssertionSuite};
use fb_codec::{Mf4WriteOptions, SignalStore};
use fb_core::{
    BusDatabase, BusFrame, ByteOrder, FbError, FbResult, LicenseFeature, LicenseStatus,
    MessageBitLayout, MessageDef, TraceLog, ValueType,
};
use fb_license::TierGate;
use fb_schema::SchemaFormat;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Unified CLI outcome carrying an explicit process exit code when a check fails.
#[derive(Debug)]
pub enum CliOutcome {
    /// Completed cleanly with exit code 0.
    Ok,
    /// Structured command completed its output and requests a specific exit code
    /// (e.g. `1` for lint/license/sequence failure, `2` for breaking diff/regression/STL failure).
    Exit(u8),
}

pub type CliResult = Result<CliOutcome, FbError>;

pub fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn print_json(value: &serde_json::Value) -> FbResult<()> {
    let json = serde_json::to_string_pretty(value).map_err(|e| FbError::Serde(e.to_string()))?;
    println!("{json}");
    Ok(())
}

/// Write bytes to `path`, creating parent directories automatically if needed.
pub fn write_bytes_atomic_parent(path: &Path, bytes: &[u8]) -> FbResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)?;
    Ok(())
}

/// Write UTF-8 text to `path`, creating parent directories automatically if needed.
pub fn write_text_file(path: &Path, text: &str) -> FbResult<()> {
    write_bytes_atomic_parent(path, text.as_bytes())
}

/// Parse a decimal or `0x`-prefixed hexadecimal `u32` (used for CAN IDs, flash addresses, etc.).
pub fn parse_u32_auto(raw: &str) -> FbResult<u32> {
    let s = raw.trim().replace('_', "");
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
            .map_err(|_| FbError::Validation(format!("invalid hex integer '{raw}'")))
    } else {
        s.parse::<u32>()
            .map_err(|_| FbError::Validation(format!("invalid integer '{raw}'")))
    }
}

/// Parse a `u8` from hex (`0C`, `0x0C`) for OBD-II PIDs / status masks.
pub fn parse_u8_hex(raw: &str) -> FbResult<u8> {
    let s = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    u8::from_str_radix(s, 16).map_err(|_| FbError::Validation(format!("invalid hex byte '{raw}'")))
}

/// Parse a comma-separated list of CAN IDs (`0x100,0x110` or decimal).
pub fn parse_id_list(specs: &[String]) -> FbResult<Vec<u32>> {
    let mut ids = Vec::new();
    for spec in specs {
        for part in spec.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                ids.push(parse_u32_auto(trimmed)?);
            }
        }
    }
    Ok(ids)
}

/// Parse a target schema format string (`dbc|kcd|sym|arxml|ldf|odx|cdd|json`).
pub fn parse_schema_format(raw: &str) -> FbResult<SchemaFormat> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "dbc" => Ok(SchemaFormat::Dbc),
        "kcd" => Ok(SchemaFormat::Kcd),
        "sym" => Ok(SchemaFormat::Sym),
        "arxml" => Ok(SchemaFormat::Arxml),
        "ldf" => Ok(SchemaFormat::Ldf),
        "odx" | "odx-d" | "pdx" => Ok(SchemaFormat::Odx),
        "cdd" | "cdd-json" | "cdd_json" => Ok(SchemaFormat::CddJson),
        "json" => Ok(SchemaFormat::Json),
        other => Err(FbError::Validation(format!(
            "unsupported schema format '{other}' (expected dbc, kcd, sym, arxml, ldf, odx, cdd, or json)"
        ))),
    }
}

/// Infer a target schema format from `--to` or output filename extension.
pub fn resolve_schema_format(to: Option<&str>, out_path: &Path) -> FbResult<SchemaFormat> {
    if let Some(fmt) = to {
        return parse_schema_format(fmt);
    }
    let hint = out_path.to_string_lossy();
    SchemaFormat::from_extension(&hint).ok_or_else(|| {
        FbError::Validation(format!(
            "cannot infer schema format from '{}'; specify --to <dbc|kcd|sym|arxml|ldf|odx|cdd|json>",
            out_path.display()
        ))
    })
}

/// Supported trace export formats (extends `fb_codec::LogFormat` with decoded variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceOutputFormat {
    Asc,
    Blf,
    Mf4,
    Mf4Signals,
    Trc,
    Candump,
    Pcapng,
    Csv,
    CsvDecoded,
    Jsonl,
}

impl TraceOutputFormat {
    pub fn parse(raw: &str) -> FbResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "asc" => Ok(Self::Asc),
            "blf" => Ok(Self::Blf),
            "mf4" | "mdf" | "mdf4" => Ok(Self::Mf4),
            "mf4-signals" | "mf4_signals" => Ok(Self::Mf4Signals),
            "trc" => Ok(Self::Trc),
            "candump" | "log" => Ok(Self::Candump),
            "pcapng" => Ok(Self::Pcapng),
            "csv" => Ok(Self::Csv),
            "csv-decoded" | "csv_decoded" => Ok(Self::CsvDecoded),
            "jsonl" | "ndjson" => Ok(Self::Jsonl),
            other => Err(FbError::Validation(format!(
                "unsupported trace format '{other}' (expected asc, blf, mf4, mf4-signals, trc, candump, pcapng, csv, csv-decoded, or jsonl)"
            ))),
        }
    }

    pub fn infer(to: Option<&str>, out_path: &Path) -> FbResult<Self> {
        if let Some(explicit) = to {
            return Self::parse(explicit);
        }
        let lower = out_path.to_string_lossy().to_ascii_lowercase();
        if lower.ends_with(".asc") {
            Ok(Self::Asc)
        } else if lower.ends_with(".blf") {
            Ok(Self::Blf)
        } else if lower.ends_with(".mf4") || lower.ends_with(".mdf") {
            Ok(Self::Mf4)
        } else if lower.ends_with(".trc") {
            Ok(Self::Trc)
        } else if lower.ends_with(".log") || lower.ends_with(".candump") {
            Ok(Self::Candump)
        } else if lower.ends_with(".pcapng") {
            Ok(Self::Pcapng)
        } else if lower.ends_with(".csv") {
            Ok(Self::Csv)
        } else if lower.ends_with(".jsonl") || lower.ends_with(".ndjson") {
            Ok(Self::Jsonl)
        } else {
            Err(FbError::Validation(format!(
                "cannot infer trace output format from '{}'; specify --to <fmt>",
                out_path.display()
            )))
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Blf => "blf",
            Self::Mf4 => "mf4",
            Self::Mf4Signals => "mf4-signals",
            Self::Trc => "trc",
            Self::Candump => "candump",
            Self::Pcapng => "pcapng",
            Self::Csv => "csv",
            Self::CsvDecoded => "csv-decoded",
            Self::Jsonl => "jsonl",
        }
    }

    pub fn requires_pro_export_license(self) -> bool {
        matches!(self, Self::Blf | Self::Mf4 | Self::Mf4Signals)
    }
}

/// Load any supported trace log from disk via magic/content/extension auto-detection.
pub fn load_trace_file(path: &Path) -> FbResult<TraceLog> {
    let bytes = std::fs::read(path)?;
    let hint = path.file_name().and_then(|n| n.to_str());
    fb_codec::detect_and_read_log(hint, &bytes)
}

/// Serialize `frames` into the requested trace format, optionally checking the Pro `Mf4BlfExport` gate.
pub fn encode_trace_bytes(
    frames: &[BusFrame],
    fmt: TraceOutputFormat,
    db: Option<&BusDatabase>,
    enforce_license: bool,
    demo_bypass: bool,
    license_status: Option<&LicenseStatus>,
) -> FbResult<Vec<u8>> {
    if enforce_license && !demo_bypass && fmt.requires_pro_export_license() {
        let owned;
        let status = match license_status {
            Some(s) => s,
            None => {
                owned = fb_license::load_active_license(now_epoch_s());
                &owned
            }
        };
        TierGate::check_feature(status, LicenseFeature::Mf4BlfExport)?;
    }

    match fmt {
        TraceOutputFormat::Asc => Ok(fb_codec::write_asc(frames).into_bytes()),
        TraceOutputFormat::Blf => fb_codec::write_blf(frames),
        TraceOutputFormat::Mf4 => fb_codec::write_mf4_can(frames),
        TraceOutputFormat::Mf4Signals => {
            let schema = db.ok_or_else(|| {
                FbError::Validation(
                    "format 'mf4-signals' requires --db <schema> to decode physical signals".into(),
                )
            })?;
            let store = SignalStore::from_frames(schema, frames);
            store.export_mf4(Mf4WriteOptions::default())
        }
        TraceOutputFormat::Trc => Ok(fb_codec::write_trc(frames).into_bytes()),
        TraceOutputFormat::Candump => Ok(fb_codec::write_candump(frames).into_bytes()),
        TraceOutputFormat::Pcapng => Ok(fb_codec::write_pcapng(frames)),
        TraceOutputFormat::Csv => Ok(fb_codec::write_frames_csv(frames).into_bytes()),
        TraceOutputFormat::CsvDecoded => {
            let schema = db.ok_or_else(|| {
                FbError::Validation(
                    "format 'csv-decoded' requires --db <schema> to decode physical signals".into(),
                )
            })?;
            Ok(fb_codec::write_decoded_csv(schema, frames, true).into_bytes())
        }
        TraceOutputFormat::Jsonl => Ok(fb_codec::write_jsonl(frames)?.into_bytes()),
    }
}

/// Format a CAN identifier in canonical hex (`0x100` for 11-bit, `0x18FEF100x` for 29-bit).
pub fn format_can_id(id: u32, extended: bool) -> String {
    if extended {
        format!("0x{id:08X}x")
    } else {
        format!("0x{id:03X}")
    }
}

/// Format a nanosecond timestamp nicely in milliseconds (`1234.500 ms`).
pub fn format_ns_as_ms(ns: u64) -> String {
    format!("{:.3} ms", (ns as f64) / 1_000_000.0)
}

/// Lightweight crisp ASCII table formatter for Fieldbench CLI output.
pub struct Table {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
    right_align: Vec<bool>,
}

impl Table {
    pub fn new(headers: &[&str]) -> Self {
        Self {
            headers: headers.iter().map(|s| (*s).to_string()).collect(),
            rows: Vec::new(),
            right_align: vec![false; headers.len()],
        }
    }

    pub fn with_right_align(mut self, cols: &[usize]) -> Self {
        for &c in cols {
            if c < self.right_align.len() {
                self.right_align[c] = true;
            }
        }
        self
    }

    pub fn push(&mut self, row: Vec<String>) {
        self.rows.push(row);
    }

    pub fn render(&self) -> String {
        let ncols = self.headers.len();
        let mut widths: Vec<usize> = self.headers.iter().map(|h| h.chars().count()).collect();
        for row in &self.rows {
            for (i, cell) in row.iter().enumerate().take(ncols) {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }

        let mut out = String::new();
        // Header row
        for (i, h) in self.headers.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            if self.right_align[i] {
                let _ = write!(out, "{:>width$}", h, width = widths[i]);
            } else {
                let _ = write!(out, "{:<width$}", h, width = widths[i]);
            }
        }
        out.push('\n');

        // Separator
        for (i, &w) in widths.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            for _ in 0..w {
                out.push('-');
            }
        }
        out.push('\n');

        // Rows
        for row in &self.rows {
            for (i, &w) in widths.iter().enumerate() {
                if i > 0 {
                    out.push_str("  ");
                }
                let cell = row.get(i).map(String::as_str).unwrap_or("");
                if self.right_align[i] {
                    let _ = write!(out, "{cell:>w$}");
                } else {
                    let _ = write!(out, "{cell:<w$}");
                }
            }
            out.push('\n');
        }
        out
    }
}

/// Render an ASCII 8x8 (classic CAN) or N×8 (CAN-FD up to 64-byte) bit-occupancy grid
/// with MSB (`^`), LSB (`v`), overlap (`!!`), and a full signal legend.
pub fn render_bit_layout_grid(layout: &MessageBitLayout, msg: &MessageDef) -> String {
    let mut out = String::new();
    let id_str = format_can_id(msg.id, msg.extended);
    let fd_tag = if msg.is_fd { "CAN-FD" } else { "CAN 2.0" };
    let _ = writeln!(
        out,
        "Bit Layout: {} ({}) [{} | DLC={} B | Util={:.1}% | Signals={}]",
        msg.name,
        id_str,
        fd_tag,
        msg.dlc,
        layout.utilization_pct,
        msg.signals.len()
    );

    // Assign compact 2-char tags (S0..S9, A0..Z9) per signal
    let mut sig_tags: BTreeMap<&str, String> = BTreeMap::new();
    for (idx, sig) in msg.signals.iter().enumerate() {
        let tag = if idx < 10 {
            format!("S{idx}")
        } else if idx < 36 {
            let letter = (b'A' + ((idx - 10) as u8)) as char;
            format!("{letter}{}", idx % 10)
        } else {
            format!("{idx:02X}")
        };
        sig_tags.insert(sig.name.as_str(), tag);
    }

    let mut cell_map: BTreeMap<(u8, u8), &fb_core::BitCell> = BTreeMap::new();
    for cell in &layout.cells {
        cell_map.insert((cell.byte, cell.bit), cell);
    }

    out.push_str("Byte |  b7    b6    b5    b4    b3    b2    b1    b0\n");
    out.push_str("-----+-------------------------------------------------\n");
    for byte in 0..msg.dlc {
        let _ = write!(out, "B{byte:02}  |");
        for bit in (0..8u8).rev() {
            let cell_str = match cell_map.get(&(byte, bit)) {
                None => "  .  ".to_string(),
                Some(cell) if cell.signals.is_empty() => "  .  ".to_string(),
                Some(cell) if cell.signals.len() > 1 => {
                    format!(" !{}! ", cell.signals.len())
                }
                Some(cell) => {
                    let sname = cell.signals[0].as_str();
                    let tag = sig_tags.get(sname).map(String::as_str).unwrap_or("??");
                    let is_msb = cell.msb_of.iter().any(|n| n == sname);
                    let is_lsb = cell.lsb_of.iter().any(|n| n == sname);
                    let marker = match (is_msb, is_lsb) {
                        (true, true) => '*',
                        (true, false) => '^',
                        (false, true) => 'v',
                        (false, false) => ' ',
                    };
                    format!(" {tag}{marker} ")
                }
            };
            let _ = write!(out, " {cell_str}");
        }
        out.push('\n');
    }

    out.push_str("Legend: ^ = MSB, v = LSB, * = 1-bit signal, !N! = multi-signal cell\n");
    for sig in &msg.signals {
        let tag = sig_tags
            .get(sig.name.as_str())
            .map(String::as_str)
            .unwrap_or("??");
        let order = match sig.byte_order {
            ByteOrder::LittleEndian => "Intel@1",
            ByteOrder::BigEndian => "Moto@0",
        };
        let vtype = match sig.value_type {
            ValueType::Unsigned => "u",
            ValueType::Signed => "i",
            ValueType::Float32 => "f32",
            ValueType::Float64 => "f64",
        };
        let unit = if sig.unit.is_empty() {
            String::new()
        } else {
            format!(" [{}]", sig.unit)
        };
        let _ = writeln!(
            out,
            "  {tag}  {:<24} start={:<3} len={:<2} {order:<7} {vtype:<3} scale={} offset={}{unit}",
            sig.name, sig.start_bit, sig.bit_length, sig.factor, sig.offset
        );
    }

    if !layout.overlaps.is_empty() {
        out.push_str("OVERLAPS / WARNINGS:\n");
        for ov in &layout.overlaps {
            let _ = writeln!(out, "  ! {ov}");
        }
    }
    out
}

/// Construct the canonical unified 6-ECU EV-600 database combining the simulation twin's
/// CAN/CAN-FD/J1939 frames (`fb_sim::ev600_database()`) with the rich UDS diagnostic
/// DIDs/DTCs/Routines (`fb_schema::ev600_diagnostic_database()`).
pub fn ev600_unified_database() -> BusDatabase {
    let mut db = fb_sim::ev600_database();
    db.diag = fb_schema::ev600_diagnostic_database();
    db.rebuild_node_links();
    db
}

/// Canonical 15-rule STL/MTL safety & conformance suite aligned 100% with the 6-ECU EV-600
/// digital twin (`fb_sim::ev600_database()`).
///
/// Passes 15/15 on `NormalDriveCycle` and `HardBrakingRegen`, while deterministically catching
/// `PackTemp > 60°C` / `ThermalDerate` on `ThermalOverload` and E2E/alive errors on `FaultedBmsCrc`.
pub fn ev600_platform_safety_suite() -> AssertionSuite {
    AssertionSuite {
        name: "EV-600 Powertrain & Chassis Safety".to_string(),
        description:
            "Fieldbench 15-rule STL/MTL compliance suite for the EV-600 6-ECU CAN-FD digital twin"
                .to_string(),
        assertions: vec![
            AssertionSpec::new(
                "Pack Thermal Ceiling",
                "always (BMS_PackStatus.PackTemp <= 60.0)",
            )
            .with_description("HV battery pack temperature must remain at or below 60.0 degC")
            .with_unit("degC")
            .with_severity("critical"),
            AssertionSpec::new(
                "Thermal Derate Inactive",
                "always (BMS_PackStatus.ThermalDerate == 0)",
            )
            .with_description(
                "BMS thermal torque derating flag must remain inactive during nominal operation",
            )
            .with_unit("flag")
            .with_severity("high"),
            AssertionSpec::new(
                "Cooling Loop & HVIL Integrity",
                "always (VCU_ThermalCmd.CoolingFaultFlag == 0 and VCU_ThermalCmd.HVInterlockOk == 1)",
            )
            .with_description(
                "Thermal cooling loop must report no faults and HV interlock loop must stay closed",
            )
            .with_unit("flag")
            .with_severity("critical"),
            AssertionSpec::new(
                "Pack SoC Operating Window",
                "always (BMS_PackStatus.Soc >= 5.0 and BMS_PackStatus.Soc <= 100.0)",
            )
            .with_description("Battery state of charge must remain within [5%, 100%]")
            .with_unit("%")
            .with_severity("high"),
            AssertionSpec::new(
                "HV Bus Voltage Envelope",
                "always (BMS_PackStatus.PackVoltage >= 500.0 and BMS_PackStatus.PackVoltage <= 720.0)",
            )
            .with_description("600V HV DC bus must remain within 500..720 V operating band")
            .with_unit("V")
            .with_severity("critical"),
            AssertionSpec::new(
                "Cell Voltage Imbalance Guard",
                "always (BMS_PackStatus.MaxCellVoltage - BMS_PackStatus.MinCellVoltage <= 0.15)",
            )
            .with_description("Maximum series cell voltage spread must stay within 150 mV")
            .with_unit("V")
            .with_severity("high"),
            AssertionSpec::new(
                "BMS E2E Integrity",
                "always (Gateway_DiagStatus.BmsE2eErrors == 0)",
            )
            .with_description(
                "Gateway E2E monitor must observe zero BMS_PackStatus CRC/counter errors",
            )
            .with_unit("errors")
            .with_severity("critical"),
            AssertionSpec::new(
                "Zero Active Diagnostic Faults",
                "always (Gateway_Heartbeat.ActiveDtcCount == 0 and Inverter_Status.FaultCode == 0)",
            )
            .with_description(
                "No active gateway DTCs or traction inverter fault codes may be asserted",
            )
            .with_unit("dtcs")
            .with_severity("critical"),
            AssertionSpec::new(
                "Contactor Closed & Isolation OK",
                "always (BMS_PackStatus.ContactorState == 2 and BMS_PackStatus.IsolationOk == 1)",
            )
            .with_description(
                "Main HV contactors must remain closed (2) with healthy chassis isolation",
            )
            .with_unit("state")
            .with_severity("critical"),
            AssertionSpec::new(
                "Brake Light Activation Latency",
                "always (rise(VCU_DriveCmd.BrakePedal > 10.0) -> eventually[0ms, 50ms] (ABS_WheelSpeeds.BrakeLightStatus == 1))",
            )
            .with_description(
                "ABS brake light status must illuminate within 50 ms of brake pedal > 10%",
            )
            .with_unit("bool")
            .with_severity("critical"),
            AssertionSpec::new(
                "Brake Override Torque Cutoff",
                "always (VCU_DriveCmd.BrakePedal > 50.0 -> eventually[0ms, 150ms] (Inverter_Status.TorqueActual <= 5.0))",
            )
            .with_description(
                "Hard braking (>50%) must reduce traction torque to <= 5 Nm within 150 ms",
            )
            .with_unit("Nm")
            .with_severity("critical"),
            AssertionSpec::new(
                "Inverter Motor Speed Limit",
                "always (Inverter_Status.MotorRpm >= -2000.0 and Inverter_Status.MotorRpm <= 14000.0)",
            )
            .with_description("Traction motor speed must stay within [-2000, 14000] RPM")
            .with_unit("rpm")
            .with_severity("high"),
            AssertionSpec::new("CAN0 Bus Load Ceiling", "always (bus_load(0) < 70)")
                .with_description(
                    "100 ms sliding-window CAN0 bus load must remain strictly under 70%",
                )
                .with_unit("%")
                .with_severity("high"),
            AssertionSpec::new(
                "VCU Command Cycle Jitter",
                "always (cycle_jitter(0x100) < 2ms)",
            )
            .with_description(
                "VCU_DriveCmd (0x100, 10 ms cyclic) inter-frame jitter must stay below 2 ms",
            )
            .with_unit("ms")
            .with_severity("high"),
            AssertionSpec::new(
                "BMS Cycle Period & E2E Alive Continuity",
                "always (cycle_period(0x110) <= 25ms and alive_ok(0x100, \"AliveCounter\") and alive_ok(0x110, \"AliveCounter\")) and frame_present(0x100) and frame_present(0x110) and frame_count(0x100) >= 10",
            )
            .with_description(
                "BMS_PackStatus (0x110) must transmit <= 25 ms with monotonic mod-16 alive counters on 0x100 and 0x110",
            )
            .with_unit("ms")
            .with_severity("critical"),
        ],
    }
}

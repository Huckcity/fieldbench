//! Declarative `.fbt` / JSON temporal assertion suite parser, formatter, runner,
//! and the built-in EV-600 Powertrain & Chassis safety suite.

use crate::stl_eval::{EvalGrid, EvalOptions, EvalTimer, evaluate_formula_on_grid};
use crate::stl_parser::parse_stl_detailed;
use fb_core::{
    AssertionOutcome, AssertionSuiteReport, AssertionVerdict, BusDatabase, BusProtocol, ByteOrder,
    FbError, FbResult, MessageDef, SignalDef, SignalSeries, TraceLog, ValueType,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A single named temporal assertion inside an [`AssertionSuite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionSpec {
    pub name: String,
    pub formula: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
}

impl AssertionSpec {
    pub fn new(name: impl Into<String>, formula: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            formula: formula.into(),
            description: String::new(),
            unit: None,
            severity: None,
        }
    }

    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = desc.into();
        self
    }

    pub fn with_unit(mut self, unit: impl Into<String>) -> Self {
        self.unit = Some(unit.into());
        self
    }

    pub fn with_severity(mut self, sev: impl Into<String>) -> Self {
        self.severity = Some(sev.into());
        self
    }
}

/// Collection of temporal assertions loadable from `.fbt` DSL or JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AssertionSuite {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub assertions: Vec<AssertionSpec>,
}

impl AssertionSuite {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: String::new(),
            assertions: Vec::new(),
        }
    }
}

/// Strip `#` and `//` line comments outside double-quoted string literals.
fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
        } else if b == b'#' || (b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/') {
            return &line[..i];
        }
        i += 1;
    }
    line
}

/// Parse a double-quoted string at the beginning of `s`, returning `(decoded, remainder)`.
fn parse_quoted_str(s: &str, line_no: usize) -> FbResult<(String, &str)> {
    let s = s.trim_start();
    if !s.starts_with('"') {
        return Err(FbError::Parse {
            format: "fbt".to_string(),
            line: line_no,
            message: "expected double-quoted string".to_string(),
        });
    }
    let mut out = String::new();
    let mut chars = s[1..].char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => {
                let rest = &s[1 + idx + 1..];
                return Ok((out, rest));
            }
            '\\' => {
                let Some((_, esc)) = chars.next() else {
                    return Err(FbError::Parse {
                        format: "fbt".to_string(),
                        line: line_no,
                        message: "unterminated escape in string literal".to_string(),
                    });
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => {
                        return Err(FbError::Parse {
                            format: "fbt".to_string(),
                            line: line_no,
                            message: format!("unknown escape sequence '\\{other}'"),
                        });
                    }
                }
            }
            c => out.push(c),
        }
    }
    Err(FbError::Parse {
        format: "fbt".to_string(),
        line: line_no,
        message: "unterminated double-quoted string".to_string(),
    })
}

/// Parse optional `[key="val", ...]` attribute list on an `assert` header.
fn parse_attr_block(s: &str, line_no: usize) -> FbResult<(BTreeMap<String, String>, &str)> {
    let mut attrs = BTreeMap::new();
    let mut rest = s.trim_start();
    if !rest.starts_with('[') {
        return Ok((attrs, rest));
    }
    rest = rest[1..].trim_start();
    loop {
        if let Some(after) = rest.strip_prefix(']') {
            return Ok((attrs, after));
        }
        let eq_pos = rest.find('=').ok_or_else(|| FbError::Parse {
            format: "fbt".to_string(),
            line: line_no,
            message: "expected key=\"value\" inside attribute block [...]".to_string(),
        })?;
        let key = rest[..eq_pos].trim();
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(FbError::Parse {
                format: "fbt".to_string(),
                line: line_no,
                message: format!("invalid attribute key '{key}'"),
            });
        }
        let (val, after_val) = parse_quoted_str(&rest[eq_pos + 1..], line_no)?;
        attrs.insert(key.to_string(), val);
        rest = after_val.trim_start();
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start();
        } else if let Some(after_close) = rest.strip_prefix(']') {
            return Ok((attrs, after_close));
        } else {
            return Err(FbError::Parse {
                format: "fbt".to_string(),
                line: line_no,
                message: "expected ',' or ']' in attribute block".to_string(),
            });
        }
    }
}

fn is_keyword_prefix(line: &str, kw: &str) -> bool {
    if let Some(rest) = line.strip_prefix(kw) {
        rest.is_empty() || rest.starts_with(char::is_whitespace) || rest.starts_with('"')
    } else {
        false
    }
}

struct PendingAssert {
    name: String,
    description: String,
    unit: Option<String>,
    severity: Option<String>,
    formula_lines: Vec<String>,
    start_line: usize,
}

fn finalize_pending(pending: PendingAssert, assertions: &mut Vec<AssertionSpec>) -> FbResult<()> {
    let formula = pending.formula_lines.join("\n").trim().to_string();
    if formula.is_empty() {
        return Err(FbError::Parse {
            format: "fbt".to_string(),
            line: pending.start_line,
            message: format!("assertion '{}' has empty formula", pending.name),
        });
    }
    parse_stl_detailed(&formula).map_err(|e| FbError::Parse {
        format: "fbt".to_string(),
        line: pending.start_line + e.line.saturating_sub(1),
        message: format!(
            "in assertion '{}' (col {}): {}",
            pending.name, e.col, e.message
        ),
    })?;
    assertions.push(AssertionSpec {
        name: pending.name,
        formula,
        description: pending.description,
        unit: pending.unit,
        severity: pending.severity,
    });
    Ok(())
}

/// Parse a human-readable `.fbt` assertion suite file.
///
/// Example syntax:
/// ```text
/// # EV-600 Safety Suite
/// suite "EV-600 Safety"
/// description "HIL compliance checks"
///
/// assert "Thermal Limit" [unit="°C"]:
///   description "Pack temperature must stay at or below 60 °C"
///   always (BMS_PackStatus.PackTemp <= 60.0)
/// ```
pub fn parse_fbt_suite(input: &str) -> FbResult<AssertionSuite> {
    let mut suite_name: Option<String> = None;
    let mut suite_desc = String::new();
    let mut assertions: Vec<AssertionSpec> = Vec::new();
    let mut current: Option<PendingAssert> = None;

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let cleaned = strip_line_comment(raw_line).trim();
        if cleaned.is_empty() {
            continue;
        }

        if is_keyword_prefix(cleaned, "suite") {
            if let Some(p) = current.take() {
                finalize_pending(p, &mut assertions)?;
            }
            if suite_name.is_some() {
                return Err(FbError::Parse {
                    format: "fbt".to_string(),
                    line: line_no,
                    message: "duplicate 'suite' header".to_string(),
                });
            }
            let (name, rest) = parse_quoted_str(&cleaned["suite".len()..], line_no)?;
            if !rest.trim().is_empty() {
                return Err(FbError::Parse {
                    format: "fbt".to_string(),
                    line: line_no,
                    message: format!(
                        "unexpected trailing text after suite name: '{}'",
                        rest.trim()
                    ),
                });
            }
            suite_name = Some(name);
            continue;
        }

        if is_keyword_prefix(cleaned, "assert") {
            if let Some(p) = current.take() {
                finalize_pending(p, &mut assertions)?;
            }
            let after_kw = &cleaned["assert".len()..];
            let (name, after_name) = parse_quoted_str(after_kw, line_no)?;
            if name.trim().is_empty() {
                return Err(FbError::Parse {
                    format: "fbt".to_string(),
                    line: line_no,
                    message: "assertion name cannot be empty".to_string(),
                });
            }
            let (attrs, after_attrs) = parse_attr_block(after_name, line_no)?;
            let after_attrs = after_attrs.trim_start();
            let Some(after_colon) = after_attrs.strip_prefix(':') else {
                return Err(FbError::Parse {
                    format: "fbt".to_string(),
                    line: line_no,
                    message: "expected ':' after assertion header".to_string(),
                });
            };
            let mut formula_lines = Vec::new();
            let inline = after_colon.trim();
            if !inline.is_empty() {
                formula_lines.push(inline.to_string());
            }
            current = Some(PendingAssert {
                name,
                description: attrs.get("description").cloned().unwrap_or_default(),
                unit: attrs.get("unit").cloned(),
                severity: attrs.get("severity").cloned(),
                formula_lines,
                start_line: line_no,
            });
            continue;
        }

        if is_keyword_prefix(cleaned, "description") {
            let (desc, rest) = parse_quoted_str(&cleaned["description".len()..], line_no)?;
            if !rest.trim().is_empty() {
                return Err(FbError::Parse {
                    format: "fbt".to_string(),
                    line: line_no,
                    message: format!(
                        "unexpected trailing text after description: '{}'",
                        rest.trim()
                    ),
                });
            }
            if let Some(p) = current.as_mut() {
                p.description = desc;
            } else {
                suite_desc = desc;
            }
            continue;
        }

        if let Some(p) = current.as_mut() {
            p.formula_lines.push(cleaned.to_string());
        } else {
            return Err(FbError::Parse {
                format: "fbt".to_string(),
                line: line_no,
                message: format!("unexpected statement outside suite/assert block: '{cleaned}'"),
            });
        }
    }

    if let Some(p) = current.take() {
        finalize_pending(p, &mut assertions)?;
    }

    if suite_name.is_none() && assertions.is_empty() {
        return Err(FbError::Parse {
            format: "fbt".to_string(),
            line: 1,
            message: "empty .fbt suite file".to_string(),
        });
    }

    Ok(AssertionSuite {
        name: suite_name.unwrap_or_else(|| "Unnamed Suite".to_string()),
        description: suite_desc,
        assertions,
    })
}

/// Auto-detect and parse either a JSON or `.fbt` assertion suite.
pub fn parse_suite(input: &str) -> FbResult<AssertionSuite> {
    let trimmed = input.trim_start();
    if trimmed.starts_with('{') {
        let suite: AssertionSuite = serde_json::from_str(trimmed)
            .map_err(|e| FbError::Serde(format!("invalid assertion suite JSON: {e}")))?;
        for spec in &suite.assertions {
            parse_stl_detailed(&spec.formula).map_err(|e| FbError::Parse {
                format: "stl".to_string(),
                line: e.line,
                message: format!(
                    "in assertion '{}' (col {}): {}",
                    spec.name, e.col, e.message
                ),
            })?;
        }
        Ok(suite)
    } else {
        parse_fbt_suite(input)
    }
}

fn escape_fbt_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// Format an [`AssertionSuite`] into clean, round-trippable `.fbt` syntax.
pub fn format_fbt_suite(suite: &AssertionSuite) -> String {
    let mut out = String::new();
    out.push_str(&format!("suite \"{}\"\n", escape_fbt_str(&suite.name)));
    if !suite.description.is_empty() {
        out.push_str(&format!(
            "description \"{}\"\n",
            escape_fbt_str(&suite.description)
        ));
    }
    for spec in &suite.assertions {
        out.push('\n');
        out.push_str(&format!("assert \"{}\"", escape_fbt_str(&spec.name)));
        let mut attrs = Vec::new();
        if let Some(u) = &spec.unit {
            attrs.push(format!("unit=\"{}\"", escape_fbt_str(u)));
        }
        if let Some(sev) = &spec.severity {
            attrs.push(format!("severity=\"{}\"", escape_fbt_str(sev)));
        }
        if !attrs.is_empty() {
            out.push_str(&format!(" [{}]", attrs.join(", ")));
        }
        out.push_str(":\n");
        if !spec.description.is_empty() {
            out.push_str(&format!(
                "  description \"{}\"\n",
                escape_fbt_str(&spec.description)
            ));
        }
        out.push_str(&format!("  {}\n", spec.formula));
    }
    out
}

/// Pure-Rust UTC ISO-8601 timestamp formatter (WASM32-safe without external date crates).
pub(crate) fn current_utc_iso8601(override_ts: Option<&str>) -> String {
    if let Some(ts) = override_ts {
        return ts.to_string();
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format_unix_secs_utc(secs)
    }
    #[cfg(target_arch = "wasm32")]
    {
        "1970-01-01T00:00:00Z".to_string()
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn format_unix_secs_utc(secs: u64) -> String {
    // Howard Hinnant civil-from-days algorithm (exact proleptic Gregorian calendar).
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Execute an [`AssertionSuite`] against a [`TraceLog`] and [`BusDatabase`].
///
/// Decodes the trace onto a shared uniform [`EvalGrid`] once and evaluates every assertion,
/// returning a complete [`AssertionSuiteReport`].
pub fn run_suite(
    suite: &AssertionSuite,
    db: &BusDatabase,
    trace: &TraceLog,
    opts: &EvalOptions,
) -> AssertionSuiteReport {
    let grid = EvalGrid::from_trace(db, &trace.frames, opts);
    let trace_duration_ns = if trace.metadata.duration_ns > 0 {
        trace.metadata.duration_ns
    } else if grid.len() >= 2 {
        grid.timestamps_ns
            .last()
            .unwrap()
            .saturating_sub(grid.timestamps_ns[0])
    } else {
        0
    };
    run_suite_on_grid(suite, &grid, trace.frames.len(), trace_duration_ns, opts)
}

/// Execute an [`AssertionSuite`] against pre-decoded [`SignalSeries`].
pub fn run_suite_on_series(
    suite: &AssertionSuite,
    series: &BTreeMap<String, SignalSeries>,
    opts: &EvalOptions,
) -> AssertionSuiteReport {
    let grid = EvalGrid::from_series(series, opts);
    let trace_duration_ns = if grid.len() >= 2 {
        grid.timestamps_ns
            .last()
            .unwrap()
            .saturating_sub(grid.timestamps_ns[0])
    } else {
        0
    };
    let sample_frames = series.values().map(SignalSeries::len).sum();
    run_suite_on_grid(suite, &grid, sample_frames, trace_duration_ns, opts)
}

/// Execute an [`AssertionSuite`] directly on a pre-built [`EvalGrid`].
pub fn run_suite_on_grid(
    suite: &AssertionSuite,
    grid: &EvalGrid,
    frame_count: usize,
    trace_duration_ns: u64,
    opts: &EvalOptions,
) -> AssertionSuiteReport {
    let total_timer = EvalTimer::start();
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut inconclusive = 0usize;
    let mut verdicts = Vec::with_capacity(suite.assertions.len());

    for spec in &suite.assertions {
        let timer = EvalTimer::start();
        let parsed = match parse_stl_detailed(&spec.formula) {
            Ok(f) => f,
            Err(e) => {
                inconclusive += 1;
                verdicts.push(AssertionVerdict {
                    name: spec.name.clone(),
                    formula: spec.formula.clone(),
                    description: if spec.description.is_empty() {
                        format!("parse error: {e}")
                    } else {
                        format!("{} (parse error: {e})", spec.description)
                    },
                    outcome: AssertionOutcome::Inconclusive,
                    robustness: 0.0,
                    worst_time_ns: None,
                    unit: spec.unit.clone(),
                    violations: Vec::new(),
                    eval_time_us: timer.elapsed_us(),
                    sample_count: grid.len(),
                });
                continue;
            }
        };

        match evaluate_formula_on_grid(&parsed, grid, opts) {
            Ok(res) => {
                match res.outcome {
                    AssertionOutcome::Pass => passed += 1,
                    AssertionOutcome::Fail => failed += 1,
                    AssertionOutcome::Inconclusive => inconclusive += 1,
                }
                verdicts.push(AssertionVerdict {
                    name: spec.name.clone(),
                    formula: spec.formula.clone(),
                    description: spec.description.clone(),
                    outcome: res.outcome,
                    robustness: res.robustness,
                    worst_time_ns: res.worst_time_ns,
                    unit: spec.unit.clone(),
                    violations: res.violations,
                    eval_time_us: res.eval_time_us,
                    sample_count: grid.len(),
                });
            }
            Err(err) => {
                inconclusive += 1;
                verdicts.push(AssertionVerdict {
                    name: spec.name.clone(),
                    formula: spec.formula.clone(),
                    description: if spec.description.is_empty() {
                        format!("inconclusive: {err}")
                    } else {
                        format!("{} (inconclusive: {err})", spec.description)
                    },
                    outcome: AssertionOutcome::Inconclusive,
                    robustness: 0.0,
                    worst_time_ns: None,
                    unit: spec.unit.clone(),
                    violations: Vec::new(),
                    eval_time_us: timer.elapsed_us(),
                    sample_count: grid.len(),
                });
            }
        }
    }

    AssertionSuiteReport {
        suite_name: suite.name.clone(),
        generated_at: current_utc_iso8601(opts.generated_at.as_deref()),
        trace_duration_ns,
        frame_count,
        passed,
        failed,
        inconclusive,
        total_eval_us: total_timer.elapsed_us(),
        verdicts,
    }
}

/// Built-in 15-assertion EV-600 Powertrain & Chassis temporal safety & bus conformance suite.
///
/// Covers thermal safety, thermal runaway rate, SoC & HV voltage bounds, brake-light
/// response/release latency (`< 50ms` / `< 100ms`), torque tracking accuracy, brake-override
/// torque cutoff, contactor fault interlock, inverter RPM envelope, CAN0 bus load `< 70%`,
/// VCU cycle jitter `< 2ms`, BMS cycle period `<= 25ms`, E2E alive counter continuity,
/// and heartbeat presence/count.
pub fn ev600_safety_suite() -> AssertionSuite {
    AssertionSuite {
        name: "EV-600 Powertrain & Chassis Safety".to_string(),
        description:
            "Fieldbench reference STL/MTL compliance suite for the EV-600 6-ECU digital twin"
                .to_string(),
        assertions: vec![
            AssertionSpec::new(
                "Pack Thermal Ceiling",
                "always (BMS_PackStatus.PackTemp <= 60.0)",
            )
            .with_description("HV battery pack temperature must remain at or below 60.0 °C")
            .with_unit("°C")
            .with_severity("critical"),
            AssertionSpec::new(
                "Pack Thermal Runaway Rate",
                "always (deriv(BMS_PackStatus.PackTemp) <= 5.0)",
            )
            .with_description("Pack temperature rise rate must stay below 5.0 °C/s")
            .with_unit("°C/s")
            .with_severity("critical"),
            AssertionSpec::new(
                "Pack SoC Operating Window",
                "always (BMS_PackStatus.PackSoC >= 5.0 and BMS_PackStatus.PackSoC <= 100.0)",
            )
            .with_description("Battery state of charge must remain within [5%, 100%]")
            .with_unit("%")
            .with_severity("high"),
            AssertionSpec::new(
                "HV Bus Voltage Envelope",
                "always (BMS_PackStatus.PackVoltage >= 300.0 and BMS_PackStatus.PackVoltage <= 450.0)",
            )
            .with_description("High-voltage DC bus must stay within 300..450 V nominal operating band")
            .with_unit("V")
            .with_severity("critical"),
            AssertionSpec::new(
                "Brake Light Activation Latency",
                "always (rise(Chassis_Pedals.BrakePedal > 0.2) -> eventually[0ms, 50ms] (Chassis_Lights.BrakeLight == 1))",
            )
            .with_description("Brake light must illuminate within 50 ms of brake pedal exceeding 20%")
            .with_unit("bool")
            .with_severity("critical"),
            AssertionSpec::new(
                "Brake Light Release Latency",
                "always (fall(Chassis_Pedals.BrakePedal > 0.2) -> eventually[0ms, 100ms] (Chassis_Lights.BrakeLight == 0))",
            )
            .with_description("Brake light must extinguish within 100 ms after brake pedal release")
            .with_unit("bool")
            .with_severity("medium"),
            AssertionSpec::new(
                "Torque Tracking Tolerance",
                "always (abs(Inverter_Status.ActualTorque - VCU_DriveCmd.TorqueRequest) <= 25.0)",
            )
            .with_description("Inverter actual torque must track VCU torque request within ±25 Nm")
            .with_unit("Nm")
            .with_severity("high"),
            AssertionSpec::new(
                "Brake Override Torque Cutoff",
                "always (Chassis_Pedals.BrakePedal > 0.5 -> eventually[0ms, 100ms] (Inverter_Status.ActualTorque <= 5.0))",
            )
            .with_description("Hard braking (>50%) must command drive torque <= 5 Nm within 100 ms")
            .with_unit("Nm")
            .with_severity("critical"),
            AssertionSpec::new(
                "Contactor Safety Interlock",
                "always (BMS_PackStatus.FaultFlag == 1 -> eventually[0ms, 50ms] (BMS_PackStatus.ContactorClosed == 0))",
            )
            .with_description("Any BMS critical fault must open HV contactors within 50 ms")
            .with_unit("bool")
            .with_severity("critical"),
            AssertionSpec::new(
                "Inverter Motor Speed Limit",
                "always (Inverter_Status.MotorRPM >= -2000.0 and Inverter_Status.MotorRPM <= 14000.0)",
            )
            .with_description("Traction motor speed must remain within [-2000, 14000] RPM")
            .with_unit("rpm")
            .with_severity("high"),
            AssertionSpec::new(
                "CAN0 Bus Load Ceiling",
                "always (bus_load(0) < 70)",
            )
            .with_description("100 ms sliding-window CAN0 bus load must remain strictly under 70%")
            .with_unit("%")
            .with_severity("high"),
            AssertionSpec::new(
                "VCU Command Cycle Jitter",
                "always (cycle_jitter(0x100) < 2ms)",
            )
            .with_description("VCU_DriveCmd (0x100, 10 ms cyclic) jitter must stay below 2 ms")
            .with_unit("ms")
            .with_severity("high"),
            AssertionSpec::new(
                "BMS Status Cycle Period",
                "always (cycle_period(0x200) <= 25ms)",
            )
            .with_description("BMS_PackStatus (0x200, 20 ms cyclic) inter-frame period must stay <= 25 ms")
            .with_unit("ms")
            .with_severity("high"),
            AssertionSpec::new(
                "VCU E2E Alive Counter Continuity",
                "always (alive_ok(0x100, \"AliveCounter\"))",
            )
            .with_description("VCU_DriveCmd 4-bit alive counter must increment monotonically mod 16")
            .with_unit("cnt")
            .with_severity("critical"),
            AssertionSpec::new(
                "Critical Heartbeat Presence",
                "frame_present(0x100) and frame_present(0x200) and frame_count(0x100) >= 10",
            )
            .with_description("Both VCU_DriveCmd (0x100) and BMS_PackStatus (0x200) must be active on bus")
            .with_unit("frames")
            .with_severity("critical"),
        ],
    }
}

/// Reference [`BusDatabase`] matching all messages and signals in [`ev600_safety_suite`].
pub fn ev600_reference_database() -> BusDatabase {
    let mut db = BusDatabase {
        name: "EV600_Powertrain".to_string(),
        version: "1.0".to_string(),
        protocol: BusProtocol::Can20,
        nominal_bitrate: 500_000,
        data_bitrate: None,
        ..Default::default()
    };

    // 0x100 VCU_DriveCmd (10 ms)
    let mut vcu = MessageDef::new(0x100, "VCU_DriveCmd", 8);
    vcu.cycle_time_ms = Some(10);
    vcu.transmitter = Some("VCU".to_string());
    let mut torque_req = SignalDef::new("TorqueRequest", 0, 16);
    torque_req.value_type = ValueType::Signed;
    torque_req.factor = 0.1;
    torque_req.unit = "Nm".to_string();
    let mut alive = SignalDef::new("AliveCounter", 16, 4);
    alive.value_type = ValueType::Unsigned;
    vcu.signals.push(torque_req);
    vcu.signals.push(alive);
    db.messages.push(vcu);

    // 0x110 Inverter_Status (10 ms)
    let mut inv = MessageDef::new(0x110, "Inverter_Status", 8);
    inv.cycle_time_ms = Some(10);
    inv.transmitter = Some("INV".to_string());
    let mut act_torque = SignalDef::new("ActualTorque", 0, 16);
    act_torque.value_type = ValueType::Signed;
    act_torque.factor = 0.1;
    act_torque.unit = "Nm".to_string();
    let mut motor_rpm = SignalDef::new("MotorRPM", 16, 16);
    motor_rpm.value_type = ValueType::Signed;
    motor_rpm.factor = 1.0;
    motor_rpm.unit = "rpm".to_string();
    inv.signals.push(act_torque);
    inv.signals.push(motor_rpm);
    db.messages.push(inv);

    // 0x200 BMS_PackStatus (20 ms)
    let mut bms = MessageDef::new(0x200, "BMS_PackStatus", 8);
    bms.cycle_time_ms = Some(20);
    bms.transmitter = Some("BMS".to_string());
    let mut pack_temp = SignalDef::new("PackTemp", 0, 14);
    pack_temp.value_type = ValueType::Unsigned;
    pack_temp.factor = 0.01;
    pack_temp.offset = -40.0;
    pack_temp.unit = "°C".to_string();
    let mut pack_soc = SignalDef::new("PackSoC", 14, 10);
    pack_soc.factor = 0.1;
    pack_soc.unit = "%".to_string();
    let mut pack_v = SignalDef::new("PackVoltage", 24, 16);
    pack_v.byte_order = ByteOrder::LittleEndian;
    pack_v.factor = 0.1;
    pack_v.unit = "V".to_string();
    let fault_flag = SignalDef::new("FaultFlag", 40, 1);
    let contactor = SignalDef::new("ContactorClosed", 41, 1);
    bms.signals.push(pack_temp);
    bms.signals.push(pack_soc);
    bms.signals.push(pack_v);
    bms.signals.push(fault_flag);
    bms.signals.push(contactor);
    db.messages.push(bms);

    // 0x300 Chassis_Pedals (10 ms)
    let mut pedals = MessageDef::new(0x300, "Chassis_Pedals", 8);
    pedals.cycle_time_ms = Some(10);
    pedals.transmitter = Some("ESP".to_string());
    let mut brake_pedal = SignalDef::new("BrakePedal", 0, 12);
    brake_pedal.factor = 0.001;
    let mut accel_pedal = SignalDef::new("AccelPedal", 12, 12);
    accel_pedal.factor = 0.001;
    pedals.signals.push(brake_pedal);
    pedals.signals.push(accel_pedal);
    db.messages.push(pedals);

    // 0x310 Chassis_Lights (10 ms)
    let mut lights = MessageDef::new(0x310, "Chassis_Lights", 8);
    lights.cycle_time_ms = Some(10);
    lights.transmitter = Some("BCM".to_string());
    let brake_light = SignalDef::new("BrakeLight", 0, 1);
    lights.signals.push(brake_light);
    db.messages.push(lights);

    db.rebuild_node_links();
    db
}

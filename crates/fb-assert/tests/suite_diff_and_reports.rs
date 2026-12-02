use fb_assert::{
    AssertionOutcome, AssertionSpec, AssertionSuite, AssertionSuiteReport, AssertionVerdict,
    DiffOptions, EvalOptions, ViolationInterval, diff_has_regressions, diff_traces,
    diff_traces_with_options, ev600_reference_database, ev600_safety_suite, format_fbt_suite,
    parse_fbt_suite, parse_suite, run_suite, run_suite_on_series, to_html_report, to_junit_xml,
    to_markdown_summary, to_sarif_json,
};
use fb_core::{BusDatabase, BusFrame, SignalSeries, TraceLog};
use std::collections::BTreeMap;

/// Synthesize a realistic 2-second EV-600 5-message CAN trace with customizable faults.
#[derive(Default)]
struct Ev600FaultConfig {
    temp_spike_c: Option<f64>,
    brake_light_delay_ms: u64,
    freeze_alive_at_step: Option<u64>,
    vcu_jitter_ms_at_step: Option<(u64, u64)>,
    torque_offset_nm: f64,
    contactor_stays_closed_on_fault: bool,
    inject_bms_fault: bool,
    drop_id: Option<u32>,
    add_extra_id: Option<u32>,
    start_offset_ns: u64,
}

fn synth_ev600_trace(db: &BusDatabase, cfg: &Ev600FaultConfig) -> TraceLog {
    let m_vcu = db.find_message_by_id_any(0x100).unwrap();
    let m_inv = db.find_message_by_id_any(0x110).unwrap();
    let m_bms = db.find_message_by_id_any(0x200).unwrap();
    let m_ped = db.find_message_by_id_any(0x300).unwrap();
    let m_lgt = db.find_message_by_id_any(0x310).unwrap();

    let mut frames = Vec::new();
    let mut alive_counter: u8 = 0;

    // 2.0 seconds at 10ms base step (200 steps)
    for step in 0..=200u64 {
        let base_t = cfg.start_offset_ns + step * 10_000_000;
        let t_ms = step * 10;

        // Braking maneuver during [500ms, 900ms]
        let brake_pedal = if (500..900).contains(&t_ms) { 0.7 } else { 0.0 };
        let light_start = 500 + cfg.brake_light_delay_ms;
        let light_end = 900 + cfg.brake_light_delay_ms.min(60);
        let brake_light = if t_ms >= light_start && t_ms < light_end {
            1.0
        } else {
            0.0
        };

        // Smooth realistic torque ramp down during braking [500ms..580ms] (15 Nm per 10ms) and back up [900ms..980ms]
        let torque_req = if t_ms < 500 {
            120.0
        } else if t_ms <= 580 {
            (120.0 - ((t_ms - 500) as f64) * 1.5).max(0.0)
        } else if t_ms < 900 {
            0.0
        } else if t_ms <= 980 {
            (((t_ms - 900) as f64) * 1.5).min(120.0)
        } else {
            120.0
        };
        let actual_torque = torque_req + cfg.torque_offset_nm;
        let motor_rpm = 3200.0 + (step as f64) * 5.0;

        // VCU_DriveCmd (0x100, 10ms)
        if cfg.drop_id != Some(0x100) {
            let mut vcu_t = base_t;
            if let Some((j_step, j_ms)) = cfg.vcu_jitter_ms_at_step
                && step >= j_step
            {
                vcu_t += j_ms * 1_000_000;
            }
            let counter_val = if cfg.freeze_alive_at_step == Some(step) {
                alive_counter.wrapping_sub(1) & 0x0F
            } else {
                let c = alive_counter;
                alive_counter = (alive_counter + 1) & 0x0F;
                c
            };
            let mut v = BTreeMap::new();
            v.insert("TorqueRequest".to_string(), torque_req);
            v.insert("AliveCounter".to_string(), counter_val as f64);
            frames.push(fb_codec::encode_frame(m_vcu, &v, vcu_t, 0).unwrap());
        }

        // Inverter_Status (0x110, 10ms)
        if cfg.drop_id != Some(0x110) {
            let mut v = BTreeMap::new();
            v.insert("ActualTorque".to_string(), actual_torque);
            v.insert("MotorRPM".to_string(), motor_rpm);
            frames.push(fb_codec::encode_frame(m_inv, &v, base_t + 300_000, 0).unwrap());
        }

        // Chassis_Pedals (0x300, 10ms)
        if cfg.drop_id != Some(0x300) {
            let mut v = BTreeMap::new();
            v.insert("BrakePedal".to_string(), brake_pedal);
            v.insert(
                "AccelPedal".to_string(),
                if brake_pedal > 0.0 { 0.0 } else { 0.4 },
            );
            frames.push(fb_codec::encode_frame(m_ped, &v, base_t + 600_000, 0).unwrap());
        }

        // Chassis_Lights (0x310, 10ms)
        if cfg.drop_id != Some(0x310) {
            let mut v = BTreeMap::new();
            v.insert("BrakeLight".to_string(), brake_light);
            frames.push(fb_codec::encode_frame(m_lgt, &v, base_t + 900_000, 0).unwrap());
        }

        // BMS_PackStatus (0x200, 20ms)
        if step.is_multiple_of(2) && cfg.drop_id != Some(0x200) {
            let mut temp = 36.0 + (step as f64) * 0.01;
            if let Some(spike) = cfg.temp_spike_c
                && (1200..=1400).contains(&t_ms)
            {
                temp = spike;
            }
            let fault_flag = if cfg.inject_bms_fault && t_ms >= 1500 {
                1.0
            } else {
                0.0
            };
            let contactor_closed = if fault_flag > 0.5 && !cfg.contactor_stays_closed_on_fault {
                if t_ms >= 1520 { 0.0 } else { 1.0 }
            } else {
                1.0
            };
            let mut v = BTreeMap::new();
            v.insert("PackTemp".to_string(), temp);
            v.insert("PackSoC".to_string(), 78.5 - (step as f64) * 0.01);
            v.insert("PackVoltage".to_string(), 392.0);
            v.insert("FaultFlag".to_string(), fault_flag);
            v.insert("ContactorClosed".to_string(), contactor_closed);
            frames.push(fb_codec::encode_frame(m_bms, &v, base_t + 1_200_000, 0).unwrap());
        }

        if let Some(extra_id) = cfg.add_extra_id
            && step.is_multiple_of(5)
        {
            frames.push(BusFrame::can(
                base_t + 2_000_000,
                0,
                extra_id,
                &[1, 2, 3, 4],
            ));
        }
    }

    frames.sort_by_key(|f| f.timestamp_ns);
    TraceLog::from_frames("synthetic-ev600", frames)
}

/// Strict pure-Rust XML 1.0 well-formedness & structure validator for JUnit XML tests.
struct XmlValidationSummary {
    tag_counts: BTreeMap<String, usize>,
    root_tag: String,
    attrs_by_tag: Vec<(String, BTreeMap<String, String>)>,
}

fn validate_well_formed_xml(xml: &str) -> Result<XmlValidationSummary, String> {
    let mut s = xml.trim();
    if let Some(after_decl) = s.strip_prefix("<?xml") {
        let end = after_decl
            .find("?>")
            .ok_or("unterminated XML declaration")?;
        s = after_decl[end + 2..].trim();
    } else {
        return Err("missing <?xml declaration".to_string());
    }

    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<String> = Vec::new();
    let mut tag_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut root_tag = String::new();
    let mut attrs_by_tag = Vec::new();

    while i < bytes.len() {
        if bytes[i] == b'<' {
            if i + 1 >= bytes.len() {
                return Err("dangling '<' at end of XML".to_string());
            }
            if bytes[i + 1] == b'/' {
                // Closing tag
                let close = s[i + 2..].find('>').ok_or("unterminated closing tag")?;
                let name = s[i + 2..i + 2 + close].trim().to_string();
                let popped = stack
                    .pop()
                    .ok_or_else(|| format!("unexpected closing tag </{name}>"))?;
                if popped != name {
                    return Err(format!(
                        "mismatched tags: opened <{popped}> closed </{name}>"
                    ));
                }
                i += 2 + close + 1;
            } else {
                // Opening or self-closing tag
                let start = i + 1;
                let mut j = start;
                let mut in_quote: Option<u8> = None;
                while j < bytes.len() {
                    let b = bytes[j];
                    if let Some(q) = in_quote {
                        if b == q {
                            in_quote = None;
                        }
                    } else if b == b'"' || b == b'\'' {
                        in_quote = Some(b);
                    } else if b == b'>' {
                        break;
                    } else if b == b'<' {
                        return Err("unescaped '<' inside tag".to_string());
                    }
                    j += 1;
                }
                if j >= bytes.len() || in_quote.is_some() {
                    return Err("unterminated opening tag or quote".to_string());
                }
                let raw_tag = s[start..j].trim();
                let self_closing = raw_tag.ends_with('/');
                let header = if self_closing {
                    raw_tag[..raw_tag.len() - 1].trim()
                } else {
                    raw_tag
                };
                let mut parts = header.splitn(2, char::is_whitespace);
                let name = parts.next().unwrap_or("").to_string();
                if name.is_empty() {
                    return Err("empty tag name".to_string());
                }
                let attr_str = parts.next().unwrap_or("").trim();
                let attrs = parse_xml_attrs(attr_str)?;
                if root_tag.is_empty() {
                    root_tag = name.clone();
                }
                *tag_counts.entry(name.clone()).or_insert(0) += 1;
                attrs_by_tag.push((name.clone(), attrs));
                if !self_closing {
                    stack.push(name);
                }
                i = j + 1;
            }
        } else {
            // Text node: verify no bare '&' (must be entity reference) and no illegal control chars
            let b = bytes[i];
            if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r') {
                return Err(format!("illegal XML 1.0 control byte 0x{b:02X}"));
            }
            if b == b'>' {
                return Err("unescaped '>' in XML text".to_string());
            }
            if b == b'&' {
                let semi = s[i + 1..].find(';').ok_or("unescaped '&' in XML text")?;
                let ent = &s[i + 1..i + 1 + semi];
                if !matches!(ent, "amp" | "lt" | "gt" | "quot" | "apos") && !ent.starts_with('#') {
                    return Err(format!("unknown XML entity '&{ent};'"));
                }
                i += semi + 2;
            } else {
                i += 1;
            }
        }
    }

    if !stack.is_empty() {
        return Err(format!("unclosed XML tags: {stack:?}"));
    }
    if root_tag.is_empty() {
        return Err("empty XML document".to_string());
    }
    Ok(XmlValidationSummary {
        tag_counts,
        root_tag,
        attrs_by_tag,
    })
}

fn parse_xml_attrs(mut s: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    while !s.is_empty() {
        let eq = s
            .find('=')
            .ok_or_else(|| format!("malformed XML attr: {s}"))?;
        let key = s[..eq].trim().to_string();
        let rest = s[eq + 1..].trim_start();
        let quote = rest
            .as_bytes()
            .first()
            .copied()
            .filter(|&b| b == b'"' || b == b'\'')
            .ok_or("expected quoted XML attribute value")?;
        let after_q = &rest[1..];
        let close = after_q
            .find(quote as char)
            .ok_or("unterminated XML attribute value")?;
        let val = &after_q[..close];
        if val.contains('<') {
            return Err("unescaped '<' inside XML attribute".to_string());
        }
        map.insert(key, val.to_string());
        s = after_q[close + 1..].trim_start();
    }
    Ok(map)
}

#[test]
fn fbt_parser_handles_inline_multiline_attrs_descriptions_and_comments() {
    let src = r#"
# Fieldbench compliance suite
suite "EV-600 Bench #1 // Primary"
description "Full HIL suite"

// Inline assertion with attributes
assert "Thermal Limit" [unit="°C", severity="critical"]: always (BMS_PackStatus.PackTemp <= 60.0)

assert "Brake Latency" [unit="bool"]:
  description "Brake light must illuminate within 50ms # safety"
  always (
    rise(Chassis_Pedals.BrakePedal > 0.2)
    -> eventually[0ms, 50ms] (Chassis_Lights.BrakeLight == 1)
  )
"#;

    let suite = parse_fbt_suite(src).unwrap();
    assert_eq!(suite.name, "EV-600 Bench #1 // Primary");
    assert_eq!(suite.description, "Full HIL suite");
    assert_eq!(suite.assertions.len(), 2);
    assert_eq!(suite.assertions[0].unit.as_deref(), Some("°C"));
    assert_eq!(suite.assertions[0].severity.as_deref(), Some("critical"));
    assert_eq!(
        suite.assertions[1].description,
        "Brake light must illuminate within 50ms # safety"
    );
}

#[test]
fn fbt_formatter_roundtrips_ev600_safety_suite_losslessly() {
    let suite = ev600_safety_suite();
    assert!(suite.assertions.len() >= 12);
    let formatted = format_fbt_suite(&suite);
    let reparsed = parse_fbt_suite(&formatted).unwrap();
    assert_eq!(reparsed, suite);
}

#[test]
fn fbt_parser_reports_errors_on_invalid_syntax_and_formulas() {
    assert!(parse_fbt_suite("").is_err());
    assert!(parse_fbt_suite("random_junk").is_err());
    assert!(parse_fbt_suite("assert \"NoColon\" always (x < 1)").is_err());
    assert!(parse_fbt_suite("assert \"Empty\":\n").is_err());
    assert!(parse_fbt_suite("assert \"BadSTL\": always (x @@ 1)").is_err());
    assert!(parse_fbt_suite("suite \"A\"\nsuite \"B\"").is_err());
}

#[test]
fn parse_suite_autodetects_json_and_validates_stl_formulas() {
    let suite = ev600_safety_suite();
    let json = serde_json::to_string_pretty(&suite).unwrap();
    let loaded = parse_suite(&json).unwrap();
    assert_eq!(loaded, suite);

    let bad_json = r#"{"name":"Bad","assertions":[{"name":"X","formula":"a @@ b"}]}"#;
    assert!(parse_suite(bad_json).is_err());
}

#[test]
fn ev600_safety_suite_all_15_assertions_pass_on_clean_trace() {
    let db = ev600_reference_database();
    let trace = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            brake_light_delay_ms: 20,
            inject_bms_fault: true, // fault triggers at 1500ms and contactor opens cleanly at 1520ms!
            ..Default::default()
        },
    );
    let suite = ev600_safety_suite();
    let opts = EvalOptions {
        generated_at: Some("2026-12-02T00:00:00Z".to_string()),
        ..Default::default()
    };

    let report = run_suite(&suite, &db, &trace, &opts);
    assert_eq!(report.verdicts.len(), 15);
    for v in &report.verdicts {
        assert_eq!(
            v.outcome,
            AssertionOutcome::Pass,
            "expected '{}' to PASS, got {:?} (rho={}, violations={:?})",
            v.name,
            v.outcome,
            v.robustness,
            v.violations
        );
    }
    assert!(report.all_passed());
    assert_eq!(report.passed, 15);
    assert_eq!(report.failed, 0);
    assert_eq!(report.inconclusive, 0);
    assert_eq!(report.generated_at, "2026-12-02T00:00:00Z");
}

#[test]
fn ev600_safety_suite_catches_thermal_brake_alive_jitter_torque_and_interlock_faults() {
    let db = ev600_reference_database();
    let trace = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            temp_spike_c: Some(66.5),
            brake_light_delay_ms: 80, // exceeds 50ms limit!
            freeze_alive_at_step: Some(40),
            vcu_jitter_ms_at_step: Some((70, 5)), // 5ms jitter > 2ms!
            torque_offset_nm: 35.0,               // exceeds ±25 Nm!
            inject_bms_fault: true,
            contactor_stays_closed_on_fault: true, // interlock violation!
            ..Default::default()
        },
    );
    let suite = ev600_safety_suite();
    let report = run_suite(&suite, &db, &trace, &EvalOptions::default());

    assert!(!report.all_passed());
    assert!(report.failed >= 6);

    let outcome_of = |name: &str| {
        report
            .verdicts
            .iter()
            .find(|v| v.name == name)
            .unwrap_or_else(|| panic!("missing verdict {name}"))
            .outcome
    };

    assert_eq!(outcome_of("Pack Thermal Ceiling"), AssertionOutcome::Fail);
    assert_eq!(
        outcome_of("Brake Light Activation Latency"),
        AssertionOutcome::Fail
    );
    assert_eq!(
        outcome_of("Torque Tracking Tolerance"),
        AssertionOutcome::Fail
    );
    assert_eq!(
        outcome_of("Contactor Safety Interlock"),
        AssertionOutcome::Fail
    );
    assert_eq!(
        outcome_of("VCU Command Cycle Jitter"),
        AssertionOutcome::Fail
    );
    assert_eq!(
        outcome_of("VCU E2E Alive Counter Continuity"),
        AssertionOutcome::Fail
    );

    // Unfaulted checks remain Pass
    assert_eq!(
        outcome_of("HV Bus Voltage Envelope"),
        AssertionOutcome::Pass
    );
    assert_eq!(outcome_of("CAN0 Bus Load Ceiling"), AssertionOutcome::Pass);
    assert_eq!(
        outcome_of("Critical Heartbeat Presence"),
        AssertionOutcome::Pass
    );
}

#[test]
fn suite_marks_missing_signal_and_empty_trace_inconclusive() {
    let db = ev600_reference_database();
    let trace = synth_ev600_trace(&db, &Ev600FaultConfig::default());
    let suite = AssertionSuite {
        name: "Partial".to_string(),
        description: String::new(),
        assertions: vec![
            AssertionSpec::new("Valid", "always (BMS_PackStatus.PackTemp <= 60.0)"),
            AssertionSpec::new("MissingSignal", "always (NoSuchMsg.NoSuchSig <= 10.0)"),
            AssertionSpec::new("BadFormula", "always (x @@ 1)"),
        ],
    };

    let rep = run_suite(&suite, &db, &trace, &EvalOptions::default());
    assert_eq!(rep.passed, 1);
    assert_eq!(rep.failed, 0);
    assert_eq!(rep.inconclusive, 2);
    assert!(!rep.all_passed());

    // Empty trace => all inconclusive
    let empty_trace = TraceLog::from_frames("empty", Vec::new());
    let rep_empty = run_suite(&suite, &db, &empty_trace, &EvalOptions::default());
    assert_eq!(rep_empty.inconclusive, 3);
}

#[test]
fn run_suite_on_series_evaluates_without_raw_frames() {
    let mut series = BTreeMap::new();
    let mut s = SignalSeries::new("Battery.Temp", "°C");
    for i in 0..50u64 {
        s.push(i * 10_000_000, 35.0 + (i as f64) * 0.2, (35 + i) as i64);
    }
    series.insert(s.path.clone(), s);

    let suite = AssertionSuite {
        name: "Series Only".to_string(),
        description: String::new(),
        assertions: vec![
            AssertionSpec::new("Max Temp", "always (Battery.Temp <= 50.0)").with_unit("°C"),
            AssertionSpec::new("Tight Temp", "always (Battery.Temp <= 40.0)").with_unit("°C"),
        ],
    };
    let rep = run_suite_on_series(&suite, &series, &EvalOptions::default());
    assert_eq!(rep.passed, 1);
    assert_eq!(rep.failed, 1);
}

#[test]
fn trace_diff_identical_traces_reports_zero_drift_and_zero_regressions() {
    let db = ev600_reference_database();
    let trace = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            brake_light_delay_ms: 20,
            ..Default::default()
        },
    );
    let suite = ev600_safety_suite();
    let diff = diff_traces(&db, &trace, &trace, Some(&suite));

    assert!(diff.added_ids.is_empty());
    assert!(diff.removed_ids.is_empty());
    assert!(!diff_has_regressions(&diff));
    for sd in &diff.signal_diffs {
        assert!(
            sd.max_abs_diff < 1e-12,
            "non-zero diff on {}",
            sd.signal_path
        );
        assert!(sd.rmse < 1e-12);
    }
    for td in &diff.timing_diffs {
        assert!((td.baseline_avg_period_ms - td.candidate_avg_period_ms).abs() < 1e-12);
        assert!((td.baseline_max_jitter_ms - td.candidate_max_jitter_ms).abs() < 1e-12);
    }
    for ad in &diff.assertion_deltas {
        assert!(!ad.regressed);
        assert!(ad.delta.abs() < 1e-12);
    }
}

#[test]
fn trace_diff_catches_amplitude_drift_timing_jitter_and_dropped_or_added_ids() {
    let db = ev600_reference_database();
    let baseline = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            brake_light_delay_ms: 20,
            ..Default::default()
        },
    );
    let candidate = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            brake_light_delay_ms: 20,
            torque_offset_nm: 12.5,
            vcu_jitter_ms_at_step: Some((50, 4)),
            drop_id: Some(0x310),
            add_extra_id: Some(0x555),
            start_offset_ns: 900_000_000_000, // shifted start epoch!
            ..Default::default()
        },
    );

    let diff = diff_traces(&db, &baseline, &candidate, None);
    assert_eq!(diff.removed_ids, vec![0x310]);
    assert_eq!(diff.added_ids, vec![0x555]);
    assert!(diff_has_regressions(&diff));

    let torque_diff = diff
        .signal_diffs
        .iter()
        .find(|s| s.signal_path == "Inverter_Status.ActualTorque")
        .expect("torque diff");
    assert!((torque_diff.max_abs_diff - 12.5).abs() < 0.2);
    assert!((torque_diff.rmse - 12.5).abs() < 0.2);
    assert!((torque_diff.candidate_mean - torque_diff.baseline_mean - 12.5).abs() < 0.2);

    let vcu_timing = diff
        .timing_diffs
        .iter()
        .find(|t| t.message_id == 0x100)
        .expect("0x100 timing");
    assert!(vcu_timing.baseline_max_jitter_ms < 0.1);
    assert!((vcu_timing.candidate_max_jitter_ms - 4.0).abs() < 0.1);
}

#[test]
fn trace_diff_flags_pass_to_fail_and_safety_margin_erosion_regressions() {
    let db = ev600_reference_database();
    let baseline = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            brake_light_delay_ms: 20,
            temp_spike_c: Some(45.0), // margin +15°C on PackTemp <= 60
            torque_offset_nm: 2.0,    // margin +23 Nm on |diff| <= 25
            ..Default::default()
        },
    );
    let candidate = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            brake_light_delay_ms: 20,
            temp_spike_c: Some(55.0), // STILL PASSES (+5°C), but lost 67% safety margin -> REGRESSED!
            torque_offset_nm: 30.0,   // FLIPPED Pass -> Fail (-5 Nm) -> REGRESSED!
            ..Default::default()
        },
    );

    let suite = AssertionSuite {
        name: "Margin Check".to_string(),
        description: String::new(),
        assertions: vec![
            AssertionSpec::new("Thermal", "always (BMS_PackStatus.PackTemp <= 60.0)"),
            AssertionSpec::new(
                "Torque",
                "always (abs(Inverter_Status.ActualTorque - VCU_DriveCmd.TorqueRequest) <= 25.0)",
            ),
            AssertionSpec::new("Voltage", "always (BMS_PackStatus.PackVoltage >= 300.0)"),
        ],
    };

    let diff = diff_traces_with_options(
        &db,
        &baseline,
        &candidate,
        Some(&suite),
        &DiffOptions::default(),
    );
    assert!(diff_has_regressions(&diff));

    let thermal = diff
        .assertion_deltas
        .iter()
        .find(|d| d.name == "Thermal")
        .unwrap();
    assert!(
        thermal.regressed,
        "67% safety margin drop should flag regression"
    );
    assert!((thermal.delta - (-10.0)).abs() < 0.2);

    let torque = diff
        .assertion_deltas
        .iter()
        .find(|d| d.name == "Torque")
        .unwrap();
    assert!(torque.regressed, "Pass->Fail flip must flag regression");
    assert!(torque.baseline_robustness > 0.0 && torque.candidate_robustness < 0.0);

    let volt = diff
        .assertion_deltas
        .iter()
        .find(|d| d.name == "Voltage")
        .unwrap();
    assert!(!volt.regressed, "unchanged assertion must not regress");
}

#[test]
fn junit_xml_report_is_strictly_well_formed_with_matching_counts() {
    let db = ev600_reference_database();
    let trace = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            temp_spike_c: Some(65.0),
            brake_light_delay_ms: 80,
            ..Default::default()
        },
    );
    let mut suite = ev600_safety_suite();
    suite.assertions.push(AssertionSpec::new(
        "Missing & Special <Signal>",
        "always (Missing.Signal <= 10.0)",
    ));

    let report = run_suite(&suite, &db, &trace, &EvalOptions::default());
    let xml = to_junit_xml(&report);
    let parsed =
        validate_well_formed_xml(&xml).unwrap_or_else(|e| panic!("invalid XML: {e}\n{xml}"));

    assert_eq!(parsed.root_tag, "testsuites");
    assert_eq!(
        parsed.tag_counts.get("testcase").copied(),
        Some(report.verdicts.len())
    );
    assert_eq!(
        parsed.tag_counts.get("failure").copied(),
        Some(report.failed)
    );
    assert_eq!(
        parsed.tag_counts.get("skipped").copied(),
        Some(report.inconclusive)
    );

    // Verify testsuite attributes match report counts
    let (_, ts_attrs) = parsed
        .attrs_by_tag
        .iter()
        .find(|(tag, _)| tag == "testsuite")
        .unwrap();
    assert_eq!(
        ts_attrs.get("tests").unwrap(),
        &report.verdicts.len().to_string()
    );
    assert_eq!(
        ts_attrs.get("failures").unwrap(),
        &report.failed.to_string()
    );
    assert_eq!(
        ts_attrs.get("skipped").unwrap(),
        &report.inconclusive.to_string()
    );
}

#[test]
fn junit_xml_escapes_hostile_chars_and_strips_control_bytes() {
    let report = AssertionSuiteReport {
        suite_name: "Suite <A & \"B\"> 'C'\x00\x07".to_string(),
        generated_at: "2026-12-02T00:00:00Z".to_string(),
        trace_duration_ns: 1_000_000_000,
        frame_count: 100,
        passed: 0,
        failed: 1,
        inconclusive: 0,
        total_eval_us: 250,
        verdicts: vec![AssertionVerdict {
            name: "Check <x & y> \"quoted\" 's'\x01".to_string(),
            formula: "always (x < 10 && y > 5)".to_string(),
            description: "desc".to_string(),
            outcome: AssertionOutcome::Fail,
            robustness: -2.5,
            worst_time_ns: Some(500_000_000),
            unit: Some("°C".to_string()),
            violations: vec![ViolationInterval {
                start_ns: 400_000_000,
                end_ns: 600_000_000,
                min_robustness: -2.5,
                worst_time_ns: 500_000_000,
                blame: "x=12.50 > 10 & <bad>\x02".to_string(),
            }],
            eval_time_us: 250,
            sample_count: 100,
        }],
    };
    let xml = to_junit_xml(&report);
    validate_well_formed_xml(&xml).unwrap_or_else(|e| panic!("XML failed validation: {e}\n{xml}"));
    assert!(!xml.contains('\x00'));
    assert!(!xml.contains('\x07'));
    assert!(xml.contains("&lt;A &amp; &quot;B&quot;&gt;"));
}

#[test]
fn sarif_json_report_conforms_to_sarif_2_1_0_schema() {
    let db = ev600_reference_database();
    let trace = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            temp_spike_c: Some(67.0),
            brake_light_delay_ms: 20,
            ..Default::default()
        },
    );
    let mut suite = ev600_safety_suite();
    suite.assertions.push(AssertionSpec::new(
        "Inconclusive Probe",
        "always (Unknown.Sig > 0)",
    ));

    let report = run_suite(&suite, &db, &trace, &EvalOptions::default());
    let sarif_str = to_sarif_json(&report);
    let val: serde_json::Value = serde_json::from_str(&sarif_str).expect("valid SARIF JSON");

    assert_eq!(val["version"], "2.1.0");
    assert_eq!(
        val["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );

    let runs = val["runs"].as_array().expect("runs array");
    assert_eq!(runs.len(), 1);
    let run = &runs[0];
    assert_eq!(run["tool"]["driver"]["name"], "Fieldbench STL Engine");
    assert_eq!(
        run["tool"]["driver"]["rules"].as_array().unwrap().len(),
        report.verdicts.len()
    );
    let results = run["results"].as_array().expect("results array");
    assert_eq!(results.len(), report.failed + report.inconclusive);

    let err_count = results.iter().filter(|r| r["level"] == "error").count();
    let warn_count = results.iter().filter(|r| r["level"] == "warning").count();
    assert_eq!(err_count, report.failed);
    assert_eq!(warn_count, report.inconclusive);
    assert_eq!(run["invocations"][0]["executionSuccessful"], false);
}

#[test]
fn html_report_renders_dark_chassis_inline_svg_waveforms_and_violation_bands() {
    let db = ev600_reference_database();
    let trace = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            temp_spike_c: Some(66.0),
            brake_light_delay_ms: 20,
            ..Default::default()
        },
    );
    let series = fb_codec::extract_signal_series(&db, &trace.frames);
    let suite = ev600_safety_suite();
    let report = run_suite(&suite, &db, &trace, &EvalOptions::default());

    let html = to_html_report(&report, &series);
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("#0D1014"));
    assert!(html.contains("#22D3EE"));
    assert!(html.contains("#FB7185"));
    assert!(html.contains("<svg class=\"scope-svg\""));
    assert!(html.contains("<polyline "));
    assert!(html.contains("rgba(251,113,133,0.24)")); // red violation band
    assert!(html.contains("stroke-dasharray=\"4,3\"")); // worst-time cursor
    assert!(html.contains("Pack Thermal Ceiling"));
}

#[test]
fn html_report_neutralizes_xss_payloads_in_all_user_fields() {
    let xss = "<script>alert('xss')</script><img src=x onerror=alert(1)>";
    let report = AssertionSuiteReport {
        suite_name: format!("Suite {xss}"),
        generated_at: "2026-12-02T00:00:00Z".to_string(),
        trace_duration_ns: 500_000_000,
        frame_count: 50,
        passed: 0,
        failed: 1,
        inconclusive: 0,
        total_eval_us: 100,
        verdicts: vec![AssertionVerdict {
            name: format!("Assert {xss}"),
            formula: format!("always (PackTemp <= 60.0) // {xss}"),
            description: format!("Desc {xss}"),
            outcome: AssertionOutcome::Fail,
            robustness: -4.2,
            worst_time_ns: Some(250_000_000),
            unit: Some(format!("°C {xss}")),
            violations: vec![ViolationInterval {
                start_ns: 200_000_000,
                end_ns: 300_000_000,
                min_robustness: -4.2,
                worst_time_ns: 250_000_000,
                blame: format!("Blame {xss}"),
            }],
            eval_time_us: 100,
            sample_count: 50,
        }],
    };
    let mut series = BTreeMap::new();
    let mut s = SignalSeries::new(format!("Sig {xss}"), "V");
    s.push(0, 1.0, 1);
    s.push(500_000_000, 2.0, 2);
    series.insert(s.path.clone(), s);

    let html = to_html_report(&report, &series);
    assert!(!html.contains("<script>alert"));
    assert!(!html.contains("<img src=x"));
    assert!(html.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
}

#[test]
fn markdown_summary_escapes_pipes_and_lists_failure_details() {
    let report = AssertionSuiteReport {
        suite_name: "CI | Suite".to_string(),
        generated_at: "2026-12-02T00:00:00Z".to_string(),
        trace_duration_ns: 1_500_000_000,
        frame_count: 300,
        passed: 1,
        failed: 1,
        inconclusive: 0,
        total_eval_us: 1200,
        verdicts: vec![
            AssertionVerdict {
                name: "Safe | Voltage".to_string(),
                formula: "always (V <= 450)".to_string(),
                description: String::new(),
                outcome: AssertionOutcome::Pass,
                robustness: 50.0,
                worst_time_ns: None,
                unit: Some("V".to_string()),
                violations: Vec::new(),
                eval_time_us: 500,
                sample_count: 150,
            },
            AssertionVerdict {
                name: "Thermal | Ceiling".to_string(),
                formula: "always (T <= 60)".to_string(),
                description: String::new(),
                outcome: AssertionOutcome::Fail,
                robustness: -3.5,
                worst_time_ns: Some(800_000_000),
                unit: Some("°C".to_string()),
                violations: vec![ViolationInterval {
                    start_ns: 750_000_000,
                    end_ns: 850_000_000,
                    min_robustness: -3.5,
                    worst_time_ns: 800_000_000,
                    blame: "T=63.50 exceeded limit 60.00 | critical".to_string(),
                }],
                eval_time_us: 700,
                sample_count: 150,
            },
        ],
    };

    let md = to_markdown_summary(&report);
    assert!(md.contains("(FAIL)"));
    assert!(md.contains("Safe \\| Voltage"));
    assert!(md.contains("Thermal \\| Ceiling"));
    assert!(md.contains("### Failure Details"));
    assert!(md.contains("T=63.50 exceeded limit 60.00"));
}

#[test]
fn fbt_parser_accepts_suite_without_header_and_multiline_escape_sequences() {
    let src = r#"
assert "Line \"Quoted\"":
  description "Escaped\tTab\\Backslash"
  always (a <= 10)
"#;
    let suite = parse_fbt_suite(src).unwrap();
    assert_eq!(suite.name, "Unnamed Suite");
    assert_eq!(suite.assertions.len(), 1);
    assert_eq!(suite.assertions[0].name, "Line \"Quoted\"");
    assert_eq!(suite.assertions[0].description, "Escaped\tTab\\Backslash");
}

#[test]
fn fbt_parser_handles_description_after_formula_and_inside_attrs() {
    let src = r#"
suite "Meta"
assert "AttrDesc" [description="From attr", unit="V"]: always (v >= 0)
assert "PostDesc":
  always (v <= 500)
  description "Placed after formula"
"#;
    let suite = parse_fbt_suite(src).unwrap();
    assert_eq!(suite.assertions[0].description, "From attr");
    assert_eq!(suite.assertions[0].unit.as_deref(), Some("V"));
    assert_eq!(suite.assertions[1].description, "Placed after formula");
}

#[test]
fn trace_diff_handles_empty_baseline_and_empty_candidate_safely() {
    let db = ev600_reference_database();
    let empty = TraceLog::from_frames("empty", Vec::new());
    let populated = synth_ev600_trace(&db, &Ev600FaultConfig::default());

    let d1 = diff_traces(&db, &empty, &populated, None);
    assert_eq!(d1.baseline_frames, 0);
    assert_eq!(d1.added_ids.len(), 5);
    assert!(d1.removed_ids.is_empty());

    let d2 = diff_traces(&db, &populated, &empty, None);
    assert_eq!(d2.candidate_frames, 0);
    assert_eq!(d2.removed_ids.len(), 5);
    assert!(diff_has_regressions(&d2));
}

#[test]
fn trace_diff_small_noise_and_margin_improvement_do_not_flag_regression() {
    let db = ev600_reference_database();
    let baseline = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            temp_spike_c: Some(45.0), // margin +15°C
            torque_offset_nm: 8.0,    // margin +17 Nm
            ..Default::default()
        },
    );
    let candidate = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            temp_spike_c: Some(45.5), // margin +14.5°C (only 3.3% drop < 10% threshold -> NOT regressed)
            torque_offset_nm: 2.0,    // margin +23 Nm (IMPROVED -> NOT regressed)
            ..Default::default()
        },
    );

    let suite = AssertionSuite {
        name: "Noise Check".to_string(),
        description: String::new(),
        assertions: vec![
            AssertionSpec::new("Thermal", "always (BMS_PackStatus.PackTemp <= 60.0)"),
            AssertionSpec::new(
                "Torque",
                "always (abs(Inverter_Status.ActualTorque - VCU_DriveCmd.TorqueRequest) <= 25.0)",
            ),
        ],
    };

    let diff = diff_traces(&db, &baseline, &candidate, Some(&suite));
    assert!(!diff_has_regressions(&diff));
    assert!(diff.assertion_deltas.iter().all(|d| !d.regressed));
}

#[test]
fn trace_diff_failing_margin_getting_worse_flags_regression() {
    let db = ev600_reference_database();
    let baseline = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            temp_spike_c: Some(62.0), // already failing (-2°C)
            ..Default::default()
        },
    );
    let candidate = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            temp_spike_c: Some(68.0), // worse failure (-8°C) -> REGRESSED!
            ..Default::default()
        },
    );
    let suite = AssertionSuite {
        name: "Fail-Worse".to_string(),
        description: String::new(),
        assertions: vec![AssertionSpec::new(
            "Thermal",
            "always (BMS_PackStatus.PackTemp <= 60.0)",
        )],
    };
    let diff = diff_traces(&db, &baseline, &candidate, Some(&suite));
    assert!(diff_has_regressions(&diff));
    assert!(diff.assertion_deltas[0].regressed);
    assert!(diff.assertion_deltas[0].delta < -5.0);
}

#[test]
fn sarif_all_pass_sets_execution_successful_true_and_zero_results() {
    let db = ev600_reference_database();
    let trace = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            brake_light_delay_ms: 20,
            ..Default::default()
        },
    );
    let suite = ev600_safety_suite();
    let report = run_suite(&suite, &db, &trace, &EvalOptions::default());
    assert!(report.all_passed());

    let val: serde_json::Value = serde_json::from_str(&to_sarif_json(&report)).unwrap();
    assert_eq!(val["version"], "2.1.0");
    assert_eq!(
        val["runs"][0]["invocations"][0]["executionSuccessful"],
        true
    );
    assert_eq!(val["runs"][0]["results"].as_array().unwrap().len(), 0);
    assert_eq!(
        val["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        15
    );
}

#[test]
fn html_report_renders_without_series_and_for_large_downsampled_series() {
    let mut s = SignalSeries::new("Motor.RPM", "rpm");
    for i in 0..1200u64 {
        s.push(
            i * 1_000_000,
            1000.0 + ((i as f64) * 0.05).sin() * 500.0,
            i as i64,
        );
    }
    let mut series = BTreeMap::new();
    series.insert(s.path.clone(), s);

    let suite = AssertionSuite {
        name: "Large Plot".to_string(),
        description: String::new(),
        assertions: vec![AssertionSpec::new(
            "RPM Bound",
            "always (Motor.RPM <= 2000.0)",
        )],
    };
    let rep = run_suite_on_series(&suite, &series, &EvalOptions::default());
    let html_large = to_html_report(&rep, &series);
    assert!(html_large.contains("<svg class=\"scope-svg\""));
    assert!(html_large.contains("<polyline "));

    // Empty series map still renders valid SVG timeline cleanly
    let empty_series = BTreeMap::new();
    let html_empty = to_html_report(&rep, &empty_series);
    assert!(html_empty.contains("<svg class=\"scope-svg\""));
}

#[test]
fn markdown_summary_all_pass_omits_failure_details_section() {
    let db = ev600_reference_database();
    let trace = synth_ev600_trace(
        &db,
        &Ev600FaultConfig {
            brake_light_delay_ms: 20,
            ..Default::default()
        },
    );
    let report = run_suite(&ev600_safety_suite(), &db, &trace, &EvalOptions::default());
    let md = to_markdown_summary(&report);
    assert!(md.contains("(PASS)"));
    assert!(!md.contains("### Failure Details"));
    assert!(md.contains("Pack Thermal Ceiling"));
}

use crate::cmd_diag::synthesize_firmware_image;
use crate::output::{
    CliOutcome, CliResult, ev600_platform_safety_suite, ev600_unified_database, print_json,
    write_bytes_atomic_parent, write_text_file,
};
use clap::Args;
use fb_assert::{
    EvalOptions, diff_has_regressions, diff_traces, format_fbt_suite, run_suite, to_html_report,
    to_junit_xml, to_markdown_summary, to_sarif_json,
};
use fb_codec::{
    extract_signal_series, read_asc, read_blf, read_mf4_can, write_asc, write_blf, write_mf4_can,
};
use fb_core::{BusFrame, FbError, FbResult, LintSeverity, SimConfig, TraceLog};
use fb_diag::{
    DEFAULT_FLASH_BASE, IsoTpEcuTransport, UdsClient, VirtualEcu, XorRotateSecurityAlgo,
};
use fb_schema::{SchemaFormat, analyze_schedulability, export_format, lint_database};
use fb_sim::{Ev600Scenario, run_ev600_simulation};
use serde_json::json;
use std::fmt::Write as _;
use std::path::PathBuf;

#[derive(Args, Debug)]
pub struct DemoArgs {
    /// Output directory for all generated databases, logs, flash traces, and CI compliance reports
    #[arg(long, default_value = "./fieldbench-demo")]
    pub out_dir: PathBuf,
    /// Emit structured JSON summary
    #[arg(long)]
    pub json: bool,
}

fn verify_frames_bit_exact(
    label: &str,
    expected: &[BusFrame],
    actual: &[BusFrame],
) -> FbResult<()> {
    if expected.len() != actual.len() {
        return Err(FbError::Codec(format!(
            "{label} round-trip frame count mismatch: wrote {}, read {}",
            expected.len(),
            actual.len()
        )));
    }
    for (idx, (a, b)) in expected.iter().zip(actual.iter()).enumerate() {
        if a.id != b.id
            || a.extended != b.extended
            || a.fd != b.fd
            || a.len != b.len
            || a.payload() != b.payload()
        {
            return Err(FbError::Codec(format!(
                "{label} round-trip mismatch at frame {idx}: wrote id=0x{:X} len={}, read id=0x{:X} len={}",
                a.id, a.len, b.id, b.len
            )));
        }
    }
    Ok(())
}

pub fn run(args: DemoArgs) -> CliResult {
    let out_dir = &args.out_dir;
    std::fs::create_dir_all(out_dir)?;

    let mut artifacts: Vec<String> = Vec::new();
    let mut record = |name: &str| {
        artifacts.push(out_dir.join(name).display().to_string());
    };

    // 1. Export EV-600 DBC + ARXML + lint & Tindell-Davis schedulability
    let db = ev600_unified_database();
    let dbc_text = export_format(&db, SchemaFormat::Dbc)?;
    let arxml_text = export_format(&db, SchemaFormat::Arxml)?;
    write_text_file(&out_dir.join("ev600.dbc"), &dbc_text)?;
    record("ev600.dbc");
    write_text_file(&out_dir.join("ev600.arxml"), &arxml_text)?;
    record("ev600.arxml");

    let lint_findings = lint_database(&db);
    let lint_errors = lint_findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Error)
        .count();
    let sched_rows = analyze_schedulability(&db);
    let all_schedulable = sched_rows.iter().all(|r| r.schedulable);
    let total_bus_load: f64 = sched_rows.iter().map(|r| r.utilization_pct).sum();
    let total_signals: usize = db.messages.iter().map(|m| m.signals.len()).sum();

    if lint_errors > 0 || !all_schedulable {
        return Err(FbError::Validation(format!(
            "EV-600 reference schema check failed: {lint_errors} lint errors, schedulable={all_schedulable}"
        )));
    }

    // 2. Simulate 6-ECU EV-600 NormalDriveCycle (6s) AND ThermalOverload (6s)
    let sim_cfg = SimConfig {
        duration_ms: 6_000,
        ..SimConfig::default()
    };
    let normal_run = run_ev600_simulation(Ev600Scenario::NormalDriveCycle, sim_cfg.clone())?;
    let thermal_run = run_ev600_simulation(Ev600Scenario::ThermalOverload, sim_cfg)?;

    // 3. Write real .mf4, .blf, and .asc logs AND verify bit-exact re-read
    let mf4_bytes = write_mf4_can(&normal_run.frames)?;
    let blf_bytes = write_blf(&normal_run.frames)?;
    let asc_text = write_asc(&normal_run.frames);

    write_bytes_atomic_parent(&out_dir.join("ev600_normal.mf4"), &mf4_bytes)?;
    record("ev600_normal.mf4");
    write_bytes_atomic_parent(&out_dir.join("ev600_normal.blf"), &blf_bytes)?;
    record("ev600_normal.blf");
    write_text_file(&out_dir.join("ev600_normal.asc"), &asc_text)?;
    record("ev600_normal.asc");

    let thermal_blf_bytes = write_blf(&thermal_run.frames)?;
    write_bytes_atomic_parent(
        &out_dir.join("ev600_thermal_overload.blf"),
        &thermal_blf_bytes,
    )?;
    record("ev600_thermal_overload.blf");

    let reread_mf4 = read_mf4_can(&mf4_bytes)?;
    let reread_blf = read_blf(&blf_bytes)?;
    let reread_asc = read_asc(&asc_text)?;
    verify_frames_bit_exact("MF4", &normal_run.frames, &reread_mf4.frames)?;
    verify_frames_bit_exact("BLF", &normal_run.frames, &reread_blf.frames)?;
    verify_frames_bit_exact("ASC", &normal_run.frames, &reread_asc.frames)?;

    // 4. Evaluate 15-rule EV-600 STL safety suite on Normal (15/15 PASS) & ThermalOverload (FAIL) + diff
    let suite = ev600_platform_safety_suite();
    let fbt_text = format_fbt_suite(&suite);
    write_text_file(&out_dir.join("ev600_safety.fbt"), &fbt_text)?;
    record("ev600_safety.fbt");

    let mut eval_opts = EvalOptions::default().with_dt_ms(10.0);
    eval_opts.nominal_bitrate = db.nominal_bitrate;
    eval_opts.data_bitrate = db.data_bitrate;

    let normal_trace = TraceLog::from_frames("sim", normal_run.frames.clone());
    let thermal_trace = TraceLog::from_frames("sim", thermal_run.frames.clone());

    let normal_report = run_suite(&suite, &db, &normal_trace, &eval_opts);
    let thermal_report = run_suite(&suite, &db, &thermal_trace, &eval_opts);

    let pack_temp_violated = thermal_report.verdicts.iter().any(|v| {
        v.name == "Pack Thermal Ceiling"
            && v.outcome == fb_core::AssertionOutcome::Fail
            && !v.violations.is_empty()
    });

    let trace_diff = diff_traces(&db, &normal_trace, &thermal_trace, Some(&suite));
    let regressed_count = trace_diff
        .assertion_deltas
        .iter()
        .filter(|d| d.regressed)
        .count();
    let _has_reg = diff_has_regressions(&trace_diff);

    // 5. Run 64 KiB ISO-TP CAN-FD UDS firmware flash against virtual BMS ECU
    let fw_image = synthesize_firmware_image(64 * 1024, 0xDE00_6400);
    let mut uds = UdsClient::new(IsoTpEcuTransport::can_fd(VirtualEcu::ev600_bms()));
    let algo = XorRotateSecurityAlgo::ev600();
    let flash_report = uds.flash_firmware(DEFAULT_FLASH_BASE, &fw_image, 1024, 1, &algo)?;
    let flash_trace_bytes = write_blf(&uds.transport().to_trace_log().frames)?;
    write_bytes_atomic_parent(&out_dir.join("bms_flash.blf"), &flash_trace_bytes)?;
    record("bms_flash.blf");

    // 6. Write report.junit.xml, report.sarif.json, report.html, and summary.md
    let junit_xml = to_junit_xml(&thermal_report);
    let sarif_json = to_sarif_json(&thermal_report);
    let thermal_series = extract_signal_series(&db, &thermal_trace.frames);
    let html_report = to_html_report(&thermal_report, &thermal_series);

    write_text_file(&out_dir.join("report.junit.xml"), &junit_xml)?;
    record("report.junit.xml");
    write_text_file(&out_dir.join("report.sarif.json"), &sarif_json)?;
    record("report.sarif.json");
    write_text_file(&out_dir.join("report.html"), &html_report)?;
    record("report.html");

    let mut summary_md = String::new();
    let _ = writeln!(summary_md, "# Fieldbench EV-600 End-to-End Demo Summary\n");
    let _ = writeln!(summary_md, "## 1. Schema & Schedulability (`fb-schema`)");
    let _ = writeln!(
        summary_md,
        "- Database: `{}` ({} messages, {} signals, {} ECUs)",
        db.name,
        db.messages.len(),
        total_signals,
        db.nodes.len()
    );
    let _ = writeln!(
        summary_md,
        "- Static Lint (`FB001`-`FB015`): **{} errors** | Tindell-Davis WCRT: **100% schedulable** ({:.2}% total bus load)\n",
        lint_errors, total_bus_load
    );
    let _ = writeln!(
        summary_md,
        "## 2. 6-ECU Digital Twin & Binary Logs (`fb-sim` + `fb-codec`)"
    );
    let _ = writeln!(
        summary_md,
        "- `NormalDriveCycle` (6.0 s): **{} frames** | final speed `{:.1} km/h`, PackTemp `{:.1} degC`, SoC `{:.2}%`",
        normal_run.frames.len(),
        normal_run.final_state.vehicle_speed_kmh,
        normal_run.final_state.pack_temp_c,
        normal_run.final_state.soc_pct
    );
    let _ = writeln!(
        summary_md,
        "- `ThermalOverload` (6.0 s): **{} frames** | final PackTemp `{:.1} degC`, ThermalDerate `{}`",
        thermal_run.frames.len(),
        thermal_run.final_state.pack_temp_c,
        thermal_run.final_state.thermal_derate
    );
    let _ = writeln!(
        summary_md,
        "- Bit-exact log round-trip verified across **MF4** (`{} B`), **BLF** (`{} B`), and **ASC** (`{} B`).\n",
        mf4_bytes.len(),
        blf_bytes.len(),
        asc_text.len()
    );
    let _ = writeln!(
        summary_md,
        "## 3. 15-Rule STL Safety Suite & Regression Diff (`fb-assert`)"
    );
    let _ = writeln!(
        summary_md,
        "- `NormalDriveCycle`: **{}/{} PASS** ({} failed)",
        normal_report.passed,
        normal_report.verdicts.len(),
        normal_report.failed
    );
    let _ = writeln!(
        summary_md,
        "- `ThermalOverload`: **{}/{} PASS**, **{} FAIL** (PackTemp > 60 degC detected: **{}**)",
        thermal_report.passed,
        thermal_report.verdicts.len(),
        thermal_report.failed,
        if pack_temp_violated { "YES" } else { "NO" }
    );
    let _ = writeln!(
        summary_md,
        "- Regression Diff (`Normal` vs `ThermalOverload`): **{} regressed assertions**, **{} compared signals**\n",
        regressed_count,
        trace_diff.signal_diffs.len()
    );
    let _ = writeln!(
        summary_md,
        "## 4. ISO 14229-1 + ISO-TP CAN-FD Firmware Flash (`fb-diag`)"
    );
    let _ = writeln!(
        summary_md,
        "- Target: `EV600-BMS` (`0x08000000`) | Transferred: **{} bytes** ({} blocks) | Wire frames: **{}** | CRC-32: `0x{:08X}` [VERIFIED]\n",
        flash_report.bytes_flashed,
        flash_report.blocks_transferred,
        flash_report.wire_frames_used,
        flash_report.crc32
    );
    let _ = writeln!(summary_md, "## 5. ThermalOverload Assertion Breakdown\n");
    summary_md.push_str(&to_markdown_summary(&thermal_report));

    write_text_file(&out_dir.join("summary.md"), &summary_md)?;
    record("summary.md");

    let flash_crc32_hex = format!("0x{:08X}", flash_report.crc32);

    if args.json {
        let dto = json!({
            "out_dir": out_dir.display().to_string(),
            "schema_messages": db.messages.len(),
            "schema_signals": total_signals,
            "schema_lint_errors": lint_errors,
            "schema_all_schedulable": all_schedulable,
            "schema_bus_load_pct": total_bus_load,
            "normal_frames": normal_run.frames.len(),
            "thermal_frames": thermal_run.frames.len(),
            "log_roundtrip_verified": true,
            "normal_passed": normal_report.passed,
            "normal_failed": normal_report.failed,
            "thermal_passed": thermal_report.passed,
            "thermal_failed": thermal_report.failed,
            "thermal_pack_temp_violation_detected": pack_temp_violated,
            "trace_diff_regressions": regressed_count,
            "flash_bytes": flash_report.bytes_flashed,
            "flash_blocks": flash_report.blocks_transferred,
            "flash_wire_frames": flash_report.wire_frames_used,
            "flash_crc32_hex": flash_crc32_hex,
            "artifacts": artifacts,
        });
        print_json(&dto)?;
    } else {
        println!("Fieldbench EV-600 Flagship End-to-End Demo Complete!");
        println!("  Output Directory : {}", out_dir.display());
        println!(
            "  [1/6] Schema     : {} msgs, {} signals | 0 lint errors | 100% schedulable ({:.2}% load)",
            db.messages.len(),
            total_signals,
            total_bus_load
        );
        println!(
            "  [2/6] Simulation : NormalDriveCycle={} frames | ThermalOverload={} frames",
            normal_run.frames.len(),
            thermal_run.frames.len()
        );
        println!(
            "  [3/6] Binary Logs: MF4 ({} B), BLF ({} B), ASC ({} B) — bit-exact re-read VERIFIED",
            mf4_bytes.len(),
            blf_bytes.len(),
            asc_text.len()
        );
        println!(
            "  [4/6] STL Suite  : Normal {}/15 PASS | ThermalOverload {}/15 PASS ({} FAIL, PackTemp>60C caught={}) | Diff regressions={}",
            normal_report.passed,
            thermal_report.passed,
            thermal_report.failed,
            pack_temp_violated,
            regressed_count
        );
        println!(
            "  [5/6] UDS Flash  : 64 KiB CAN-FD ISO-TP flash to EV600-BMS ({} blocks, {} wire frames, CRC-32={}) VERIFIED",
            flash_report.blocks_transferred, flash_report.wire_frames_used, flash_crc32_hex
        );
        println!(
            "  [6/6] CI Reports : report.junit.xml, report.sarif.json, report.html, summary.md ({} files total)",
            artifacts.len()
        );
    }

    Ok(CliOutcome::Ok)
}

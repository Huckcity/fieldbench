//! Comprehensive native integration test suite covering every method and engine
//! binding exposed by `FieldbenchSession` (`crates/fb-wasm`).

use fb_core::{AssertionOutcome, LicenseTier, LintSeverity};
use fb_wasm::presets::{default_ev600_capl_source, default_ev600_fbs_source};
use fb_wasm::{FieldbenchSession, fieldbench_version};

#[test]
fn test_new_and_version() {
    let session = FieldbenchSession::new();
    assert_eq!(session.version(), fb_core::FIELDBENCH_VERSION);
    assert_eq!(fieldbench_version(), fb_core::FIELDBENCH_VERSION);
    assert_eq!(session.db.messages.len(), 12);
    assert_eq!(session.db.nodes.len(), 6);
    assert_eq!(session.license_status.tier, LicenseTier::Free);
    assert!(!session.license_status.valid);
    assert!(session.baseline_trace.is_none());
}

#[test]
fn test_load_ev600_demo_passes_all_15_stl_assertions() {
    let mut session = FieldbenchSession::new();
    let snap = session.load_ev600_demo().expect("load_ev600_demo succeeds");

    assert_eq!(snap.db_summary.node_count, 6);
    assert_eq!(snap.db_summary.message_count, 12);
    assert!(snap.db_summary.signal_count >= 80);
    assert!(snap.db_summary.did_count >= 5);

    // Zero lint errors on canonical EV-600 database
    let lint_errors: Vec<_> = snap
        .lint_findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Error)
        .collect();
    assert!(
        lint_errors.is_empty(),
        "unexpected EV-600 lint errors: {lint_errors:?}"
    );
    assert!(!snap.schedulability.is_empty());
    assert!(
        snap.schedulability.iter().all(|r| r.schedulable),
        "all EV-600 cyclic messages must be schedulable"
    );

    // 6-second NormalDriveCycle trace + indexed SignalStore + saved baseline
    assert!(snap.trace_summary.frame_count > 1_500);
    assert!(snap.trace_summary.duration_ms >= 5_900.0);
    assert!(snap.trace_summary.has_baseline);
    assert!(session.baseline_trace.is_some());
    assert!(snap.signal_catalog.len() >= 50);

    // ALL 15 EV-600 STL safety assertions must PASS cleanly on NormalDriveCycle
    assert_eq!(snap.suite_report.verdicts.len(), 15);
    assert_eq!(
        snap.suite_report.failed,
        0,
        "failed verdicts: {:?}",
        snap.suite_report
            .verdicts
            .iter()
            .filter(|v| v.outcome != AssertionOutcome::Pass)
            .collect::<Vec<_>>()
    );
    assert_eq!(snap.suite_report.inconclusive, 0);
    assert_eq!(snap.suite_report.passed, 15);
    assert!(snap.suite_report.all_passed());

    assert!(snap.default_fbt_source.contains("suite \"EV-600"));
    assert!(snap.default_fbs_source.contains("on message VCU_DriveCmd"));
    assert!(snap.default_capl_source.contains("on message VCU_DriveCmd"));
}

#[test]
fn test_schema_overview_and_ecu_matrix() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();

    let overview = session.get_schema_overview();
    assert_eq!(overview.messages.len(), 12);
    assert_eq!(overview.nodes.len(), 6);
    assert_eq!(overview.db_summary.message_count, 12);

    let vcu = overview
        .nodes
        .iter()
        .find(|n| n.name == "VCU")
        .expect("VCU node present");
    assert!(!vcu.tx_messages.is_empty());
    assert!(!vcu.rx_messages.is_empty());

    let bms = overview
        .nodes
        .iter()
        .find(|n| n.name == "BMS")
        .expect("BMS node present");
    assert!(bms.tx_messages.iter().any(|m| m.id == 0x110));
    assert!(
        overview
            .signal_catalog
            .iter()
            .any(|s| { s.path == "BMS_PackStatus.PackTemp" && s.sample_count > 100 })
    );
}

#[test]
fn test_schema_export_and_reload_dbc() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();
    let orig_msgs = session.db.messages.len();

    let dbc = session.export_schema("dbc").expect("export DBC");
    assert!(dbc.contains("BO_ 256 VCU_DriveCmd"));
    assert!(dbc.contains("BMS_PackStatus"));

    let overview = session
        .load_schema("ev600.dbc", &dbc)
        .expect("reload exported DBC");
    assert_eq!(overview.messages.len(), orig_msgs);
    assert!(
        session.store.signal("BMS_PackStatus.PackVoltage").is_some(),
        "trace re-indexed against reloaded DBC"
    );
}

#[test]
fn test_schema_export_and_reload_kcd() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();

    let kcd = session.export_schema("kcd").expect("export KCD");
    assert!(kcd.contains("<NetworkDefinition"));

    let overview = session
        .load_schema("ev600.kcd", &kcd)
        .expect("reload exported KCD");
    assert_eq!(overview.messages.len(), 12);
    assert!(session.store.signal("VCU_DriveCmd.TorqueCmd").is_some());
}

#[test]
fn test_schema_export_and_reload_sym() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();

    let sym = session.export_schema("sym").expect("export SYM");
    assert!(sym.contains("FormatVersion="));

    let overview = session
        .load_schema("ev600.sym", &sym)
        .expect("reload exported SYM");
    assert_eq!(overview.messages.len(), 12);
}

#[test]
fn test_schema_export_and_reload_arxml() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();

    let arxml = session.export_schema("arxml").expect("export ARXML");
    assert!(arxml.contains("<AUTOSAR"));

    let overview = session
        .load_schema("ev600.arxml", &arxml)
        .expect("reload exported ARXML");
    assert_eq!(overview.messages.len(), 12);
    assert!(session.store.signal("BMS_PackStatus.PackTemp").is_some());
}

#[test]
fn test_schema_export_ldf_odx_cdd_and_json_roundtrip() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();

    let ldf = session.export_schema("ldf").expect("export LDF");
    assert!(ldf.contains("LIN_description_file"));

    let odx = session.export_schema("odx").expect("export ODX");
    assert!(odx.contains("<ODX"));

    let cdd = session.export_schema("cdd").expect("export CDD JSON");
    assert!(cdd.contains("dids"));

    let json = session.export_schema("json").expect("export DB JSON");
    let overview = session
        .load_schema("ev600.json", &json)
        .expect("reload DB JSON");
    assert_eq!(overview.messages.len(), 12);
    assert!(overview.db_summary.did_count >= 5);
}

#[test]
fn test_schema_export_invalid_format_rejected() {
    let session = FieldbenchSession::new();
    let err = session.export_schema("yaml_unknown").unwrap_err();
    assert!(err.to_string().contains("unsupported schema export format"));
}

#[test]
fn test_load_j1939_database() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();

    let overview = session
        .load_j1939_database()
        .expect("load standard J1939 DB");
    assert!(overview.messages.len() >= 20);
    assert!(overview.db_summary.signal_count >= 50);
    assert!(
        overview
            .messages
            .iter()
            .any(|m| m.name.contains("EEC1") || m.name.contains("CCVS"))
    );
}

#[test]
fn test_message_bit_layout_classic_fd_and_not_found() {
    let session = FieldbenchSession::new();

    let layout_100 = session
        .get_message_bit_layout(0x100)
        .expect("bit layout for 0x100");
    assert_eq!(layout_100.message_name, "VCU_DriveCmd");
    assert_eq!(layout_100.dlc, 8);
    assert_eq!(layout_100.cells.len(), 64);
    assert!(layout_100.overlaps.is_empty());
    assert!(layout_100.utilization_pct > 80.0);
    assert!(layout_100.cells.iter().any(|c| !c.msb_of.is_empty()));
    assert!(layout_100.cells.iter().any(|c| !c.lsb_of.is_empty()));

    let layout_110 = session
        .get_message_bit_layout(0x110)
        .expect("bit layout for 0x110 CAN-FD");
    assert_eq!(layout_110.dlc, 16);
    assert_eq!(layout_110.cells.len(), 128);
    assert!(layout_110.overlaps.is_empty());

    assert!(session.get_message_bit_layout(0x7FE).is_err());
}

#[test]
fn test_diff_schema_against_text_detects_breaking_changes() {
    let session = FieldbenchSession::new();
    let dbc = session.export_schema("dbc").unwrap();

    // Identical schema -> zero diffs
    let clean_diff = session
        .diff_schema_against_text("same.dbc", &dbc)
        .expect("diff identical DBC");
    let breaking_clean = clean_diff.iter().filter(|d| d.breaking).count();
    assert_eq!(breaking_clean, 0);

    // Mutate factor of PackVoltage (0.1 -> 0.2) and remove a message
    let mutated = dbc.replace(
        "SG_ PackVoltage : 0|16@1+ (0.1,0)",
        "SG_ PackVoltage : 0|16@1+ (0.2,0)",
    );
    assert_ne!(dbc, mutated);
    let diffs = session
        .diff_schema_against_text("v2.dbc", &mutated)
        .expect("diff mutated DBC");
    assert!(
        diffs.iter().any(|d| d.breaking
            && d.kind == "signal_factor_changed"
            && d.target.contains("PackVoltage")),
        "expected breaking factor change finding, got: {diffs:?}"
    );
}

#[test]
fn test_trace_roundtrip_blf() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();
    let orig_count = session.trace.frames.len();
    let orig_wf = session
        .get_waveform("BMS_PackStatus.PackVoltage", 0, 0, 32)
        .unwrap();

    let blf = session.export_trace_bytes("blf").expect("export BLF");
    assert!(blf.starts_with(b"LOGG"));

    let loaded = session
        .load_trace_bytes("capture.blf", &blf)
        .expect("reload BLF");
    assert_eq!(loaded.trace_summary.frame_count, orig_count);

    let reloaded_wf = session
        .get_waveform("BMS_PackStatus.PackVoltage", 0, 0, 32)
        .unwrap();
    assert_eq!(reloaded_wf.total_samples, orig_wf.total_samples);
    assert!((reloaded_wf.stats.unwrap().mean - orig_wf.stats.unwrap().mean).abs() < 1e-6);
}

#[test]
fn test_trace_roundtrip_mf4_can_and_mf4_signals() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();
    let orig_count = session.trace.frames.len();
    let orig_temp_mean = session
        .get_waveform("BMS_PackStatus.PackTemp", 0, 0, 32)
        .unwrap()
        .stats
        .unwrap()
        .mean;

    let mf4_can = session.export_trace_bytes("mf4").expect("export MF4 CAN");
    assert!(mf4_can.starts_with(b"MDF     "));

    let loaded = session
        .load_trace_bytes("capture.mf4", &mf4_can)
        .expect("reload MF4 CAN");
    assert_eq!(loaded.trace_summary.frame_count, orig_count);

    let reloaded_mean = session
        .get_waveform("BMS_PackStatus.PackTemp", 0, 0, 32)
        .unwrap()
        .stats
        .unwrap()
        .mean;
    assert!((reloaded_mean - orig_temp_mean).abs() < 1e-6);

    // Also verify decoded physical-signal MF4 export
    let mf4_sigs = session
        .export_trace_bytes("mf4-signals")
        .expect("export MF4 signals");
    assert!(mf4_sigs.starts_with(b"MDF     "));
    let decoded_series = fb_codec::read_mf4_signals(&mf4_sigs).expect("read MF4 signals");
    assert!(
        decoded_series
            .iter()
            .any(|s| s.path == "BMS_PackStatus.PackTemp")
    );
}

#[test]
fn test_trace_roundtrip_asc() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();
    let orig_count = session.trace.frames.len();

    let asc = session.export_trace_bytes("asc").expect("export ASC");
    let loaded = session
        .load_trace_bytes("capture.asc", &asc)
        .expect("reload ASC");
    assert_eq!(loaded.trace_summary.frame_count, orig_count);
    assert!(session.store.signal("Inverter_Status.MotorRpm").is_some());
}

#[test]
fn test_trace_roundtrip_trc() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();
    let orig_count = session.trace.frames.len();

    let trc = session.export_trace_bytes("trc").expect("export TRC");
    let loaded = session
        .load_trace_bytes("capture.trc", &trc)
        .expect("reload TRC");
    assert_eq!(loaded.trace_summary.frame_count, orig_count);
    assert!(
        session
            .store
            .signal("ABS_WheelSpeeds.VehicleSpeed")
            .is_some()
    );
}

#[test]
fn test_trace_roundtrip_candump() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();
    let orig_count = session.trace.frames.len();

    let candump = session
        .export_trace_bytes("candump")
        .expect("export Candump");
    let loaded = session
        .load_trace_bytes("capture.log", &candump)
        .expect("reload Candump");
    assert_eq!(loaded.trace_summary.frame_count, orig_count);
}

#[test]
fn test_trace_roundtrip_pcapng() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();
    let orig_count = session.trace.frames.len();

    let pcap = session.export_trace_bytes("pcapng").expect("export PCAPNG");
    let loaded = session
        .load_trace_bytes("capture.pcapng", &pcap)
        .expect("reload PCAPNG");
    assert_eq!(loaded.trace_summary.frame_count, orig_count);
}

#[test]
fn test_trace_roundtrip_csv_jsonl_and_decoded_csv() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();
    let orig_count = session.trace.frames.len();

    let csv = session.export_trace_bytes("csv").expect("export CSV");
    let loaded_csv = session
        .load_trace_bytes("frames.csv", &csv)
        .expect("reload CSV");
    assert_eq!(loaded_csv.trace_summary.frame_count, orig_count);

    let jsonl = session.export_trace_bytes("jsonl").expect("export JSONL");
    let loaded_jsonl = session
        .load_trace_bytes("frames.jsonl", &jsonl)
        .expect("reload JSONL");
    assert_eq!(loaded_jsonl.trace_summary.frame_count, orig_count);

    let decoded_csv = session
        .export_trace_bytes("csv-decoded")
        .expect("export decoded CSV");
    let text = String::from_utf8(decoded_csv).unwrap();
    assert!(text.starts_with("timestamp_ns,timestamp_s,"));
    assert!(text.contains("BMS_PackStatus.PackVoltage"));

    assert!(session.export_trace_bytes("bad_fmt").is_err());
}

#[test]
fn test_trace_page_pagination_and_filters() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();

    // Unfiltered page
    let page0 = session.get_trace_page(0, 25, "");
    assert_eq!(page0.rows.len(), 25);
    assert_eq!(page0.total_frames, session.trace.frames.len());
    assert_eq!(page0.filtered_count, page0.total_frames);
    assert!(page0.rows[0].message_name.is_some());
    assert!(!page0.rows[0].signals.is_empty());
    assert!(!page0.rows[0].data_hex.is_empty());

    // Hex ID filter (0x110 = BMS_PackStatus)
    let page_bms = session.get_trace_page(0, 50, r#"{"id": "0x110"}"#);
    assert!(!page_bms.rows.is_empty());
    assert!(page_bms.rows.iter().all(|r| r.id == 0x110 && r.fd));
    assert!(page_bms.rows.iter().all(|r| r.e2e_ok == Some(true)));

    // Decimal ID filter (256 == 0x100 = VCU_DriveCmd)
    let page_vcu = session.get_trace_page(10, 20, r#"{"id": "256"}"#);
    assert_eq!(page_vcu.rows.len(), 20);
    assert!(page_vcu.rows.iter().all(|r| r.id == 0x100));

    // Substring query by ECU / message name
    let page_abs = session.get_trace_page(0, 30, r#"{"query": "abs"}"#);
    assert!(!page_abs.rows.is_empty());
    assert!(
        page_abs
            .rows
            .iter()
            .all(|r| r.transmitter.as_deref() == Some("ABS"))
    );

    // Channel filter (channel 1 has 0 frames)
    let page_ch1 = session.get_trace_page(0, 10, r#"{"channel": 1}"#);
    assert_eq!(page_ch1.filtered_count, 0);
    assert!(page_ch1.rows.is_empty());

    // Errors-only filter on FaultedBmsCrc catches corrupted E2E frames
    session
        .run_ev600_scenario("faulted_bms_crc", 4_000, 77)
        .unwrap();
    let page_errs = session.get_trace_page(0, 50, r#"{"errors_only": true}"#);
    assert!(
        page_errs.filtered_count > 50,
        "expected corrupted BMS E2E frames to appear under errors_only"
    );
    assert!(page_errs.rows.iter().all(|r| r.e2e_ok == Some(false)));
}

#[test]
fn test_signal_catalog_waveform_and_dual_cursors() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();

    let catalog = session.get_signal_catalog();
    assert!(catalog.len() >= 50);
    let rpm_entry = catalog
        .iter()
        .find(|s| s.path == "Inverter_Status.MotorRpm")
        .expect("MotorRpm in catalog");
    assert_eq!(rpm_entry.unit, "rpm");
    assert!(rpm_entry.sample_count >= 500);
    assert!(rpm_entry.max.unwrap() > 1_000.0);

    // Auto-range waveform query
    let wf_full = session
        .get_waveform("Inverter_Status.MotorRpm", 0, 0, 64)
        .unwrap();
    assert!(!wf_full.buckets.is_empty());
    assert!(wf_full.buckets.len() <= 64);
    assert_eq!(wf_full.unit, "rpm");

    // Zoomed sub-window [1.0s, 3.0s]
    let wf_zoom = session
        .get_waveform("Inverter_Status.MotorRpm", 1_000_000_000, 3_000_000_000, 40)
        .unwrap();
    assert!(!wf_zoom.buckets.is_empty());
    assert!(wf_zoom.buckets.first().unwrap().start_ns >= 1_000_000_000);
    assert!(wf_zoom.buckets.last().unwrap().end_ns <= 3_000_000_000);

    // Unknown signal returns NotFound error
    assert!(session.get_waveform("NoSuch.Signal", 0, 0, 32).is_err());

    // Dual oscilloscope cursors A (t=0.5s) and B (t=3.0s)
    let paths = r#"["ABS_WheelSpeeds.VehicleSpeed", "Inverter_Status.MotorRpm", "BMS_PackStatus.PackVoltage"]"#;
    let cursor_a = session.sample_signals_at(500_000_000, paths);
    let cursor_b = session.sample_signals_at(3_000_000_000, paths);
    assert_eq!(cursor_a.samples.len(), 3);
    assert_eq!(cursor_b.samples.len(), 3);

    let speed_a = cursor_a.samples[0].value.expect("speed at A");
    let speed_b = cursor_b.samples[0].value.expect("speed at B");
    assert!(
        speed_b > speed_a + 10.0,
        "vehicle should accelerate between 0.5s ({speed_a}) and 3.0s ({speed_b})"
    );
}

#[test]
fn test_bus_stats_per_id_and_load() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();

    let stats = session.get_bus_stats();
    assert!(stats.bus.total_frames > 1_500);
    assert!(stats.bus.avg_bus_load_pct > 1.0 && stats.bus.avg_bus_load_pct < 70.0);
    assert_eq!(stats.per_id.len(), 12);

    let vcu = stats
        .per_id
        .iter()
        .find(|s| s.id == 0x100)
        .expect("0x100 stats");
    let mean_ms = vcu.mean_dt_ns.unwrap() / 1_000_000.0;
    assert!(
        (mean_ms - 10.0).abs() < 0.5,
        "expected ~10ms period, got {mean_ms}"
    );
}

#[test]
fn test_run_ev600_scenario_hard_braking_passes_suite() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();

    let res = session
        .run_ev600_scenario("hard_braking", 8_000, 42)
        .expect("hard_braking scenario");
    assert_eq!(res.scenario, "hard_braking");
    assert!(res.trace_summary.frame_count > 2_000);

    // Regen braking produces negative pack current during deceleration
    let pack_i = session
        .get_waveform("BMS_PackStatus.PackCurrent", 0, 0, 32)
        .unwrap();
    assert!(
        pack_i.stats.unwrap().min < -20.0,
        "expected strong regen current < -20 A, got {}",
        pack_i.stats.unwrap().min
    );

    // All 15 STL safety assertions including brake-light activation & brake torque cutoff pass!
    let report = res.suite_report.expect("suite report evaluated");
    assert_eq!(report.passed, 15, "verdicts: {:?}", report.verdicts);
    assert_eq!(report.failed, 0);
}

#[test]
fn test_step_ev600_live_throttle_and_braking() {
    let mut session = FieldbenchSession::new();

    // Step 20 x 100ms = 2.0s with 80% throttle
    let mut last = session
        .step_ev600_live(100, r#"{"accel_pedal": 80.0, "brake_pedal": 0.0}"#)
        .unwrap();
    for _ in 0..19 {
        last = session.step_ev600_live(100, "{}").unwrap();
    }
    assert_eq!(last.time_ms, 2_000);
    assert!(last.speed_kmh > 15.0, "speed={}", last.speed_kmh);
    assert!(last.motor_rpm > 1_000.0, "rpm={}", last.motor_rpm);
    assert!(last.torque_actual_nm > 150.0);
    assert!(last.e2e_ok);
    assert_eq!(last.dtc_count, 0);
    assert!(!last.latest_frames.is_empty());
    assert!(last.total_trace_frames > 500);
    assert!(
        session
            .store
            .signal("ABS_WheelSpeeds.VehicleSpeed")
            .is_some()
    );

    let speed_before_brake = last.speed_kmh;

    // Now brake hard for 1.0s
    let mut after_brake = session
        .step_ev600_live(100, r#"{"accel_pedal": 0.0, "brake_pedal": 85.0}"#)
        .unwrap();
    for _ in 0..9 {
        after_brake = session.step_ev600_live(100, "{}").unwrap();
    }
    assert!(after_brake.speed_kmh < speed_before_brake - 5.0);
    assert!(after_brake.brake_light_status);
}

#[test]
fn test_step_ev600_live_fault_toggles_and_reset() {
    let mut session = FieldbenchSession::new();

    // Inject CRC fault -> e2e_ok becomes false and bms_e2e_errors climbs
    let crc_snap = session
        .step_ev600_live(200, r#"{"accel_pedal": 50.0, "inject_crc_fault": true}"#)
        .unwrap();
    assert!(!crc_snap.e2e_ok);
    assert!(crc_snap.bms_e2e_errors > 0);
    assert!(crc_snap.dtc_count >= 1);

    // Inject overheat + high throttle for several seconds -> PackTemp climbs sharply
    let temp_start = crc_snap.pack_temp_c;
    let mut hot = crc_snap;
    for _ in 0..10 {
        hot = session
            .step_ev600_live(
                500,
                r#"{"accel_pedal": 95.0, "inject_overheat": true, "inject_crc_fault": false}"#,
            )
            .unwrap();
    }
    assert!(
        hot.pack_temp_c > temp_start + 8.0,
        "expected PackTemp rise during overheat: start={temp_start}, end={}",
        hot.pack_temp_c
    );

    // Inject inverter drop & bus off
    let drop_snap = session
        .step_ev600_live(
            200,
            r#"{"inject_inverter_drop": true, "inject_bus_off": true}"#,
        )
        .unwrap();
    assert!(drop_snap.dtc_count >= 1);

    // Reset live twin cleanly back to t=0
    let reset = session.reset_ev600_live();
    assert_eq!(reset.time_ms, 0);
    assert_eq!(reset.speed_kmh, 0.0);
    assert_eq!(reset.total_trace_frames, 0);
    assert_eq!(reset.dtc_count, 0);
    assert!(reset.e2e_ok);
}

#[test]
fn test_run_fbs_script_default_and_custom() {
    let mut session = FieldbenchSession::new();
    let res = session
        .run_fbs_script(&default_ev600_fbs_source(), 1_000)
        .expect("run default FBS script");

    assert!(res.frame_count > 200);
    assert!(
        res.script_frames_count >= 10,
        "expected >=10 periodic 0x310 frames from Script, got {}",
        res.script_frames_count
    );
    assert!(res.assertions_passed > 0);
    assert_eq!(res.assertions_failed, 0);
    assert!(res.logs.iter().any(|l| l.contains("Watchdog complete")));
    assert!(session.trace.frames.iter().any(|f| f.id == 0x310));
}

#[test]
fn test_transpile_capl_clean_and_with_warnings() {
    let session = FieldbenchSession::new();

    let clean = session
        .transpile_capl(&default_ev600_capl_source())
        .expect("transpile default CAPL");
    assert!(clean.handlers_translated >= 4);
    assert!(clean.timers_translated >= 1);
    assert!(clean.warnings.is_empty());
    assert!(clean.fbs_source.contains("on message VCU_DriveCmd"));

    // CAPL containing Vector-proprietary Win32 DLL pragma emits structured warnings
    let proprietary = r#"
includes {
  #pragma library("VectorSec.dll")
}
variables {
  int x = 0;
}
on start {
  TestWaitForTimeout(100);
  write("started");
}
"#;
    let warned = session
        .transpile_capl(proprietary)
        .expect("transpile proprietary CAPL");
    assert!(
        !warned.warnings.is_empty(),
        "expected structured CaplWarning entries"
    );
}

#[test]
fn test_run_capl_script_end_to_end() {
    let mut session = FieldbenchSession::new();
    let res = session
        .run_capl_script(&default_ev600_capl_source(), 1_000)
        .expect("run default CAPL script");

    assert!(res.transpile_report.is_some());
    assert!(res.frame_count > 200);
    assert!(
        res.script_frames_count >= 9,
        "expected >=9 periodic 0x320 frames from transpiled CAPL, got {}",
        res.script_frames_count
    );
    assert!(res.logs.iter().any(|l| l.contains("CAPL monitor done")));
    assert!(session.trace.frames.iter().any(|f| f.id == 0x320));
}

#[test]
fn test_uds_get_state_bms_and_inverter() {
    let mut session = FieldbenchSession::new();

    let bms = session.uds_get_state("bms").expect("BMS state");
    assert_eq!(bms.ecu_key, "bms");
    assert_eq!(bms.tx_id, 0x7E4);
    assert_eq!(bms.rx_id, 0x7EC);
    assert_eq!(bms.active_session, fb_core::UdsSession::Default);
    assert_eq!(bms.active_dtcs.len(), 3);
    assert!(
        bms.dids
            .iter()
            .any(|d| d.id == 0xF190 && d.formatted.contains("5YJEV6000TB000600"))
    );
    assert!(
        bms.dids
            .iter()
            .any(|d| d.id == 0xF195 && d.formatted.contains("EV600-BMS"))
    );
    assert!(!bms.routines.is_empty());

    let inv = session.uds_get_state("inverter").expect("Inverter state");
    assert_eq!(inv.ecu_key, "inverter");
    assert_eq!(inv.tx_id, 0x7E0);
    assert_eq!(inv.rx_id, 0x7E8);
    assert_eq!(inv.active_dtcs.len(), 1);

    assert!(session.uds_get_state("nonexistent_ecu").is_err());
}

#[test]
fn test_uds_send_hex_session_did_and_nrc() {
    let mut session = FieldbenchSession::new();

    // Read VIN (0x22 F1 90) -> positive multi-byte response over ISO-TP
    let vin_ex = session
        .uds_send_hex("bms", "22 F1 90")
        .expect("read VIN via raw hex");
    assert!(vin_ex.positive);
    assert!(vin_ex.response_hex.starts_with("62F190"));
    assert!(vin_ex.summary.contains("5YJEV6000TB000600"));
    assert!(vin_ex.wire_frame_count >= 2);

    // SecurityAccess requestSeed (27 01) in Default session -> NRC 0x7F
    let nrc_ex = session
        .uds_send_hex("bms", "27 01")
        .expect("send 27 01 in Default session");
    assert!(!nrc_ex.positive);
    assert_eq!(nrc_ex.nrc_code, Some(0x7F));
    assert_eq!(
        nrc_ex.nrc_name.as_deref(),
        Some("serviceNotSupportedInActiveSession")
    );

    // Enter Extended session (10 03)
    let sess_ex = session
        .uds_send_hex("bms", "10 03")
        .expect("enter Extended session");
    assert!(sess_ex.positive);
    assert!(sess_ex.response_hex.starts_with("5003"));
    assert_eq!(
        session.uds_get_state("bms").unwrap().active_session,
        fb_core::UdsSession::Extended
    );
}

#[test]
fn test_uds_unlock_levels_1_3_and_5() {
    let mut session = FieldbenchSession::new();

    let u1 = session.uds_unlock("bms", 1).expect("unlock BMS L1");
    assert!(u1.unlocked);
    assert_eq!(u1.active_session, fb_core::UdsSession::Extended);
    assert!(u1.wire_frame_count >= 4);

    let u3 = session.uds_unlock("bms", 3).expect("unlock BMS L3");
    assert!(u3.unlocked);
    assert_eq!(
        session
            .uds_get_state("bms")
            .unwrap()
            .unlocked_security_level,
        3
    );

    let u5 = session
        .uds_unlock("inverter", 5)
        .expect("unlock Inverter L5");
    assert!(u5.unlocked);
    assert_eq!(u5.active_session, fb_core::UdsSession::Programming);
    assert_eq!(
        session
            .uds_get_state("inverter")
            .unwrap()
            .unlocked_security_level,
        5
    );
}

#[test]
fn test_uds_read_and_clear_dtcs() {
    let mut session = FieldbenchSession::new();

    let before = session.uds_read_dtcs("bms").expect("read BMS DTCs");
    assert_eq!(before.count, 3);
    let codes: Vec<&str> = before
        .dtcs
        .iter()
        .map(|d| d.display_code.as_str())
        .collect();
    assert!(codes.contains(&"P0A80-4B"));
    assert!(codes.contains(&"P0A0A-13"));
    assert!(codes.contains(&"P0AA6-00"));

    let cleared = session.uds_clear_dtcs("bms").expect("clear BMS DTCs");
    assert!(cleared.cleared);
    assert_eq!(cleared.remaining_count, 0);

    let after = session.uds_read_dtcs("bms").expect("re-read BMS DTCs");
    assert_eq!(after.count, 0);
}

#[test]
fn test_uds_flash_demo_64kb_isotp_canfd() {
    let mut session = FieldbenchSession::new();

    let flash = session
        .uds_flash_demo("bms", 64)
        .expect("64KB CAN-FD firmware flash");
    assert_eq!(flash.ecu, "bms");
    assert_eq!(flash.size_kb, 64);
    assert_eq!(flash.report.bytes_flashed, 65_536);
    assert_eq!(flash.report.blocks_transferred, 256);
    assert_eq!(flash.report.bsc_rollovers, 1);
    assert_ne!(flash.report.crc32, 0);
    assert!(
        flash.report.wire_frames_used > 1_000,
        "expected >1000 real ISO-TP CAN-FD frames, got {}",
        flash.report.wire_frames_used
    );
    assert_eq!(
        flash.report.sw_version_after.as_deref(),
        Some("EV600-BMS-3.1.0")
    );
    assert_eq!(flash.ecu_state.reset_count, 1);
    assert_eq!(
        flash.ecu_state.flash_state.sw_version.as_deref(),
        Some("EV600-BMS-3.1.0")
    );

    // Also verify inverter flash & invalid size validation
    let inv_flash = session
        .uds_flash_demo("inverter", 16)
        .expect("16KB Inverter flash");
    assert_eq!(inv_flash.report.bytes_flashed, 16_384);
    assert_eq!(inv_flash.report.blocks_transferred, 64);
    assert!(session.uds_flash_demo("bms", 0).is_err());
    assert!(session.uds_flash_demo("bms", 512).is_err());
}

#[test]
fn test_obd_query_pid_and_diag_history() {
    let mut session = FieldbenchSession::new();

    let rpm = session.obd_query_pid(0x0C).expect("OBD RPM");
    assert_eq!(rpm.name, "EngineSpeed");
    assert_eq!(rpm.unit, "rpm");
    assert!((rpm.value.unwrap() - 2150.0).abs() < 1.0);

    let speed = session.obd_query_pid(0x0D).expect("OBD VehicleSpeed");
    assert_eq!(speed.name, "VehicleSpeed");
    assert!((speed.value.unwrap() - 84.0).abs() < 1e-6);

    let soc = session
        .obd_query_pid(0x5B)
        .expect("OBD HV Pack Remaining Life");
    assert!(soc.value.unwrap() > 75.0);

    let supported = session
        .obd_query_pid(0x00)
        .expect("OBD Supported PIDs 0x00");
    assert!(!supported.supported_pids.is_empty());

    // Also run one UDS command and confirm diag_history captures both OBD & UDS
    session.uds_send_hex("bms", "3E 00").unwrap();
    let hist = session.diag_history();
    assert_eq!(hist.len(), 5);
    assert_eq!(session.diag_history.len(), 5);
    assert!(hist.iter().any(|h| h.ecu == "obd"));
    assert!(hist.iter().any(|h| h.ecu == "bms"));
}

#[test]
fn test_stl_thermal_overload_failure_and_baseline_regression_diff() {
    let mut session = FieldbenchSession::new();
    let demo = session.load_ev600_demo().unwrap();
    assert!(demo.suite_report.all_passed());

    // Run ThermalOverload scenario (PackTemp rises from 48 -> >60 degC, contactor faults)
    let ov = session
        .run_ev600_scenario("thermal_overload", 8_000, 1_234)
        .expect("thermal_overload scenario");
    let rep = ov
        .suite_report
        .expect("suite evaluated on thermal_overload");
    assert!(
        rep.failed >= 4,
        "expected >=4 failing safety assertions, got {}",
        rep.failed
    );

    let thermal_verdict = rep
        .verdicts
        .iter()
        .find(|v| v.name == "Pack Thermal Ceiling")
        .expect("Pack Thermal Ceiling verdict");
    assert_eq!(thermal_verdict.outcome, AssertionOutcome::Fail);
    assert!(thermal_verdict.robustness < 0.0);
    assert!(!thermal_verdict.violations.is_empty());
    assert!(!thermal_verdict.violations[0].blame.is_empty());

    // Baseline Regression Diff against clean NormalDriveCycle baseline
    let diff_res = session
        .diff_against_baseline()
        .expect("diff against baseline");
    assert!(diff_res.has_regressions);
    assert!(
        diff_res
            .report
            .assertion_deltas
            .iter()
            .any(|d| d.name == "Pack Thermal Ceiling" && d.regressed && d.delta < -10.0)
    );
    assert!(
        diff_res
            .report
            .signal_diffs
            .iter()
            .any(|s| s.signal_path == "BMS_PackStatus.PackTemp" && s.max_abs_diff > 15.0)
    );
}

#[test]
fn test_stl_faulted_bms_crc_failure_and_baseline_regression_diff() {
    let mut session = FieldbenchSession::new();
    let demo = session.load_ev600_demo().unwrap();
    assert!(demo.suite_report.all_passed());

    // Run FaultedBmsCrc scenario (corrupts BMS 0x110 CRC from t=2.0s..5.0s)
    let crc = session
        .run_ev600_scenario("faulted_bms_crc", 6_000, 1_234)
        .expect("faulted_bms_crc scenario");
    let rep = crc
        .suite_report
        .expect("suite evaluated on faulted_bms_crc");
    assert!(
        rep.failed >= 2,
        "expected >=2 failing assertions, got {}",
        rep.failed
    );

    let e2e_verdict = rep
        .verdicts
        .iter()
        .find(|v| v.name == "BMS E2E Integrity")
        .expect("BMS E2E Integrity verdict");
    assert_eq!(e2e_verdict.outcome, AssertionOutcome::Fail);
    assert!(!e2e_verdict.violations.is_empty());
    // Corruption starts at t=2.0s (2_000_000_000 ns)
    assert!(e2e_verdict.violations[0].start_ns >= 1_900_000_000);

    // Baseline regression diff flags the E2E regression cleanly
    let diff_res = session
        .diff_against_baseline()
        .expect("diff against baseline");
    assert!(diff_res.has_regressions);
    assert!(
        diff_res
            .report
            .assertion_deltas
            .iter()
            .any(|d| d.name == "BMS E2E Integrity" && d.regressed)
    );
}

#[test]
fn test_eval_single_stl_custom_suite_and_set_baseline() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();

    let pass = session
        .eval_single_stl("always (BMS_PackStatus.PackTemp <= 60.0)", 10)
        .expect("eval passing STL");
    assert_eq!(pass.outcome, AssertionOutcome::Pass);
    assert!(pass.robustness > 15.0);
    assert!(pass.violations.is_empty());
    assert!(!pass.robustness_buckets.is_empty());

    let fail = session
        .eval_single_stl("always (ABS_WheelSpeeds.VehicleSpeed <= 10.0)", 10)
        .expect("eval failing STL");
    assert_eq!(fail.outcome, AssertionOutcome::Fail);
    assert!(fail.robustness < 0.0);
    assert!(!fail.violations.is_empty());

    // Syntax error returns clean parse error
    assert!(session.eval_single_stl("always ((", 10).is_err());

    // Run a custom .fbt suite
    let custom_fbt = r#"
suite "Custom Quick Check"
assert "Pack Voltage Nominal" [unit="V"]:
  always (BMS_PackStatus.PackVoltage >= 500.0)
"#;
    let rep = session
        .run_stl_suite(custom_fbt, 20)
        .expect("run custom .fbt suite");
    assert_eq!(rep.suite_name, "Custom Quick Check");
    assert_eq!(rep.passed, 1);
    assert_eq!(rep.failed, 0);

    // Set current trace as baseline -> diff against self has zero regressions & zero signal diff
    let set_res = session.set_current_as_baseline();
    assert!(set_res.ok);
    assert_eq!(set_res.baseline_frames, session.trace.frames.len());
    let self_diff = session.diff_against_baseline().unwrap();
    assert!(!self_diff.has_regressions);
    assert!(
        self_diff
            .report
            .signal_diffs
            .iter()
            .all(|s| s.max_abs_diff < 1e-9)
    );
}

#[test]
fn test_compliance_reports_junit_sarif_html_and_markdown() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();
    // Switch to thermal_overload so reports include rich failure violations & SVG red bands
    session
        .run_ev600_scenario("thermal_overload", 8_000, 99)
        .unwrap();

    let junit = session.export_report("junit").expect("export JUnit XML");
    assert!(junit.starts_with("<?xml"));
    assert!(junit.contains("<testsuites"));
    assert!(junit.contains("<failure type=\"StlViolation\""));

    let sarif = session.export_report("sarif").expect("export SARIF JSON");
    let sarif_val: serde_json::Value = serde_json::from_str(&sarif).expect("valid SARIF JSON");
    assert_eq!(sarif_val["version"], "2.1.0");
    assert!(
        !sarif_val["runs"][0]["results"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let html = session.export_report("html").expect("export HTML report");
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("<svg class=\"scope-svg\""));
    assert!(html.contains("Pack Thermal Ceiling"));

    let md = session
        .export_report("markdown")
        .expect("export Markdown report");
    assert!(md.contains("EV-600 Powertrain & Chassis Safety"));
    assert!(md.contains("FAIL"));

    assert!(session.export_report("pdf_unsupported").is_err());
}

#[test]
fn test_offline_license_verification_and_status() {
    let mut session = FieldbenchSession::new();

    let initial = session.license_status_dto();
    assert!(!initial.status.valid);
    assert_eq!(initial.status.tier, LicenseTier::Free);
    assert!(initial.features.is_empty());
    assert!(initial.tier_display.contains("Free"));

    let checked = session.verify_license("FB-PRO-INVALID-TEST-KEY", 1_750_000_000);
    assert!(!checked.status.valid);
    assert_eq!(checked.status.tier, LicenseTier::Free);
    assert_eq!(session.license_status.reason, checked.status.reason);

    let after = session.license_status_dto();
    assert_eq!(after.status, checked.status);
}

#[test]
fn test_diff_against_baseline_requires_baseline() {
    let session = FieldbenchSession::new();
    let err = session.diff_against_baseline().unwrap_err();
    assert!(err.to_string().contains("no baseline trace set"));
}

#[test]
fn user_capture_replaces_the_demo_and_starts_at_zero() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();
    // 0x100 is VCU_DriveCmd in the demo; in this capture it is something else.
    let log = "(1766900000.000000) can0 100#0011223344556677\n\
               (1766900001.500000) can0 100#1011223344556677\n";
    let res = session
        .load_trace_bytes("mine.log", log.as_bytes())
        .unwrap();

    assert_eq!(res.trace_summary.start_ns, 1_766_900_000_000_000_000);
    assert_eq!(res.trace_summary.duration_ns, 1_500_000_000);
    assert_eq!(session.trace.frames[0].timestamp_ns, 0);
    assert!(res.signal_catalog.is_empty(), "demo names on a user's log");
    assert!(session.last_suite_report.is_none());
    assert!(!res.trace_summary.has_baseline);

    // Its own DBC decodes it, and the waveform covers the window the oscilloscope asks for.
    let dbc = "VERSION \"\"\nBU_: A\nBO_ 256 Mine: 8 A\n SG_ Level : 0|8@1+ (1,0) [0|255] \"\" A\n";
    session.load_schema("mine.dbc", dbc).unwrap();
    assert_eq!(session.trace.frames.len(), 2);
    let wave = session
        .get_waveform("Mine.Level", 0, 1_500_000_000, 16)
        .unwrap();
    assert!(!wave.buckets.is_empty());

    // Exports carry the log's own clock.
    let out = String::from_utf8(session.export_trace_bytes("candump").unwrap()).unwrap();
    assert!(out.contains("(1766900000.000000)"), "{out}");
    assert!(out.contains("(1766900001.500000)"), "{out}");
}

#[test]
fn user_database_drops_the_demo_trace() {
    let mut session = FieldbenchSession::new();
    session.load_ev600_demo().unwrap();
    let dbc = "VERSION \"\"\nBU_: A\nBO_ 256 Mine: 8 A\n SG_ Level : 0|8@1+ (1,0) [0|255] \"\" A\n";
    session.load_schema("mine.dbc", dbc).unwrap();
    assert_eq!(session.get_trace_summary().frame_count, 0);
    assert!(session.last_suite_report.is_none());
}

#[test]
fn capture_without_frames_is_an_error() {
    let mut session = FieldbenchSession::new();
    let demo = session.load_ev600_demo().unwrap();
    assert!(session.load_trace_bytes("empty.log", b"\n").is_err());
    assert_eq!(
        session.get_trace_summary().frame_count,
        demo.trace_summary.frame_count,
        "a failed load must leave the current trace alone"
    );
}

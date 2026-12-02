use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fieldbench_cli_e2e_{}_{}_{}",
            std::process::id(),
            label,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fb_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fieldbench"))
}

fn run_fb(args: &[&str]) -> Output {
    Command::new(fb_bin())
        .args(args)
        .output()
        .expect("spawn fieldbench binary")
}

fn run_fb_with_env(args: &[&str], envs: &[(&str, &str)], remove_envs: &[&str]) -> Output {
    let mut cmd = Command::new(fb_bin());
    cmd.args(args);
    for k in remove_envs {
        cmd.env_remove(k);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn fieldbench binary")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn parse_stdout_json(out: &Output) -> Value {
    let s = stdout_str(out);
    serde_json::from_str(&s).unwrap_or_else(|e| {
        panic!(
            "failed to parse JSON stdout ({e}):\n--- STDOUT ---\n{s}\n--- STDERR ---\n{}",
            stderr_str(out)
        )
    })
}

fn mint_pro_key() -> String {
    let out = run_fb(&[
        "license",
        "mint-sandbox",
        "--email",
        "ci-e2e@fieldbench.dev",
        "--tier",
        "pro",
        "--seats",
        "2",
        "--days",
        "365",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "mint-sandbox failed: {}",
        stderr_str(&out)
    );
    let v = parse_stdout_json(&out);
    assert_eq!(v["sandbox"], true);
    v["key"].as_str().expect("key string").to_string()
}

fn write_ev600_safety_fbt(path: &Path) {
    let fbt = r#"suite "EV-600 Powertrain & Chassis Safety"
description "Fieldbench 15-rule STL/MTL compliance suite for the EV-600 6-ECU CAN-FD digital twin"

assert "Pack Thermal Ceiling" [unit="degC", severity="critical"]:
  always (BMS_PackStatus.PackTemp <= 60.0)

assert "Thermal Derate Inactive" [unit="flag", severity="high"]:
  always (BMS_PackStatus.ThermalDerate == 0)

assert "Cooling Loop & HVIL Integrity" [unit="flag", severity="critical"]:
  always (VCU_ThermalCmd.CoolingFaultFlag == 0 and VCU_ThermalCmd.HVInterlockOk == 1)

assert "Pack SoC Operating Window" [unit="%", severity="high"]:
  always (BMS_PackStatus.Soc >= 5.0 and BMS_PackStatus.Soc <= 100.0)

assert "HV Bus Voltage Envelope" [unit="V", severity="critical"]:
  always (BMS_PackStatus.PackVoltage >= 500.0 and BMS_PackStatus.PackVoltage <= 720.0)

assert "Cell Voltage Imbalance Guard" [unit="V", severity="high"]:
  always (BMS_PackStatus.MaxCellVoltage - BMS_PackStatus.MinCellVoltage <= 0.15)

assert "BMS E2E Integrity" [unit="errors", severity="critical"]:
  always (Gateway_DiagStatus.BmsE2eErrors == 0)

assert "Zero Active Diagnostic Faults" [unit="dtcs", severity="critical"]:
  always (Gateway_Heartbeat.ActiveDtcCount == 0 and Inverter_Status.FaultCode == 0)

assert "Contactor Closed & Isolation OK" [unit="state", severity="critical"]:
  always (BMS_PackStatus.ContactorState == 2 and BMS_PackStatus.IsolationOk == 1)

assert "Brake Light Activation Latency" [unit="bool", severity="critical"]:
  always (rise(VCU_DriveCmd.BrakePedal > 10.0) -> eventually[0ms, 50ms] (ABS_WheelSpeeds.BrakeLightStatus == 1))

assert "Brake Override Torque Cutoff" [unit="Nm", severity="critical"]:
  always (VCU_DriveCmd.BrakePedal > 50.0 -> eventually[0ms, 150ms] (Inverter_Status.TorqueActual <= 5.0))

assert "Inverter Motor Speed Limit" [unit="rpm", severity="high"]:
  always (Inverter_Status.MotorRpm >= -2000.0 and Inverter_Status.MotorRpm <= 14000.0)

assert "CAN0 Bus Load Ceiling" [unit="%", severity="high"]:
  always (bus_load(0) < 70)

assert "VCU Command Cycle Jitter" [unit="ms", severity="high"]:
  always (cycle_jitter(0x100) < 2ms)

assert "BMS Cycle Period & E2E Alive Continuity" [unit="ms", severity="critical"]:
  always (cycle_period(0x110) <= 25ms and alive_ok(0x100, "AliveCounter") and alive_ok(0x110, "AliveCounter")) and frame_present(0x100) and frame_present(0x110) and frame_count(0x100) >= 10
"#;
    fs::write(path, fbt).expect("write safety fbt");
}

// ============================================================================
// 1. Walking Skeleton & CLI Help
// ============================================================================

#[test]
fn e2e_01_smoke_flag_walking_skeleton() {
    let out = run_fb(&["--smoke"]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(text.contains("walking-skeleton OK"), "got: {text}");
    assert!(text.contains("Torque=250"), "got: {text}");
}

#[test]
fn e2e_02_help_lists_all_9_subcommands() {
    let out = run_fb(&["--help"]);
    assert!(out.status.success());
    let help = stdout_str(&out);
    for sub in [
        "schema", "trace", "sim", "diag", "assert", "live", "serve", "license", "demo",
    ] {
        assert!(help.contains(sub), "missing subcommand '{sub}' in --help");
    }
}

// ============================================================================
// 2. Schema Engine CLI (`schema lint / inspect / convert / diff / j1939`)
// ============================================================================

#[test]
fn e2e_03_schema_j1939_inspect_and_export_dbc() {
    let tmp = TempDir::new("j1939");
    let dbc = tmp.join("j1939.dbc");

    let out = run_fb(&["schema", "j1939", "--out", dbc.to_str().unwrap(), "--json"]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert!(v["pgn_count"].as_u64().unwrap() >= 25);
    assert!(v["spn_count"].as_u64().unwrap() >= 100);
    assert!(dbc.exists());

    // Lint the exported J1939 DBC
    let lint_out = run_fb(&["schema", "lint", dbc.to_str().unwrap(), "--json"]);
    assert!(
        lint_out.status.success(),
        "stderr: {}",
        stderr_str(&lint_out)
    );
    let lv = parse_stdout_json(&lint_out);
    assert_eq!(lv["error_count"], 0);
}

#[test]
fn e2e_04_schema_convert_roundtrip_dbc_kcd_sym_arxml_json() {
    let tmp = TempDir::new("schema_conv");
    let ev_dbc = tmp.join("ev600.dbc");
    let ev_kcd = tmp.join("ev600.kcd");
    let ev_sym = tmp.join("ev600.sym");
    let ev_arxml = tmp.join("ev600.arxml");
    let ev_json = tmp.join("ev600.json");
    let ev_dbc2 = tmp.join("ev600_roundtrip.dbc");

    let sim = run_fb(&[
        "sim",
        "run",
        "--scenario",
        "normal",
        "--duration-ms",
        "200",
        "--db-out",
        ev_dbc.to_str().unwrap(),
    ]);
    assert!(sim.status.success(), "stderr: {}", stderr_str(&sim));

    for (src, dst, fmt) in [
        (&ev_dbc, &ev_kcd, "kcd"),
        (&ev_kcd, &ev_sym, "sym"),
        (&ev_sym, &ev_arxml, "arxml"),
        (&ev_arxml, &ev_json, "json"),
        (&ev_json, &ev_dbc2, "dbc"),
    ] {
        let conv = run_fb(&[
            "schema",
            "convert",
            src.to_str().unwrap(),
            "--to",
            fmt,
            "-o",
            dst.to_str().unwrap(),
            "--json",
        ]);
        assert!(
            conv.status.success(),
            "convert {fmt} failed: {}",
            stderr_str(&conv)
        );
        let cv = parse_stdout_json(&conv);
        assert_eq!(cv["messages"], 12, "lost messages on {fmt}");
        assert!(cv["bytes_written"].as_u64().unwrap() > 100);
    }

    let inspect = run_fb(&["schema", "info", ev_dbc2.to_str().unwrap(), "--json"]);
    assert!(inspect.status.success());
    let iv = parse_stdout_json(&inspect);
    assert_eq!(iv["message_count"], 12);
    assert!(iv["signal_count"].as_u64().unwrap() >= 80);
}

#[test]
fn e2e_05_schema_lint_clean_and_broken_overlap_error() {
    let tmp = TempDir::new("schema_lint");
    let ev_dbc = tmp.join("ev600.dbc");
    let sim = run_fb(&[
        "sim",
        "run",
        "--scenario",
        "normal",
        "--duration-ms",
        "100",
        "--db-out",
        ev_dbc.to_str().unwrap(),
    ]);
    assert!(sim.status.success());

    let clean = run_fb(&["schema", "lint", ev_dbc.to_str().unwrap(), "--json"]);
    assert!(clean.status.success(), "stderr: {}", stderr_str(&clean));
    let cv = parse_stdout_json(&clean);
    assert_eq!(cv["error_count"], 0);
    assert_eq!(cv["all_schedulable"], true);

    // Write a DBC with deliberate bit overlap (FB001)
    let bad_dbc = tmp.join("overlap.dbc");
    fs::write(
        &bad_dbc,
        r#"VERSION "1.0"
BU_: VCU INV
BO_ 256 BrokenMsg: 8 VCU
 SG_ SigA : 0|16@1+ (1,0) [0|65535] "" INV
 SG_ SigB : 8|16@1+ (1,0) [0|65535] "" INV
"#,
    )
    .unwrap();

    let broken = run_fb(&["schema", "lint", bad_dbc.to_str().unwrap(), "--json"]);
    assert_eq!(broken.status.code(), Some(1));
    let bv = parse_stdout_json(&broken);
    assert!(bv["error_count"].as_u64().unwrap() >= 1);
    let codes: Vec<&str> = bv["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["code"].as_str())
        .collect();
    assert!(codes.contains(&"FB001"), "expected FB001, got {codes:?}");
}

#[test]
fn e2e_06_schema_inspect_bit_layout_and_schedulability() {
    let tmp = TempDir::new("schema_inspect");
    let ev_dbc = tmp.join("ev600.dbc");
    assert!(
        run_fb(&[
            "sim",
            "run",
            "--scenario",
            "normal",
            "--duration-ms",
            "100",
            "--db-out",
            ev_dbc.to_str().unwrap(),
        ])
        .status
        .success()
    );

    // 8-byte classic CAN bit layout
    let out = run_fb(&[
        "schema",
        "inspect",
        ev_dbc.to_str().unwrap(),
        "--msg",
        "0x100",
        "--bit-layout",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(text.contains("VCU_DriveCmd"));
    assert!(text.contains("Byte |  b7"));
    assert!(text.contains("B07"));
    assert!(text.contains("TorqueCmd"));

    // 16-byte CAN-FD bit layout via message name
    let out_fd = run_fb(&[
        "schema",
        "inspect",
        ev_dbc.to_str().unwrap(),
        "--msg",
        "BMS_PackStatus",
        "--bit-layout",
    ]);
    assert!(out_fd.status.success(), "stderr: {}", stderr_str(&out_fd));
    let fd_text = stdout_str(&out_fd);
    assert!(fd_text.contains("B15"));
    assert!(fd_text.contains("PackTemp"));

    // Schedulability subcommand
    let sched = run_fb(&[
        "schema",
        "schedulability",
        ev_dbc.to_str().unwrap(),
        "--json",
    ]);
    assert!(sched.status.success());
    let sv = parse_stdout_json(&sched);
    assert_eq!(sv["all_schedulable"], true);
    assert!(sv["rows"].as_array().unwrap().len() >= 10);
}

#[test]
fn e2e_07_schema_diff_breaking_ci_gate_exit_2() {
    let tmp = TempDir::new("schema_diff");
    let v1 = tmp.join("v1.dbc");
    let v2 = tmp.join("v2.dbc");

    fs::write(
        &v1,
        r#"VERSION "1.0"
BU_: VCU INV
BO_ 256 DriveCmd: 8 VCU
 SG_ TorqueCmd : 0|16@1- (0.1,0) [-300|500] "Nm" INV
"#,
    )
    .unwrap();

    // Mutate TorqueCmd start bit (breaking wire-layout change)
    fs::write(
        &v2,
        r#"VERSION "2.0"
BU_: VCU INV
BO_ 256 DriveCmd: 8 VCU
 SG_ TorqueCmd : 16|16@1- (0.1,0) [-300|500] "Nm" INV
"#,
    )
    .unwrap();

    // Identical diff passes with --fail-on-breaking
    let same = run_fb(&[
        "schema",
        "diff",
        v1.to_str().unwrap(),
        v1.to_str().unwrap(),
        "--fail-on-breaking",
        "--json",
    ]);
    assert!(same.status.success());
    assert_eq!(parse_stdout_json(&same)["breaking_count"], 0);

    // Breaking diff exits with code 2
    let breaking = run_fb(&[
        "schema",
        "diff",
        v1.to_str().unwrap(),
        v2.to_str().unwrap(),
        "--fail-on-breaking",
        "--json",
    ]);
    assert_eq!(breaking.status.code(), Some(2));
    let bv = parse_stdout_json(&breaking);
    assert!(bv["breaking_count"].as_u64().unwrap() >= 1);
}

// ============================================================================
// 3. Simulator, Restbus & CAPL Transpiler (`sim run / restbus / transpile-capl`)
// ============================================================================

#[test]
fn e2e_08_sim_ev600_all_four_scenarios_and_determinism() {
    let tmp = TempDir::new("sim_scenarios");
    let n1 = tmp.join("n1.asc");
    let n2 = tmp.join("n2.asc");

    // Determinism check: identical seed produces byte-identical ASC
    for path in [&n1, &n2] {
        let out = run_fb(&[
            "sim",
            "run",
            "--scenario",
            "normal",
            "--duration-ms",
            "1500",
            "--seed",
            "42",
            "--out",
            path.to_str().unwrap(),
            "--json",
        ]);
        assert!(out.status.success(), "stderr: {}", stderr_str(&out));
        let v = parse_stdout_json(&out);
        assert!(v["total_frames"].as_u64().unwrap() > 100);
        assert_eq!(v["ecu_tx_counts"].as_object().unwrap().len(), 6);
    }
    assert_eq!(fs::read(&n1).unwrap(), fs::read(&n2).unwrap());

    // HardBrakingRegen
    let hb = run_fb(&[
        "sim",
        "run",
        "--scenario",
        "hard_braking",
        "--duration-ms",
        "2000",
        "--json",
    ]);
    assert!(hb.status.success(), "stderr: {}", stderr_str(&hb));
    assert!(parse_stdout_json(&hb)["total_frames"].as_u64().unwrap() > 100);

    // ThermalOverload climbs past 60 degC
    let th = run_fb(&[
        "sim",
        "run",
        "--scenario",
        "thermal_overload",
        "--duration-ms",
        "6000",
        "--json",
    ]);
    assert!(th.status.success(), "stderr: {}", stderr_str(&th));
    let thv = parse_stdout_json(&th);
    assert!(
        thv["final_state"]["pack_temp_c"].as_f64().unwrap() > 60.0,
        "expected thermal overload > 60C, got: {}",
        thv["final_state"]["pack_temp_c"]
    );

    // FaultedBmsCrc triggers BMS E2E errors
    let fc = run_fb(&[
        "sim",
        "run",
        "--scenario",
        "faulted_bms_crc",
        "--duration-ms",
        "3000",
        "--json",
    ]);
    assert!(fc.status.success(), "stderr: {}", stderr_str(&fc));
    let fcv = parse_stdout_json(&fc);
    assert!(
        fcv["final_state"]["bms_e2e_errors"].as_u64().unwrap() > 0
            || fcv["faults_triggered"].as_u64().unwrap() > 0
    );
}

#[test]
fn e2e_09_sim_ev600_cosim_with_fbs_script() {
    let tmp = TempDir::new("sim_fbs");
    let script = tmp.join("watchdog.fbs");
    fs::write(
        &script,
        r#"
let seen_vcu = 0;
on start {
    log("watchdog booting");
}
on message VCU_DriveCmd {
    seen_vcu += 1;
}
on timer hb every 100ms {
    set_msg_dlc(0x310, 8);
    set_msg_byte(0x310, 0, seen_vcu & 0xFF);
    output(0x310);
}
on stop {
    assert(seen_vcu >= 50, "must observe >= 50 VCU frames in 1s");
    log("watchdog complete seen=" + seen_vcu);
}
"#,
    )
    .unwrap();

    let out = run_fb(&[
        "sim",
        "run",
        "--scenario",
        "normal",
        "--duration-ms",
        "1000",
        "--script",
        script.to_str().unwrap(),
        "--json",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["script_assertions_passed"], 1);
    assert_eq!(v["script_assertions_failed"], 0);
    assert!(v["ecu_tx_counts"]["Script"].as_u64().unwrap() >= 5);
    assert!(v["script_logs"].as_array().unwrap().len() >= 2);
}

#[test]
fn e2e_10_sim_restbus_with_exclude_ecu() {
    let tmp = TempDir::new("sim_restbus");
    let dbc = tmp.join("ev600.dbc");
    let trace = tmp.join("restbus.asc");
    assert!(
        run_fb(&[
            "sim",
            "run",
            "--scenario",
            "normal",
            "--duration-ms",
            "100",
            "--db-out",
            dbc.to_str().unwrap(),
        ])
        .status
        .success()
    );

    let out = run_fb(&[
        "sim",
        "restbus",
        "--db",
        dbc.to_str().unwrap(),
        "--exclude-ecu",
        "BMS",
        "--duration-ms",
        "1000",
        "--out",
        trace.to_str().unwrap(),
        "--json",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    let counts = v["ecu_tx_counts"].as_object().unwrap();
    assert!(!counts.contains_key("BMS"), "BMS should be excluded");
    assert!(counts.get("VCU").and_then(Value::as_u64).unwrap_or(0) > 0);
    assert!(trace.exists());
}

#[test]
fn e2e_11_sim_transpile_capl_and_execute() {
    let tmp = TempDir::new("capl");
    let dbc = tmp.join("ev600.dbc");
    let capl = tmp.join("gateway_mon.can");
    let fbs_out = tmp.join("gateway_mon.fbs");

    assert!(
        run_fb(&[
            "sim",
            "run",
            "--scenario",
            "normal",
            "--duration-ms",
            "100",
            "--db-out",
            dbc.to_str().unwrap(),
        ])
        .status
        .success()
    );

    fs::write(
        &capl,
        r#"
variables {
  msTimer tPing;
  int vcuCount = 0;
  message 0x320 msgPing;
}

on start {
  msgPing.dlc = 8;
  setTimer(tPing, 100);
  write("CAPL gateway monitor started");
}

on message VCU_DriveCmd {
  vcuCount++;
}

on timer tPing {
  msgPing.byte(0) = vcuCount & 0xFF;
  output(msgPing);
  setTimer(tPing, 100);
}

on stopMeasurement {
  write("CAPL done vcu=%d", vcuCount);
}
"#,
    )
    .unwrap();

    let out = run_fb(&[
        "sim",
        "transpile-capl",
        capl.to_str().unwrap(),
        "-o",
        fbs_out.to_str().unwrap(),
        "--run",
        "--db",
        dbc.to_str().unwrap(),
        "--duration-ms",
        "1000",
        "--json",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert!(v["handlers_translated"].as_u64().unwrap() >= 4);
    assert!(fbs_out.exists());
    assert!(v["run_summary"]["total_frames"].as_u64().unwrap() > 50);
    assert!(
        v["run_summary"]["ecu_tx_counts"]["Script"]
            .as_u64()
            .unwrap()
            >= 5
    );
    assert!(
        !v["run_summary"]["script_logs"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

// ============================================================================
// 4. Trace Engine (`trace convert / decode / stats / filter / diff`)
// ============================================================================

#[test]
fn e2e_12_trace_convert_across_all_formats_with_pro_license() {
    let tmp = TempDir::new("trace_conv");
    let dbc = tmp.join("ev600.dbc");
    let asc0 = tmp.join("sim.asc");
    let blf = tmp.join("sim.blf");
    let mf4 = tmp.join("sim.mf4");
    let mf4_sig = tmp.join("sim_sig.mf4");
    let pcapng = tmp.join("sim.pcapng");
    let candump = tmp.join("sim.log");
    let trc = tmp.join("sim.trc");
    let csv_raw = tmp.join("sim.csv");
    let csv_dec = tmp.join("sim_dec.csv");
    let jsonl = tmp.join("sim.jsonl");

    let sim = run_fb(&[
        "sim",
        "run",
        "--scenario",
        "normal",
        "--duration-ms",
        "600",
        "--out",
        asc0.to_str().unwrap(),
        "--db-out",
        dbc.to_str().unwrap(),
        "--json",
    ]);
    assert!(sim.status.success(), "stderr: {}", stderr_str(&sim));
    let expected_frames = parse_stdout_json(&sim)["total_frames"].as_u64().unwrap();

    let pro_key = mint_pro_key();
    let envs = [("FIELDBENCH_LICENSE", pro_key.as_str())];

    let chain: Vec<(&PathBuf, &PathBuf, &str)> = vec![
        (&asc0, &blf, "blf"),
        (&blf, &mf4, "mf4"),
        (&mf4, &pcapng, "pcapng"),
        (&pcapng, &candump, "candump"),
        (&candump, &trc, "trc"),
        (&trc, &csv_raw, "csv"),
        (&csv_raw, &jsonl, "jsonl"),
    ];
    for (src, dst, fmt) in chain {
        let out = run_fb_with_env(
            &[
                "trace",
                "convert",
                src.to_str().unwrap(),
                "--to",
                fmt,
                "-o",
                dst.to_str().unwrap(),
                "--json",
            ],
            &envs,
            &[],
        );
        assert!(
            out.status.success(),
            "trace convert -> {fmt} failed: {}",
            stderr_str(&out)
        );
        let v = parse_stdout_json(&out);
        assert_eq!(
            v["frame_count"].as_u64().unwrap(),
            expected_frames,
            "frame count mismatch after {fmt}"
        );
    }

    // Verify binary headers
    assert_eq!(&fs::read(&blf).unwrap()[0..4], b"LOGG");
    assert_eq!(&fs::read(&mf4).unwrap()[0..8], b"MDF     ");

    // Decoded signal exports: mf4-signals & csv-decoded
    let out_m4s = run_fb_with_env(
        &[
            "trace",
            "convert",
            asc0.to_str().unwrap(),
            "--to",
            "mf4-signals",
            "--db",
            dbc.to_str().unwrap(),
            "-o",
            mf4_sig.to_str().unwrap(),
            "--json",
        ],
        &envs,
        &[],
    );
    assert!(
        out_m4s.status.success(),
        "mf4-signals failed: {}",
        stderr_str(&out_m4s)
    );
    assert_eq!(&fs::read(&mf4_sig).unwrap()[0..8], b"MDF     ");

    let out_csvd = run_fb(&[
        "trace",
        "convert",
        asc0.to_str().unwrap(),
        "--to",
        "csv-decoded",
        "--db",
        dbc.to_str().unwrap(),
        "-o",
        csv_dec.to_str().unwrap(),
    ]);
    assert!(
        out_csvd.status.success(),
        "csv-decoded failed: {}",
        stderr_str(&out_csvd)
    );
    let csv_text = fs::read_to_string(&csv_dec).unwrap();
    assert!(csv_text.contains("BMS_PackStatus.PackTemp"));
}

#[test]
fn e2e_13_trace_decode_stats_and_filter() {
    let tmp = TempDir::new("trace_ops");
    let dbc = tmp.join("ev600.dbc");
    let db_json = tmp.join("ev600.json");
    let asc = tmp.join("run.asc");
    let filtered = tmp.join("filtered.asc");

    assert!(
        run_fb(&[
            "sim",
            "run",
            "--scenario",
            "normal",
            "--duration-ms",
            "1000",
            "--out",
            asc.to_str().unwrap(),
            "--db-out",
            db_json.to_str().unwrap(),
        ])
        .status
        .success()
    );
    assert!(
        run_fb(&[
            "schema",
            "convert",
            db_json.to_str().unwrap(),
            "--to",
            "dbc",
            "-o",
            dbc.to_str().unwrap(),
        ])
        .status
        .success()
    );

    // Decode with lossless JSON DB (includes AUTOSAR E2E Profile01 metadata) + ID filter & limit
    let dec = run_fb(&[
        "trace",
        "decode",
        asc.to_str().unwrap(),
        "--db",
        db_json.to_str().unwrap(),
        "--id",
        "0x100",
        "--limit",
        "5",
        "--json",
    ]);
    assert!(dec.status.success(), "stderr: {}", stderr_str(&dec));
    let dv = parse_stdout_json(&dec);
    assert_eq!(dv["decoded_count"], 5);
    for f in dv["frames"].as_array().unwrap() {
        assert_eq!(f["id"], 0x100);
        assert_eq!(f["message_name"], "VCU_DriveCmd");
        assert!(f["e2e_ok"].is_boolean());
        assert!(f["e2e_status"].is_string());
        assert!(f["signals"].as_array().unwrap().len() >= 5);
    }

    // Verify stateful AUTOSAR E2E Profile01 pass (initial -> ok) and CRC tamper detection (crc_error)
    let e2e_cfg = fb_core::E2eConfig {
        profile: fb_core::E2eProfile::Profile01,
        data_id: 0x0100,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 8,
        data_length_bytes: Some(8),
        max_delta_counter: 1,
    };
    let mut e2e_db = fb_core::BusDatabase::default();
    let mut e2e_msg = fb_core::MessageDef::new(0x100, "E2eProtectedMsg", 8);
    e2e_msg.e2e = Some(e2e_cfg.clone());
    e2e_msg
        .signals
        .push(fb_core::SignalDef::new("Payload16", 16, 16));
    e2e_db.messages.push(e2e_msg);
    let e2e_db_path = tmp.join("e2e_db.json");
    fs::write(&e2e_db_path, serde_json::to_string_pretty(&e2e_db).unwrap()).unwrap();

    let mut protector = fb_codec::E2eProtector::new(e2e_cfg);
    let mut p0 = [0u8, 0, 0x34, 0x12, 0, 0, 0, 0];
    protector.protect(&mut p0).unwrap();
    let mut p1 = [0u8, 0, 0x56, 0x12, 0, 0, 0, 0];
    protector.protect(&mut p1).unwrap();
    let mut p2 = [0u8, 0, 0x78, 0x12, 0, 0, 0, 0];
    protector.protect(&mut p2).unwrap();
    p2[2] ^= 0xFF; // corrupt payload after protection -> CRC error

    let e2e_frames = vec![
        fb_core::BusFrame::can(10_000_000, 0, 0x100, &p0),
        fb_core::BusFrame::can(20_000_000, 0, 0x100, &p1),
        fb_core::BusFrame::can(30_000_000, 0, 0x100, &p2),
    ];
    let e2e_jsonl = tmp.join("e2e.jsonl");
    fs::write(&e2e_jsonl, fb_codec::write_jsonl(&e2e_frames).unwrap()).unwrap();

    let e2e_dec = run_fb(&[
        "trace",
        "decode",
        e2e_jsonl.to_str().unwrap(),
        "--db",
        e2e_db_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(e2e_dec.status.success(), "stderr: {}", stderr_str(&e2e_dec));
    let ev = parse_stdout_json(&e2e_dec);
    let eframes = ev["frames"].as_array().unwrap();
    assert_eq!(eframes.len(), 3);
    assert_eq!(eframes[0]["e2e_ok"], true);
    assert_eq!(eframes[0]["e2e_status"], "initial");
    assert_eq!(eframes[1]["e2e_ok"], true);
    assert_eq!(eframes[1]["e2e_status"], "ok");
    assert_eq!(eframes[2]["e2e_ok"], false);
    assert_eq!(eframes[2]["e2e_status"], "crc_error");

    // Also decode against exported DBC
    let dec_dbc = run_fb(&[
        "trace",
        "decode",
        asc.to_str().unwrap(),
        "--db",
        dbc.to_str().unwrap(),
        "--id",
        "0x100",
        "--limit",
        "3",
        "--json",
    ]);
    assert!(dec_dbc.status.success(), "stderr: {}", stderr_str(&dec_dbc));
    assert_eq!(parse_stdout_json(&dec_dbc)["decoded_count"], 3);

    // Stats with DB
    let st = run_fb(&[
        "trace",
        "stats",
        asc.to_str().unwrap(),
        "--db",
        dbc.to_str().unwrap(),
        "--json",
    ]);
    assert!(st.status.success(), "stderr: {}", stderr_str(&st));
    let sv = parse_stdout_json(&st);
    assert!(sv["frame_count"].as_u64().unwrap() > 100);
    assert!(sv["bus_load_pct"].as_f64().unwrap() > 0.0);
    assert!(sv["unique_ids"].as_u64().unwrap() >= 10);

    // Filter by IDs + channel + time window
    let flt = run_fb(&[
        "trace",
        "filter",
        asc.to_str().unwrap(),
        "-o",
        filtered.to_str().unwrap(),
        "--id",
        "0x100,0x110",
        "--channel",
        "0",
        "--start-ms",
        "200",
        "--end-ms",
        "700",
        "--json",
    ]);
    assert!(flt.status.success(), "stderr: {}", stderr_str(&flt));
    let fv = parse_stdout_json(&flt);
    assert!(fv["kept_frames"].as_u64().unwrap() > 0);
    assert!(fv["kept_frames"].as_u64().unwrap() < fv["input_frames"].as_u64().unwrap());

    let flt_stats = run_fb(&["trace", "stats", filtered.to_str().unwrap(), "--json"]);
    assert!(flt_stats.status.success());
    let fsv = parse_stdout_json(&flt_stats);
    assert_eq!(fsv["unique_ids"], 2);
}

#[test]
fn e2e_14_trace_diff_catches_thermal_regression_exit_2() {
    let tmp = TempDir::new("trace_diff");
    let dbc = tmp.join("ev600.dbc");
    let fbt = tmp.join("safety.fbt");
    let normal = tmp.join("normal.asc");
    let thermal = tmp.join("thermal.asc");
    write_ev600_safety_fbt(&fbt);

    assert!(
        run_fb(&[
            "sim",
            "run",
            "--scenario",
            "normal",
            "--duration-ms",
            "5000",
            "--out",
            normal.to_str().unwrap(),
            "--db-out",
            dbc.to_str().unwrap(),
        ])
        .status
        .success()
    );
    assert!(
        run_fb(&[
            "sim",
            "run",
            "--scenario",
            "thermal_overload",
            "--duration-ms",
            "5000",
            "--out",
            thermal.to_str().unwrap(),
        ])
        .status
        .success()
    );

    // Self-diff has zero regressions -> exit 0
    let same = run_fb(&[
        "trace",
        "diff",
        normal.to_str().unwrap(),
        normal.to_str().unwrap(),
        "--db",
        dbc.to_str().unwrap(),
        "--suite",
        fbt.to_str().unwrap(),
        "--fail-on-regression",
        "--json",
    ]);
    assert!(same.status.success(), "stderr: {}", stderr_str(&same));

    // Normal vs ThermalOverload triggers regression -> exit 2
    let diff = run_fb(&[
        "trace",
        "diff",
        normal.to_str().unwrap(),
        thermal.to_str().unwrap(),
        "--db",
        dbc.to_str().unwrap(),
        "--suite",
        fbt.to_str().unwrap(),
        "--fail-on-regression",
        "--json",
    ]);
    assert_eq!(diff.status.code(), Some(2));
    let dv = parse_stdout_json(&diff);
    assert!(
        dv["assertion_deltas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["regressed"] == true)
    );
    assert!(
        dv["signal_diffs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["signal_path"] == "BMS_PackStatus.PackTemp"
                && s["max_abs_diff"].as_f64().unwrap() > 10.0)
    );
}

// ============================================================================
// 5. Diagnostics Engine (`diag request / dtc / flash / sequence / obd`)
// ============================================================================

#[test]
fn e2e_15_diag_request_positive_and_negative_nrc() {
    // Positive VIN read on EV600-BMS
    let vin = run_fb(&["diag", "request", "22 F1 90", "--ecu", "bms", "--json"]);
    assert!(vin.status.success(), "stderr: {}", stderr_str(&vin));
    let vv = parse_stdout_json(&vin);
    assert_eq!(vv["positive"], true);
    assert!(vv["response_hex"].as_str().unwrap().starts_with("62F190"));
    assert!(vv["wire_frames"].as_u64().unwrap() >= 3); // multi-frame ISO-TP!

    // Negative NRC when writing DID in default locked session
    let neg = run_fb(&[
        "diag",
        "request",
        "2E F1 90 41 42 43",
        "--ecu",
        "bms",
        "--json",
    ]);
    assert!(neg.status.success(), "stderr: {}", stderr_str(&neg));
    let nv = parse_stdout_json(&neg);
    assert_eq!(nv["positive"], false);
    assert!(nv["nrc"].as_str().is_some());

    // Inverter ECU DID read
    let inv = run_fb(&["diag", "request", "22 E0 01", "--ecu", "inverter", "--json"]);
    assert!(inv.status.success(), "stderr: {}", stderr_str(&inv));
    assert_eq!(parse_stdout_json(&inv)["positive"], true);
}

#[test]
fn e2e_16_diag_dtc_read_and_clear() {
    let read_out = run_fb(&["diag", "dtc", "--ecu", "bms", "--json"]);
    assert!(
        read_out.status.success(),
        "stderr: {}",
        stderr_str(&read_out)
    );
    let rv = parse_stdout_json(&read_out);
    assert!(rv["count"].as_u64().unwrap() >= 1);
    let codes: Vec<&str> = rv["dtcs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["j2012"].as_str())
        .collect();
    assert!(codes.iter().any(|c| c.starts_with('P')), "got {codes:?}");

    let clr_out = run_fb(&["diag", "dtc", "--ecu", "bms", "--clear", "--json"]);
    assert!(clr_out.status.success(), "stderr: {}", stderr_str(&clr_out));
    let cv = parse_stdout_json(&clr_out);
    assert_eq!(cv["cleared"], true);
    assert_eq!(cv["count"], 0);
}

#[test]
fn e2e_17_diag_flash_64kb_with_blf_wire_capture() {
    let tmp = TempDir::new("diag_flash");
    let blf = tmp.join("flash.blf");

    let out = run_fb(&[
        "diag",
        "flash",
        "--ecu",
        "bms",
        "--size-kb",
        "64",
        "--can-fd",
        "--trace-out",
        blf.to_str().unwrap(),
        "--json",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["bytes_flashed"], 65_536);
    assert_eq!(v["bytes_transferred"], 65_536);
    assert_eq!(v["verified"], true);
    assert!(v["wire_frames_used"].as_u64().unwrap() > 100);
    assert!(blf.exists());
    assert_eq!(&fs::read(&blf).unwrap()[0..4], b"LOGG");

    // Verify captured ISO-TP flash trace is readable by trace stats
    let st = run_fb(&["trace", "stats", blf.to_str().unwrap(), "--json"]);
    assert!(st.status.success(), "stderr: {}", stderr_str(&st));
    assert!(parse_stdout_json(&st)["frame_count"].as_u64().unwrap() > 100);
}

#[test]
fn e2e_18_diag_flash_firmware_file_on_inverter() {
    let tmp = TempDir::new("diag_flash_file");
    let fw = tmp.join("inverter_app.bin");
    fs::write(&fw, vec![0xA5u8; 8192]).unwrap();

    let out = run_fb(&[
        "diag",
        "flash",
        fw.to_str().unwrap(),
        "--ecu",
        "inverter",
        "--base-addr",
        "0x08000000",
        "--security-level",
        "1",
        "--transport",
        "virtual",
        "--can-fd",
        "--json",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["bytes_transferred"], 8192);
    assert_eq!(v["verified"], true);
}

#[test]
fn e2e_19_diag_sequence_pass_and_fail() {
    let tmp = TempDir::new("diag_seq");
    let pass_seq = tmp.join("pass.json");
    let fail_seq = tmp.join("fail.json");

    fs::write(
        &pass_seq,
        r#"{
  "name": "EV600-BMS-QuickCheck",
  "description": "Verify VIN, security unlock, and DTC clear",
  "stop_on_failure": false,
  "steps": [
    { "type": "read_did", "did": 61840, "expected_ascii": "5YJEV6000TB000600" },
    { "type": "session", "session": "Extended" },
    { "type": "unlock", "level": 1 },
    { "type": "clear_dtcs" },
    { "type": "read_dtcs", "assert_count": 0 }
  ]
}"#,
    )
    .unwrap();

    let p_out = run_fb(&[
        "diag",
        "sequence",
        pass_seq.to_str().unwrap(),
        "--ecu",
        "bms",
        "--json",
    ]);
    assert!(p_out.status.success(), "stderr: {}", stderr_str(&p_out));
    let pv = parse_stdout_json(&p_out);
    assert_eq!(pv["passed"], true);
    assert_eq!(pv["passed_steps"], 5);

    fs::write(
        &fail_seq,
        r#"{
  "name": "EV600-BMS-ExpectedFail",
  "steps": [
    { "type": "read_did", "did": 61840, "expected_ascii": "WRONG_VIN_0000000" }
  ]
}"#,
    )
    .unwrap();

    let f_out = run_fb(&[
        "diag",
        "sequence",
        fail_seq.to_str().unwrap(),
        "--ecu",
        "bms",
        "--json",
    ]);
    assert_eq!(f_out.status.code(), Some(1));
    let fv = parse_stdout_json(&f_out);
    assert_eq!(fv["passed"], false);
    assert_eq!(fv["failed_steps"], 1);
}

#[test]
fn e2e_20_diag_obd_mode01_pids() {
    let rpm = run_fb(&["diag", "obd", "0C", "--json"]);
    assert!(rpm.status.success(), "stderr: {}", stderr_str(&rpm));
    let rv = parse_stdout_json(&rpm);
    assert_eq!(rv["pid"], 0x0C);
    assert!(rv["physical"].as_f64().unwrap() > 0.0);

    let temp = run_fb(&["diag", "obd", "0x05", "--json"]);
    assert!(temp.status.success(), "stderr: {}", stderr_str(&temp));
    assert_eq!(parse_stdout_json(&temp)["pid"], 0x05);

    let sup = run_fb(&["diag", "obd", "00", "--json"]);
    assert!(sup.status.success(), "stderr: {}", stderr_str(&sup));
    assert!(
        !parse_stdout_json(&sup)["supported_pids"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

// ============================================================================
// 6. STL Assertion Compliance Engine (`assert run / check`)
// ============================================================================

#[test]
fn e2e_21_assert_run_clean_15_of_15_and_all_ci_reports() {
    let tmp = TempDir::new("assert_clean");
    let dbc = tmp.join("ev600.dbc");
    let fbt = tmp.join("safety.fbt");
    let trace = tmp.join("normal.asc");
    let junit = tmp.join("report.junit.xml");
    let sarif = tmp.join("report.sarif.json");
    let html = tmp.join("report.html");
    let md = tmp.join("report.md");
    write_ev600_safety_fbt(&fbt);

    assert!(
        run_fb(&[
            "sim",
            "run",
            "--scenario",
            "normal",
            "--duration-ms",
            "6000",
            "--out",
            trace.to_str().unwrap(),
            "--db-out",
            dbc.to_str().unwrap(),
        ])
        .status
        .success()
    );

    let out = run_fb(&[
        "assert",
        "run",
        fbt.to_str().unwrap(),
        "--db",
        dbc.to_str().unwrap(),
        "--trace",
        trace.to_str().unwrap(),
        "--dt-ms",
        "10",
        "--junit",
        junit.to_str().unwrap(),
        "--sarif",
        sarif.to_str().unwrap(),
        "--html",
        html.to_str().unwrap(),
        "--markdown",
        md.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "expected 15/15 PASS, stdout={}\nstderr={}",
        stdout_str(&out),
        stderr_str(&out)
    );
    let v = parse_stdout_json(&out);
    assert_eq!(v["passed"], 15);
    assert_eq!(v["failed"], 0);
    assert_eq!(v["inconclusive"], 0);

    // Validate all four CI compliance artifacts
    let junit_text = fs::read_to_string(&junit).unwrap();
    assert!(junit_text.contains("<testsuites"));
    let sarif_val: Value = serde_json::from_str(&fs::read_to_string(&sarif).unwrap()).unwrap();
    assert_eq!(sarif_val["version"], "2.1.0");
    let html_text = fs::read_to_string(&html).unwrap();
    assert!(html_text.contains("<!DOCTYPE html>"));
    assert!(html_text.contains("<svg"));
    let md_text = fs::read_to_string(&md).unwrap();
    assert!(md_text.contains("Pack Thermal Ceiling"));

    // Also verify Python SDK argument order: `assert run <trace> --suite <fbt> --schema <dbc>`
    let sdk_style = run_fb(&[
        "assert",
        "run",
        trace.to_str().unwrap(),
        "--suite",
        fbt.to_str().unwrap(),
        "--schema",
        dbc.to_str().unwrap(),
        "--json",
    ]);
    assert!(sdk_style.status.success());
    assert_eq!(parse_stdout_json(&sdk_style)["passed"], 15);
}

#[test]
fn e2e_22_assert_run_thermal_and_crc_faults_exit_2_with_blame() {
    let tmp = TempDir::new("assert_faults");
    let dbc = tmp.join("ev600.dbc");
    let fbt = tmp.join("safety.fbt");
    let thermal = tmp.join("thermal.asc");
    let faulted_crc = tmp.join("faulted_crc.asc");
    let sarif = tmp.join("thermal.sarif.json");
    write_ev600_safety_fbt(&fbt);

    assert!(
        run_fb(&[
            "sim",
            "run",
            "--scenario",
            "thermal_overload",
            "--duration-ms",
            "6000",
            "--out",
            thermal.to_str().unwrap(),
            "--db-out",
            dbc.to_str().unwrap(),
        ])
        .status
        .success()
    );
    assert!(
        run_fb(&[
            "sim",
            "run",
            "--scenario",
            "faulted_bms_crc",
            "--duration-ms",
            "4000",
            "--out",
            faulted_crc.to_str().unwrap(),
        ])
        .status
        .success()
    );

    // ThermalOverload must exit 2 and blame PackTemp > 60C
    let t_out = run_fb(&[
        "assert",
        "run",
        fbt.to_str().unwrap(),
        "--db",
        dbc.to_str().unwrap(),
        "--trace",
        thermal.to_str().unwrap(),
        "--sarif",
        sarif.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(t_out.status.code(), Some(2));
    let tv = parse_stdout_json(&t_out);
    assert!(tv["failed"].as_u64().unwrap() >= 1);
    let pack_v = tv["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "Pack Thermal Ceiling")
        .expect("Pack Thermal Ceiling verdict");
    assert_eq!(pack_v["outcome"], "fail");
    assert!(pack_v["robustness"].as_f64().unwrap() < 0.0);
    assert!(!pack_v["violations"].as_array().unwrap().is_empty());

    let sarif_v: Value = serde_json::from_str(&fs::read_to_string(&sarif).unwrap()).unwrap();
    assert!(!sarif_v["runs"][0]["results"].as_array().unwrap().is_empty());

    // FaultedBmsCrc must exit 2 and catch BMS E2E Integrity violation
    let c_out = run_fb(&[
        "assert",
        "run",
        fbt.to_str().unwrap(),
        "--db",
        dbc.to_str().unwrap(),
        "--trace",
        faulted_crc.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(c_out.status.code(), Some(2));
    let cv = parse_stdout_json(&c_out);
    let e2e_v = cv["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "BMS E2E Integrity")
        .expect("BMS E2E Integrity verdict");
    assert_eq!(e2e_v["outcome"], "fail");
}

#[test]
fn e2e_23_assert_check_inline_formula_and_syntax() {
    let tmp = TempDir::new("assert_check");
    let dbc = tmp.join("ev600.dbc");
    let fbt = tmp.join("safety.fbt");
    let normal = tmp.join("normal.asc");
    let thermal = tmp.join("thermal.asc");
    write_ev600_safety_fbt(&fbt);

    assert!(
        run_fb(&[
            "sim",
            "run",
            "--scenario",
            "normal",
            "--duration-ms",
            "2000",
            "--out",
            normal.to_str().unwrap(),
            "--db-out",
            dbc.to_str().unwrap(),
        ])
        .status
        .success()
    );
    assert!(
        run_fb(&[
            "sim",
            "run",
            "--scenario",
            "thermal_overload",
            "--duration-ms",
            "6000",
            "--out",
            thermal.to_str().unwrap(),
        ])
        .status
        .success()
    );

    // Inline passing formula -> exit 0
    let ok = run_fb(&[
        "assert",
        "check",
        "always (BMS_PackStatus.PackTemp <= 60.0)",
        "--db",
        dbc.to_str().unwrap(),
        "--trace",
        normal.to_str().unwrap(),
        "--json",
    ]);
    assert!(ok.status.success(), "stderr: {}", stderr_str(&ok));
    let okv = parse_stdout_json(&ok);
    assert_eq!(okv["outcome"], "pass");
    assert!(okv["robustness"].as_f64().unwrap() > 0.0);

    // Inline failing formula -> exit 2
    let fail = run_fb(&[
        "assert",
        "check",
        "always (BMS_PackStatus.PackTemp <= 60.0)",
        "--db",
        dbc.to_str().unwrap(),
        "--trace",
        thermal.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(fail.status.code(), Some(2));
    assert_eq!(parse_stdout_json(&fail)["outcome"], "fail");

    // Syntax check on .fbt file without trace -> exit 0
    let syn = run_fb(&["assert", "check", fbt.to_str().unwrap(), "--json"]);
    assert!(syn.status.success());
    let sv = parse_stdout_json(&syn);
    assert_eq!(sv["valid"], true);
    assert_eq!(sv["assertion_count"], 15);
}

// ============================================================================
// 7. Licensing & Pro Tier Gating (`license mint-sandbox / verify / activate / status`)
// ============================================================================

#[test]
fn e2e_24_license_mint_verify_activate_status_and_tamper_reject() {
    let tmp = TempDir::new("license_flow");
    let fake_home = tmp.join("home");
    fs::create_dir_all(&fake_home).unwrap();
    let custom_key_path = tmp.join("custom_license.key");

    let key = mint_pro_key();
    assert!(key.starts_with("FB1-"));

    // Verify valid key -> exit 0
    let ver = run_fb(&["license", "verify", &key, "--json"]);
    assert!(ver.status.success(), "stderr: {}", stderr_str(&ver));
    let vv = parse_stdout_json(&ver);
    assert_eq!(vv["valid"], true);
    assert_eq!(vv["tier"], "pro");

    // Verify tampered key -> exit 1
    let mut tampered = key.clone();
    let replacement = if tampered.ends_with('A') { 'B' } else { 'A' };
    tampered.pop();
    tampered.push(replacement);
    let bad = run_fb(&["license", "verify", &tampered, "--json"]);
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(parse_stdout_json(&bad)["valid"], false);

    // Activate to custom path (0600 on Unix)
    let act = run_fb(&[
        "license",
        "activate",
        &key,
        "--path",
        custom_key_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(act.status.success(), "stderr: {}", stderr_str(&act));
    assert_eq!(parse_stdout_json(&act)["activated"], true);
    assert!(custom_key_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&custom_key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Status via FIELDBENCH_LICENSE env -> valid Pro
    let st_pro = run_fb_with_env(
        &["license", "status", "--json"],
        &[
            ("FIELDBENCH_LICENSE", &key),
            ("HOME", fake_home.to_str().unwrap()),
        ],
        &[],
    );
    assert!(st_pro.status.success());
    let pv = parse_stdout_json(&st_pro);
    assert_eq!(pv["valid"], true);
    assert_eq!(pv["tier"], "pro");

    // Status without env or file -> Free mode
    let st_free = run_fb_with_env(
        &["license", "status", "--json"],
        &[("HOME", fake_home.to_str().unwrap())],
        &["FIELDBENCH_LICENSE"],
    );
    assert!(st_free.status.success());
    let fv = parse_stdout_json(&st_free);
    assert_eq!(fv["valid"], false);
    assert_eq!(fv["tier"], "free");
}

#[test]
fn e2e_25_license_pro_tier_gating_on_mf4_and_blf_export() {
    let tmp = TempDir::new("license_gate");
    let fake_home = tmp.join("home");
    fs::create_dir_all(&fake_home).unwrap();
    let asc = tmp.join("sample.asc");
    let blocked_mf4 = tmp.join("blocked.mf4");
    let blocked_blf = tmp.join("blocked.blf");
    let demo_mf4 = tmp.join("demo.mf4");
    let pro_mf4 = tmp.join("pro.mf4");

    assert!(
        run_fb(&[
            "sim",
            "run",
            "--scenario",
            "normal",
            "--duration-ms",
            "300",
            "--out",
            asc.to_str().unwrap(),
        ])
        .status
        .success()
    );

    // 1. Unlicensed MF4 export without --demo MUST be blocked
    let deny_mf4 = run_fb_with_env(
        &[
            "trace",
            "convert",
            asc.to_str().unwrap(),
            "--to",
            "mf4",
            "-o",
            blocked_mf4.to_str().unwrap(),
        ],
        &[("HOME", fake_home.to_str().unwrap())],
        &["FIELDBENCH_LICENSE"],
    );
    assert!(!deny_mf4.status.success());
    let err_msg = stderr_str(&deny_mf4);
    assert!(
        err_msg.contains("license") || err_msg.contains("Pro"),
        "expected license gate error, got: {err_msg}"
    );
    assert!(!blocked_mf4.exists());

    // 2. Unlicensed BLF export without --demo MUST also be blocked
    let deny_blf = run_fb_with_env(
        &[
            "trace",
            "convert",
            asc.to_str().unwrap(),
            "--to",
            "blf",
            "-o",
            blocked_blf.to_str().unwrap(),
        ],
        &[("HOME", fake_home.to_str().unwrap())],
        &["FIELDBENCH_LICENSE"],
    );
    assert!(!deny_blf.status.success());
    assert!(!blocked_blf.exists());

    // 3. --demo bypasses gate for local evaluation
    let allow_demo = run_fb_with_env(
        &[
            "trace",
            "convert",
            asc.to_str().unwrap(),
            "--to",
            "mf4",
            "-o",
            demo_mf4.to_str().unwrap(),
            "--demo",
        ],
        &[("HOME", fake_home.to_str().unwrap())],
        &["FIELDBENCH_LICENSE"],
    );
    assert!(
        allow_demo.status.success(),
        "stderr: {}",
        stderr_str(&allow_demo)
    );
    assert_eq!(&fs::read(&demo_mf4).unwrap()[0..8], b"MDF     ");

    // 4. Minted Pro key via FIELDBENCH_LICENSE unlocks MF4 export immediately without --demo
    let pro_key = mint_pro_key();
    let allow_pro = run_fb_with_env(
        &[
            "trace",
            "convert",
            asc.to_str().unwrap(),
            "--to",
            "mf4",
            "-o",
            pro_mf4.to_str().unwrap(),
        ],
        &[
            ("HOME", fake_home.to_str().unwrap()),
            ("FIELDBENCH_LICENSE", &pro_key),
        ],
        &[],
    );
    assert!(
        allow_pro.status.success(),
        "Pro license should unlock MF4 export, stderr: {}",
        stderr_str(&allow_pro)
    );
    assert_eq!(&fs::read(&pro_mf4).unwrap()[0..8], b"MDF     ");
}

// ============================================================================
// 8. Live Transport & Serve Guard (`live interfaces / replay / bridge-check`, `serve`)
// ============================================================================

#[test]
fn e2e_26_live_interfaces_and_replay() {
    let tmp = TempDir::new("live_replay");
    let asc = tmp.join("replay.asc");
    assert!(
        run_fb(&[
            "sim",
            "run",
            "--scenario",
            "normal",
            "--duration-ms",
            "500",
            "--out",
            asc.to_str().unwrap(),
        ])
        .status
        .success()
    );

    let ifaces = run_fb(&["live", "interfaces", "--json"]);
    assert!(ifaces.status.success(), "stderr: {}", stderr_str(&ifaces));
    let iv = parse_stdout_json(&ifaces);
    assert!(iv["interfaces"].is_array());

    let rep = run_fb(&[
        "live",
        "replay",
        asc.to_str().unwrap(),
        "--speed",
        "0.0",
        "--limit",
        "30",
        "--json",
    ]);
    assert!(rep.status.success(), "stderr: {}", stderr_str(&rep));
    let rv = parse_stdout_json(&rep);
    assert_eq!(rv["frames_replayed"], 30);
    assert!(rv["frames_per_sec"].as_f64().unwrap() > 0.0);
}

#[test]
fn e2e_27_live_bridge_check_udp_and_slcan_loopback() {
    let out = run_fb(&["live", "bridge-check", "--frames", "40", "--json"]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["passed"], true);
    assert_eq!(v["frames_tested"], 40);
    assert_eq!(v["udp_can_matched"], 40);
    assert_eq!(v["udp_crc16_tamper_rejected"], true);
    assert_eq!(v["slcan_matched"], 40);
}

#[test]
fn e2e_28_serve_blocks_live_stripe_key_without_allow_flag() {
    let secret = concat!("sk_", "live_", "FAKE_DO_NOT_ECHO_99999");
    let out = run_fb_with_env(
        &["serve", "--bind", "127.0.0.1:0", "--stripe-key", secret],
        &[],
        &["FIELDBENCH_ALLOW_LIVE_STRIPE", "STRIPE_KEY"],
    );
    assert!(!out.status.success());
    let err = stderr_str(&out);
    assert!(
        err.contains("blocked live Stripe key"),
        "expected live-key guard message, got: {err}"
    );
    assert!(
        !err.contains("DO_NOT_ECHO"),
        "error message must never leak secret key body: {err}"
    );
}

// ============================================================================
// 9. Flagship 1-Command Platform Showcase (`fieldbench demo`)
// ============================================================================

#[test]
fn e2e_29_flagship_demo_all_engines_and_artifacts() {
    let tmp = TempDir::new("flagship_demo");
    let demo_dir = tmp.join("ev600-showcase");

    let out = run_fb(&["demo", "--out-dir", demo_dir.to_str().unwrap(), "--json"]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let v = parse_stdout_json(&out);

    // Schema assertions
    assert_eq!(v["schema_messages"], 12);
    assert!(v["schema_signals"].as_u64().unwrap() >= 80);
    assert_eq!(v["schema_lint_errors"], 0);
    assert_eq!(v["schema_all_schedulable"], true);

    // Simulation & bit-exact binary log round-trip assertions
    assert!(v["normal_frames"].as_u64().unwrap() > 1000);
    assert!(v["thermal_frames"].as_u64().unwrap() > 1000);
    assert_eq!(v["log_roundtrip_verified"], true);

    // 15-rule EV-600 STL compliance + regression diff
    assert_eq!(v["normal_passed"], 15);
    assert_eq!(v["normal_failed"], 0);
    assert!(v["thermal_failed"].as_u64().unwrap() >= 1);
    assert_eq!(v["thermal_pack_temp_violation_detected"], true);
    assert!(v["trace_diff_regressions"].as_u64().unwrap() >= 1);

    // 64 KiB ISO-TP CAN-FD UDS firmware flash
    assert_eq!(v["flash_bytes"], 65_536);
    assert!(v["flash_blocks"].as_u64().unwrap() >= 16);
    assert!(v["flash_wire_frames"].as_u64().unwrap() > 100);

    // Verify every artifact on disk is present, non-empty, and format-valid
    let expected_files = [
        "ev600.dbc",
        "ev600.arxml",
        "ev600_safety.fbt",
        "ev600_normal.mf4",
        "ev600_normal.blf",
        "ev600_normal.asc",
        "ev600_thermal_overload.blf",
        "bms_flash.blf",
        "report.junit.xml",
        "report.sarif.json",
        "report.html",
        "summary.md",
    ];
    for name in expected_files {
        let p = demo_dir.join(name);
        let meta = fs::metadata(&p).unwrap_or_else(|e| panic!("missing artifact {name}: {e}"));
        assert!(meta.len() > 0, "artifact {name} is empty");
    }

    assert_eq!(
        &fs::read(demo_dir.join("ev600_normal.mf4")).unwrap()[0..8],
        b"MDF     "
    );
    assert_eq!(
        &fs::read(demo_dir.join("ev600_normal.blf")).unwrap()[0..4],
        b"LOGG"
    );
    assert_eq!(
        &fs::read(demo_dir.join("bms_flash.blf")).unwrap()[0..4],
        b"LOGG"
    );

    let junit = fs::read_to_string(demo_dir.join("report.junit.xml")).unwrap();
    assert!(junit.contains("<testsuites"));
    let sarif: Value =
        serde_json::from_str(&fs::read_to_string(demo_dir.join("report.sarif.json")).unwrap())
            .unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());

    let html = fs::read_to_string(demo_dir.join("report.html")).unwrap();
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("<svg"));

    let md = fs::read_to_string(demo_dir.join("summary.md")).unwrap();
    assert!(md.contains("15/15 PASS"));
    assert!(md.contains("65536 bytes"));
}

#[test]
fn e2e_30_human_readable_table_outputs_smoke() {
    let tmp = TempDir::new("human_out");
    let demo_dir = tmp.join("demo");

    // Human-readable demo output
    let demo = run_fb(&["demo", "--out-dir", demo_dir.to_str().unwrap()]);
    assert!(demo.status.success(), "stderr: {}", stderr_str(&demo));
    let dtext = stdout_str(&demo);
    assert!(dtext.contains("Flagship End-to-End Demo Complete"));
    assert!(dtext.contains("15/15 PASS"));

    let dbc = demo_dir.join("ev600.dbc");
    let asc = demo_dir.join("ev600_normal.asc");
    let fbt = demo_dir.join("ev600_safety.fbt");

    let lint = run_fb(&["schema", "lint", dbc.to_str().unwrap()]);
    assert!(lint.status.success());
    assert!(stdout_str(&lint).contains("Tindell-Davis"));

    let stats = run_fb(&[
        "trace",
        "stats",
        asc.to_str().unwrap(),
        "--db",
        dbc.to_str().unwrap(),
    ]);
    assert!(stats.status.success());
    assert!(stdout_str(&stats).contains("VCU_DriveCmd"));

    let dec = run_fb(&[
        "trace",
        "decode",
        asc.to_str().unwrap(),
        "--db",
        dbc.to_str().unwrap(),
        "--limit",
        "3",
    ]);
    assert!(dec.status.success());
    assert!(stdout_str(&dec).contains("Decoded 3 frame(s)"));

    let asrt = run_fb(&[
        "assert",
        "run",
        fbt.to_str().unwrap(),
        "--db",
        dbc.to_str().unwrap(),
        "--trace",
        asc.to_str().unwrap(),
    ]);
    assert!(asrt.status.success());
    assert!(stdout_str(&asrt).contains("[PASS]"));

    let dtc = run_fb(&["diag", "dtc", "--ecu", "bms"]);
    assert!(dtc.status.success());
    assert!(stdout_str(&dtc).contains("J2012"));

    let bridge = run_fb(&["live", "bridge-check", "--frames", "10"]);
    assert!(bridge.status.success());
    assert!(stdout_str(&bridge).contains("[PASS]"));

    let lic = run_fb(&["license", "status"]);
    assert!(lic.status.success());
    assert!(stdout_str(&lic).contains("Fieldbench License:"));
}

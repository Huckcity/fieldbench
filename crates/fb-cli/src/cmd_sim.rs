use crate::output::{
    CliOutcome, CliResult, Table, TraceOutputFormat, encode_trace_bytes, ev600_unified_database,
    print_json, resolve_schema_format, write_bytes_atomic_parent, write_text_file,
};
use clap::{Args, Subcommand};
use fb_core::{FbError, FbResult, SimConfig, SimSummary};
use fb_schema::export_format;
use fb_sim::{
    Ev600Scenario, FbsConfig, FbsRuntime, RestbusConfig, run_ev600_simulation,
    run_restbus_simulation, transpile_capl,
};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Args, Debug)]
pub struct SimArgs {
    #[command(subcommand)]
    pub command: SimCommand,
}

#[derive(Subcommand, Debug)]
pub enum SimCommand {
    /// Run the deterministic 6-ECU EV-600 digital twin (or Restbus if --db is supplied without --scenario)
    Run {
        /// EV-600 scenario: normal | hard_braking | thermal_overload | faulted_bms_crc | interactive
        #[arg(long)]
        scenario: Option<String>,
        /// Optional bus schema database (runs Restbus when --scenario is omitted)
        #[arg(long = "db", alias = "schema")]
        db: Option<PathBuf>,
        /// Simulation duration in milliseconds
        #[arg(long, default_value_t = 10_000)]
        duration_ms: u64,
        /// Deterministic SplitMix64 PRNG seed
        #[arg(long, default_value_t = 0xF1E1_DBEC)]
        seed: u64,
        /// Optional output trace path (.asc, .blf, .mf4, .trc, .log, .pcapng, .csv, .jsonl)
        #[arg(short = 'o', long = "out")]
        out: Option<PathBuf>,
        /// Optional output path to write the EV-600 bus database (.dbc, .arxml, .kcd, .json)
        #[arg(long)]
        db_out: Option<PathBuf>,
        /// Optional Fieldbench Script (.fbs) to co-simulate against the bus
        #[arg(long)]
        script: Option<PathBuf>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Automatic Restbus simulation from any DBC/KCD/SYM/ARXML/LDF/JSON bus database
    Restbus {
        /// Input bus schema database
        #[arg(long = "db", alias = "schema")]
        db: PathBuf,
        /// ECU name(s) to exclude from Restbus synthesis (comma-separated or repeated)
        #[arg(long = "exclude-ecu")]
        exclude_ecu: Vec<String>,
        /// Simulation duration in milliseconds
        #[arg(long, default_value_t = 5_000)]
        duration_ms: u64,
        /// Deterministic SplitMix64 PRNG seed
        #[arg(long, default_value_t = 0xF1E1_DBEC)]
        seed: u64,
        /// Optional Fieldbench Script (.fbs) to co-simulate
        #[arg(long)]
        script: Option<PathBuf>,
        /// Optional output trace path
        #[arg(short = 'o', long = "out")]
        out: Option<PathBuf>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Transpile a Vector CAPL (.can) file into sandboxed Fieldbench Script (.fbs) and optionally run it
    TranspileCapl {
        /// Input Vector CAPL (.can) file
        input: PathBuf,
        /// Optional output path for transpiled .fbs script
        #[arg(short = 'o', long = "out")]
        output: Option<PathBuf>,
        /// Execute the transpiled .fbs script immediately against a simulated bus
        #[arg(long)]
        run: bool,
        /// Bus schema database for --run execution (defaults to built-in EV-600 database)
        #[arg(long = "db", alias = "schema")]
        db: Option<PathBuf>,
        /// Simulation duration in ms when --run is set
        #[arg(long, default_value_t = 2_000)]
        duration_ms: u64,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

fn parse_scenario(raw: &str) -> FbResult<Ev600Scenario> {
    let key: String = raw
        .trim()
        .chars()
        .filter(|c| *c != '_' && *c != '-' && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    match key.as_str() {
        "normal" | "normaldrivecycle" | "drive" => Ok(Ev600Scenario::NormalDriveCycle),
        "hardbraking" | "hardbrakingregen" | "braking" | "regen" => {
            Ok(Ev600Scenario::HardBrakingRegen)
        }
        "thermaloverload" | "thermal" | "overheat" => Ok(Ev600Scenario::ThermalOverload),
        "faultedbmscrc" | "bmscrc" | "crcfault" | "faulted" => Ok(Ev600Scenario::FaultedBmsCrc),
        "interactive" => Ok(Ev600Scenario::Interactive),
        _ => Err(FbError::Validation(format!(
            "unknown EV-600 scenario '{raw}' (expected normal, hard_braking, thermal_overload, faulted_bms_crc, or interactive)"
        ))),
    }
}

pub fn run(args: SimArgs) -> CliResult {
    match args.command {
        SimCommand::Run {
            scenario,
            db,
            duration_ms,
            seed,
            out,
            db_out,
            script,
            json,
        } => cmd_run(
            scenario.as_deref(),
            db.as_deref(),
            duration_ms,
            seed,
            out.as_deref(),
            db_out.as_deref(),
            script.as_deref(),
            json,
        ),
        SimCommand::Restbus {
            db,
            exclude_ecu,
            duration_ms,
            seed,
            script,
            out,
            json,
        } => cmd_restbus(
            &db,
            &exclude_ecu,
            duration_ms,
            seed,
            script.as_deref(),
            out.as_deref(),
            json,
        ),
        SimCommand::TranspileCapl {
            input,
            output,
            run,
            db,
            duration_ms,
            json,
        } => cmd_transpile_capl(
            &input,
            output.as_deref(),
            run,
            db.as_deref(),
            duration_ms,
            json,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_run(
    scenario_opt: Option<&str>,
    db_opt: Option<&Path>,
    duration_ms: u64,
    seed: u64,
    out_path: Option<&Path>,
    db_out_path: Option<&Path>,
    script_path: Option<&Path>,
    json: bool,
) -> CliResult {
    // If user passed --db without --scenario, run Restbus on that DB directly.
    if scenario_opt.is_none()
        && let Some(schema_path) = db_opt
    {
        return cmd_restbus(
            schema_path,
            &[],
            duration_ms,
            seed,
            script_path,
            out_path,
            json,
        );
    }

    let scenario = match scenario_opt {
        Some(s) => parse_scenario(s)?,
        None => Ev600Scenario::NormalDriveCycle,
    };
    let db = ev600_unified_database();
    let sim_cfg = SimConfig {
        duration_ms,
        seed,
        ..SimConfig::default()
    };

    let mut result = run_ev600_simulation(scenario, sim_cfg)?;

    // Optional FBS co-simulation pass over the EV-600 frame stream
    if let Some(sp) = script_path {
        let src = std::fs::read_to_string(sp)?;
        let mut rt = FbsRuntime::from_source(&src, Some(db.clone()), FbsConfig::default())?;
        let emitted = rt.run_trace(&result.frames, duration_ms)?;
        let script_tx = emitted.len() as u64;
        if script_tx > 0 {
            result.frames.extend(emitted);
            result.frames.sort_by_key(|f| f.timestamp_ns);
            *result
                .summary
                .ecu_tx_counts
                .entry("Script".to_string())
                .or_insert(0) += script_tx;
            result.summary.total_frames = result.frames.len() as u64;
        }
        result.summary.script_assertions_passed = rt.assertions_passed();
        result.summary.script_assertions_failed = rt.assertions_failed();
        result.summary.script_logs = rt.logs().to_vec();
    }

    let mut trace_out_str = None;
    if let Some(op) = out_path {
        let fmt = TraceOutputFormat::infer(None, op)?;
        let bytes = encode_trace_bytes(&result.frames, fmt, Some(&db), false, true, None)?;
        write_bytes_atomic_parent(op, &bytes)?;
        trace_out_str = Some(op.display().to_string());
    }

    let mut db_out_str = None;
    if let Some(dp) = db_out_path {
        let fmt = resolve_schema_format(None, dp)?;
        let text = export_format(&db, fmt)?;
        write_text_file(dp, &text)?;
        db_out_str = Some(dp.display().to_string());
    }

    let script_failed = result.summary.script_assertions_failed;

    if json {
        let mut rep = json!({
            "duration_ms": result.summary.duration_ms,
            "total_frames": result.summary.total_frames,
            "bus_stats": result.summary.bus_stats,
            "ecu_tx_counts": result.summary.ecu_tx_counts,
            "faults_triggered": result.summary.faults_triggered,
            "script_assertions_passed": result.summary.script_assertions_passed,
            "script_assertions_failed": result.summary.script_assertions_failed,
            "script_logs": result.summary.script_logs,
            "scenario": format!("{scenario:?}"),
            "final_state": result.final_state,
        });
        if let Some(ref p) = trace_out_str {
            rep["trace_out"] = json!(p);
        }
        if let Some(ref p) = db_out_str {
            rep["db_out"] = json!(p);
        }
        print_json(&rep)?;
    } else {
        println!(
            "EV-600 Simulation Complete | Scenario: {:?} | Duration: {} ms | Seed: 0x{:X} | Frames: {} | Faults: {}",
            scenario,
            result.summary.duration_ms,
            seed,
            result.summary.total_frames,
            result.summary.faults_triggered
        );
        if let Some(ref p) = trace_out_str {
            println!("  Trace written: {p}");
        }
        if let Some(ref p) = db_out_str {
            println!("  Database written: {p}");
        }
        println!(
            "  Final Vehicle State: speed={:.1} km/h | motor={:.0} rpm | pack={:.1} V / {:.1} A | SoC={:.2}% | temp={:.1} degC | derate={} | bms_e2e_err={}",
            result.final_state.vehicle_speed_kmh,
            result.final_state.motor_rpm,
            result.final_state.pack_voltage_v,
            result.final_state.pack_current_a,
            result.final_state.soc_pct,
            result.final_state.pack_temp_c,
            result.final_state.thermal_derate,
            result.final_state.bms_e2e_errors
        );
        print_sim_tables(&result.summary);
    }

    if script_failed > 0 {
        Ok(CliOutcome::Exit(2))
    } else {
        Ok(CliOutcome::Ok)
    }
}

fn cmd_restbus(
    db_path: &Path,
    exclude_specs: &[String],
    duration_ms: u64,
    seed: u64,
    script_path: Option<&Path>,
    out_path: Option<&Path>,
    json: bool,
) -> CliResult {
    let db = fb_schema::parse_file(db_path)?;
    let exclude_ecus: Vec<String> = exclude_specs
        .iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let restbus_cfg = RestbusConfig {
        exclude_ecus: exclude_ecus.clone(),
        ..RestbusConfig::default()
    };
    let sim_cfg = SimConfig {
        duration_ms,
        seed,
        nominal_bitrate: db.nominal_bitrate,
        data_bitrate: db.data_bitrate,
        ..SimConfig::default()
    };

    let script_rt = match script_path {
        Some(sp) => {
            let src = std::fs::read_to_string(sp)?;
            Some(FbsRuntime::from_source(
                &src,
                Some(db.clone()),
                FbsConfig::default(),
            )?)
        }
        None => None,
    };

    let res = run_restbus_simulation(db.clone(), restbus_cfg, sim_cfg, script_rt)?;

    let mut trace_out_str = None;
    if let Some(op) = out_path {
        let fmt = TraceOutputFormat::infer(None, op)?;
        let bytes = encode_trace_bytes(&res.frames, fmt, Some(&db), false, true, None)?;
        write_bytes_atomic_parent(op, &bytes)?;
        trace_out_str = Some(op.display().to_string());
    }

    let script_failed = res.summary.script_assertions_failed;

    if json {
        let mut rep = json!({
            "duration_ms": res.summary.duration_ms,
            "total_frames": res.summary.total_frames,
            "bus_stats": res.summary.bus_stats,
            "ecu_tx_counts": res.summary.ecu_tx_counts,
            "faults_triggered": res.summary.faults_triggered,
            "script_assertions_passed": res.summary.script_assertions_passed,
            "script_assertions_failed": res.summary.script_assertions_failed,
            "script_logs": res.summary.script_logs,
        });
        if let Some(ref p) = trace_out_str {
            rep["trace_out"] = json!(p);
        }
        print_json(&rep)?;
    } else {
        println!(
            "Restbus Simulation Complete | DB: {} | Duration: {} ms | Excluded ECUs: [{}] | Frames: {}",
            db.name,
            res.summary.duration_ms,
            exclude_ecus.join(", "),
            res.summary.total_frames
        );
        if let Some(ref p) = trace_out_str {
            println!("  Trace written: {p}");
        }
        print_sim_tables(&res.summary);
    }

    if script_failed > 0 {
        Ok(CliOutcome::Exit(2))
    } else {
        Ok(CliOutcome::Ok)
    }
}

fn cmd_transpile_capl(
    input: &Path,
    output: Option<&Path>,
    run_after: bool,
    db_path: Option<&Path>,
    duration_ms: u64,
    json: bool,
) -> CliResult {
    let capl_src = std::fs::read_to_string(input)?;
    let report = transpile_capl(&capl_src)?;

    let mut out_str = None;
    if let Some(op) = output {
        write_text_file(op, &report.fbs_source)?;
        out_str = Some(op.display().to_string());
    }

    let mut run_summary = None;
    if run_after {
        let db = match db_path {
            Some(p) => fb_schema::parse_file(p)?,
            None => ev600_unified_database(),
        };
        let rt =
            FbsRuntime::from_source(&report.fbs_source, Some(db.clone()), FbsConfig::default())?;
        let sim_cfg = SimConfig {
            duration_ms,
            nominal_bitrate: db.nominal_bitrate,
            data_bitrate: db.data_bitrate,
            ..SimConfig::default()
        };
        let res = run_restbus_simulation(db, RestbusConfig::default(), sim_cfg, Some(rt))?;
        run_summary = Some(res.summary);
    }

    let script_failed = run_summary
        .as_ref()
        .map(|s| s.script_assertions_failed)
        .unwrap_or(0);

    if json {
        let mut dto = json!({
            "fbs_source": report.fbs_source,
            "handlers_translated": report.handlers_translated,
            "variables_translated": report.variables_translated,
            "functions_translated": report.functions_translated,
            "timers_translated": report.timers_translated,
            "messages_translated": report.messages_translated,
            "total_constructs_translated": report.total_constructs_translated,
            "warnings": report.warnings,
        });
        if let Some(ref p) = out_str {
            dto["output_path"] = json!(p);
        }
        if let Some(ref sum) = run_summary {
            dto["run_summary"] = json!(sum);
        }
        print_json(&dto)?;
    } else {
        println!(
            "CAPL -> FBS Transpilation Complete: {} ({} constructs: {} handlers, {} vars, {} fns, {} timers, {} msgs, {} warnings)",
            input.display(),
            report.total_constructs_translated,
            report.handlers_translated,
            report.variables_translated,
            report.functions_translated,
            report.timers_translated,
            report.messages_translated,
            report.warnings.len()
        );
        if let Some(ref p) = out_str {
            println!("  FBS written: {p}");
        }
        for w in &report.warnings {
            println!("  [WARN line {}] {}: {}", w.line, w.construct, w.message);
        }
        if let Some(ref sum) = run_summary {
            println!(
                "\nExecuted transpiled FBS ({} ms): {} total frames, assertions {}/{} passed",
                sum.duration_ms,
                sum.total_frames,
                sum.script_assertions_passed,
                sum.script_assertions_passed + sum.script_assertions_failed
            );
            for line in &sum.script_logs {
                println!("  [script] {line}");
            }
        } else if out_str.is_none() {
            println!("\n{}", report.fbs_source);
        }
    }

    if script_failed > 0 {
        Ok(CliOutcome::Exit(2))
    } else {
        Ok(CliOutcome::Ok)
    }
}

fn print_sim_tables(summary: &SimSummary) {
    if !summary.bus_stats.is_empty() {
        let mut btbl = Table::new(&[
            "CH",
            "FRAMES",
            "BUS_LOAD%",
            "PEAK_100MS%",
            "ARB_DELAYS",
            "MAX_ARB_US",
            "ERRORS",
        ])
        .with_right_align(&[0, 1, 2, 3, 4, 5, 6]);
        for b in &summary.bus_stats {
            btbl.push(vec![
                b.channel.to_string(),
                b.frame_count.to_string(),
                format!("{:.2}%", b.bus_load_pct),
                format!("{:.2}%", b.peak_window_load_pct),
                b.arbitration_delays.to_string(),
                format!("{:.1}", b.max_arb_delay_us),
                b.error_frames.to_string(),
            ]);
        }
        print!("\n{}", btbl.render());
    }
    if !summary.ecu_tx_counts.is_empty() {
        let mut etbl = Table::new(&["ECU", "TX_FRAMES"]).with_right_align(&[1]);
        for (ecu, cnt) in &summary.ecu_tx_counts {
            etbl.push(vec![ecu.clone(), cnt.to_string()]);
        }
        print!("{}", etbl.render());
    }
    if summary.script_assertions_passed + summary.script_assertions_failed > 0 {
        println!(
            "Script assertions: {} passed, {} failed",
            summary.script_assertions_passed, summary.script_assertions_failed
        );
    }
    for line in &summary.script_logs {
        println!("  [script] {line}");
    }
}

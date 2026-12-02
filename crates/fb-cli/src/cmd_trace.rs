use crate::output::{
    CliOutcome, CliResult, Table, TraceOutputFormat, encode_trace_bytes, format_can_id,
    format_ns_as_ms, load_trace_file, now_epoch_s, parse_id_list, print_json,
    write_bytes_atomic_parent,
};
use clap::{Args, Subcommand};
use fb_assert::{
    DiffOptions, EvalOptions, diff_has_regressions, diff_traces_with_options, parse_suite,
};
use fb_codec::{E2eChecker, SignalStore, decode_frame_with_e2e};
use fb_core::{BusDatabase, TraceLog};
use fb_license::TierGate;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Args, Debug)]
pub struct TraceArgs {
    #[command(subcommand)]
    pub command: TraceCommand,
}

#[derive(Subcommand, Debug)]
pub enum TraceCommand {
    /// Decode ASC/BLF/MF4/TRC/Candump/PCAPNG/CSV/JSONL traces with inline physical signals & E2E checks
    Decode {
        /// Input trace file
        trace: PathBuf,
        /// Bus schema database (DBC/KCD/SYM/ARXML/LDF/JSON)
        #[arg(long = "db", alias = "schema")]
        db: PathBuf,
        /// Maximum number of decoded frames to print
        #[arg(long)]
        limit: Option<usize>,
        /// Filter by CAN ID(s) (hex or decimal, comma-separated or repeated)
        #[arg(long = "id", alias = "filter")]
        id: Vec<String>,
        /// Bypass Free 100k frame limit for local demo traces
        #[arg(long)]
        demo: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Convert trace logs across ASC, BLF, MF4, MF4-signals, TRC, Candump, PCAPNG, CSV, JSONL
    Convert {
        /// Input trace file
        input: PathBuf,
        /// Target format (asc|blf|mf4|mf4-signals|trc|candump|pcapng|csv|csv-decoded|jsonl)
        #[arg(long)]
        to: Option<String>,
        /// Optional bus schema database (required for mf4-signals and csv-decoded)
        #[arg(long = "db", alias = "schema")]
        db: Option<PathBuf>,
        /// Output trace path
        #[arg(short = 'o', long = "out")]
        output: PathBuf,
        /// Bypass Pro license check for MF4/BLF demo exports
        #[arg(long)]
        demo: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Compute per-ID frame count, average cycle period, jitter, min/max, and ISO 11898-1 bus load %
    Stats {
        /// Input trace file
        trace: PathBuf,
        /// Optional bus schema database for message names, bitrates, and E2E counters
        #[arg(long = "db", alias = "schema")]
        db: Option<PathBuf>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Compare baseline and candidate traces for signal RMSE, timing drift, and STL margin deltas
    Diff {
        /// Baseline trace file
        baseline: PathBuf,
        /// Candidate trace file
        candidate: PathBuf,
        /// Bus schema database
        #[arg(long = "db", alias = "schema")]
        db: Option<PathBuf>,
        /// Optional STL assertion suite (.fbt or JSON) for robustness delta comparison
        #[arg(long)]
        suite: Option<PathBuf>,
        /// Resampling grid step in ms for STL suite evaluation (default 10 ms)
        #[arg(long, default_value_t = 10.0)]
        dt_ms: f64,
        /// Exit with code 2 if any assertion or trace regression is detected
        #[arg(long)]
        fail_on_regression: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Filter frames by CAN ID, channel, or time window and write a new trace
    Filter {
        /// Input trace file
        input: PathBuf,
        /// Output trace file
        #[arg(short = 'o', long = "out")]
        output: PathBuf,
        /// Keep only these CAN IDs (comma-separated or repeated, hex or decimal)
        #[arg(long = "id")]
        id: Vec<String>,
        /// Keep only frames on this CAN channel
        #[arg(long)]
        channel: Option<u8>,
        /// Minimum frame timestamp in milliseconds (inclusive)
        #[arg(long)]
        start_ms: Option<u64>,
        /// Maximum frame timestamp in milliseconds (inclusive)
        #[arg(long)]
        end_ms: Option<u64>,
        /// Output format override (inferred from -o if omitted)
        #[arg(long)]
        to: Option<String>,
        /// Bypass Pro license check for MF4/BLF demo exports
        #[arg(long)]
        demo: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

pub fn run(args: TraceArgs) -> CliResult {
    match args.command {
        TraceCommand::Decode {
            trace,
            db,
            limit,
            id,
            demo,
            json,
        } => cmd_decode(&trace, &db, limit, &id, demo, json),
        TraceCommand::Convert {
            input,
            to,
            db,
            output,
            demo,
            json,
        } => cmd_convert(&input, to.as_deref(), db.as_deref(), &output, demo, json),
        TraceCommand::Stats { trace, db, json } => cmd_stats(&trace, db.as_deref(), json),
        TraceCommand::Diff {
            baseline,
            candidate,
            db,
            suite,
            dt_ms,
            fail_on_regression,
            json,
        } => cmd_diff(
            &baseline,
            &candidate,
            db.as_deref(),
            suite.as_deref(),
            dt_ms,
            fail_on_regression,
            json,
        ),
        TraceCommand::Filter {
            input,
            output,
            id,
            channel,
            start_ms,
            end_ms,
            to,
            demo,
            json,
        } => cmd_filter(
            &input,
            &output,
            &id,
            channel,
            start_ms,
            end_ms,
            to.as_deref(),
            demo,
            json,
        ),
    }
}

fn cmd_decode(
    trace_path: &Path,
    db_path: &Path,
    limit: Option<usize>,
    id_specs: &[String],
    demo: bool,
    json: bool,
) -> CliResult {
    let trace = load_trace_file(trace_path)?;
    if !demo {
        let lic = fb_license::load_active_license(now_epoch_s());
        TierGate::check_trace_frame_limit(&lic, trace.frames.len())?;
    }

    let db = fb_schema::parse_file(db_path)?;
    let filter_ids: BTreeSet<u32> = parse_id_list(id_specs)?.into_iter().collect();

    let mut checkers: BTreeMap<(u8, u32, bool), E2eChecker> = BTreeMap::new();
    let mut decoded_frames = Vec::new();
    let max_out = limit.unwrap_or(usize::MAX);

    for frame in &trace.frames {
        if decoded_frames.len() >= max_out {
            break;
        }
        if !filter_ids.is_empty() && !filter_ids.contains(&frame.id) {
            continue;
        }
        let Some(msg) = db.find_message(frame.id, frame.extended) else {
            continue;
        };
        let checker = msg.e2e.as_ref().map(|cfg| {
            checkers
                .entry((frame.channel, frame.id, frame.extended))
                .or_insert_with(|| E2eChecker::new(cfg.clone()))
        });
        let decoded = decode_frame_with_e2e(frame, msg, checker)?;
        decoded_frames.push(decoded);
    }

    if json {
        let rep = json!({
            "source_format": trace.metadata.source_format,
            "total_frames": trace.frames.len(),
            "decoded_count": decoded_frames.len(),
            "frames": decoded_frames,
        });
        print_json(&rep)?;
    } else {
        println!(
            "Decoded {} frame(s) from {} ({}, total={} frames):",
            decoded_frames.len(),
            trace_path.display(),
            trace.metadata.source_format,
            trace.frames.len()
        );
        for df in &decoded_frames {
            let e2e_badge = match (df.e2e_ok, &df.e2e_status) {
                (Some(true), _) => " [E2E:OK]".to_string(),
                (Some(false), Some(st)) => format!(" [E2E:ERR({st})]"),
                (Some(false), None) => " [E2E:ERR]".to_string(),
                _ => String::new(),
            };
            let sigs: Vec<String> = df
                .signals
                .iter()
                .map(|s| {
                    let unit = if s.unit.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", s.unit)
                    };
                    let en = s
                        .enum_label
                        .as_ref()
                        .map(|l| format!(" ({l})"))
                        .unwrap_or_default();
                    format!("{}={:.3}{}{}", s.name, s.physical, unit, en)
                })
                .collect();
            println!(
                "{:>12} ch{} {:<11} {:<20}{}  {}",
                format_ns_as_ms(df.timestamp_ns),
                df.channel,
                format_can_id(df.id, df.extended),
                df.message_name,
                e2e_badge,
                sigs.join(", ")
            );
        }
    }

    Ok(CliOutcome::Ok)
}

fn cmd_convert(
    input: &Path,
    to: Option<&str>,
    db_path: Option<&Path>,
    output: &Path,
    demo: bool,
    json: bool,
) -> CliResult {
    let target_fmt = TraceOutputFormat::infer(to, output)?;
    let trace = load_trace_file(input)?;
    let db = match db_path {
        Some(p) => Some(fb_schema::parse_file(p)?),
        None => None,
    };

    let bytes = encode_trace_bytes(&trace.frames, target_fmt, db.as_ref(), true, demo, None)?;
    write_bytes_atomic_parent(output, &bytes)?;

    if json {
        let rep = json!({
            "input": input.display().to_string(),
            "output": output.display().to_string(),
            "source_format": trace.metadata.source_format,
            "target_format": target_fmt.name(),
            "frame_count": trace.frames.len(),
            "bytes_written": bytes.len(),
        });
        print_json(&rep)?;
    } else {
        println!(
            "Converted {} ({}) -> {} ({}) | {} frames, {} bytes",
            input.display(),
            trace.metadata.source_format,
            output.display(),
            target_fmt.name(),
            trace.frames.len(),
            bytes.len()
        );
    }
    Ok(CliOutcome::Ok)
}

fn cmd_stats(trace_path: &Path, db_path: Option<&Path>, json: bool) -> CliResult {
    let trace = load_trace_file(trace_path)?;
    let db = match db_path {
        Some(p) => fb_schema::parse_file(p)?,
        None => BusDatabase::default(),
    };
    let store = SignalStore::from_trace(&db, &trace);
    let bs = store.bus_stats().clone();
    let per_id = store.id_stats().to_vec();

    let mut id_counts = BTreeMap::new();
    for st in &per_id {
        let key = format_can_id(st.id, st.extended);
        *id_counts.entry(key).or_insert(0) += st.count;
    }

    if json {
        let rep = json!({
            "source_format": trace.metadata.source_format,
            "frame_count": bs.total_frames,
            "duration_ns": bs.duration_ns,
            "channels": trace.metadata.channels,
            "unique_ids": id_counts.len(),
            "bus_load_pct": bs.avg_bus_load_pct,
            "peak_window_load_pct": bs.peak_1s_bus_load_pct,
            "error_frames": bs.error_frames,
            "id_counts": id_counts,
            "bus_stats": bs,
            "per_id": per_id,
        });
        print_json(&rep)?;
    } else {
        println!(
            "Trace Stats: {} ({}) | Frames: {} (classic={}, fd={}, err={}) | Duration: {:.3} s | Avg Bus Load: {:.2}% | Peak 1s Load: {:.2}%",
            trace_path.display(),
            trace.metadata.source_format,
            bs.total_frames,
            bs.classic_frames,
            bs.fd_frames,
            bs.error_frames,
            (bs.duration_ns as f64) * 1e-9,
            bs.avg_bus_load_pct,
            bs.peak_1s_bus_load_pct
        );
        let mut tbl = Table::new(&[
            "CH",
            "ID",
            "MESSAGE",
            "COUNT",
            "AVG_MS",
            "MIN_MS",
            "MAX_MS",
            "JITTER_PP_MS",
            "DLC",
            "E2E_OK/ERR",
        ])
        .with_right_align(&[0, 3, 4, 5, 6, 7]);
        for s in &per_id {
            let fmt_opt = |ns: Option<u64>| {
                ns.map(|v| format!("{:.3}", (v as f64) / 1_000_000.0))
                    .unwrap_or_else(|| "-".to_string())
            };
            let avg = s
                .mean_dt_ns
                .map(|v| format!("{:.3}", v / 1_000_000.0))
                .unwrap_or_else(|| "-".to_string());
            let dlc = if s.dlc_min == s.dlc_max {
                format!("{}", s.dlc_min)
            } else {
                format!("{}..{}", s.dlc_min, s.dlc_max)
            };
            let e2e = if s.e2e_ok_count + s.e2e_error_count > 0 {
                format!("{}/{}", s.e2e_ok_count, s.e2e_error_count)
            } else {
                "-".to_string()
            };
            tbl.push(vec![
                s.channel.to_string(),
                format_can_id(s.id, s.extended),
                s.message_name.clone().unwrap_or_else(|| "-".to_string()),
                s.count.to_string(),
                avg,
                fmt_opt(s.min_dt_ns),
                fmt_opt(s.max_dt_ns),
                fmt_opt(s.jitter_pp_ns),
                dlc,
                e2e,
            ]);
        }
        print!("{}", tbl.render());
    }

    Ok(CliOutcome::Ok)
}

fn cmd_diff(
    baseline_path: &Path,
    candidate_path: &Path,
    db_path: Option<&Path>,
    suite_path: Option<&Path>,
    dt_ms: f64,
    fail_on_regression: bool,
    json: bool,
) -> CliResult {
    let base = load_trace_file(baseline_path)?;
    let cand = load_trace_file(candidate_path)?;
    let db = match db_path {
        Some(p) => fb_schema::parse_file(p)?,
        None => BusDatabase::default(),
    };
    let suite = match suite_path {
        Some(p) => {
            let text = std::fs::read_to_string(p)?;
            Some(parse_suite(&text)?)
        }
        None => None,
    };

    let mut eval = EvalOptions::default().with_dt_ms(dt_ms);
    eval.nominal_bitrate = db.nominal_bitrate;
    eval.data_bitrate = db.data_bitrate;
    let opts = DiffOptions {
        eval,
        ..DiffOptions::default()
    };

    let report = diff_traces_with_options(&db, &base, &cand, suite.as_ref(), &opts);
    let has_reg = diff_has_regressions(&report);

    if json {
        print_json(&json!(report))?;
    } else {
        println!(
            "Trace Diff: {} ({} frames) vs {} ({} frames) | Added IDs: {} | Removed IDs: {} | Regressions: {}",
            baseline_path.display(),
            report.baseline_frames,
            candidate_path.display(),
            report.candidate_frames,
            report.added_ids.len(),
            report.removed_ids.len(),
            if has_reg { "YES" } else { "NO" }
        );

        if !report.signal_diffs.is_empty() {
            println!("\nTop Signal Differences (sorted by RMSE):");
            let mut stbl = Table::new(&[
                "SIGNAL",
                "MAX_ABS_DIFF",
                "RMSE",
                "BASE_MEAN",
                "CAND_MEAN",
                "MAX_AT",
            ])
            .with_right_align(&[1, 2, 3, 4, 5]);
            for sd in report.signal_diffs.iter().take(20) {
                stbl.push(vec![
                    sd.signal_path.clone(),
                    format!("{:.4}", sd.max_abs_diff),
                    format!("{:.4}", sd.rmse),
                    format!("{:.3}", sd.baseline_mean),
                    format!("{:.3}", sd.candidate_mean),
                    format_ns_as_ms(sd.max_diff_time_ns),
                ]);
            }
            print!("{}", stbl.render());
        }

        if !report.timing_diffs.is_empty() {
            println!("\nTiming & Cycle Jitter Differences:");
            let mut ttbl = Table::new(&[
                "ID",
                "MESSAGE",
                "BASE_AVG_MS",
                "CAND_AVG_MS",
                "BASE_JITTER_MS",
                "CAND_JITTER_MS",
            ])
            .with_right_align(&[2, 3, 4, 5]);
            for td in &report.timing_diffs {
                ttbl.push(vec![
                    format!("0x{:X}", td.message_id),
                    td.message_name.clone(),
                    format!("{:.3}", td.baseline_avg_period_ms),
                    format!("{:.3}", td.candidate_avg_period_ms),
                    format!("{:.3}", td.baseline_max_jitter_ms),
                    format!("{:.3}", td.candidate_max_jitter_ms),
                ]);
            }
            print!("{}", ttbl.render());
        }

        if !report.assertion_deltas.is_empty() {
            println!("\nSTL Robustness Margin Deltas:");
            let mut atbl = Table::new(&["ASSERTION", "BASELINE", "CANDIDATE", "DELTA", "STATUS"])
                .with_right_align(&[1, 2, 3]);
            for ad in &report.assertion_deltas {
                atbl.push(vec![
                    ad.name.clone(),
                    format!("{:+.4}", ad.baseline_robustness),
                    format!("{:+.4}", ad.candidate_robustness),
                    format!("{:+.4}", ad.delta),
                    if ad.regressed { "REGRESSED" } else { "OK" }.to_string(),
                ]);
            }
            print!("{}", atbl.render());
        }
    }

    if fail_on_regression && has_reg {
        Ok(CliOutcome::Exit(2))
    } else {
        Ok(CliOutcome::Ok)
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_filter(
    input: &Path,
    output: &Path,
    id_specs: &[String],
    channel: Option<u8>,
    start_ms: Option<u64>,
    end_ms: Option<u64>,
    to: Option<&str>,
    demo: bool,
    json: bool,
) -> CliResult {
    let target_fmt = TraceOutputFormat::infer(to, output)?;
    let trace = load_trace_file(input)?;
    let filter_ids: BTreeSet<u32> = parse_id_list(id_specs)?.into_iter().collect();
    let start_ns = start_ms.map(|ms| ms.saturating_mul(1_000_000));
    let end_ns = end_ms.map(|ms| ms.saturating_mul(1_000_000));

    let kept: Vec<_> = trace
        .frames
        .iter()
        .filter(|f| {
            if !filter_ids.is_empty() && !filter_ids.contains(&f.id) {
                return false;
            }
            if let Some(ch) = channel
                && f.channel != ch
            {
                return false;
            }
            if let Some(lo) = start_ns
                && f.timestamp_ns < lo
            {
                return false;
            }
            if let Some(hi) = end_ns
                && f.timestamp_ns > hi
            {
                return false;
            }
            true
        })
        .cloned()
        .collect();

    let filtered = TraceLog::from_frames(target_fmt.name(), kept);
    let bytes = encode_trace_bytes(&filtered.frames, target_fmt, None, true, demo, None)?;
    write_bytes_atomic_parent(output, &bytes)?;

    if json {
        let rep = json!({
            "input": input.display().to_string(),
            "output": output.display().to_string(),
            "target_format": target_fmt.name(),
            "input_frames": trace.frames.len(),
            "kept_frames": filtered.frames.len(),
            "bytes_written": bytes.len(),
        });
        print_json(&rep)?;
    } else {
        println!(
            "Filtered {} -> {} ({}) | kept {}/{} frames ({} bytes)",
            input.display(),
            output.display(),
            target_fmt.name(),
            filtered.frames.len(),
            trace.frames.len(),
            bytes.len()
        );
    }

    Ok(CliOutcome::Ok)
}

use crate::output::{
    CliOutcome, CliResult, Table, format_ns_as_ms, load_trace_file, print_json, write_text_file,
};
use clap::{Args, Subcommand};
use fb_assert::{
    EvalOptions, evaluate_formula_on_trace, format_fbt_suite, parse_stl_detailed, parse_suite,
    run_suite, to_html_report, to_junit_xml, to_markdown_summary, to_sarif_json,
};
use fb_core::{AssertionOutcome, FbError};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Args, Debug)]
pub struct AssertArgs {
    #[command(subcommand)]
    pub command: AssertCommand,
}

#[derive(Subcommand, Debug)]
pub enum AssertCommand {
    /// Evaluate an STL/MTL assertion suite (.fbt or JSON) against a trace and emit CI reports
    Run {
        /// Assertion suite file (.fbt/.json) when --trace is used, or trace file when --suite is used
        target: PathBuf,
        /// Bus schema database (DBC/KCD/SYM/ARXML/LDF/JSON)
        #[arg(long = "db", alias = "schema")]
        db: PathBuf,
        /// Input trace file (required when positional argument is the .fbt suite)
        #[arg(long)]
        trace: Option<PathBuf>,
        /// Input assertion suite file (alternative when positional argument is the trace)
        #[arg(long)]
        suite: Option<PathBuf>,
        /// Uniform STL evaluation grid step in milliseconds
        #[arg(long, default_value_t = 10.0)]
        dt_ms: f64,
        /// Optional path to write JUnit XML CI report
        #[arg(long)]
        junit: Option<PathBuf>,
        /// Optional path to write SARIF 2.1.0 JSON report
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Optional path to write interactive dark-chassis HTML compliance report
        #[arg(long)]
        html: Option<PathBuf>,
        /// Optional path to write Markdown compliance summary
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Emit structured JSON AssertionSuiteReport
        #[arg(long)]
        json: bool,
    },
    /// Evaluate a single inline STL formula against a trace (or syntax-check a formula / .fbt suite)
    Check {
        /// Inline STL/MTL formula string, or path to a .fbt suite file when --trace is omitted
        formula: String,
        /// Bus schema database (required when --trace is given)
        #[arg(long = "db", alias = "schema")]
        db: Option<PathBuf>,
        /// Trace file to evaluate the inline formula against
        #[arg(long)]
        trace: Option<PathBuf>,
        /// Uniform STL evaluation grid step in milliseconds
        #[arg(long, default_value_t = 10.0)]
        dt_ms: f64,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

pub fn run(args: AssertArgs) -> CliResult {
    match args.command {
        AssertCommand::Run {
            target,
            db,
            trace,
            suite,
            dt_ms,
            junit,
            sarif,
            html,
            markdown,
            json,
        } => {
            let (suite_path, trace_path) = match (suite, trace) {
                (None, Some(tr)) => (target, tr),
                (Some(su), None) => (su, target),
                (Some(su), Some(tr)) => (su, tr),
                (None, None) => {
                    return Err(FbError::Validation(
                        "specify either `<suite.fbt> --db <schema> --trace <trace>` or `<trace> --schema <schema> --suite <suite.fbt>`".into(),
                    ));
                }
            };
            cmd_run(
                &suite_path,
                &db,
                &trace_path,
                dt_ms,
                junit.as_deref(),
                sarif.as_deref(),
                html.as_deref(),
                markdown.as_deref(),
                json,
            )
        }
        AssertCommand::Check {
            formula,
            db,
            trace,
            dt_ms,
            json,
        } => cmd_check(&formula, db.as_deref(), trace.as_deref(), dt_ms, json),
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_run(
    suite_path: &Path,
    db_path: &Path,
    trace_path: &Path,
    dt_ms: f64,
    junit_out: Option<&Path>,
    sarif_out: Option<&Path>,
    html_out: Option<&Path>,
    md_out: Option<&Path>,
    json: bool,
) -> CliResult {
    let suite_text = std::fs::read_to_string(suite_path)?;
    let suite = parse_suite(&suite_text)?;
    let db = fb_schema::parse_file(db_path)?;
    let trace = load_trace_file(trace_path)?;

    let mut opts = EvalOptions::default().with_dt_ms(dt_ms);
    opts.nominal_bitrate = db.nominal_bitrate;
    opts.data_bitrate = db.data_bitrate;

    let report = run_suite(&suite, &db, &trace, &opts);

    let mut artifacts_written = Vec::new();
    if let Some(p) = junit_out {
        write_text_file(p, &to_junit_xml(&report))?;
        artifacts_written.push(format!("JUnit XML: {}", p.display()));
    }
    if let Some(p) = sarif_out {
        write_text_file(p, &to_sarif_json(&report))?;
        artifacts_written.push(format!("SARIF 2.1: {}", p.display()));
    }
    if let Some(p) = html_out {
        let series = fb_codec::extract_signal_series(&db, &trace.frames);
        write_text_file(p, &to_html_report(&report, &series))?;
        artifacts_written.push(format!("HTML     : {}", p.display()));
    }
    if let Some(p) = md_out {
        write_text_file(p, &to_markdown_summary(&report))?;
        artifacts_written.push(format!("Markdown : {}", p.display()));
    }

    if json {
        print_json(&json!(report))?;
    } else {
        let banner = if report.all_passed() { "PASS" } else { "FAIL" };
        println!(
            "STL Compliance Suite: {} [{}] | Passed: {} | Failed: {} | Inconclusive: {} | Frames: {} | Duration: {:.3} s | Eval: {} us",
            report.suite_name,
            banner,
            report.passed,
            report.failed,
            report.inconclusive,
            report.frame_count,
            (report.trace_duration_ns as f64) * 1e-9,
            report.total_eval_us
        );

        let mut tbl = Table::new(&[
            "STATUS",
            "ASSERTION",
            "ROBUSTNESS",
            "WORST_TIME",
            "VIOLS",
            "BLAME / FORMULA",
        ])
        .with_right_align(&[2, 3, 4]);
        for v in &report.verdicts {
            let status = match v.outcome {
                AssertionOutcome::Pass => "PASS",
                AssertionOutcome::Fail => "FAIL",
                AssertionOutcome::Inconclusive => "INCONC",
            };
            let unit = v.unit.as_deref().unwrap_or("");
            let margin = if unit.is_empty() {
                format!("{:+.4}", v.robustness)
            } else {
                format!("{:+.4} {unit}", v.robustness)
            };
            let worst = v
                .worst_time_ns
                .map(format_ns_as_ms)
                .unwrap_or_else(|| "-".to_string());
            let detail = if let Some(first_viol) = v.violations.first() {
                first_viol.blame.clone()
            } else {
                v.formula.clone()
            };
            tbl.push(vec![
                status.to_string(),
                v.name.clone(),
                margin,
                worst,
                v.violations.len().to_string(),
                detail,
            ]);
        }
        print!("{}", tbl.render());

        for a in &artifacts_written {
            println!("  Wrote {a}");
        }
    }

    if report.all_passed() {
        Ok(CliOutcome::Ok)
    } else {
        Ok(CliOutcome::Exit(2))
    }
}

fn cmd_check(
    formula_or_path: &str,
    db_path: Option<&Path>,
    trace_path: Option<&Path>,
    dt_ms: f64,
    json: bool,
) -> CliResult {
    // Evaluation mode when a trace is supplied
    if let Some(tr_path) = trace_path {
        let db_p = db_path.ok_or_else(|| {
            FbError::Validation(
                "evaluating an inline STL formula against --trace requires --db <schema>".into(),
            )
        })?;
        let parsed = parse_stl_detailed(formula_or_path).map_err(|e| FbError::Parse {
            format: "stl".into(),
            line: e.line,
            message: e.to_string(),
        })?;
        let db = fb_schema::parse_file(db_p)?;
        let trace = load_trace_file(tr_path)?;
        let mut opts = EvalOptions::default().with_dt_ms(dt_ms);
        opts.nominal_bitrate = db.nominal_bitrate;
        opts.data_bitrate = db.data_bitrate;

        let out = evaluate_formula_on_trace(&parsed, &db, &trace.frames, &opts)?;
        let canonical = parsed.to_string();
        let passed = out.outcome == AssertionOutcome::Pass;

        if json {
            let dto = json!({
                "formula": formula_or_path,
                "canonical": canonical,
                "outcome": out.outcome,
                "robustness": out.robustness,
                "worst_time_ns": out.worst_time_ns,
                "sample_count": out.timestamps_ns.len(),
                "eval_time_us": out.eval_time_us,
                "violations": out.violations,
            });
            print_json(&dto)?;
        } else {
            let badge = match out.outcome {
                AssertionOutcome::Pass => "PASS",
                AssertionOutcome::Fail => "FAIL",
                AssertionOutcome::Inconclusive => "INCONC",
            };
            println!(
                "[{badge}] {canonical} | robustness={:+.6} | samples={} | eval={} us",
                out.robustness,
                out.timestamps_ns.len(),
                out.eval_time_us
            );
            if let Some(t_ns) = out.worst_time_ns {
                println!("  Worst timestamp: {}", format_ns_as_ms(t_ns));
            }
            for (idx, v) in out.violations.iter().enumerate() {
                println!(
                    "  Violation #{}: [{} .. {}] min_rho={:+.4} at {} — {}",
                    idx + 1,
                    format_ns_as_ms(v.start_ns),
                    format_ns_as_ms(v.end_ns),
                    v.min_robustness,
                    format_ns_as_ms(v.worst_time_ns),
                    v.blame
                );
            }
        }

        return if passed {
            Ok(CliOutcome::Ok)
        } else {
            Ok(CliOutcome::Exit(2))
        };
    }

    // Syntax-check mode without trace: either an existing .fbt/.json file or an inline formula
    let candidate_path = Path::new(formula_or_path);
    if candidate_path.is_file() {
        let text = std::fs::read_to_string(candidate_path)?;
        let suite = parse_suite(&text)?;
        for a in &suite.assertions {
            parse_stl_detailed(&a.formula).map_err(|e| FbError::Parse {
                format: "stl".into(),
                line: e.line,
                message: format!("in assertion '{}': {e}", a.name),
            })?;
        }
        let formatted = format_fbt_suite(&suite);
        if json {
            let dto = json!({
                "valid": true,
                "kind": "suite",
                "suite_name": suite.name,
                "assertion_count": suite.assertions.len(),
                "canonical": formatted,
            });
            print_json(&dto)?;
        } else {
            println!(
                "[OK] Suite '{}' parsed cleanly ({} assertions).",
                suite.name,
                suite.assertions.len()
            );
        }
        Ok(CliOutcome::Ok)
    } else {
        let parsed = parse_stl_detailed(formula_or_path).map_err(|e| FbError::Parse {
            format: "stl".into(),
            line: e.line,
            message: e.to_string(),
        })?;
        let canonical = parsed.to_string();
        if json {
            let dto = json!({
                "valid": true,
                "kind": "formula",
                "assertion_count": 1,
                "canonical": canonical,
            });
            print_json(&dto)?;
        } else {
            println!("[OK] Valid STL formula: {canonical}");
        }
        Ok(CliOutcome::Ok)
    }
}

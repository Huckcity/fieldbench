//! Fieldbench Engine 5 (`fb-assert`):
//! - Signal Temporal Logic (STL / MTL) parser & round-trippable AST (`stl_ast`, `stl_parser`)
//! - Fast O(N) Lemire & Donzé–Ferrère–Maler quantitative robustness evaluator + independent
//!   O(N²) mathematical reference oracle (`stl_eval`)
//! - Bus timing & protocol predicates (`cycle_jitter`, `cycle_period`, `bus_load`,
//!   `frame_present`, `frame_count`, `alive_ok`)
//! - Declarative `.fbt` / JSON assertion suite runner & EV-600 safety suite (`suite`)
//! - Trace regression diff analyzer (`diff`)
//! - Production CI compliance report generators: JUnit XML, SARIF 2.1.0, interactive
//!   dark-chassis HTML with inline SVG waveform + violation-band plots, and Markdown (`reports`)

pub mod diff;
pub mod reports;
pub mod stl_ast;
pub mod stl_eval;
pub mod stl_parser;
pub mod suite;

pub use fb_core::{
    AssertionDelta, AssertionOutcome, AssertionSuiteReport, AssertionVerdict, SignalDiffEntry,
    TimingDiffEntry, TraceDiffReport, ViolationInterval,
};

pub use diff::{DiffOptions, diff_has_regressions, diff_traces, diff_traces_with_options};
pub use reports::{to_html_report, to_junit_xml, to_markdown_summary, to_sarif_json};
pub use stl_ast::{ArithOp, CmpOp, Expr, Formula, SignalRef, TimeInterval, format_duration_ns};
pub use stl_eval::{
    BOOL_LITERAL_ROBUSTNESS, EvalGrid, EvalOptions, FormulaEvalOutput, eval_stl_reference_oracle,
    evaluate_formula, evaluate_formula_on_grid, evaluate_formula_on_trace, interval_to_steps,
};
pub use stl_parser::{ParseError, Span, parse_stl, parse_stl_detailed};
pub use suite::{
    AssertionSpec, AssertionSuite, ev600_reference_database, ev600_safety_suite, format_fbt_suite,
    parse_fbt_suite, parse_suite, run_suite, run_suite_on_grid, run_suite_on_series,
};

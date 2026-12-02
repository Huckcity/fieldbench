//! Trace regression diff analyzer.
//!
//! Compares a baseline [`TraceLog`] against a candidate [`TraceLog`] using a [`BusDatabase`]:
//! - Added and removed CAN message IDs.
//! - Timeline-aligned per-signal `max_abs_diff`, `rmse`, `baseline_mean`, `candidate_mean`,
//!   and `max_diff_time_ns`.
//! - Per-message inter-frame `avg_period_ms` and `max_jitter_ms` timing drift.
//! - Optional STL [`AssertionSuite`] robustness margin deltas with automatic regression flagging.

use crate::stl_eval::EvalOptions;
use crate::suite::{AssertionSuite, run_suite};
use fb_core::{
    AssertionDelta, AssertionOutcome, BusDatabase, BusFrame, SignalDiffEntry, SignalSeries,
    TimingDiffEntry, TraceDiffReport, TraceLog,
};
use std::collections::{BTreeMap, BTreeSet};

/// Options controlling trace alignment and regression sensitivity.
#[derive(Debug, Clone, PartialEq)]
pub struct DiffOptions {
    /// Evaluation options forwarded to [`run_suite`] when an assertion suite is supplied.
    pub eval: EvalOptions,
    /// Relative robustness margin drop (e.g. `0.10` = 10%) that flags a passing assertion as regressed.
    pub relative_margin_drop_threshold: f64,
    /// Minimum absolute robustness drop required to flag a regression (filters float rounding noise).
    pub abs_margin_drop_threshold: f64,
    /// Maximum alignment points per signal before falling back to uniform downsampled alignment.
    pub max_align_points: usize,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            eval: EvalOptions::default(),
            relative_margin_drop_threshold: 0.10,
            abs_margin_drop_threshold: 1.0e-6,
            max_align_points: 50_000,
        }
    }
}

/// Compare `baseline` and `candidate` bus traces using default [`DiffOptions`].
pub fn diff_traces(
    db: &BusDatabase,
    baseline: &TraceLog,
    candidate: &TraceLog,
    optional_suite: Option<&AssertionSuite>,
) -> TraceDiffReport {
    diff_traces_with_options(
        db,
        baseline,
        candidate,
        optional_suite,
        &DiffOptions::default(),
    )
}

/// Compare `baseline` and `candidate` bus traces with custom [`DiffOptions`].
pub fn diff_traces_with_options(
    db: &BusDatabase,
    baseline: &TraceLog,
    candidate: &TraceLog,
    optional_suite: Option<&AssertionSuite>,
    opts: &DiffOptions,
) -> TraceDiffReport {
    let base_ids: BTreeSet<u32> = baseline
        .frames
        .iter()
        .filter(|f| !f.error_frame)
        .map(|f| f.id)
        .collect();
    let cand_ids: BTreeSet<u32> = candidate
        .frames
        .iter()
        .filter(|f| !f.error_frame)
        .map(|f| f.id)
        .collect();

    let added_ids: Vec<u32> = cand_ids.difference(&base_ids).copied().collect();
    let removed_ids: Vec<u32> = base_ids.difference(&cand_ids).copied().collect();

    let base_t0 = trace_start_ns(&baseline.frames);
    let cand_t0 = trace_start_ns(&candidate.frames);

    let base_series = fb_codec::extract_signal_series(db, &baseline.frames);
    let cand_series = fb_codec::extract_signal_series(db, &candidate.frames);

    let mut signal_diffs = Vec::new();
    for (path, b_sig) in &base_series {
        let Some(c_sig) = cand_series.get(path) else {
            continue;
        };
        if b_sig.is_empty() || c_sig.is_empty() {
            continue;
        }
        signal_diffs.push(compute_signal_diff(
            path,
            b_sig,
            base_t0,
            c_sig,
            cand_t0,
            opts.max_align_points.max(2),
        ));
    }
    signal_diffs.sort_by(|a, b| {
        b.max_abs_diff
            .total_cmp(&a.max_abs_diff)
            .then_with(|| a.signal_path.cmp(&b.signal_path))
    });

    let base_by_id = group_timestamps_by_id(&baseline.frames);
    let cand_by_id = group_timestamps_by_id(&candidate.frames);

    let mut timing_diffs = Vec::new();
    for &id in base_ids.intersection(&cand_ids) {
        let msg = db.find_message_by_id_any(id);
        let nom_ms = msg
            .and_then(|m| m.cycle_time_ms)
            .filter(|&c| c > 0)
            .map(|c| c as f64);
        let msg_name = msg
            .map(|m| m.name.clone())
            .unwrap_or_else(|| format!("0x{id:X}"));

        let (b_avg, b_jit) = timing_metrics(
            base_by_id.get(&id).map(Vec::as_slice).unwrap_or(&[]),
            nom_ms,
        );
        let (c_avg, c_jit) = timing_metrics(
            cand_by_id.get(&id).map(Vec::as_slice).unwrap_or(&[]),
            nom_ms,
        );

        timing_diffs.push(TimingDiffEntry {
            message_id: id,
            message_name: msg_name,
            baseline_avg_period_ms: b_avg,
            candidate_avg_period_ms: c_avg,
            baseline_max_jitter_ms: b_jit,
            candidate_max_jitter_ms: c_jit,
        });
    }

    let assertion_deltas = if let Some(suite) = optional_suite {
        let base_rep = run_suite(suite, db, baseline, &opts.eval);
        let cand_rep = run_suite(suite, db, candidate, &opts.eval);
        let cand_by_name: BTreeMap<&str, _> = cand_rep
            .verdicts
            .iter()
            .map(|v| (v.name.as_str(), v))
            .collect();

        let mut deltas = Vec::with_capacity(base_rep.verdicts.len());
        for bv in &base_rep.verdicts {
            if let Some(cv) = cand_by_name.get(bv.name.as_str()) {
                let delta = cv.robustness - bv.robustness;
                let regressed = is_assertion_regressed(
                    bv.outcome,
                    bv.robustness,
                    cv.outcome,
                    cv.robustness,
                    opts,
                );
                deltas.push(AssertionDelta {
                    name: bv.name.clone(),
                    baseline_robustness: bv.robustness,
                    candidate_robustness: cv.robustness,
                    delta,
                    regressed,
                });
            }
        }
        deltas
    } else {
        Vec::new()
    };

    TraceDiffReport {
        baseline_frames: baseline.frames.len(),
        candidate_frames: candidate.frames.len(),
        added_ids,
        removed_ids,
        signal_diffs,
        timing_diffs,
        assertion_deltas,
    }
}

/// Returns `true` if any assertion regressed or any CAN message ID was removed.
pub fn diff_has_regressions(report: &TraceDiffReport) -> bool {
    !report.removed_ids.is_empty() || report.assertion_deltas.iter().any(|d| d.regressed)
}

fn is_assertion_regressed(
    base_outcome: AssertionOutcome,
    base_rho: f64,
    cand_outcome: AssertionOutcome,
    cand_rho: f64,
    opts: &DiffOptions,
) -> bool {
    let delta = cand_rho - base_rho;
    match (base_outcome, cand_outcome) {
        (AssertionOutcome::Pass, AssertionOutcome::Fail | AssertionOutcome::Inconclusive) => true,
        (AssertionOutcome::Inconclusive, AssertionOutcome::Fail) => true,
        (AssertionOutcome::Fail, AssertionOutcome::Fail) => delta < -opts.abs_margin_drop_threshold,
        (AssertionOutcome::Pass, AssertionOutcome::Pass) => {
            let threshold = (base_rho.abs() * opts.relative_margin_drop_threshold)
                .max(opts.abs_margin_drop_threshold);
            delta < -threshold
        }
        _ => false,
    }
}

fn trace_start_ns(frames: &[BusFrame]) -> u64 {
    frames.iter().map(|f| f.timestamp_ns).min().unwrap_or(0)
}

fn group_timestamps_by_id(frames: &[BusFrame]) -> BTreeMap<u32, Vec<u64>> {
    let mut map: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    for f in frames {
        if !f.error_frame {
            map.entry(f.id).or_default().push(f.timestamp_ns);
        }
    }
    for ts in map.values_mut() {
        ts.sort_unstable();
    }
    map
}

fn timing_metrics(timestamps_ns: &[u64], nominal_cycle_ms: Option<f64>) -> (f64, f64) {
    if timestamps_ns.len() < 2 {
        return (0.0, 0.0);
    }
    let periods: Vec<f64> = timestamps_ns
        .windows(2)
        .map(|w| w[1].saturating_sub(w[0]) as f64 / 1_000_000.0)
        .collect();
    let avg = periods.iter().sum::<f64>() / (periods.len() as f64);
    let reference = nominal_cycle_ms.unwrap_or(avg);
    let max_jitter = periods
        .iter()
        .map(|&p| (p - reference).abs())
        .fold(0.0f64, f64::max);
    (avg, max_jitter)
}

fn compute_signal_diff(
    path: &str,
    base: &SignalSeries,
    base_t0: u64,
    cand: &SignalSeries,
    cand_t0: u64,
    max_points: usize,
) -> SignalDiffEntry {
    let base_end = base
        .timestamps_ns
        .last()
        .copied()
        .unwrap_or(base_t0)
        .saturating_sub(base_t0);
    let cand_end = cand
        .timestamps_ns
        .last()
        .copied()
        .unwrap_or(cand_t0)
        .saturating_sub(cand_t0);
    let overlap_end = base_end.min(cand_end);

    // Build sorted deduplicated union of relative timestamps within the overlapping span.
    let mut grid_rel: Vec<u64> = Vec::with_capacity(base.len() + cand.len());
    for &t in &base.timestamps_ns {
        let rel = t.saturating_sub(base_t0);
        if rel <= overlap_end {
            grid_rel.push(rel);
        }
    }
    for &t in &cand.timestamps_ns {
        let rel = t.saturating_sub(cand_t0);
        if rel <= overlap_end {
            grid_rel.push(rel);
        }
    }
    grid_rel.sort_unstable();
    grid_rel.dedup();
    if grid_rel.is_empty() {
        grid_rel.push(0);
    } else if grid_rel.len() > max_points {
        // Uniform resampling cap for very large logs.
        let step = (overlap_end / (max_points as u64 - 1)).max(1);
        grid_rel = (0..max_points)
            .map(|i| ((i as u64).saturating_mul(step)).min(overlap_end))
            .collect();
    }

    let mut max_abs_diff = 0.0f64;
    let mut max_diff_time_ns = 0u64;
    let mut sq_sum = 0.0f64;
    let mut base_sum = 0.0f64;
    let mut cand_sum = 0.0f64;

    let mut b_idx = 0usize;
    let mut c_idx = 0usize;

    for &t_rel in &grid_rel {
        let bt = base_t0.saturating_add(t_rel);
        while b_idx + 1 < base.timestamps_ns.len() && base.timestamps_ns[b_idx + 1] <= bt {
            b_idx += 1;
        }
        let b_val = if bt < base.timestamps_ns[0] {
            base.values[0]
        } else {
            base.values[b_idx]
        };

        let ct = cand_t0.saturating_add(t_rel);
        while c_idx + 1 < cand.timestamps_ns.len() && cand.timestamps_ns[c_idx + 1] <= ct {
            c_idx += 1;
        }
        let c_val = if ct < cand.timestamps_ns[0] {
            cand.values[0]
        } else {
            cand.values[c_idx]
        };

        let d = (c_val - b_val).abs();
        if d > max_abs_diff {
            max_abs_diff = d;
            max_diff_time_ns = t_rel;
        }
        sq_sum += d * d;
        base_sum += b_val;
        cand_sum += c_val;
    }

    let n = grid_rel.len() as f64;
    SignalDiffEntry {
        signal_path: path.to_string(),
        max_abs_diff,
        rmse: (sq_sum / n).sqrt(),
        baseline_mean: base_sum / n,
        candidate_mean: cand_sum / n,
        max_diff_time_ns,
    }
}

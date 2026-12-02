//! Quantitative Signal Temporal Logic (STL / MTL) robustness evaluator.
//!
//! Provides TWO completely independent evaluators:
//! 1. **Fast O(N) evaluator** using Lemire's monotonic deque for sliding-window
//!    `always[a,b]`, `eventually[a,b]`, `historically[a,b]`, `once[a,b]`, and
//!    Donzé–Ferrère–Maler O(N) block decomposition for bounded `until[a,b]` / `since[a,b]`.
//! 2. **Independent O(N²) Reference Oracle** (`eval_stl_reference_oracle`) directly
//!    implementing the mathematical nested-loop definition of quantitative STL robustness,
//!    used to prove exact equivalence across randomized signals and nested formulas.
//!
//! Also extracts exact contiguous [`ViolationInterval`]s and walks the evaluated AST
//! to build a human-readable root-cause blame diagnostic at `worst_time_ns`.

use crate::stl_ast::{ArithOp, CmpOp, Expr, Formula, SignalRef, TimeInterval};
use fb_core::{
    AssertionOutcome, BusDatabase, BusFrame, FbError, FbResult, SignalDef, SignalSeries,
    ViolationInterval,
};
use std::collections::{BTreeMap, VecDeque};

/// Finite sentinel used for boolean literals `true`/`false` so identities like
/// `true and phi == phi`, `false or phi == phi`, `true -> phi == phi` hold across
/// physical signal magnitudes without introducing `NaN` or `INFINITY` arithmetic issues.
pub const BOOL_LITERAL_ROBUSTNESS: f64 = 1.0e12;

/// Large finite fallback (in ms) for `cycle_period`/`cycle_jitter` when fewer than 2 frames exist.
const MISSING_TIMING_MS: f64 = 1.0e9;

/// Configuration for STL/MTL robustness evaluation.
#[derive(Debug, Clone, PartialEq)]
pub struct EvalOptions {
    /// Uniform resampling step in nanoseconds (default: 10 ms = `10_000_000` ns).
    pub dt_ns: u64,
    /// Tolerance for `==` / `!=` quantitative robustness (`eps - |a - b|`, default: `1e-6`).
    pub eq_epsilon: f64,
    /// Upper bound on uniform grid sample count to guard against memory exhaustion.
    pub max_grid_points: usize,
    /// Nominal CAN bitrate used by `bus_load(ch)` when not supplied by a [`BusDatabase`].
    pub nominal_bitrate: u32,
    /// Optional CAN-FD data phase bitrate used by `bus_load(ch)`.
    pub data_bitrate: Option<u32>,
    /// Optional deterministic ISO-8601 timestamp injected into suite reports.
    pub generated_at: Option<String>,
}

impl Default for EvalOptions {
    fn default() -> Self {
        Self {
            dt_ns: 10_000_000,
            eq_epsilon: 1.0e-6,
            max_grid_points: 1_000_000,
            nominal_bitrate: 500_000,
            data_bitrate: None,
            generated_at: None,
        }
    }
}

impl EvalOptions {
    pub fn with_dt_ms(mut self, dt_ms: f64) -> Self {
        let ns = (dt_ms.max(0.001) * 1_000_000.0).round() as u64;
        self.dt_ns = ns.max(1);
        self
    }

    pub fn with_eq_epsilon(mut self, eps: f64) -> Self {
        self.eq_epsilon = eps.abs();
        self
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct EvalTimer(std::time::Instant);

#[cfg(not(target_arch = "wasm32"))]
impl EvalTimer {
    pub(crate) fn start() -> Self {
        Self(std::time::Instant::now())
    }
    pub(crate) fn elapsed_us(&self) -> u64 {
        self.0.elapsed().as_micros() as u64
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) struct EvalTimer;

#[cfg(target_arch = "wasm32")]
impl EvalTimer {
    pub(crate) fn start() -> Self {
        Self
    }
    pub(crate) fn elapsed_us(&self) -> u64 {
        0
    }
}

/// Convert a nanosecond [`TimeInterval`] `[a, b]` into discrete uniform grid step bounds `(a_steps, b_steps)`.
///
/// Always guarantees `a_steps <= b_steps`. Exact grid multiples map losslessly.
pub fn interval_to_steps(interval: TimeInterval, dt_ns: u64) -> (usize, usize) {
    let dt = dt_ns.max(1) as u128;
    let a = interval.start_ns as u128;
    let b = interval.end_ns as u128;
    let k_min = a.div_ceil(dt);
    let k_max = b / dt;
    if k_min <= k_max {
        (
            usize::try_from(k_min).unwrap_or(usize::MAX),
            usize::try_from(k_max).unwrap_or(usize::MAX),
        )
    } else {
        let mid = (a + b) / 2;
        let nearest = (mid + dt / 2) / dt;
        let k = usize::try_from(nearest).unwrap_or(usize::MAX);
        (k, k)
    }
}

/// Unified resampled uniform time grid + raw frame context for STL evaluation.
#[derive(Debug, Clone)]
pub struct EvalGrid {
    pub timestamps_ns: Vec<u64>,
    pub dt_ns: u64,
    pub signals: BTreeMap<String, Vec<f64>>,
    pub raw_signal_samples: BTreeMap<String, Vec<(u64, i64)>>,
    pub frames_by_id: BTreeMap<u32, Vec<BusFrame>>,
    pub frames_by_channel: BTreeMap<u8, Vec<BusFrame>>,
    pub msg_cycle_ms: BTreeMap<u32, f64>,
    pub msg_signals: BTreeMap<(u32, String), SignalDef>,
    pub nominal_bitrate: u32,
    pub data_bitrate: Option<u32>,
}

impl EvalGrid {
    /// Construct an evaluation grid directly from pre-aligned uniform signal vectors.
    /// Useful for mathematical tests, oracle equivalence sweeps, and synthetic waveforms.
    pub fn from_uniform_signals(dt_ns: u64, signals: BTreeMap<String, Vec<f64>>) -> Self {
        let dt_ns = dt_ns.max(1);
        let n = signals.values().map(Vec::len).max().unwrap_or(0);
        let timestamps_ns: Vec<u64> = (0..n).map(|i| (i as u64).saturating_mul(dt_ns)).collect();
        let mut norm_signals = BTreeMap::new();
        for (k, mut v) in signals {
            if v.len() < n {
                let fill = v.last().copied().unwrap_or(0.0);
                v.resize(n, fill);
            }
            for x in &mut v {
                if !x.is_finite() {
                    *x = 0.0;
                }
            }
            norm_signals.insert(k, v);
        }
        Self {
            timestamps_ns,
            dt_ns,
            signals: norm_signals,
            raw_signal_samples: BTreeMap::new(),
            frames_by_id: BTreeMap::new(),
            frames_by_channel: BTreeMap::new(),
            msg_cycle_ms: BTreeMap::new(),
            msg_signals: BTreeMap::new(),
            nominal_bitrate: 500_000,
            data_bitrate: None,
        }
    }

    /// Construct a uniform grid from decoded [`SignalSeries`] alone (without raw frames).
    pub fn from_series(series: &BTreeMap<String, SignalSeries>, opts: &EvalOptions) -> Self {
        Self::build(None, &[], series, opts)
    }

    /// Construct a uniform grid from a [`BusDatabase`] and raw [`BusFrame`] trace.
    pub fn from_trace(db: &BusDatabase, frames: &[BusFrame], opts: &EvalOptions) -> Self {
        let series = fb_codec::extract_signal_series(db, frames);
        Self::build(Some(db), frames, &series, opts)
    }

    /// Construct a uniform grid using pre-extracted [`SignalSeries`] together with raw frames and DB.
    pub fn from_trace_and_series(
        db: &BusDatabase,
        frames: &[BusFrame],
        series: &BTreeMap<String, SignalSeries>,
        opts: &EvalOptions,
    ) -> Self {
        Self::build(Some(db), frames, series, opts)
    }

    fn build(
        db: Option<&BusDatabase>,
        frames: &[BusFrame],
        series: &BTreeMap<String, SignalSeries>,
        opts: &EvalOptions,
    ) -> Self {
        let mut min_t = u64::MAX;
        let mut max_t = 0u64;
        let mut has_any = false;

        for f in frames {
            has_any = true;
            min_t = min_t.min(f.timestamp_ns);
            max_t = max_t.max(f.timestamp_ns);
        }
        for s in series.values() {
            if let (Some(&first), Some(&last)) = (s.timestamps_ns.first(), s.timestamps_ns.last()) {
                has_any = true;
                min_t = min_t.min(first);
                max_t = max_t.max(last);
            }
        }

        let mut dt_ns = opts.dt_ns.max(1);
        let timestamps_ns = if !has_any {
            Vec::new()
        } else if max_t <= min_t {
            vec![min_t]
        } else {
            let span = max_t - min_t;
            let cap = opts.max_grid_points.max(2) as u64;
            let raw_steps = span.div_ceil(dt_ns) + 1;
            if raw_steps > cap {
                dt_ns = span.div_ceil(cap - 1).max(1);
            }
            let count = (span.div_ceil(dt_ns) + 1).min(cap) as usize;
            let mut ts = Vec::with_capacity(count);
            for i in 0..count {
                ts.push(min_t.saturating_add((i as u64).saturating_mul(dt_ns)));
            }
            ts
        };

        let n = timestamps_ns.len();
        let mut resampled: BTreeMap<String, Vec<f64>> = BTreeMap::new();
        let mut raw_signal_samples: BTreeMap<String, Vec<(u64, i64)>> = BTreeMap::new();

        for (path, s) in series {
            if s.is_empty() {
                continue;
            }
            let mut raw_vec = Vec::with_capacity(s.len());
            for idx in 0..s.len() {
                let raw = s
                    .raws
                    .get(idx)
                    .copied()
                    .unwrap_or_else(|| s.values[idx].round() as i64);
                raw_vec.push((s.timestamps_ns[idx], raw));
            }
            raw_signal_samples.insert(path.clone(), raw_vec);

            let mut vals = Vec::with_capacity(n);
            let first_val = sanitize_f64(s.values[0]);
            let mut cursor = 0usize;
            for &t in &timestamps_ns {
                while cursor + 1 < s.timestamps_ns.len() && s.timestamps_ns[cursor + 1] <= t {
                    cursor += 1;
                }
                let v = if t < s.timestamps_ns[0] {
                    first_val
                } else {
                    sanitize_f64(s.values[cursor])
                };
                vals.push(v);
            }
            resampled.insert(path.clone(), vals);
        }

        let mut frames_by_id: BTreeMap<u32, Vec<BusFrame>> = BTreeMap::new();
        let mut frames_by_channel: BTreeMap<u8, Vec<BusFrame>> = BTreeMap::new();
        for f in frames {
            if !f.error_frame {
                frames_by_id.entry(f.id).or_default().push(f.clone());
            }
            frames_by_channel
                .entry(f.channel)
                .or_default()
                .push(f.clone());
        }
        for list in frames_by_id.values_mut() {
            list.sort_by_key(|f| f.timestamp_ns);
        }
        for list in frames_by_channel.values_mut() {
            list.sort_by_key(|f| f.timestamp_ns);
        }

        let mut msg_cycle_ms = BTreeMap::new();
        let mut msg_signals = BTreeMap::new();
        let mut nominal_bitrate = opts.nominal_bitrate;
        let mut data_bitrate = opts.data_bitrate;

        if let Some(database) = db {
            nominal_bitrate = database.nominal_bitrate.max(1);
            data_bitrate = database.data_bitrate.or(data_bitrate);
            for msg in &database.messages {
                if let Some(c) = msg.cycle_time_ms
                    && c > 0
                {
                    msg_cycle_ms.insert(msg.id, c as f64);
                }
                for sig in &msg.signals {
                    msg_signals.insert((msg.id, sig.name.clone()), sig.clone());
                }
            }
        }

        Self {
            timestamps_ns,
            dt_ns,
            signals: resampled,
            raw_signal_samples,
            frames_by_id,
            frames_by_channel,
            msg_cycle_ms,
            msg_signals,
            nominal_bitrate,
            data_bitrate,
        }
    }

    pub fn len(&self) -> usize {
        self.timestamps_ns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.timestamps_ns.is_empty()
    }

    /// Resolve a qualified (`Msg.Sig`) or short (`Sig`) signal reference onto its uniform grid vector.
    pub fn resolve_signal(&self, sig: &SignalRef) -> FbResult<(&str, &[f64])> {
        if let Some(msg) = &sig.message {
            let full = format!("{msg}.{}", sig.signal);
            if let Some((k, v)) = self.signals.get_key_value(&full) {
                return Ok((k.as_str(), v.as_slice()));
            }
            return Err(FbError::Assertion(format!(
                "signal '{full}' not found in trace"
            )));
        }

        // Exact short-name match first (supports synthetic signals keyed directly by short name).
        if let Some((k, v)) = self.signals.get_key_value(&sig.signal) {
            return Ok((k.as_str(), v.as_slice()));
        }

        // Otherwise match unique suffix `.<signal>`.
        let suffix = format!(".{}", sig.signal);
        let matches: Vec<(&str, &[f64])> = self
            .signals
            .iter()
            .filter(|(k, _)| k.ends_with(&suffix))
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();

        match matches.len() {
            1 => Ok(matches[0]),
            0 => Err(FbError::Assertion(format!(
                "signal '{}' not found in trace",
                sig.signal
            ))),
            _ => {
                let names: Vec<&str> = matches.iter().map(|(k, _)| *k).collect();
                Err(FbError::Assertion(format!(
                    "ambiguous signal '{}' matches multiple paths: {}",
                    sig.signal,
                    names.join(", ")
                )))
            }
        }
    }

    /// Compute total frame count for CAN ID `id` across the trace (broadcast across grid).
    pub fn eval_frame_count(&self, id: u32) -> Vec<f64> {
        let count = self.frames_by_id.get(&id).map(Vec::len).unwrap_or(0) as f64;
        vec![count; self.len()]
    }

    /// Compute frame presence robustness (`+1.0` if present, `-1.0` if absent).
    pub fn eval_frame_present(&self, id: u32) -> Vec<f64> {
        let present = self
            .frames_by_id
            .get(&id)
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        vec![if present { 1.0 } else { -1.0 }; self.len()]
    }

    /// Compute inter-frame cycle period (ms) on the uniform time grid for CAN ID `id`.
    pub fn eval_cycle_period(&self, id: u32) -> Vec<f64> {
        let n = self.len();
        if n == 0 {
            return Vec::new();
        }
        let Some(frames) = self.frames_by_id.get(&id) else {
            return vec![MISSING_TIMING_MS; n];
        };
        if frames.len() < 2 {
            return vec![MISSING_TIMING_MS; n];
        }

        let mut samples: Vec<(u64, f64)> = Vec::with_capacity(frames.len() - 1);
        for w in frames.windows(2) {
            let dt_ms = (w[1].timestamp_ns.saturating_sub(w[0].timestamp_ns)) as f64 / 1_000_000.0;
            samples.push((w[1].timestamp_ns, dt_ms));
        }

        let nom_ms =
            self.msg_cycle_ms.get(&id).copied().unwrap_or_else(|| {
                median_f64(&samples.iter().map(|&(_, p)| p).collect::<Vec<_>>())
            });

        let last_frame_ts = frames.last().unwrap().timestamp_ns;
        let mut out = Vec::with_capacity(n);
        let mut cursor = 0usize;
        let mut last_val = samples[0].1;

        for &t in &self.timestamps_ns {
            let mut bucket_best: Option<f64> = None;
            let mut bucket_dev = -1.0f64;
            while cursor < samples.len() && samples[cursor].0 <= t {
                let p = samples[cursor].1;
                let dev = (p - nom_ms).abs();
                if dev > bucket_dev {
                    bucket_dev = dev;
                    bucket_best = Some(p);
                }
                cursor += 1;
            }
            if let Some(p) = bucket_best {
                last_val = p;
                out.push(p);
            } else if t > last_frame_ts {
                let silence_ms = (t - last_frame_ts) as f64 / 1_000_000.0;
                if silence_ms > nom_ms.max(last_val) {
                    out.push(silence_ms);
                } else {
                    out.push(last_val);
                }
            } else {
                out.push(last_val);
            }
        }
        out
    }

    /// Compute inter-frame cycle jitter `|period - nominal|` (ms) on the uniform grid for CAN ID `id`.
    pub fn eval_cycle_jitter(&self, id: u32) -> Vec<f64> {
        let n = self.len();
        if n == 0 {
            return Vec::new();
        }
        let Some(frames) = self.frames_by_id.get(&id) else {
            return vec![MISSING_TIMING_MS; n];
        };
        if frames.len() < 2 {
            return vec![MISSING_TIMING_MS; n];
        }

        let periods: Vec<(u64, f64)> = frames
            .windows(2)
            .map(|w| {
                let dt_ms =
                    (w[1].timestamp_ns.saturating_sub(w[0].timestamp_ns)) as f64 / 1_000_000.0;
                (w[1].timestamp_ns, dt_ms)
            })
            .collect();

        let nom_ms =
            self.msg_cycle_ms.get(&id).copied().unwrap_or_else(|| {
                median_f64(&periods.iter().map(|&(_, p)| p).collect::<Vec<_>>())
            });

        let jitters: Vec<(u64, f64)> = periods
            .iter()
            .map(|&(ts, p)| (ts, (p - nom_ms).abs()))
            .collect();

        let last_frame_ts = frames.last().unwrap().timestamp_ns;
        let mut out = Vec::with_capacity(n);
        let mut cursor = 0usize;
        let mut last_val = jitters[0].1;

        for &t in &self.timestamps_ns {
            let mut bucket_max: Option<f64> = None;
            while cursor < jitters.len() && jitters[cursor].0 <= t {
                let j = jitters[cursor].1;
                bucket_max = Some(bucket_max.map_or(j, |m| m.max(j)));
                cursor += 1;
            }
            if let Some(j) = bucket_max {
                last_val = j;
                out.push(j);
            } else if t > last_frame_ts {
                let silence_ms = (t - last_frame_ts) as f64 / 1_000_000.0;
                if silence_ms > nom_ms {
                    out.push(last_val.max(silence_ms - nom_ms));
                } else {
                    out.push(last_val);
                }
            } else {
                out.push(last_val);
            }
        }
        out
    }

    /// Compute 100 ms sliding-window bus load percentage (`0..100+`) on CAN channel `channel` in O(N + F).
    pub fn eval_bus_load(&self, channel: u8) -> Vec<f64> {
        let n = self.len();
        if n == 0 {
            return Vec::new();
        }
        let Some(frames) = self.frames_by_channel.get(&channel) else {
            return vec![0.0; n];
        };
        if frames.is_empty() {
            return vec![0.0; n];
        }

        let t_start = self.timestamps_ns[0];
        let t_end = self.timestamps_ns[n - 1];
        let span_ns = t_end.saturating_sub(t_start);
        let window_ns: u64 = if span_ns == 0 {
            100_000_000
        } else {
            100_000_000u64.min(span_ns)
        };

        let mut prefix_air: Vec<u128> = Vec::with_capacity(frames.len() + 1);
        prefix_air.push(0);
        for f in frames {
            let air = f.air_time_ns(self.nominal_bitrate, self.data_bitrate) as u128;
            prefix_air.push(prefix_air.last().unwrap() + air);
        }

        // Warm-up window `[t_start, min(t_end, t_start + window_ns)]` prevents artificial dip at t=0.
        let warmup_hi = t_start.saturating_add(window_ns).min(t_end);
        let warmup_end_idx = frames.partition_point(|f| f.timestamp_ns <= warmup_hi);
        let warmup_air = prefix_air[warmup_end_idx];

        let mut out = Vec::with_capacity(n);
        let mut lo_ptr = 0usize;
        let mut hi_ptr = 0usize;

        for &t in &self.timestamps_ns {
            let air_ns = if t < t_start.saturating_add(window_ns) {
                warmup_air
            } else {
                let win_lo = t - window_ns;
                while lo_ptr < frames.len() && frames[lo_ptr].timestamp_ns <= win_lo {
                    lo_ptr += 1;
                }
                while hi_ptr < frames.len() && frames[hi_ptr].timestamp_ns <= t {
                    hi_ptr += 1;
                }
                prefix_air[hi_ptr].saturating_sub(prefix_air[lo_ptr])
            };
            let pct = (air_ns as f64) * 100.0 / (window_ns as f64);
            out.push(pct);
        }
        out
    }

    /// Evaluate monotonic mod-16 alive counter continuity on CAN message `id` signal `signal_name`.
    /// Returns `(robustness_trace, fault_descriptions_by_grid_index)`.
    pub fn eval_alive_ok(&self, id: u32, signal_name: &str) -> (Vec<f64>, BTreeMap<usize, String>) {
        let n = self.len();
        let mut faults = BTreeMap::new();
        if n == 0 {
            return (Vec::new(), faults);
        }

        // Primary source: decode signal directly from raw frames using DB definition.
        let mut samples: Vec<(u64, i64)> = Vec::new();
        if let (Some(sig_def), Some(frames)) = (
            self.msg_signals.get(&(id, signal_name.to_string())),
            self.frames_by_id.get(&id),
        ) {
            for f in frames {
                if let Ok(decoded) = fb_codec::decode_signal(f.payload(), sig_def) {
                    samples.push((f.timestamp_ns, decoded.raw));
                }
            }
        } else if self.frames_by_id.is_empty() && self.msg_signals.is_empty() {
            // Series-only fallback (when EvalGrid was built purely from SignalSeries without raw frames).
            let suffix = format!(".{signal_name}");
            let matched = self.raw_signal_samples.get(signal_name).or_else(|| {
                let mut iter = self
                    .raw_signal_samples
                    .iter()
                    .filter(|(k, _)| k.ends_with(&suffix));
                let first = iter.next();
                if iter.next().is_none() {
                    first.map(|(_, v)| v)
                } else {
                    None
                }
            });
            if let Some(v) = matched {
                samples.extend_from_slice(v);
            }
        }

        if samples.is_empty() {
            faults.insert(
                0,
                format!("alive counter '{signal_name}' on 0x{id:X} has no observed frames"),
            );
            return (vec![-1.0; n], faults);
        }

        let mut out = vec![1.0; n];
        if samples.len() == 1 {
            return (out, faults);
        }

        for w in samples.windows(2) {
            let prev = w[0].1;
            let (ts, curr) = w[1];
            let expected = (prev + 1).rem_euclid(16);
            let ok = (curr - prev).rem_euclid(16) == 1 && (0..16).contains(&curr);
            if !ok {
                let idx = self
                    .timestamps_ns
                    .partition_point(|&t| t < ts)
                    .min(n.saturating_sub(1));
                out[idx] = -1.0;
                faults.entry(idx).or_insert_with(|| {
                    format!(
                        "alive counter '{signal_name}' on 0x{id:X} broke mod-16 continuity (prev={prev}, curr={curr}, expected={expected})"
                    )
                });
            }
        }
        (out, faults)
    }
}

fn sanitize_f64(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

fn median_f64(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let mid = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        0.5 * (sorted[mid - 1] + sorted[mid])
    } else {
        sorted[mid]
    }
}

// ============================================================================
// Expression Evaluation (shared semantics, independently verified)
// ============================================================================

fn eval_expr_vec(expr: &Expr, grid: &EvalGrid) -> FbResult<Vec<f64>> {
    let n = grid.len();
    match expr {
        Expr::Number(v) => Ok(vec![sanitize_f64(*v); n]),
        Expr::DurationNs(ns) => Ok(vec![(*ns as f64) / 1_000_000.0; n]),
        Expr::Signal(sig_ref) => {
            let (_, slice) = grid.resolve_signal(sig_ref)?;
            Ok(slice.to_vec())
        }
        Expr::Neg(inner) => {
            let mut v = eval_expr_vec(inner, grid)?;
            for x in &mut v {
                *x = -*x;
            }
            Ok(v)
        }
        Expr::Binary { op, lhs, rhs } => {
            let a = eval_expr_vec(lhs, grid)?;
            let b = eval_expr_vec(rhs, grid)?;
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                let res = match op {
                    ArithOp::Add => a[i] + b[i],
                    ArithOp::Sub => a[i] - b[i],
                    ArithOp::Mul => a[i] * b[i],
                    ArithOp::Div => {
                        if b[i].abs() < 1e-15 {
                            if a[i].abs() < 1e-15 {
                                0.0
                            } else {
                                a[i].signum() * 1e12
                            }
                        } else {
                            a[i] / b[i]
                        }
                    }
                };
                out.push(sanitize_f64(res));
            }
            Ok(out)
        }
        Expr::Abs(inner) => {
            let mut v = eval_expr_vec(inner, grid)?;
            for x in &mut v {
                *x = x.abs();
            }
            Ok(v)
        }
        Expr::Min(a, b) => {
            let va = eval_expr_vec(a, grid)?;
            let vb = eval_expr_vec(b, grid)?;
            Ok((0..n).map(|i| va[i].min(vb[i])).collect())
        }
        Expr::Max(a, b) => {
            let va = eval_expr_vec(a, grid)?;
            let vb = eval_expr_vec(b, grid)?;
            Ok((0..n).map(|i| va[i].max(vb[i])).collect())
        }
        Expr::Deriv(inner) => {
            let v = eval_expr_vec(inner, grid)?;
            if n <= 1 {
                return Ok(vec![0.0; n]);
            }
            let dt_s = (grid.dt_ns as f64) / 1_000_000_000.0;
            let mut out = Vec::with_capacity(n);
            // Forward difference at i=0, causal backward difference at i>=1:
            // exact slope on linear ramps at every index, causal peak at step edges.
            out.push(sanitize_f64((v[1] - v[0]) / dt_s));
            for i in 1..n {
                out.push(sanitize_f64((v[i] - v[i - 1]) / dt_s));
            }
            Ok(out)
        }
        Expr::CycleJitter(id) => Ok(grid.eval_cycle_jitter(*id)),
        Expr::CyclePeriod(id) => Ok(grid.eval_cycle_period(*id)),
        Expr::BusLoad(ch) => Ok(grid.eval_bus_load(*ch)),
        Expr::FrameCount(id) => Ok(grid.eval_frame_count(*id)),
    }
}

// ============================================================================
// Fast O(N) Lemire Monotonic Deque & Donzé–Ferrère–Maler Temporal Operators
// ============================================================================

/// O(N) Lemire monotonic deque for future sliding window `[min(i + a, n - 1), min(i + b, n - 1)]`.
/// Computes minimum when `is_min == true`, maximum when `is_min == false`.
pub(crate) fn lemire_future_window(x: &[f64], a: usize, b: usize, is_min: bool) -> Vec<f64> {
    let n = x.len();
    if n == 0 {
        return Vec::new();
    }
    let mut out = vec![0.0; n];
    let mut deque: VecDeque<usize> = VecDeque::with_capacity((b - a + 1).min(n));
    let mut next_push = n;

    for i in (0..n).rev() {
        let lo = i.saturating_add(a).min(n - 1);
        let hi = i.saturating_add(b).min(n - 1);

        while next_push > lo {
            next_push -= 1;
            let idx = next_push;
            let val = x[idx];
            if is_min {
                while let Some(&back) = deque.back() {
                    if x[back] >= val {
                        deque.pop_back();
                    } else {
                        break;
                    }
                }
            } else {
                while let Some(&back) = deque.back() {
                    if x[back] <= val {
                        deque.pop_back();
                    } else {
                        break;
                    }
                }
            }
            deque.push_back(idx);
        }

        while let Some(&front) = deque.front() {
            if front > hi {
                deque.pop_front();
            } else {
                break;
            }
        }

        out[i] = x[*deque.front().expect("window is non-empty")];
    }
    out
}

/// O(N) Lemire monotonic deque for past sliding window `[i.saturating_sub(b), i.saturating_sub(a)]`.
/// Computes minimum when `is_min == true`, maximum when `is_min == false`.
pub(crate) fn lemire_past_window(x: &[f64], a: usize, b: usize, is_min: bool) -> Vec<f64> {
    let n = x.len();
    if n == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(n);
    let mut deque: VecDeque<usize> = VecDeque::with_capacity((b - a + 1).min(n));
    let mut next_push = 0usize;

    for i in 0..n {
        let lo = i.saturating_sub(b);
        let hi = i.saturating_sub(a);

        while next_push <= hi {
            let idx = next_push;
            next_push += 1;
            let val = x[idx];
            if is_min {
                while let Some(&back) = deque.back() {
                    if x[back] >= val {
                        deque.pop_back();
                    } else {
                        break;
                    }
                }
            } else {
                while let Some(&back) = deque.back() {
                    if x[back] <= val {
                        deque.pop_back();
                    } else {
                        break;
                    }
                }
            }
            deque.push_back(idx);
        }

        while let Some(&front) = deque.front() {
            if front < lo {
                deque.pop_front();
            } else {
                break;
            }
        }

        out.push(x[*deque.front().expect("window is non-empty")]);
    }
    out
}

/// O(N) suffix min (`is_min == true`) or suffix max (`is_min == false`).
fn suffix_extrema(x: &[f64], is_min: bool) -> Vec<f64> {
    let n = x.len();
    if n == 0 {
        return Vec::new();
    }
    let mut out = vec![0.0; n];
    out[n - 1] = x[n - 1];
    for i in (0..n - 1).rev() {
        out[i] = if is_min {
            x[i].min(out[i + 1])
        } else {
            x[i].max(out[i + 1])
        };
    }
    out
}

/// O(N) prefix min (`is_min == true`) or prefix max (`is_min == false`).
fn prefix_extrema(x: &[f64], is_min: bool) -> Vec<f64> {
    let n = x.len();
    if n == 0 {
        return Vec::new();
    }
    let mut out = vec![0.0; n];
    out[0] = x[0];
    for i in 1..n {
        out[i] = if is_min {
            x[i].min(out[i - 1])
        } else {
            x[i].max(out[i - 1])
        };
    }
    out
}

/// O(N) unbounded `until(phi, psi)`:
/// `u[i] = max_{j in [i, n-1]} min(psi[j], min_{k in [i, j)} phi[k])`.
fn fast_until_unbounded(phi: &[f64], psi: &[f64]) -> Vec<f64> {
    let n = phi.len();
    if n == 0 {
        return Vec::new();
    }
    let mut out = vec![0.0; n];
    out[n - 1] = psi[n - 1];
    for i in (0..n - 1).rev() {
        out[i] = psi[i].max(phi[i].min(out[i + 1]));
    }
    out
}

/// O(N) Donzé–Ferrère–Maler block-decomposed bounded `until[a, b](phi, psi)`:
/// `rho[i] = max_{j in [min(i+a, n-1), min(i+b, n-1)]} min(psi[j], min_{k in [i, j)} phi[k])`.
fn fast_until_bounded(phi: &[f64], psi: &[f64], a: usize, b: usize) -> Vec<f64> {
    let n = phi.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![psi[0]];
    }

    // 1. Precompute P[i] = min_{k in [i, j_lo(i))} phi[k] in O(N) via Lemire deque.
    //    For a == 0 or i == n - 1, [i, j_lo(i)) is empty => +INFINITY.
    //    For a >= 1 and i < n - 1, j_lo(i) - 1 = min(i + a - 1, n - 2), exact window on phi[0..n-1].
    let prefix_min_phi: Option<Vec<f64>> = if a == 0 {
        None
    } else {
        Some(lemire_future_window(&phi[..n - 1], 0, a - 1, true))
    };

    // 2. Precompute unbounded until u[s] = Q(s, n - 1) for tail windows hitting n - 1.
    let unbounded = fast_until_unbounded(phi, psi);
    let w = b - a;

    // 3. For general 1 <= w < n - 1, build flat O(N) van Herk / DFM block arrays of width `w`.
    let mut suf_until = Vec::new();
    let mut suf_min_phi = Vec::new();
    let mut pref_until = Vec::new();

    if w >= 1 && w < n - 1 {
        suf_until = vec![0.0; n];
        suf_min_phi = vec![f64::INFINITY; n];
        pref_until = vec![0.0; n];

        let mut m = 0usize;
        while m < n {
            // At boundary m itself: SuffixUntil(m, m) = psi[m], SuffixMinPhi(m, m) = +INF.
            suf_until[m] = psi[m];
            suf_min_phi[m] = f64::INFINITY;

            // Left sweep into previous block: indices (m - w + 1) .. m use boundary m.
            if m >= w {
                let left_start = m - w + 1;
                let mut run_until = psi[m];
                let mut run_min_phi = f64::INFINITY;
                for idx in (left_start..m).rev() {
                    run_until = psi[idx].max(phi[idx].min(run_until));
                    run_min_phi = run_min_phi.min(phi[idx]);
                    suf_until[idx] = run_until;
                    suf_min_phi[idx] = run_min_phi;
                }
            }

            // Right sweep from boundary m: indices (m + 1) ..= min(m + w, n - 1) store PrefixUntil(m, e).
            let right_end = m.saturating_add(w).min(n - 1);
            let mut run_min_phi = phi[m];
            let mut run_best = psi[m];
            if m == 0 {
                pref_until[0] = psi[0];
            }
            for e in (m + 1)..=right_end {
                let cand = psi[e].min(run_min_phi);
                run_best = run_best.max(cand);
                pref_until[e] = run_best;
                run_min_phi = run_min_phi.min(phi[e]);
            }

            m = m.saturating_add(w);
        }
    }

    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let s = i.saturating_add(a).min(n - 1);
        let e = i.saturating_add(b).min(n - 1);

        let q = if w == 0 {
            psi[s]
        } else if e == n - 1 {
            unbounded[s]
        } else {
            // Exact width w = e - s, with s <= m <= e where m is a multiple of w.
            if s.is_multiple_of(w) {
                pref_until[e]
            } else {
                suf_until[s].max(suf_min_phi[s].min(pref_until[e]))
            }
        };

        let val = match &prefix_min_phi {
            Some(p_vec) if i < n - 1 => p_vec[i].min(q),
            _ => q,
        };
        out.push(val);
    }
    out
}

/// O(N) past-time `since` via exact time-reversal identity onto `until`.
fn fast_since(phi: &[f64], psi: &[f64], bounds: Option<(usize, usize)>) -> Vec<f64> {
    let rev_phi: Vec<f64> = phi.iter().rev().copied().collect();
    let rev_psi: Vec<f64> = psi.iter().rev().copied().collect();
    let mut rev_res = match bounds {
        None => fast_until_unbounded(&rev_phi, &rev_psi),
        Some((a, b)) => fast_until_bounded(&rev_phi, &rev_psi, a, b),
    };
    rev_res.reverse();
    rev_res
}

// ============================================================================
// Evaluated Subformula Tree (powers both O(N) evaluation and O(AST) blame tree)
// ============================================================================

#[derive(Debug)]
struct EvalNode {
    formula: Formula,
    rho: Vec<f64>,
    children: Vec<EvalNode>,
    /// Optional evaluated expression caches for atomic comparisons (`lhs`, `rhs`).
    cmp_cache: Option<(Vec<f64>, Vec<f64>)>,
    /// Optional alive-counter fault descriptions indexed by grid step.
    alive_faults: BTreeMap<usize, String>,
}

fn eval_node_fast(formula: &Formula, grid: &EvalGrid, opts: &EvalOptions) -> FbResult<EvalNode> {
    let n = grid.len();
    match formula {
        Formula::BoolLit(b) => Ok(EvalNode {
            formula: formula.clone(),
            rho: vec![
                if *b {
                    BOOL_LITERAL_ROBUSTNESS
                } else {
                    -BOOL_LITERAL_ROBUSTNESS
                };
                n
            ],
            children: Vec::new(),
            cmp_cache: None,
            alive_faults: BTreeMap::new(),
        }),
        Formula::Cmp { lhs, op, rhs } => {
            let lv = eval_expr_vec(lhs, grid)?;
            let rv = eval_expr_vec(rhs, grid)?;
            let eps = opts.eq_epsilon;
            let mut rho = Vec::with_capacity(n);
            for i in 0..n {
                let r = match op {
                    CmpOp::Lt | CmpOp::Le => rv[i] - lv[i],
                    CmpOp::Gt | CmpOp::Ge => lv[i] - rv[i],
                    CmpOp::Eq => eps - (lv[i] - rv[i]).abs(),
                    CmpOp::Ne => (lv[i] - rv[i]).abs() - eps,
                };
                rho.push(sanitize_f64(r));
            }
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: Vec::new(),
                cmp_cache: Some((lv, rv)),
                alive_faults: BTreeMap::new(),
            })
        }
        Formula::FramePresent(id) => Ok(EvalNode {
            formula: formula.clone(),
            rho: grid.eval_frame_present(*id),
            children: Vec::new(),
            cmp_cache: None,
            alive_faults: BTreeMap::new(),
        }),
        Formula::AliveOk { id, signal } => {
            let (rho, faults) = grid.eval_alive_ok(*id, signal);
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: Vec::new(),
                cmp_cache: None,
                alive_faults: faults,
            })
        }
        Formula::Rise(inner) => {
            let child = eval_node_fast(inner, grid, opts)?;
            let mut rho = Vec::with_capacity(n);
            if n > 0 {
                rho.push(-child.rho[0].abs().max(1.0));
                for i in 1..n {
                    rho.push((-child.rho[i - 1]).min(child.rho[i]));
                }
            }
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: vec![child],
                cmp_cache: None,
                alive_faults: BTreeMap::new(),
            })
        }
        Formula::Fall(inner) => {
            let child = eval_node_fast(inner, grid, opts)?;
            let mut rho = Vec::with_capacity(n);
            if n > 0 {
                rho.push(-child.rho[0].abs().max(1.0));
                for i in 1..n {
                    rho.push(child.rho[i - 1].min(-child.rho[i]));
                }
            }
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: vec![child],
                cmp_cache: None,
                alive_faults: BTreeMap::new(),
            })
        }
        Formula::Not(inner) => {
            let child = eval_node_fast(inner, grid, opts)?;
            let rho = child.rho.iter().map(|&v| -v).collect();
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: vec![child],
                cmp_cache: None,
                alive_faults: BTreeMap::new(),
            })
        }
        Formula::And(a, b) => {
            let ca = eval_node_fast(a, grid, opts)?;
            let cb = eval_node_fast(b, grid, opts)?;
            let rho = (0..n).map(|i| ca.rho[i].min(cb.rho[i])).collect();
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: vec![ca, cb],
                cmp_cache: None,
                alive_faults: BTreeMap::new(),
            })
        }
        Formula::Or(a, b) => {
            let ca = eval_node_fast(a, grid, opts)?;
            let cb = eval_node_fast(b, grid, opts)?;
            let rho = (0..n).map(|i| ca.rho[i].max(cb.rho[i])).collect();
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: vec![ca, cb],
                cmp_cache: None,
                alive_faults: BTreeMap::new(),
            })
        }
        Formula::Implies(a, b) => {
            let ca = eval_node_fast(a, grid, opts)?;
            let cb = eval_node_fast(b, grid, opts)?;
            let rho = (0..n).map(|i| (-ca.rho[i]).max(cb.rho[i])).collect();
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: vec![ca, cb],
                cmp_cache: None,
                alive_faults: BTreeMap::new(),
            })
        }
        Formula::Always { interval, body } => {
            let child = eval_node_fast(body, grid, opts)?;
            let rho = match interval {
                None => suffix_extrema(&child.rho, true),
                Some(iv) => {
                    let (a, b) = interval_to_steps(*iv, grid.dt_ns);
                    lemire_future_window(&child.rho, a, b, true)
                }
            };
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: vec![child],
                cmp_cache: None,
                alive_faults: BTreeMap::new(),
            })
        }
        Formula::Eventually { interval, body } => {
            let child = eval_node_fast(body, grid, opts)?;
            let rho = match interval {
                None => suffix_extrema(&child.rho, false),
                Some(iv) => {
                    let (a, b) = interval_to_steps(*iv, grid.dt_ns);
                    lemire_future_window(&child.rho, a, b, false)
                }
            };
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: vec![child],
                cmp_cache: None,
                alive_faults: BTreeMap::new(),
            })
        }
        Formula::Historically { interval, body } => {
            let child = eval_node_fast(body, grid, opts)?;
            let rho = match interval {
                None => prefix_extrema(&child.rho, true),
                Some(iv) => {
                    let (a, b) = interval_to_steps(*iv, grid.dt_ns);
                    lemire_past_window(&child.rho, a, b, true)
                }
            };
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: vec![child],
                cmp_cache: None,
                alive_faults: BTreeMap::new(),
            })
        }
        Formula::Once { interval, body } => {
            let child = eval_node_fast(body, grid, opts)?;
            let rho = match interval {
                None => prefix_extrema(&child.rho, false),
                Some(iv) => {
                    let (a, b) = interval_to_steps(*iv, grid.dt_ns);
                    lemire_past_window(&child.rho, a, b, false)
                }
            };
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: vec![child],
                cmp_cache: None,
                alive_faults: BTreeMap::new(),
            })
        }
        Formula::Until { interval, lhs, rhs } => {
            let ca = eval_node_fast(lhs, grid, opts)?;
            let cb = eval_node_fast(rhs, grid, opts)?;
            let rho = match interval {
                None => fast_until_unbounded(&ca.rho, &cb.rho),
                Some(iv) => {
                    let (a, b) = interval_to_steps(*iv, grid.dt_ns);
                    fast_until_bounded(&ca.rho, &cb.rho, a, b)
                }
            };
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: vec![ca, cb],
                cmp_cache: None,
                alive_faults: BTreeMap::new(),
            })
        }
        Formula::Since { interval, lhs, rhs } => {
            let ca = eval_node_fast(lhs, grid, opts)?;
            let cb = eval_node_fast(rhs, grid, opts)?;
            let bounds = interval.map(|iv| interval_to_steps(iv, grid.dt_ns));
            let rho = fast_since(&ca.rho, &cb.rho, bounds);
            Ok(EvalNode {
                formula: formula.clone(),
                rho,
                children: vec![ca, cb],
                cmp_cache: None,
                alive_faults: BTreeMap::new(),
            })
        }
    }
}

// ============================================================================
// Independent O(N²) Naive Reference Oracle (Mathematical Truth Definition)
// ============================================================================

/// Independent O(N²) reference oracle computing the exact quantitative STL robustness
/// trace $\rho(\varphi, t)$ via direct nested loops over time windows `[t+a, t+b]` and `[t-b, t-a]`.
///
/// Shares NO temporal algorithms with the fast O(N) Lemire / block-decomposed evaluator.
pub fn eval_stl_reference_oracle(
    formula: &Formula,
    grid: &EvalGrid,
    opts: &EvalOptions,
) -> FbResult<Vec<f64>> {
    let n = grid.len();
    if n == 0 {
        return Ok(Vec::new());
    }
    match formula {
        Formula::BoolLit(b) => Ok(vec![
            if *b {
                BOOL_LITERAL_ROBUSTNESS
            } else {
                -BOOL_LITERAL_ROBUSTNESS
            };
            n
        ]),
        Formula::Cmp { lhs, op, rhs } => {
            let lv = eval_expr_vec(lhs, grid)?;
            let rv = eval_expr_vec(rhs, grid)?;
            let eps = opts.eq_epsilon;
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                let r = match op {
                    CmpOp::Lt | CmpOp::Le => rv[i] - lv[i],
                    CmpOp::Gt | CmpOp::Ge => lv[i] - rv[i],
                    CmpOp::Eq => eps - (lv[i] - rv[i]).abs(),
                    CmpOp::Ne => (lv[i] - rv[i]).abs() - eps,
                };
                out.push(sanitize_f64(r));
            }
            Ok(out)
        }
        Formula::FramePresent(id) => Ok(grid.eval_frame_present(*id)),
        Formula::AliveOk { id, signal } => Ok(grid.eval_alive_ok(*id, signal).0),
        Formula::Rise(inner) => {
            let r = eval_stl_reference_oracle(inner, grid, opts)?;
            let mut out = Vec::with_capacity(n);
            out.push(-r[0].abs().max(1.0));
            for i in 1..n {
                out.push((-r[i - 1]).min(r[i]));
            }
            Ok(out)
        }
        Formula::Fall(inner) => {
            let r = eval_stl_reference_oracle(inner, grid, opts)?;
            let mut out = Vec::with_capacity(n);
            out.push(-r[0].abs().max(1.0));
            for i in 1..n {
                out.push(r[i - 1].min(-r[i]));
            }
            Ok(out)
        }
        Formula::Not(inner) => {
            let r = eval_stl_reference_oracle(inner, grid, opts)?;
            Ok(r.into_iter().map(|v| -v).collect())
        }
        Formula::And(a, b) => {
            let ra = eval_stl_reference_oracle(a, grid, opts)?;
            let rb = eval_stl_reference_oracle(b, grid, opts)?;
            Ok((0..n).map(|i| ra[i].min(rb[i])).collect())
        }
        Formula::Or(a, b) => {
            let ra = eval_stl_reference_oracle(a, grid, opts)?;
            let rb = eval_stl_reference_oracle(b, grid, opts)?;
            Ok((0..n).map(|i| ra[i].max(rb[i])).collect())
        }
        Formula::Implies(a, b) => {
            let ra = eval_stl_reference_oracle(a, grid, opts)?;
            let rb = eval_stl_reference_oracle(b, grid, opts)?;
            Ok((0..n).map(|i| (-ra[i]).max(rb[i])).collect())
        }
        Formula::Always { interval, body } => {
            let r = eval_stl_reference_oracle(body, grid, opts)?;
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                let (lo, hi) = match interval {
                    None => (i, n - 1),
                    Some(iv) => {
                        let (a, b) = interval_to_steps(*iv, grid.dt_ns);
                        (
                            i.saturating_add(a).min(n - 1),
                            i.saturating_add(b).min(n - 1),
                        )
                    }
                };
                let mut acc = f64::INFINITY;
                for &val in &r[lo..=hi] {
                    if val < acc {
                        acc = val;
                    }
                }
                out.push(acc);
            }
            Ok(out)
        }
        Formula::Eventually { interval, body } => {
            let r = eval_stl_reference_oracle(body, grid, opts)?;
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                let (lo, hi) = match interval {
                    None => (i, n - 1),
                    Some(iv) => {
                        let (a, b) = interval_to_steps(*iv, grid.dt_ns);
                        (
                            i.saturating_add(a).min(n - 1),
                            i.saturating_add(b).min(n - 1),
                        )
                    }
                };
                let mut acc = f64::NEG_INFINITY;
                for &val in &r[lo..=hi] {
                    if val > acc {
                        acc = val;
                    }
                }
                out.push(acc);
            }
            Ok(out)
        }
        Formula::Historically { interval, body } => {
            let r = eval_stl_reference_oracle(body, grid, opts)?;
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                let (lo, hi) = match interval {
                    None => (0, i),
                    Some(iv) => {
                        let (a, b) = interval_to_steps(*iv, grid.dt_ns);
                        (i.saturating_sub(b), i.saturating_sub(a))
                    }
                };
                let mut acc = f64::INFINITY;
                for &val in &r[lo..=hi] {
                    if val < acc {
                        acc = val;
                    }
                }
                out.push(acc);
            }
            Ok(out)
        }
        Formula::Once { interval, body } => {
            let r = eval_stl_reference_oracle(body, grid, opts)?;
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                let (lo, hi) = match interval {
                    None => (0, i),
                    Some(iv) => {
                        let (a, b) = interval_to_steps(*iv, grid.dt_ns);
                        (i.saturating_sub(b), i.saturating_sub(a))
                    }
                };
                let mut acc = f64::NEG_INFINITY;
                for &val in &r[lo..=hi] {
                    if val > acc {
                        acc = val;
                    }
                }
                out.push(acc);
            }
            Ok(out)
        }
        Formula::Until { interval, lhs, rhs } => {
            let phi = eval_stl_reference_oracle(lhs, grid, opts)?;
            let psi = eval_stl_reference_oracle(rhs, grid, opts)?;
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                let (lo, hi) = match interval {
                    None => (i, n - 1),
                    Some(iv) => {
                        let (a, b) = interval_to_steps(*iv, grid.dt_ns);
                        (
                            i.saturating_add(a).min(n - 1),
                            i.saturating_add(b).min(n - 1),
                        )
                    }
                };
                let mut best = f64::NEG_INFINITY;
                // Direct definition: min_{k in [i, j)} phi[k]
                let mut min_phi = f64::INFINITY;
                for &v in &phi[i..lo] {
                    if v < min_phi {
                        min_phi = v;
                    }
                }
                for j in lo..=hi {
                    let cand = psi[j].min(min_phi);
                    if cand > best {
                        best = cand;
                    }
                    if phi[j] < min_phi {
                        min_phi = phi[j];
                    }
                }
                out.push(best);
            }
            Ok(out)
        }
        Formula::Since { interval, lhs, rhs } => {
            let phi = eval_stl_reference_oracle(lhs, grid, opts)?;
            let psi = eval_stl_reference_oracle(rhs, grid, opts)?;
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                let (lo, hi) = match interval {
                    None => (0, i),
                    Some(iv) => {
                        let (a, b) = interval_to_steps(*iv, grid.dt_ns);
                        (i.saturating_sub(b), i.saturating_sub(a))
                    }
                };
                let mut best = f64::NEG_INFINITY;
                // Direct definition: max_{j in [lo, hi]} min(psi[j], min_{k in (j, i]} phi[k])
                let mut min_phi = f64::INFINITY;
                for &v in &phi[(hi + 1)..=i] {
                    if v < min_phi {
                        min_phi = v;
                    }
                }
                for j in (lo..=hi).rev() {
                    let cand = psi[j].min(min_phi);
                    if cand > best {
                        best = cand;
                    }
                    if phi[j] < min_phi {
                        min_phi = phi[j];
                    }
                }
                out.push(best);
            }
            Ok(out)
        }
    }
}

// ============================================================================
// Violation Interval Extraction & Root-Cause Blame Tree
// ============================================================================

fn explain_blame(node: &EvalNode, idx: usize, negated: bool, grid: &EvalGrid) -> String {
    let n = grid.len();
    if n == 0 || idx >= n {
        return "empty trace".to_string();
    }
    match &node.formula {
        Formula::BoolLit(b) => {
            if negated {
                format!("boolean literal '{b}' was unexpectedly true")
            } else {
                format!("boolean literal '{b}' evaluated false")
            }
        }
        Formula::Cmp { lhs, op, rhs } => {
            let margin = if negated {
                -node.rho[idx]
            } else {
                node.rho[idx]
            };
            if let Some((lv, rv)) = &node.cmp_cache {
                let lval = lv[idx];
                let rval = rv[idx];
                if !negated {
                    let verb = match op {
                        CmpOp::Lt | CmpOp::Le => "exceeded limit",
                        CmpOp::Gt | CmpOp::Ge => "fell below limit",
                        CmpOp::Eq => "deviated from expected",
                        CmpOp::Ne => "matched forbidden value",
                    };
                    if rhs.is_literal() {
                        format!("{lhs}={lval:.2} {verb} {rval:.2} (margin {margin:+.4})")
                    } else {
                        format!("{lhs}={lval:.2} {verb} {rhs}={rval:.2} (margin {margin:+.4})")
                    }
                } else {
                    format!(
                        "negated predicate ({lhs}={lval:.2} {op} {rhs}={rval:.2}) held (margin {margin:+.4})"
                    )
                }
            } else {
                format!("predicate {} failed (margin {margin:+.4})", node.formula)
            }
        }
        Formula::FramePresent(id) => {
            if negated {
                format!("CAN frame 0x{id:X} was unexpectedly present in trace")
            } else {
                format!("CAN frame 0x{id:X} was absent from trace")
            }
        }
        Formula::AliveOk { id, signal } => {
            if let Some(msg) = node.alive_faults.get(&idx) {
                msg.clone()
            } else if negated {
                format!("alive counter '{signal}' on 0x{id:X} stayed continuous")
            } else {
                format!("alive counter '{signal}' on 0x{id:X} violated mod-16 continuity")
            }
        }
        Formula::Not(_) => explain_blame(&node.children[0], idx, !negated, grid),
        Formula::Rise(_) => {
            let child = &node.children[0];
            let prev = if idx > 0 { child.rho[idx - 1] } else { 0.0 };
            let curr = child.rho[idx];
            if negated {
                format!(
                    "unexpected rising edge of ({}) at t={:.3}s (prev={prev:+.3}, curr={curr:+.3})",
                    child.formula,
                    grid.timestamps_ns[idx] as f64 / 1e9
                )
            } else {
                format!(
                    "expected rising edge of ({}) failed (prev={prev:+.3}, curr={curr:+.3})",
                    child.formula
                )
            }
        }
        Formula::Fall(_) => {
            let child = &node.children[0];
            let prev = if idx > 0 { child.rho[idx - 1] } else { 0.0 };
            let curr = child.rho[idx];
            if negated {
                format!(
                    "unexpected falling edge of ({}) at t={:.3}s (prev={prev:+.3}, curr={curr:+.3})",
                    child.formula,
                    grid.timestamps_ns[idx] as f64 / 1e9
                )
            } else {
                format!(
                    "expected falling edge of ({}) failed (prev={prev:+.3}, curr={curr:+.3})",
                    child.formula
                )
            }
        }
        Formula::And(_, _) => {
            let a = &node.children[0];
            let b = &node.children[1];
            if !negated {
                if a.rho[idx] <= b.rho[idx] {
                    explain_blame(a, idx, false, grid)
                } else {
                    explain_blame(b, idx, false, grid)
                }
            } else {
                format!(
                    "both ({}) and ({}) held simultaneously",
                    a.formula, b.formula
                )
            }
        }
        Formula::Or(_, _) => {
            let a = &node.children[0];
            let b = &node.children[1];
            if !negated {
                // Both disjuncts failed; surface the closer-to-passing (binding) branch.
                if a.rho[idx] >= b.rho[idx] {
                    explain_blame(a, idx, false, grid)
                } else {
                    explain_blame(b, idx, false, grid)
                }
            } else if a.rho[idx] >= b.rho[idx] {
                explain_blame(a, idx, true, grid)
            } else {
                explain_blame(b, idx, true, grid)
            }
        }
        Formula::Implies(_, _) => {
            let ant = &node.children[0];
            let cons = &node.children[1];
            if !negated {
                let cons_blame = explain_blame(cons, idx, false, grid);
                format!(
                    "antecedent ({}) held (margin {:+.3}) while consequent failed: {cons_blame}",
                    ant.formula, ant.rho[idx]
                )
            } else {
                format!(
                    "implication ({} -> {}) held unexpectedly",
                    ant.formula, cons.formula
                )
            }
        }
        Formula::Always { interval, .. } => {
            let child = &node.children[0];
            let (lo, hi) = future_window_bounds(idx, *interval, grid.dt_ns, n);
            let witness = arg_extrema(&child.rho, lo, hi, !negated);
            explain_blame(child, witness, negated, grid)
        }
        Formula::Eventually { interval, .. } => {
            let child = &node.children[0];
            let (lo, hi) = future_window_bounds(idx, *interval, grid.dt_ns, n);
            let witness = arg_extrema(&child.rho, lo, hi, negated);
            let inner_blame = explain_blame(child, witness, negated, grid);
            if !negated {
                let t_lo_ms = grid.timestamps_ns[lo] as f64 / 1e6;
                let t_hi_ms = grid.timestamps_ns[hi] as f64 / 1e6;
                format!(
                    "never satisfied within [{t_lo_ms:.1}ms, {t_hi_ms:.1}ms]; closest: {inner_blame}"
                )
            } else {
                inner_blame
            }
        }
        Formula::Historically { interval, .. } => {
            let child = &node.children[0];
            let (lo, hi) = past_window_bounds(idx, *interval, grid.dt_ns);
            let witness = arg_extrema(&child.rho, lo, hi, !negated);
            explain_blame(child, witness, negated, grid)
        }
        Formula::Once { interval, .. } => {
            let child = &node.children[0];
            let (lo, hi) = past_window_bounds(idx, *interval, grid.dt_ns);
            let witness = arg_extrema(&child.rho, lo, hi, negated);
            let inner_blame = explain_blame(child, witness, negated, grid);
            if !negated {
                let t_lo_ms = grid.timestamps_ns[lo] as f64 / 1e6;
                let t_hi_ms = grid.timestamps_ns[hi] as f64 / 1e6;
                format!(
                    "never held in past window [{t_lo_ms:.1}ms, {t_hi_ms:.1}ms]; closest: {inner_blame}"
                )
            } else {
                inner_blame
            }
        }
        Formula::Until { interval, .. } => {
            let lhs = &node.children[0];
            let rhs = &node.children[1];
            let (lo, hi) = future_window_bounds(idx, *interval, grid.dt_ns, n);
            let best_rhs = arg_extrema(&rhs.rho, lo, hi, false);
            if !negated {
                if rhs.rho[best_rhs] < 0.0 {
                    format!(
                        "until target ({}) never became true: {}",
                        rhs.formula,
                        explain_blame(rhs, best_rhs, false, grid)
                    )
                } else {
                    let worst_lhs = arg_extrema(&lhs.rho, idx, best_rhs.saturating_sub(1), true);
                    format!(
                        "until invariant ({}) failed before target: {}",
                        lhs.formula,
                        explain_blame(lhs, worst_lhs, false, grid)
                    )
                }
            } else {
                format!(
                    "until({}, {}) held unexpectedly at t={:.3}s",
                    lhs.formula,
                    rhs.formula,
                    grid.timestamps_ns[idx] as f64 / 1e9
                )
            }
        }
        Formula::Since { interval, .. } => {
            let lhs = &node.children[0];
            let rhs = &node.children[1];
            let (lo, hi) = past_window_bounds(idx, *interval, grid.dt_ns);
            let best_rhs = arg_extrema(&rhs.rho, lo, hi, false);
            if !negated {
                if rhs.rho[best_rhs] < 0.0 {
                    format!(
                        "since trigger ({}) never occurred in past window: {}",
                        rhs.formula,
                        explain_blame(rhs, best_rhs, false, grid)
                    )
                } else {
                    let start = (best_rhs + 1).min(idx);
                    let worst_lhs = arg_extrema(&lhs.rho, start, idx, true);
                    format!(
                        "since invariant ({}) broke after trigger: {}",
                        lhs.formula,
                        explain_blame(lhs, worst_lhs, false, grid)
                    )
                }
            } else {
                format!(
                    "since({}, {}) held unexpectedly at t={:.3}s",
                    lhs.formula,
                    rhs.formula,
                    grid.timestamps_ns[idx] as f64 / 1e9
                )
            }
        }
    }
}

fn future_window_bounds(
    idx: usize,
    interval: Option<TimeInterval>,
    dt_ns: u64,
    n: usize,
) -> (usize, usize) {
    match interval {
        None => (idx, n.saturating_sub(1)),
        Some(iv) => {
            let (a, b) = interval_to_steps(iv, dt_ns);
            (
                idx.saturating_add(a).min(n.saturating_sub(1)),
                idx.saturating_add(b).min(n.saturating_sub(1)),
            )
        }
    }
}

fn past_window_bounds(idx: usize, interval: Option<TimeInterval>, dt_ns: u64) -> (usize, usize) {
    match interval {
        None => (0, idx),
        Some(iv) => {
            let (a, b) = interval_to_steps(iv, dt_ns);
            (idx.saturating_sub(b), idx.saturating_sub(a))
        }
    }
}

fn arg_extrema(vals: &[f64], lo: usize, hi: usize, find_min: bool) -> usize {
    let mut best_i = lo;
    let mut best_v = vals[lo];
    for (i, &v) in vals.iter().enumerate().take(hi + 1).skip(lo + 1) {
        if (find_min && v < best_v) || (!find_min && v > best_v) {
            best_v = v;
            best_i = i;
        }
    }
    best_i
}

fn extract_runs(
    node: &EvalNode,
    lo: usize,
    hi: usize,
    grid: &EvalGrid,
    out: &mut Vec<ViolationInterval>,
) {
    let mut i = lo;
    while i <= hi {
        if node.rho[i] < 0.0 {
            let run_start = i;
            let mut worst_i = i;
            let mut min_r = node.rho[i];
            while i < hi && node.rho[i + 1] < 0.0 {
                i += 1;
                if node.rho[i] < min_r {
                    min_r = node.rho[i];
                    worst_i = i;
                }
            }
            let blame = explain_blame(node, worst_i, false, grid);
            out.push(ViolationInterval {
                start_ns: grid.timestamps_ns[run_start],
                end_ns: grid.timestamps_ns[i],
                min_robustness: min_r,
                worst_time_ns: grid.timestamps_ns[worst_i],
                blame,
            });
        }
        i += 1;
    }
}

fn extract_violations(root: &EvalNode, grid: &EvalGrid) -> Vec<ViolationInterval> {
    let n = grid.len();
    if n == 0 || root.rho[0] >= 0.0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    collect_violations_from_top(root, grid, &mut out);
    out.sort_by_key(|v| (v.start_ns, v.end_ns));
    out
}

fn collect_violations_from_top(node: &EvalNode, grid: &EvalGrid, out: &mut Vec<ViolationInterval>) {
    let n = grid.len();
    if n == 0 || node.rho[0] >= 0.0 {
        return;
    }
    match &node.formula {
        Formula::Always { interval, .. } => {
            let (lo, hi) = future_window_bounds(0, *interval, grid.dt_ns, n);
            extract_runs(&node.children[0], lo, hi, grid, out);
        }
        Formula::And(_, _) => {
            // Unwrap top-level conjunctions of invariants so each failing clause keeps exact intervals.
            let a = &node.children[0];
            let b = &node.children[1];
            let a_is_always = matches!(a.formula, Formula::Always { .. } | Formula::And(_, _));
            let b_is_always = matches!(b.formula, Formula::Always { .. } | Formula::And(_, _));
            if a_is_always || b_is_always {
                if a.rho[0] < 0.0 {
                    collect_violations_from_top(a, grid, out);
                }
                if b.rho[0] < 0.0 {
                    collect_violations_from_top(b, grid, out);
                }
            } else {
                extract_runs(node, 0, n - 1, grid, out);
            }
        }
        _ => {
            extract_runs(node, 0, n - 1, grid, out);
        }
    }
}

// ============================================================================
// Public Evaluation Result & Entry Points
// ============================================================================

/// Full evaluation result for a single STL/MTL formula over a trace.
#[derive(Debug, Clone, PartialEq)]
pub struct FormulaEvalOutput {
    /// Quantitative robustness at $t = t_0$ ($\rho(\varphi, t_0)$).
    pub robustness: f64,
    /// Full robustness trace $\rho(\varphi, t_i)$ across every uniform grid step.
    pub trace: Vec<f64>,
    /// Timestamps (ns) corresponding 1-to-1 with `trace`.
    pub timestamps_ns: Vec<u64>,
    /// Pass (`robustness >= 0.0`), Fail (`robustness < 0.0`), or Inconclusive (empty trace).
    pub outcome: AssertionOutcome,
    /// Timestamp of the worst violation (populated when `outcome == Fail`).
    pub worst_time_ns: Option<u64>,
    /// Contiguous violation intervals with root-cause blame diagnostics.
    pub violations: Vec<ViolationInterval>,
    /// Wall-clock evaluation duration in microseconds (0 on WASM32).
    pub eval_time_us: u64,
}

/// Evaluate a parsed STL [`Formula`] on an [`EvalGrid`] using the fast O(N) evaluator.
pub fn evaluate_formula_on_grid(
    formula: &Formula,
    grid: &EvalGrid,
    opts: &EvalOptions,
) -> FbResult<FormulaEvalOutput> {
    let timer = EvalTimer::start();
    if grid.is_empty() {
        return Ok(FormulaEvalOutput {
            robustness: 0.0,
            trace: Vec::new(),
            timestamps_ns: Vec::new(),
            outcome: AssertionOutcome::Inconclusive,
            worst_time_ns: None,
            violations: Vec::new(),
            eval_time_us: timer.elapsed_us(),
        });
    }

    let root = eval_node_fast(formula, grid, opts)?;
    let robustness = root.rho[0];
    let outcome = if robustness >= 0.0 {
        AssertionOutcome::Pass
    } else {
        AssertionOutcome::Fail
    };
    let violations = extract_violations(&root, grid);
    let worst_time_ns = if outcome == AssertionOutcome::Fail {
        violations
            .iter()
            .min_by(|a, b| a.min_robustness.total_cmp(&b.min_robustness))
            .map(|v| v.worst_time_ns)
            .or_else(|| grid.timestamps_ns.first().copied())
    } else {
        None
    };

    Ok(FormulaEvalOutput {
        robustness,
        trace: root.rho,
        timestamps_ns: grid.timestamps_ns.clone(),
        outcome,
        worst_time_ns,
        violations,
        eval_time_us: timer.elapsed_us(),
    })
}

/// Convenience entry point: evaluate an STL [`Formula`] over decoded [`SignalSeries`].
pub fn evaluate_formula(
    formula: &Formula,
    series: &BTreeMap<String, SignalSeries>,
    opts: &EvalOptions,
) -> FbResult<FormulaEvalOutput> {
    let grid = EvalGrid::from_series(series, opts);
    evaluate_formula_on_grid(formula, &grid, opts)
}

/// Convenience entry point: evaluate an STL [`Formula`] over a raw CAN/CAN-FD trace + [`BusDatabase`].
pub fn evaluate_formula_on_trace(
    formula: &Formula,
    db: &BusDatabase,
    frames: &[BusFrame],
    opts: &EvalOptions,
) -> FbResult<FormulaEvalOutput> {
    let grid = EvalGrid::from_trace(db, frames, opts);
    evaluate_formula_on_grid(formula, &grid, opts)
}

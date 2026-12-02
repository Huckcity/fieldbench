//! Indexed Columnar `SignalStore` with Precomputed Min/Max Mipmap Pyramids & Bus Telemetry.
//!
//! Decodes a `TraceLog` (or frame slice) against a `BusDatabase` in a single compiled pass,
//! builds O(log N) min/max mipmap pyramids for instant oscilloscope zoom queries over millions
//! of samples, tracks stateful AUTOSAR E2E verification counts, and computes per-ID cycle-time,
//! jitter, and ISO 11898-1 bus-load statistics.

use crate::bits::CompiledDatabase;
use crate::e2e::E2eChecker;
use crate::logs::mf4::{Mf4WriteOptions, write_mf4_signals_with_options};
use fb_core::{BusDatabase, BusFrame, FbResult, MinMaxBucket, SignalSeries, SignalStats, TraceLog};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

const MIP_FANOUT: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
struct MipNode {
    min: f64,
    max: f64,
}

/// Hierarchical min/max mipmap pyramid (branching factor 64) enabling O(log N) exact range
/// min/max queries over arbitrary sample index intervals `[lo, hi)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MinMaxPyramid {
    /// `levels[0]` summarizes chunks of 64 raw samples, `levels[1]` chunks of 4096, etc.
    levels: Vec<Vec<MipNode>>,
}

impl MinMaxPyramid {
    /// Build a mipmap pyramid over `values` in O(N) time and ~1.6% memory overhead.
    pub fn build(values: &[f64]) -> Self {
        if values.len() < MIP_FANOUT {
            return Self { levels: Vec::new() };
        }
        let mut levels: Vec<Vec<MipNode>> = Vec::new();

        // Level 0 over raw values
        let n0 = values.len() / MIP_FANOUT;
        let mut lvl0 = Vec::with_capacity(n0);
        for chunk in values.as_chunks::<MIP_FANOUT>().0 {
            let mut mn = f64::INFINITY;
            let mut mx = f64::NEG_INFINITY;
            for &v in chunk {
                if v < mn {
                    mn = v;
                }
                if v > mx {
                    mx = v;
                }
            }
            lvl0.push(MipNode { min: mn, max: mx });
        }
        levels.push(lvl0);

        // Higher levels over previous level
        while let Some(prev) = levels.last() {
            if prev.len() < MIP_FANOUT {
                break;
            }
            let mut next = Vec::with_capacity(prev.len() / MIP_FANOUT);
            for chunk in prev.as_chunks::<MIP_FANOUT>().0 {
                let mut mn = f64::INFINITY;
                let mut mx = f64::NEG_INFINITY;
                for node in chunk {
                    if node.min < mn {
                        mn = node.min;
                    }
                    if node.max > mx {
                        mx = node.max;
                    }
                }
                next.push(MipNode { min: mn, max: mx });
            }
            levels.push(next);
        }

        Self { levels }
    }

    pub fn level_count(&self) -> usize {
        self.levels.len()
    }

    /// Compute exact `(min, max)` over `values[lo..hi]` in O(log_64 (hi - lo)) time.
    pub fn range_minmax(&self, values: &[f64], lo: usize, hi: usize) -> Option<(f64, f64)> {
        if lo >= hi || hi > values.len() {
            return None;
        }
        if self.levels.is_empty() || hi - lo < MIP_FANOUT * 2 {
            let mut mn = f64::INFINITY;
            let mut mx = f64::NEG_INFINITY;
            for &v in &values[lo..hi] {
                if v < mn {
                    mn = v;
                }
                if v > mx {
                    mx = v;
                }
            }
            return Some((mn, mx));
        }

        let (mn, mx) = self.query_recursive(values, self.levels.len() - 1, lo, hi);
        Some((mn, mx))
    }

    fn query_recursive(&self, values: &[f64], level: usize, lo: usize, hi: usize) -> (f64, f64) {
        let block_size = MIP_FANOUT.pow((level + 1) as u32);
        let first_block = lo.div_ceil(block_size);
        let last_block = hi / block_size;

        if first_block >= last_block {
            // No full block at this level; descend
            if level == 0 {
                let mut mn = f64::INFINITY;
                let mut mx = f64::NEG_INFINITY;
                for &v in &values[lo..hi] {
                    if v < mn {
                        mn = v;
                    }
                    if v > mx {
                        mx = v;
                    }
                }
                return (mn, mx);
            }
            return self.query_recursive(values, level - 1, lo, hi);
        }

        let mut mn = f64::INFINITY;
        let mut mx = f64::NEG_INFINITY;

        // Left fringe `[lo, first_block * block_size)`
        let left_end = first_block * block_size;
        if lo < left_end {
            let (l_mn, l_mx) = if level == 0 {
                let mut a = f64::INFINITY;
                let mut b = f64::NEG_INFINITY;
                for &v in &values[lo..left_end] {
                    if v < a {
                        a = v;
                    }
                    if v > b {
                        b = v;
                    }
                }
                (a, b)
            } else {
                self.query_recursive(values, level - 1, lo, left_end)
            };
            if l_mn < mn {
                mn = l_mn;
            }
            if l_mx > mx {
                mx = l_mx;
            }
        }

        // Full aligned blocks at `level`
        for node in &self.levels[level][first_block..last_block] {
            if node.min < mn {
                mn = node.min;
            }
            if node.max > mx {
                mx = node.max;
            }
        }

        // Right fringe `[last_block * block_size, hi)`
        let right_start = last_block * block_size;
        if right_start < hi {
            let (r_mn, r_mx) = if level == 0 {
                let mut a = f64::INFINITY;
                let mut b = f64::NEG_INFINITY;
                for &v in &values[right_start..hi] {
                    if v < a {
                        a = v;
                    }
                    if v > b {
                        b = v;
                    }
                }
                (a, b)
            } else {
                self.query_recursive(values, level - 1, right_start, hi)
            };
            if r_mn < mn {
                mn = r_mn;
            }
            if r_mx > mx {
                mx = r_mx;
            }
        }

        (mn, mx)
    }
}

/// A decoded signal column with precomputed summary statistics and min/max mipmap pyramid.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnarSignal {
    pub series: SignalSeries,
    pub stats: Option<SignalStats>,
    pub pyramid: MinMaxPyramid,
}

impl ColumnarSignal {
    pub fn from_series(series: SignalSeries) -> Self {
        let stats = series.stats();
        let pyramid = MinMaxPyramid::build(&series.values);
        Self {
            series,
            stats,
            pyramid,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.series.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.series.is_empty()
    }

    #[inline]
    pub fn value_at_ns(&self, timestamp_ns: u64) -> Option<f64> {
        self.series.value_at_ns(timestamp_ns)
    }

    /// O(buckets * log N) exact min/max envelope zoom query over `[start_ns, end_ns]`.
    pub fn query_minmax(&self, start_ns: u64, end_ns: u64, buckets: usize) -> Vec<MinMaxBucket> {
        if self.is_empty() || buckets == 0 || end_ns <= start_ns {
            return Vec::new();
        }
        let ts = &self.series.timestamps_ns;
        let vals = &self.series.values;
        let lo = ts.partition_point(|&t| t < start_ns);
        let hi = ts.partition_point(|&t| t <= end_ns);
        if lo >= hi {
            return Vec::new();
        }

        let span = (end_ns - start_ns) as f64;
        let mut out = Vec::with_capacity(buckets);
        let mut cur = lo;

        for b in 0..buckets {
            let b_start = start_ns + ((b as f64 / buckets as f64) * span) as u64;
            let b_end = if b + 1 == buckets {
                end_ns
            } else {
                start_ns + (((b + 1) as f64 / buckets as f64) * span) as u64
            };
            // Advance bucket upper bound via binary search in `ts[cur..hi]`
            let next = cur + ts[cur..hi].partition_point(|&t| t <= b_end);
            if next > cur {
                if let Some((min, max)) = self.pyramid.range_minmax(vals, cur, next) {
                    out.push(MinMaxBucket {
                        start_ns: b_start,
                        end_ns: b_end,
                        min,
                        max,
                        first: vals[cur],
                        last: vals[next - 1],
                        count: next - cur,
                    });
                }
                cur = next;
            }
        }
        out
    }
}

/// Per-frame-ID timing, cycle jitter, DLC, and E2E verification telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameIdStats {
    pub channel: u8,
    pub id: u32,
    pub extended: bool,
    pub message_name: Option<String>,
    pub count: usize,
    pub first_ns: u64,
    pub last_ns: u64,
    pub min_dt_ns: Option<u64>,
    pub max_dt_ns: Option<u64>,
    pub mean_dt_ns: Option<f64>,
    /// Sample standard deviation of inter-frame intervals in nanoseconds.
    pub jitter_std_ns: Option<f64>,
    /// Peak-to-peak jitter (`max_dt_ns - min_dt_ns`) in nanoseconds.
    pub jitter_pp_ns: Option<u64>,
    pub expected_cycle_ms: Option<u32>,
    /// Number of inter-frame intervals departing >20% from `expected_cycle_ms`.
    pub cycle_violations: usize,
    pub dlc_min: u8,
    pub dlc_max: u8,
    pub e2e_ok_count: usize,
    pub e2e_error_count: usize,
}

/// Aggregate bus telemetry and ISO 11898-1 bus-load statistics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct BusLoadStats {
    pub total_frames: usize,
    pub classic_frames: usize,
    pub fd_frames: usize,
    pub error_frames: usize,
    pub rtr_frames: usize,
    pub duration_ns: u64,
    pub total_air_time_ns: u64,
    pub avg_bus_load_pct: f64,
    pub peak_1s_bus_load_pct: f64,
    pub per_channel_frames: BTreeMap<u8, usize>,
}

struct IdAccum {
    channel: u8,
    id: u32,
    extended: bool,
    message_name: Option<String>,
    expected_cycle_ms: Option<u32>,
    count: usize,
    first_ns: u64,
    last_ns: u64,
    min_dt_ns: u64,
    max_dt_ns: u64,
    dt_count: u64,
    dt_mean: f64,
    dt_m2: f64,
    cycle_violations: usize,
    dlc_min: u8,
    dlc_max: u8,
    e2e_checker: Option<E2eChecker>,
    e2e_ok_count: usize,
    e2e_error_count: usize,
}

/// Indexed columnar store of decoded signals, mipmap pyramids, and per-ID/bus-load telemetry.
#[derive(Debug, Clone, Default)]
pub struct SignalStore {
    signals: BTreeMap<String, ColumnarSignal>,
    id_stats: Vec<FrameIdStats>,
    bus_stats: BusLoadStats,
}

impl SignalStore {
    /// Decode a `TraceLog` against `db` into an indexed `SignalStore`.
    pub fn from_trace(db: &BusDatabase, trace: &TraceLog) -> Self {
        Self::from_frames(db, &trace.frames)
    }

    /// Decode a slice of `BusFrame`s against `db` into an indexed `SignalStore`.
    pub fn from_frames(db: &BusDatabase, frames: &[BusFrame]) -> Self {
        let compiled = CompiledDatabase::compile(db);

        // 1. Decode all signals in one compiled streaming pass
        let mut dense: Vec<SignalSeries> = (0..compiled.signal_count())
            .map(|i| {
                let (p, u) = compiled.signal_meta(i).unwrap_or(("", ""));
                SignalSeries::new(p, u)
            })
            .collect();

        compiled.decode_frames_streaming(frames, |sig_idx, ts, phys, raw| {
            dense[sig_idx].push(ts, phys, raw);
        });

        let mut signals = BTreeMap::new();
        for s in dense {
            if !s.is_empty() {
                let path = s.path.clone();
                signals.insert(path, ColumnarSignal::from_series(s));
            }
        }

        // 2. Per-ID timing/jitter/E2E stats + bus load analytics
        let mut msg_cycles: HashMap<(u32, bool), Option<u32>> =
            HashMap::with_capacity(db.messages.len());
        for m in &db.messages {
            msg_cycles.insert((m.id, m.extended), m.cycle_time_ms);
        }

        let mut accums: BTreeMap<(u8, u32, bool), IdAccum> = BTreeMap::new();
        let mut bus_stats = BusLoadStats {
            total_frames: frames.len(),
            ..BusLoadStats::default()
        };

        let mut first_global_ns = u64::MAX;
        let mut last_global_ns = 0u64;
        let mut air_times: Vec<(u64, u64)> = Vec::with_capacity(frames.len());

        for f in frames {
            if f.timestamp_ns < first_global_ns {
                first_global_ns = f.timestamp_ns;
            }
            if f.timestamp_ns > last_global_ns {
                last_global_ns = f.timestamp_ns;
            }
            if f.fd {
                bus_stats.fd_frames += 1;
            } else {
                bus_stats.classic_frames += 1;
            }
            if f.error_frame {
                bus_stats.error_frames += 1;
            }
            if f.rtr {
                bus_stats.rtr_frames += 1;
            }
            *bus_stats.per_channel_frames.entry(f.channel).or_insert(0) += 1;

            let air_ns = f.air_time_ns(db.nominal_bitrate, db.data_bitrate);
            bus_stats.total_air_time_ns = bus_stats.total_air_time_ns.saturating_add(air_ns);
            air_times.push((f.timestamp_ns, air_ns));

            let key = (f.channel, f.id, f.extended);
            let entry = accums.entry(key).or_insert_with(|| IdAccum {
                channel: f.channel,
                id: f.id,
                extended: f.extended,
                message_name: compiled
                    .message_name(f.id, f.extended)
                    .map(|s| s.to_string()),
                expected_cycle_ms: msg_cycles.get(&(f.id, f.extended)).copied().flatten(),
                count: 0,
                first_ns: f.timestamp_ns,
                last_ns: f.timestamp_ns,
                min_dt_ns: u64::MAX,
                max_dt_ns: 0,
                dt_count: 0,
                dt_mean: 0.0,
                dt_m2: 0.0,
                cycle_violations: 0,
                dlc_min: u8::MAX,
                dlc_max: 0,
                e2e_checker: compiled
                    .message_e2e(f.id, f.extended)
                    .cloned()
                    .map(E2eChecker::new),
                e2e_ok_count: 0,
                e2e_error_count: 0,
            });

            if entry.count > 0 && f.timestamp_ns >= entry.last_ns {
                let dt = f.timestamp_ns - entry.last_ns;
                if dt < entry.min_dt_ns {
                    entry.min_dt_ns = dt;
                }
                if dt > entry.max_dt_ns {
                    entry.max_dt_ns = dt;
                }
                // Welford's online algorithm for numerical stability
                entry.dt_count += 1;
                let dt_f = dt as f64;
                let delta = dt_f - entry.dt_mean;
                entry.dt_mean += delta / (entry.dt_count as f64);
                let delta2 = dt_f - entry.dt_mean;
                entry.dt_m2 += delta * delta2;

                if let Some(cyc_ms) = entry.expected_cycle_ms {
                    let exp_ns = (cyc_ms as u64) * 1_000_000;
                    let tol = exp_ns / 5; // +/- 20%
                    if dt < exp_ns.saturating_sub(tol) || dt > exp_ns.saturating_add(tol) {
                        entry.cycle_violations += 1;
                    }
                }
            }

            entry.count += 1;
            if f.timestamp_ns < entry.first_ns {
                entry.first_ns = f.timestamp_ns;
            }
            if f.timestamp_ns > entry.last_ns {
                entry.last_ns = f.timestamp_ns;
            }
            if f.len < entry.dlc_min {
                entry.dlc_min = f.len;
            }
            if f.len > entry.dlc_max {
                entry.dlc_max = f.len;
            }

            if let Some(checker) = entry.e2e_checker.as_mut() {
                let res = checker.check(f.payload());
                if res.status.is_ok() {
                    entry.e2e_ok_count += 1;
                } else {
                    entry.e2e_error_count += 1;
                }
            }
        }

        if !frames.is_empty() && last_global_ns >= first_global_ns {
            bus_stats.duration_ns = last_global_ns - first_global_ns;
            if bus_stats.duration_ns > 0 {
                let num_channels = bus_stats.per_channel_frames.len().max(1) as f64;
                bus_stats.avg_bus_load_pct = ((bus_stats.total_air_time_ns as f64)
                    / ((bus_stats.duration_ns as f64) * num_channels))
                    * 100.0;
            }

            // Sliding 1-second window peak bus load
            let mut left = 0usize;
            let mut win_air = 0u64;
            let mut peak_air = 0u64;
            for right in 0..air_times.len() {
                win_air = win_air.saturating_add(air_times[right].1);
                while air_times[right].0.saturating_sub(air_times[left].0) > 1_000_000_000 {
                    win_air = win_air.saturating_sub(air_times[left].1);
                    left += 1;
                }
                if win_air > peak_air {
                    peak_air = win_air;
                }
            }
            let num_channels = bus_stats.per_channel_frames.len().max(1) as f64;
            let win_denom_ns = bus_stats.duration_ns.clamp(1, 1_000_000_000) as f64;
            bus_stats.peak_1s_bus_load_pct =
                ((peak_air as f64) / (win_denom_ns * num_channels)) * 100.0;
        }

        let id_stats: Vec<FrameIdStats> = accums
            .into_values()
            .map(|a| {
                let (min_dt, max_dt, mean_dt, jitter_std, jitter_pp) = if a.dt_count > 0 {
                    let variance = if a.dt_count > 1 {
                        a.dt_m2 / ((a.dt_count - 1) as f64)
                    } else {
                        0.0
                    };
                    (
                        Some(a.min_dt_ns),
                        Some(a.max_dt_ns),
                        Some(a.dt_mean),
                        Some(variance.max(0.0).sqrt()),
                        Some(a.max_dt_ns.saturating_sub(a.min_dt_ns)),
                    )
                } else {
                    (None, None, None, None, None)
                };
                FrameIdStats {
                    channel: a.channel,
                    id: a.id,
                    extended: a.extended,
                    message_name: a.message_name,
                    count: a.count,
                    first_ns: a.first_ns,
                    last_ns: a.last_ns,
                    min_dt_ns: min_dt,
                    max_dt_ns: max_dt,
                    mean_dt_ns: mean_dt,
                    jitter_std_ns: jitter_std,
                    jitter_pp_ns: jitter_pp,
                    expected_cycle_ms: a.expected_cycle_ms,
                    cycle_violations: a.cycle_violations,
                    dlc_min: if a.dlc_min == u8::MAX { 0 } else { a.dlc_min },
                    dlc_max: a.dlc_max,
                    e2e_ok_count: a.e2e_ok_count,
                    e2e_error_count: a.e2e_error_count,
                }
            })
            .collect();

        Self {
            signals,
            id_stats,
            bus_stats,
        }
    }

    pub fn signal(&self, path: &str) -> Option<&ColumnarSignal> {
        self.signals.get(path)
    }

    pub fn signal_paths(&self) -> Vec<&str> {
        self.signals.keys().map(|s| s.as_str()).collect()
    }

    pub fn signal_count(&self) -> usize {
        self.signals.len()
    }

    pub fn id_stats(&self) -> &[FrameIdStats] {
        &self.id_stats
    }

    pub fn bus_stats(&self) -> &BusLoadStats {
        &self.bus_stats
    }

    pub fn value_at_ns(&self, path: &str, timestamp_ns: u64) -> Option<f64> {
        self.signals.get(path)?.value_at_ns(timestamp_ns)
    }

    pub fn query_minmax(
        &self,
        path: &str,
        start_ns: u64,
        end_ns: u64,
        buckets: usize,
    ) -> Vec<MinMaxBucket> {
        self.signals
            .get(path)
            .map(|c| c.query_minmax(start_ns, end_ns, buckets))
            .unwrap_or_default()
    }

    /// Export all decoded signals in this store directly to an ASAM MDF 4.10 `.mf4` byte buffer.
    pub fn export_mf4(&self, opts: Mf4WriteOptions) -> FbResult<Vec<u8>> {
        let series_list: Vec<SignalSeries> =
            self.signals.values().map(|c| c.series.clone()).collect();
        write_mf4_signals_with_options(&series_list, opts)
    }
}

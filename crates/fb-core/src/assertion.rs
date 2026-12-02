use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViolationInterval {
    pub start_ns: u64,
    pub end_ns: u64,
    pub min_robustness: f64,
    pub worst_time_ns: u64,
    pub blame: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionOutcome {
    Pass,
    Fail,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssertionVerdict {
    pub name: String,
    pub formula: String,
    #[serde(default)]
    pub description: String,
    pub outcome: AssertionOutcome,
    pub robustness: f64,
    #[serde(default)]
    pub worst_time_ns: Option<u64>,
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub violations: Vec<ViolationInterval>,
    pub eval_time_us: u64,
    pub sample_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AssertionSuiteReport {
    pub suite_name: String,
    pub generated_at: String,
    pub trace_duration_ns: u64,
    pub frame_count: usize,
    pub passed: usize,
    pub failed: usize,
    pub inconclusive: usize,
    pub total_eval_us: u64,
    pub verdicts: Vec<AssertionVerdict>,
}

impl AssertionSuiteReport {
    pub fn all_passed(&self) -> bool {
        self.failed == 0 && self.inconclusive == 0 && self.passed > 0
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalDiffEntry {
    pub signal_path: String,
    pub max_abs_diff: f64,
    pub rmse: f64,
    pub baseline_mean: f64,
    pub candidate_mean: f64,
    pub max_diff_time_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimingDiffEntry {
    pub message_id: u32,
    pub message_name: String,
    pub baseline_avg_period_ms: f64,
    pub candidate_avg_period_ms: f64,
    pub baseline_max_jitter_ms: f64,
    pub candidate_max_jitter_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssertionDelta {
    pub name: String,
    pub baseline_robustness: f64,
    pub candidate_robustness: f64,
    pub delta: f64,
    pub regressed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct TraceDiffReport {
    pub baseline_frames: usize,
    pub candidate_frames: usize,
    pub added_ids: Vec<u32>,
    pub removed_ids: Vec<u32>,
    pub signal_diffs: Vec<SignalDiffEntry>,
    pub timing_diffs: Vec<TimingDiffEntry>,
    pub assertion_deltas: Vec<AssertionDelta>,
}

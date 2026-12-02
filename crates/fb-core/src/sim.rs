use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FaultKind {
    DropEveryN { n: u32 },
    DropProb { prob: f64 },
    FlipBit { byte_idx: usize, bit_idx: u8 },
    CorruptCrc,
    FreezeCounter,
    DelayMs { delay_ms: f64 },
    OverrideSignal { signal: String, value: f64 },
    SpoofFrame { payload: Vec<u8> },
    BusOff { ecu: String, duration_ms: u64 },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FaultSpec {
    pub id: String,
    #[serde(default)]
    pub target_id: Option<u32>,
    #[serde(default)]
    pub channel: u8,
    pub start_ms: u64,
    #[serde(default)]
    pub end_ms: Option<u64>,
    pub kind: FaultKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimConfig {
    pub duration_ms: u64,
    #[serde(default = "default_seed")]
    pub seed: u64,
    #[serde(default = "default_nom_bps")]
    pub nominal_bitrate: u32,
    #[serde(default)]
    pub data_bitrate: Option<u32>,
    #[serde(default = "default_true")]
    pub enable_arbitration: bool,
    #[serde(default = "default_true")]
    pub enable_e2e: bool,
    #[serde(default)]
    pub faults: Vec<FaultSpec>,
}

fn default_seed() -> u64 {
    0xF1E1_DBEC
}
fn default_nom_bps() -> u32 {
    500_000
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            duration_ms: 10_000,
            seed: default_seed(),
            nominal_bitrate: 500_000,
            data_bitrate: Some(2_000_000),
            enable_arbitration: true,
            enable_e2e: true,
            faults: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct BusLoadStats {
    pub channel: u8,
    pub frame_count: u64,
    pub total_bits: u64,
    pub duration_ns: u64,
    pub bus_load_pct: f64,
    pub peak_window_load_pct: f64,
    pub arbitration_delays: u64,
    pub max_arb_delay_us: f64,
    pub error_frames: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SimSummary {
    pub duration_ms: u64,
    pub total_frames: u64,
    pub bus_stats: Vec<BusLoadStats>,
    pub ecu_tx_counts: BTreeMap<String, u64>,
    pub faults_triggered: u64,
    pub script_assertions_passed: u64,
    pub script_assertions_failed: u64,
    pub script_logs: Vec<String>,
}

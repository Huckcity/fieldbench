use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintFinding {
    pub code: String,
    pub severity: LintSeverity,
    #[serde(default)]
    pub message_id: Option<u32>,
    #[serde(default)]
    pub message_name: Option<String>,
    #[serde(default)]
    pub signal_name: Option<String>,
    pub summary: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitCell {
    pub byte: u8,
    pub bit: u8,
    pub signals: Vec<String>,
    pub msb_of: Vec<String>,
    pub lsb_of: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MessageBitLayout {
    pub message_id: u32,
    pub message_name: String,
    pub dlc: u8,
    pub cells: Vec<BitCell>,
    pub overlaps: Vec<String>,
    pub utilization_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SchedulabilityRow {
    pub message_id: u32,
    pub message_name: String,
    pub period_ms: u32,
    pub air_time_us: f64,
    pub wcrt_us: f64,
    pub schedulable: bool,
    pub utilization_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDiffFinding {
    pub breaking: bool,
    pub kind: String,
    pub target: String,
    pub before: String,
    pub after: String,
}

//! Serializable DTOs for the `fb-wasm` JavaScript / TypeScript Workbench contract.

use fb_core::{
    AssertionOutcome, AssertionSuiteReport, BusProtocol, ByteOrder, DecodedSignalValue, E2eProfile,
    FrameDir, LicenseFeature, LicenseStatus, LintFinding, MinMaxBucket, MuxRole, SchedulabilityRow,
    SignalStats, SimSummary, TraceDiffReport, UdsSession, ValueType, ViolationInterval,
};
use fb_diag::FlashReport;
use fb_sim::{CaplTranspileReport, Ev600Controls, Ev600State};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// High-level summary of the active `BusDatabase`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbSummary {
    pub name: String,
    pub version: String,
    pub protocol: BusProtocol,
    pub nominal_bitrate: u32,
    pub data_bitrate: Option<u32>,
    pub node_count: usize,
    pub message_count: usize,
    pub signal_count: usize,
    pub did_count: usize,
    pub dtc_count: usize,
    pub routine_count: usize,
    pub comment: Option<String>,
}

/// Signal definition summary for Schema Studio tables.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalSummary {
    pub name: String,
    pub path: String,
    pub start_bit: u16,
    pub bit_length: u16,
    pub byte_order: ByteOrder,
    pub value_type: ValueType,
    pub factor: f64,
    pub offset: f64,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub unit: String,
    pub receivers: Vec<String>,
    pub mux: MuxRole,
    pub value_table: BTreeMap<i64, String>,
    pub comment: Option<String>,
}

/// Message definition summary for Schema Studio views.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageSummary {
    pub id: u32,
    pub id_hex: String,
    pub extended: bool,
    pub is_fd: bool,
    pub name: String,
    pub dlc: u8,
    pub transmitter: Option<String>,
    pub cycle_time_ms: Option<u32>,
    pub signal_count: usize,
    pub has_e2e: bool,
    pub e2e_profile: Option<E2eProfile>,
    pub comment: Option<String>,
    pub signals: Vec<SignalSummary>,
}

/// Compact message reference used inside the ECU Tx/Rx matrix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcuMsgRef {
    pub id: u32,
    pub id_hex: String,
    pub name: String,
}

/// ECU node row in the Schema Studio Tx/Rx matrix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcuMatrixEntry {
    pub name: String,
    pub comment: Option<String>,
    pub tx_messages: Vec<EcuMsgRef>,
    pub rx_messages: Vec<EcuMsgRef>,
}

/// Full Schema Studio overview payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaOverview {
    pub db_summary: DbSummary,
    pub messages: Vec<MessageSummary>,
    pub nodes: Vec<EcuMatrixEntry>,
    pub lint_findings: Vec<LintFinding>,
    pub schedulability: Vec<SchedulabilityRow>,
    pub signal_catalog: Vec<SignalCatalogEntry>,
}

/// Summary statistics for the active `TraceLog` and `SignalStore`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceSummary {
    pub source_format: String,
    pub frame_count: usize,
    /// Log time of the first frame; every other time in the session is relative to it.
    pub start_ns: u64,
    pub duration_ns: u64,
    pub duration_ms: f64,
    pub channels: Vec<u8>,
    pub classic_frames: usize,
    pub fd_frames: usize,
    pub error_frames: usize,
    pub rtr_frames: usize,
    pub avg_bus_load_pct: f64,
    pub peak_1s_bus_load_pct: f64,
    pub unique_ids: usize,
    pub decoded_signal_count: usize,
    pub has_baseline: bool,
}

/// Catalog entry for a decoded physical signal available for oscilloscope plotting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalCatalogEntry {
    pub path: String,
    pub message_name: String,
    pub signal_name: String,
    pub unit: String,
    pub sample_count: usize,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub mean: Option<f64>,
    pub rms: Option<f64>,
    pub first_ns: Option<u64>,
    pub last_ns: Option<u64>,
}

/// Combined payload returned after loading a trace file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceLoadResponse {
    pub trace_summary: TraceSummary,
    pub signal_catalog: Vec<SignalCatalogEntry>,
    pub bus_stats: fb_codec::BusLoadStats,
    pub per_id_stats: Vec<fb_codec::FrameIdStats>,
}

/// Filter specification JSON accepted by `get_trace_page`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TraceFilter {
    /// Hex (`"0x100"`, `"18FEF100"`) or decimal (`"256"`) CAN ID filter.
    #[serde(default)]
    pub id: Option<String>,
    /// Case-insensitive substring matching message name, ECU transmitter, signal name, or hex ID.
    #[serde(default)]
    pub query: Option<String>,
    /// Optional bus channel filter.
    #[serde(default)]
    pub channel: Option<u8>,
    /// Return only error frames or frames with failed E2E verification.
    #[serde(default)]
    pub errors_only: bool,
    /// Return only CAN-FD frames.
    #[serde(default)]
    pub fd_only: bool,
}

/// Single virtualized trace table row with raw hex and inline decoded signals.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceRowDto {
    pub index: usize,
    pub timestamp_ns: u64,
    pub timestamp_ms: f64,
    pub channel: u8,
    pub id: u32,
    pub id_hex: String,
    pub extended: bool,
    pub fd: bool,
    pub brs: bool,
    pub esi: bool,
    pub rtr: bool,
    pub error_frame: bool,
    pub dir: FrameDir,
    pub len: u8,
    pub data_hex: String,
    pub message_name: Option<String>,
    pub transmitter: Option<String>,
    pub signals: Vec<DecodedSignalValue>,
    pub e2e_ok: Option<bool>,
    pub e2e_status: Option<String>,
}

/// Paginated response from `get_trace_page`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TracePageResponse {
    pub offset: usize,
    pub limit: usize,
    pub total_frames: usize,
    pub filtered_count: usize,
    pub rows: Vec<TraceRowDto>,
}

/// Downsampled waveform response for the browser oscilloscope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaveformResponse {
    pub signal_path: String,
    pub unit: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub total_samples: usize,
    pub stats: Option<SignalStats>,
    pub buckets: Vec<MinMaxBucket>,
}

/// Zero-order-hold sample value at a cursor timestamp.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CursorSampleEntry {
    pub path: String,
    pub unit: String,
    pub value: Option<f64>,
}

/// Multi-signal ZOH cursor lookup response for oscilloscope cursors A/B.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CursorSampleResponse {
    pub timestamp_ns: u64,
    pub samples: Vec<CursorSampleEntry>,
}

/// Bus-level and per-ID timing/jitter/E2E telemetry payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BusStatsResponse {
    pub bus: fb_codec::BusLoadStats,
    pub per_id: Vec<fb_codec::FrameIdStats>,
}

/// Turnkey dashboard snapshot returned by `load_ev600_demo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemoSnapshot {
    pub db_summary: DbSummary,
    pub trace_summary: TraceSummary,
    pub signal_catalog: Vec<SignalCatalogEntry>,
    pub lint_findings: Vec<LintFinding>,
    pub schedulability: Vec<SchedulabilityRow>,
    pub suite_report: AssertionSuiteReport,
    pub default_fbt_source: String,
    pub default_fbs_source: String,
    pub default_capl_source: String,
}

/// Result returned by `run_ev600_scenario`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ev600ScenarioResponse {
    pub scenario: String,
    pub duration_ms: u64,
    pub seed: u64,
    pub sim_summary: SimSummary,
    pub final_state: Ev600State,
    pub trace_summary: TraceSummary,
    pub signal_catalog: Vec<SignalCatalogEntry>,
    pub suite_report: Option<AssertionSuiteReport>,
}

/// Partial or full interactive control patch accepted by `step_ev600_live`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ev600LiveControlPatch {
    #[serde(default)]
    pub accel_pedal: Option<f64>,
    #[serde(default)]
    pub brake_pedal: Option<f64>,
    #[serde(default)]
    pub ambient_temp_c: Option<f64>,
    #[serde(default)]
    pub gear: Option<u8>,
    #[serde(default)]
    pub charge_mode: Option<bool>,
    #[serde(default)]
    pub inject_overheat: Option<bool>,
    #[serde(default)]
    pub inject_crc_fault: Option<bool>,
    #[serde(default)]
    pub inject_inverter_drop: Option<bool>,
    #[serde(default)]
    pub inject_bus_off: Option<bool>,
}

/// Live telemetry snapshot returned after each `step_ev600_live` / `reset_ev600_live`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ev600TelemetrySnapshot {
    pub time_ms: u64,
    pub speed_kmh: f64,
    pub motor_rpm: f64,
    pub torque_cmd_nm: f64,
    pub torque_actual_nm: f64,
    pub soc_pct: f64,
    pub pack_voltage_v: f64,
    pub pack_current_a: f64,
    pub pack_temp_c: f64,
    pub inverter_temp_c: f64,
    pub motor_temp_c: f64,
    pub bus_load_pct: f64,
    pub dtc_count: u8,
    pub active_dtc_code: u32,
    pub e2e_ok: bool,
    pub bms_e2e_errors: u16,
    pub thermal_derate: bool,
    pub contactor_state: u8,
    pub system_state: u8,
    pub abs_active: bool,
    pub brake_light_status: bool,
    pub controls: Ev600Controls,
    pub step_frame_count: usize,
    pub total_trace_frames: usize,
    pub latest_frames: Vec<TraceRowDto>,
}

/// Result returned by `run_fbs_script` and `run_capl_script`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptRunResponse {
    pub duration_ms: u64,
    pub sim_summary: SimSummary,
    pub trace_summary: TraceSummary,
    pub frame_count: usize,
    pub script_frames_count: u64,
    pub logs: Vec<String>,
    pub assertions_passed: u64,
    pub assertions_failed: u64,
    pub latest_frames: Vec<TraceRowDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transpile_report: Option<CaplTranspileReport>,
}

/// Decoded UDS DID catalog entry inside `UdsEcuState`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsDidEntry {
    pub id: u16,
    pub id_hex: String,
    pub name: String,
    pub unit: String,
    pub description: String,
    pub raw_hex: Option<String>,
    pub formatted: String,
    pub locked: bool,
    pub writable: bool,
    pub write_security_level: u8,
}

/// Active UDS DTC entry inside `UdsEcuState` and `UdsDtcsResponse`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsDtcEntry {
    pub code: u32,
    pub code_hex: String,
    pub display_code: String,
    pub description: String,
    pub severity: u8,
    pub status: u8,
    pub status_hex: String,
    pub status_flags: Vec<String>,
}

/// UDS Routine catalog entry inside `UdsEcuState`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsRoutineEntry {
    pub id: u16,
    pub id_hex: String,
    pub name: String,
    pub description: String,
    pub required_security_level: u8,
    pub allowed_sessions: Vec<UdsSession>,
}

/// Flash memory status inside `UdsEcuState`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsFlashState {
    pub flash_base: u32,
    pub flash_base_hex: String,
    pub flash_size_bytes: usize,
    pub last_crc32: u32,
    pub last_crc32_hex: String,
    pub sw_version: Option<String>,
}

/// Full Virtual ECU diagnostic state snapshot returned by `uds_get_state`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsEcuState {
    pub ecu_key: String,
    pub ecu_name: String,
    pub tx_id: u32,
    pub tx_id_hex: String,
    pub rx_id: u32,
    pub rx_id_hex: String,
    pub active_session: UdsSession,
    pub unlocked_security_level: u8,
    pub unlocked_security_levels: Vec<u8>,
    pub reset_count: u32,
    pub dtc_setting_enabled: bool,
    pub comm_rx_enabled: bool,
    pub comm_tx_enabled: bool,
    pub dids: Vec<UdsDidEntry>,
    pub active_dtcs: Vec<UdsDtcEntry>,
    pub routines: Vec<UdsRoutineEntry>,
    pub flash_state: UdsFlashState,
}

/// Single diagnostic request/response exchange formatted for JS/TS consumption.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagExchangeDto {
    pub ecu: String,
    pub timestamp_ns: u64,
    pub tx_id: u32,
    pub tx_id_hex: String,
    pub rx_id: u32,
    pub rx_id_hex: String,
    pub request_hex: String,
    pub response_hex: String,
    pub service_name: String,
    pub positive: bool,
    pub nrc_code: Option<u8>,
    pub nrc_name: Option<String>,
    pub summary: String,
    pub wire_frame_count: usize,
}

/// Response returned by `uds_unlock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsUnlockResponse {
    pub ecu: String,
    pub level: u8,
    pub unlocked: bool,
    pub active_session: UdsSession,
    pub wire_frame_count: usize,
    pub exchanges: Vec<DiagExchangeDto>,
}

/// Response returned by `uds_read_dtcs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsDtcsResponse {
    pub ecu: String,
    pub count: usize,
    pub dtcs: Vec<UdsDtcEntry>,
    pub exchange: DiagExchangeDto,
}

/// Response returned by `uds_clear_dtcs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsClearDtcsResponse {
    pub ecu: String,
    pub cleared: bool,
    pub remaining_count: usize,
    pub exchange: DiagExchangeDto,
}

/// Response returned by `uds_flash_demo`, flattening `FlashReport` fields to the top level.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsFlashDemoResponse {
    pub ecu: String,
    pub size_kb: usize,
    #[serde(flatten)]
    pub report: FlashReport,
    pub crc32_hex: String,
    pub exchanges_count: usize,
    pub ecu_state: UdsEcuState,
}

/// Response returned by `obd_query_pid`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObdPidQueryResponse {
    pub mode: u8,
    pub pid: u8,
    pub pid_hex: String,
    pub name: String,
    pub value: Option<f64>,
    pub unit: String,
    pub supported_pids: Vec<u8>,
    pub raw_hex: String,
    pub request_hex: String,
    pub response_hex: String,
    pub summary: String,
}

/// Response returned by `eval_single_stl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleStlResponse {
    pub formula: String,
    pub outcome: AssertionOutcome,
    pub robustness: f64,
    pub worst_time_ns: Option<u64>,
    pub violations: Vec<ViolationInterval>,
    pub eval_time_us: u64,
    pub sample_count: usize,
    pub robustness_buckets: Vec<MinMaxBucket>,
}

/// Response returned by `diff_against_baseline`, flattening `TraceDiffReport`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineDiffResponse {
    pub has_regressions: bool,
    #[serde(flatten)]
    pub report: TraceDiffReport,
}

/// Response returned by `set_current_as_baseline`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineSetResponse {
    pub ok: bool,
    pub baseline_frames: usize,
    pub duration_ns: u64,
}

/// Enriched license status payload returned by `verify_license` and `license_status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseStatusDto {
    #[serde(flatten)]
    pub status: LicenseStatus,
    pub tier_display: String,
    pub features: Vec<LicenseFeature>,
}

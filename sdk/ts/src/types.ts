/**
 * Exact TypeScript interfaces mirroring Fieldbench `fb-core`, `fb-sim`,
 * `fb-assert`, `fb-diag`, and `fb-license` JSON schemas.
 */

export type BusProtocol =
  | "can20"
  | "can_fd"
  | "j1939"
  | "lin"
  | "some_ip"
  | "flex_ray";

export type ByteOrder = "little_endian" | "big_endian";

export type ValueType = "unsigned" | "signed" | "float32" | "float64";

export type MuxRole =
  | { kind: "plain" }
  | { kind: "multiplexor" }
  | {
      kind: "multiplexed";
      mux_values: Array<[number, number]>;
      parent_mux?: string | null;
    };

export type E2eProfile =
  | "profile01"
  | "profile02"
  | "profile04"
  | "profile05"
  | "profile06"
  | "profile07"
  | "profile11";

export interface E2eConfig {
  profile: E2eProfile;
  data_id: number;
  data_id_list?: number[] | null;
  crc_offset_bits: number;
  counter_offset_bits: number;
  data_length_bytes?: number | null;
  max_delta_counter: number;
}

export type AttrValue = number | string;

export interface SignalDef {
  name: string;
  start_bit: number;
  bit_length: number;
  byte_order: ByteOrder;
  value_type: ValueType;
  factor: number;
  offset: number;
  min?: number | null;
  max?: number | null;
  unit: string;
  receivers: string[];
  mux: MuxRole;
  initial_raw: number;
  value_table: Record<string, string>;
  comment?: string | null;
  attributes: Record<string, AttrValue>;
}

export interface MessageDef {
  id: number;
  extended: boolean;
  is_fd: boolean;
  name: string;
  dlc: number;
  transmitter?: string | null;
  additional_transmitters: string[];
  cycle_time_ms?: number | null;
  signals: SignalDef[];
  signal_groups: Record<string, string[]>;
  e2e?: E2eConfig | null;
  comment?: string | null;
  attributes: Record<string, AttrValue>;
}

export interface EcuNode {
  name: string;
  comment?: string | null;
  tx_messages: number[];
  rx_messages: number[];
  attributes: Record<string, AttrValue>;
}

export interface LinScheduleEntry {
  frame_name: string;
  delay_ms: number;
}

export interface LinScheduleTable {
  name: string;
  entries: LinScheduleEntry[];
}

export type UdsSession =
  | "Default"
  | "Programming"
  | "Extended"
  | "SafetySystem";

export type UdsNrc =
  | "GeneralReject"
  | "ServiceNotSupported"
  | "SubFunctionNotSupported"
  | "IncorrectMessageLengthOrInvalidFormat"
  | "ResponseTooLong"
  | "BusyRepeatRequest"
  | "ConditionsNotCorrect"
  | "RequestSequenceError"
  | "RequestOutOfRange"
  | "SecurityAccessDenied"
  | "InvalidKey"
  | "ExceededNumberOfAttempts"
  | "RequiredTimeDelayNotExpired"
  | "UploadDownloadNotAccepted"
  | "TransferDataSuspended"
  | "GeneralProgrammingFailure"
  | "WrongBlockSequenceCounter"
  | "RequestCorrectlyReceivedResponsePending"
  | "SubFunctionNotSupportedInActiveSession"
  | "ServiceNotSupportedInActiveSession";

export type DidDataType =
  | { kind: "uint8" }
  | { kind: "uint16" }
  | { kind: "uint32" }
  | { kind: "int16" }
  | { kind: "float32" }
  | { kind: "ascii" }
  | { kind: "bytes" }
  | {
      kind: "scaled";
      byte_len: number;
      signed: boolean;
      factor: number;
      offset: number;
    };

export interface DidDef {
  id: number;
  name: string;
  data_type: DidDataType;
  unit: string;
  read_sessions: UdsSession[];
  write_sessions: UdsSession[];
  write_security_level: number;
  description: string;
}

export interface DtcDef {
  code: number;
  display_code: string;
  description: string;
  severity: number;
}

export interface RoutineDef {
  id: number;
  name: string;
  allowed_sessions: UdsSession[];
  required_security_level: number;
  description: string;
}

export interface DiagnosticDatabase {
  ecu_name: string;
  tx_id: number;
  rx_id: number;
  extended_id: boolean;
  dids: Record<string, DidDef>;
  dtcs: Record<string, DtcDef>;
  routines: Record<string, RoutineDef>;
}

export interface BusDatabase {
  name: string;
  version: string;
  protocol: BusProtocol;
  nominal_bitrate: number;
  data_bitrate?: number | null;
  nodes: Record<string, EcuNode>;
  messages: MessageDef[];
  value_tables: Record<string, Record<string, string>>;
  lin_schedules: LinScheduleTable[];
  diag: DiagnosticDatabase;
  attributes: Record<string, AttrValue>;
  comment?: string | null;
}

export type LintSeverity = "error" | "warning" | "info";

export interface LintFinding {
  code: string;
  severity: LintSeverity;
  message_id?: number | null;
  message_name?: string | null;
  signal_name?: string | null;
  summary: string;
  detail: string;
}

export interface BitCell {
  byte: number;
  bit: number;
  signals: string[];
  msb_of: string[];
  lsb_of: string[];
}

export interface MessageBitLayout {
  message_id: number;
  message_name: string;
  dlc: number;
  cells: BitCell[];
  overlaps: string[];
  utilization_pct: number;
}

export interface SchedulabilityRow {
  message_id: number;
  message_name: string;
  period_ms: number;
  air_time_us: number;
  wcrt_us: number;
  schedulable: boolean;
  utilization_pct: number;
}

export interface SchemaDiffFinding {
  breaking: boolean;
  kind: string;
  target: string;
  before: string;
  after: string;
}

export type FrameDir = "rx" | "tx" | "sim";

export interface BusFrame {
  timestamp_ns: number;
  channel: number;
  id: number;
  extended: boolean;
  fd: boolean;
  brs: boolean;
  esi: boolean;
  rtr: boolean;
  error_frame: boolean;
  dir: FrameDir;
  data: number[];
}

export interface DecodedSignalValue {
  name: string;
  raw: number;
  raw_u64: number;
  physical: number;
  unit: string;
  enum_label?: string | null;
}

export interface DecodedFrame {
  timestamp_ns: number;
  channel: number;
  id: number;
  extended: boolean;
  message_name: string;
  signals: DecodedSignalValue[];
  e2e_ok?: boolean | null;
  e2e_status?: string | null;
}

export interface SignalSample {
  timestamp_ns: number;
  value: number;
  raw: number;
}

export interface SignalStats {
  count: number;
  min: number;
  max: number;
  mean: number;
  rms: number;
  first_ns: number;
  last_ns: number;
}

export interface MinMaxBucket {
  start_ns: number;
  end_ns: number;
  min: number;
  max: number;
  first: number;
  last: number;
  count: number;
}

export interface SignalSeries {
  path: string;
  unit: string;
  timestamps_ns: number[];
  values: number[];
  raws: number[];
}

export interface TraceMetadata {
  source_format: string;
  start_epoch_ns: number;
  channels: number[];
  frame_count: number;
  duration_ns: number;
  notes: string[];
}

export interface TraceLog {
  metadata: TraceMetadata;
  frames: BusFrame[];
}

export interface ViolationInterval {
  start_ns: number;
  end_ns: number;
  min_robustness: number;
  worst_time_ns: number;
  blame: string;
}

export type AssertionOutcome = "pass" | "fail" | "inconclusive";

export interface AssertionVerdict {
  name: string;
  formula: string;
  description: string;
  outcome: AssertionOutcome;
  robustness: number;
  worst_time_ns?: number | null;
  unit?: string | null;
  violations: ViolationInterval[];
  eval_time_us: number;
  sample_count: number;
}

export interface AssertionSuiteReport {
  suite_name: string;
  generated_at: string;
  trace_duration_ns: number;
  frame_count: number;
  passed: number;
  failed: number;
  inconclusive: number;
  total_eval_us: number;
  verdicts: AssertionVerdict[];
}

export interface SignalDiffEntry {
  signal_path: string;
  max_abs_diff: number;
  rmse: number;
  baseline_mean: number;
  candidate_mean: number;
  max_diff_time_ns: number;
}

export interface TimingDiffEntry {
  message_id: number;
  message_name: string;
  baseline_avg_period_ms: number;
  candidate_avg_period_ms: number;
  baseline_max_jitter_ms: number;
  candidate_max_jitter_ms: number;
}

export interface AssertionDelta {
  name: string;
  baseline_robustness: number;
  candidate_robustness: number;
  delta: number;
  regressed: boolean;
}

export interface TraceDiffReport {
  baseline_frames: number;
  candidate_frames: number;
  added_ids: number[];
  removed_ids: number[];
  signal_diffs: SignalDiffEntry[];
  timing_diffs: TimingDiffEntry[];
  assertion_deltas: AssertionDelta[];
}

export interface DiagExchange {
  timestamp_ns: number;
  tx_id: number;
  rx_id: number;
  request: number[];
  response: number[];
  service_name: string;
  positive: boolean;
  nrc?: UdsNrc | null;
  summary: string;
}

export type FaultKind =
  | { kind: "drop_every_n"; n: number }
  | { kind: "drop_prob"; prob: number }
  | { kind: "flip_bit"; byte_idx: number; bit_idx: number }
  | { kind: "corrupt_crc" }
  | { kind: "freeze_counter" }
  | { kind: "delay_ms"; delay_ms: number }
  | { kind: "override_signal"; signal: string; value: number }
  | { kind: "spoof_frame"; payload: number[] }
  | { kind: "bus_off"; ecu: string; duration_ms: number };

export interface FaultSpec {
  id: string;
  target_id?: number | null;
  channel: number;
  start_ms: number;
  end_ms?: number | null;
  kind: FaultKind;
  enabled: boolean;
}

export interface SimConfig {
  duration_ms: number;
  seed: number;
  nominal_bitrate: number;
  data_bitrate?: number | null;
  enable_arbitration: boolean;
  enable_e2e: boolean;
  faults: FaultSpec[];
}

export interface BusLoadStats {
  channel: number;
  frame_count: number;
  total_bits: number;
  duration_ns: number;
  bus_load_pct: number;
  peak_window_load_pct: number;
  arbitration_delays: number;
  max_arb_delay_us: number;
  error_frames: number;
}

export interface SimSummary {
  duration_ms: number;
  total_frames: number;
  bus_stats: BusLoadStats[];
  ecu_tx_counts: Record<string, number>;
  faults_triggered: number;
  script_assertions_passed: number;
  script_assertions_failed: number;
  script_logs: string[];
}

export interface CaplWarning {
  line: number;
  construct: string;
  message: string;
}

export interface CaplTranspileReport {
  fbs_source: string;
  handlers_translated: number;
  variables_translated: number;
  functions_translated: number;
  timers_translated: number;
  messages_translated: number;
  total_constructs_translated: number;
  warnings: CaplWarning[];
}

export type LicenseTier = "free" | "pro" | "team" | "site";

export type LicenseFeature =
  | "unlimited_trace"
  | "mf4_blf_export"
  | "restbus_sim"
  | "capl_transpile"
  | "uds_flash"
  | "stl_assertions"
  | "ci_reports"
  | "team_hub"
  | "fleet_hil";

export interface LicenseClaims {
  key_id: string;
  tier: LicenseTier;
  email: string;
  org?: string | null;
  seats: number;
  issued_at: number;
  expires_at?: number | null;
}

export interface LicenseStatus {
  valid: boolean;
  tier: LicenseTier;
  claims?: LicenseClaims | null;
  reason: string;
}

export interface AssertionSpec {
  name: string;
  formula: string;
  description?: string;
  unit?: string;
  severity?: string;
}

export interface AssertionSuite {
  name: string;
  description: string;
  assertions: AssertionSpec[];
}

export interface HubHealthResponse {
  status: string;
  version?: string;
  [key: string]: unknown;
}

export interface HubAuthResponse {
  token?: string;
  access_token?: string;
  email?: string;
  [key: string]: unknown;
}

export interface HubProject {
  id: string;
  name: string;
  description?: string;
  [key: string]: unknown;
}

export interface HubResourceRef {
  id: string;
  filename?: string;
  [key: string]: unknown;
}

export interface HubSharePayload {
  share_token?: string;
  kind?: string;
  [key: string]: unknown;
}

//! Pure-Rust stateful Workbench session (`FieldbenchSession`) exposing all 5 Fieldbench
//! engines (`fb-schema`, `fb-codec`, `fb-diag`, `fb-sim`, `fb-assert`) plus offline license
//! verification (`fb-license`).
//!
//! Kept 100% free of `wasm_bindgen`/`JsValue` types so every single method can be tested
//! natively with `cargo test -p fb-wasm` and wrapped thinly in `lib.rs` for `wasm32`.

use crate::presets::{
    default_ev600_capl_source, default_ev600_fbs_source, default_ev600_fbt_source,
    default_ev600_fbt_suite, ev600_unified_database,
};
use crate::types::{
    BaselineDiffResponse, BaselineSetResponse, BusStatsResponse, CursorSampleEntry,
    CursorSampleResponse, DbSummary, DemoSnapshot, DiagExchangeDto, EcuMatrixEntry, EcuMsgRef,
    Ev600LiveControlPatch, Ev600ScenarioResponse, Ev600TelemetrySnapshot, LicenseStatusDto,
    MessageSummary, ObdPidQueryResponse, SchemaOverview, ScriptRunResponse, SignalCatalogEntry,
    SignalSummary, SingleStlResponse, TraceFilter, TraceLoadResponse, TracePageResponse,
    TraceRowDto, TraceSummary, UdsClearDtcsResponse, UdsDidEntry, UdsDtcEntry, UdsDtcsResponse,
    UdsEcuState, UdsFlashDemoResponse, UdsFlashState, UdsRoutineEntry, UdsUnlockResponse,
    WaveformResponse,
};
use fb_assert::{EvalOptions, diff, parse_stl_detailed, parse_suite, reports, run_suite};
use fb_codec::{Mf4WriteOptions, SignalStore};
use fb_core::{
    AssertionSuiteReport, BusDatabase, BusFrame, DiagExchange, DtcDef, FbError, FbResult,
    LicenseFeature, LicenseStatus, LicenseTier, MessageBitLayout, SchemaDiffFinding, SignalSeries,
    SimConfig, SplitMix64, TraceLog, UdsNrc, UdsSession,
};
use fb_diag::{
    DEFAULT_FLASH_BASE, DEFAULT_FLASH_SIZE, DiagTransport, DtcStatusMask, IsoTpEcuTransport,
    OBD_FUNCTIONAL_TX_ID, OBD_PRIMARY_RX_ID, ObdResponse, UdsClient, VirtualEcu,
    VirtualObdResponder, XorRotateSecurityAlgo, decode_did_value, decode_hex, decode_obd_response,
    did as uds_did, encode_hex, obd_mode,
};
use fb_schema::SchemaFormat;
use fb_sim::{
    CaplTranspileReport, Ev600Scenario, Ev600Twin, FbsConfig, FbsRuntime, RestbusConfig,
    compile_fbs, run_ev600_simulation, run_restbus_simulation, transpile_capl,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

const MAX_LIVE_TRACE_FRAMES: usize = 200_000;
const ALL_LICENSE_FEATURES: &[LicenseFeature] = &[
    LicenseFeature::UnlimitedTrace,
    LicenseFeature::Mf4BlfExport,
    LicenseFeature::RestbusSim,
    LicenseFeature::CaplTranspile,
    LicenseFeature::UdsFlash,
    LicenseFeature::StlAssertions,
    LicenseFeature::CiReports,
    LicenseFeature::TeamHub,
    LicenseFeature::FleetHil,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetEcu {
    Bms,
    Inverter,
}

impl TargetEcu {
    fn parse(raw: &str) -> FbResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bms" | "ev600-bms" | "ev600_bms" | "battery" => Ok(Self::Bms),
            "inv" | "inverter" | "ev600-inv" | "ev600_inv" => Ok(Self::Inverter),
            other => Err(FbError::Validation(format!(
                "unknown ECU '{other}' (expected 'bms' or 'inverter')"
            ))),
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Bms => "bms",
            Self::Inverter => "inverter",
        }
    }
}

/// Complete in-memory Fieldbench Workbench session state (one instance per browser tab).
pub struct FieldbenchSession {
    pub db: BusDatabase,
    pub trace: TraceLog,
    pub store: SignalStore,
    pub ev600: Ev600Twin,
    pub bms_ecu: VirtualEcu,
    pub inv_ecu: VirtualEcu,
    pub obd_ecu: VirtualObdResponder,
    pub diag_history: Vec<DiagExchange>,
    pub last_suite_source: String,
    pub last_suite_report: Option<AssertionSuiteReport>,
    pub baseline_trace: Option<TraceLog>,
    pub license_status: LicenseStatus,

    /// Log time of the active trace's first frame. Frames are held relative to it, so a capture
    /// stamped in Unix time plots and evaluates from zero; exports add it back.
    trace_origin_ns: u64,
    /// The active database / trace is the EV-600 demo or a simulation, not the user's file.
    db_is_demo: bool,
    trace_is_simulated: bool,

    // Internal session bookkeeping
    diag_clock_ns: u64,
    diag_history_rich: Vec<DiagExchangeDto>,
    ev600_live_started: bool,
    flash_generation: u32,
}

impl Default for FieldbenchSession {
    fn default() -> Self {
        Self::new()
    }
}

impl FieldbenchSession {
    /// Create a fresh Workbench session preloaded with the EV-600 database, virtual ECUs,
    /// and default 15-rule EV-600 STL safety suite source.
    pub fn new() -> Self {
        let db = ev600_unified_database();
        let ev600 = Ev600Twin::new(Ev600Scenario::Interactive, SimConfig::default());
        let bms_ecu = VirtualEcu::ev600_bms();
        let inv_ecu = VirtualEcu::ev600_inverter();
        let obd_ecu = VirtualObdResponder::ev600_hybrid();
        let license_status = LicenseStatus {
            valid: false,
            tier: LicenseTier::Free,
            claims: None,
            reason: "Community (Free) mode — no license key activated".to_string(),
        };

        Self {
            db,
            trace: TraceLog::default(),
            store: SignalStore::default(),
            ev600,
            bms_ecu,
            inv_ecu,
            obd_ecu,
            diag_history: Vec::new(),
            last_suite_source: default_ev600_fbt_source(),
            last_suite_report: None,
            baseline_trace: None,
            license_status,
            trace_origin_ns: 0,
            db_is_demo: true,
            trace_is_simulated: true,
            diag_clock_ns: 0,
            diag_history_rich: Vec::new(),
            ev600_live_started: false,
            flash_generation: 0,
        }
    }

    pub fn version(&self) -> String {
        fb_core::FIELDBENCH_VERSION.to_string()
    }

    // ========================================================================
    // 1. Bootstrap & EV-600 Turnkey Demo
    // ========================================================================

    /// Loads the canonical unified EV-600 database, runs a 6-second `NormalDriveCycle`
    /// simulation, indexes `SignalStore`, evaluates the 15-rule EV-600 STL safety suite,
    /// saves the clean run as `baseline_trace`, and returns a rich `DemoSnapshot`.
    pub fn load_ev600_demo(&mut self) -> FbResult<DemoSnapshot> {
        self.db = ev600_unified_database();
        self.db_is_demo = true;

        let sim_cfg = SimConfig {
            duration_ms: 6_000,
            ..SimConfig::default()
        };
        let run = run_ev600_simulation(Ev600Scenario::NormalDriveCycle, sim_cfg)?;
        self.set_simulated_trace(TraceLog::from_frames("ev600-normal", run.frames));
        self.store = SignalStore::from_trace(&self.db, &self.trace);
        self.baseline_trace = Some(self.trace.clone());

        self.ev600 = Ev600Twin::new(Ev600Scenario::Interactive, SimConfig::default());
        self.ev600_live_started = false;

        let suite = default_ev600_fbt_suite();
        let default_fbt_source = default_ev600_fbt_source();
        let suite_report = run_suite(&suite, &self.db, &self.trace, &EvalOptions::default());
        self.last_suite_source = default_fbt_source.clone();
        self.last_suite_report = Some(suite_report.clone());

        let lint_findings = fb_schema::lint_database(&self.db);
        let schedulability = fb_schema::analyze_schedulability(&self.db);

        Ok(DemoSnapshot {
            db_summary: self.build_db_summary(),
            trace_summary: self.build_trace_summary(),
            signal_catalog: self.build_store_signal_catalog(),
            lint_findings,
            schedulability,
            suite_report,
            default_fbt_source,
            default_fbs_source: default_ev600_fbs_source(),
            default_capl_source: default_ev600_capl_source(),
        })
    }

    // ========================================================================
    // 2. Schema Studio
    // ========================================================================

    /// Parse DBC / KCD / SYM / ARXML / LDF / ODX / CDD / JSON schema, re-index the active
    /// trace against the new database, and return the full `SchemaOverview`.
    pub fn load_schema(&mut self, filename: &str, text: &str) -> FbResult<SchemaOverview> {
        let mut parsed = fb_schema::parse_auto(filename, text)?;
        parsed.rebuild_node_links();
        self.set_user_database(parsed);
        self.store = SignalStore::from_trace(&self.db, &self.trace);
        Ok(self.get_schema_overview())
    }

    /// Load the built-in SAE J1939 standard PGN/SPN registry database and re-index active trace.
    pub fn load_j1939_database(&mut self) -> FbResult<SchemaOverview> {
        let mut db = fb_schema::j1939_standard_database();
        db.rebuild_node_links();
        self.set_user_database(db);
        self.store = SignalStore::from_trace(&self.db, &self.trace);
        Ok(self.get_schema_overview())
    }

    /// Export active `BusDatabase` to `dbc`, `kcd`, `sym`, `arxml`, `ldf`, `odx`, `cdd`, or `json`.
    pub fn export_schema(&self, format: &str) -> FbResult<String> {
        let fmt = match format.trim().to_ascii_lowercase().as_str() {
            "dbc" => SchemaFormat::Dbc,
            "kcd" => SchemaFormat::Kcd,
            "sym" => SchemaFormat::Sym,
            "arxml" => SchemaFormat::Arxml,
            "ldf" => SchemaFormat::Ldf,
            "odx" | "odx-d" => SchemaFormat::Odx,
            "cdd" | "cdd-json" | "cdd_json" => SchemaFormat::CddJson,
            "json" => SchemaFormat::Json,
            other => {
                return Err(FbError::Validation(format!(
                    "unsupported schema export format '{other}' (expected dbc, kcd, sym, arxml, ldf, odx, cdd, json)"
                )));
            }
        };
        fb_schema::export_format(&self.db, fmt)
    }

    /// Compute full Schema Studio overview: DB summary, messages, ECU Tx/Rx matrix, lint
    /// findings, Tindell-Davis schedulability table, and signal catalog.
    pub fn get_schema_overview(&self) -> SchemaOverview {
        let lint_findings = fb_schema::lint_database(&self.db);
        let schedulability = fb_schema::analyze_schedulability(&self.db);

        let messages: Vec<MessageSummary> = self
            .db
            .messages
            .iter()
            .map(|m| MessageSummary {
                id: m.id,
                id_hex: format_can_id(m.id, m.extended),
                extended: m.extended,
                is_fd: m.is_fd,
                name: m.name.clone(),
                dlc: m.dlc,
                transmitter: m.transmitter.clone(),
                cycle_time_ms: m.cycle_time_ms,
                signal_count: m.signals.len(),
                has_e2e: m.e2e.is_some(),
                e2e_profile: m.e2e.as_ref().map(|e| e.profile),
                comment: m.comment.clone(),
                signals: m
                    .signals
                    .iter()
                    .map(|s| SignalSummary {
                        name: s.name.clone(),
                        path: format!("{}.{}", m.name, s.name),
                        start_bit: s.start_bit,
                        bit_length: s.bit_length,
                        byte_order: s.byte_order,
                        value_type: s.value_type,
                        factor: s.factor,
                        offset: s.offset,
                        min: s.min,
                        max: s.max,
                        unit: s.unit.clone(),
                        receivers: s.receivers.clone(),
                        mux: s.mux.clone(),
                        value_table: s.value_table.clone(),
                        comment: s.comment.clone(),
                    })
                    .collect(),
            })
            .collect();

        let msg_lookup: BTreeMap<u32, (&str, bool)> = self
            .db
            .messages
            .iter()
            .map(|m| (m.id, (m.name.as_str(), m.extended)))
            .collect();

        let nodes: Vec<EcuMatrixEntry> = self
            .db
            .nodes
            .values()
            .map(|node| {
                let to_refs = |ids: &[u32]| -> Vec<EcuMsgRef> {
                    ids.iter()
                        .map(|&id| {
                            let (name, ext) = msg_lookup
                                .get(&id)
                                .copied()
                                .unwrap_or(("Unknown", id > 0x7FF));
                            EcuMsgRef {
                                id,
                                id_hex: format_can_id(id, ext),
                                name: name.to_string(),
                            }
                        })
                        .collect()
                };
                EcuMatrixEntry {
                    name: node.name.clone(),
                    comment: node.comment.clone(),
                    tx_messages: to_refs(&node.tx_messages),
                    rx_messages: to_refs(&node.rx_messages),
                }
            })
            .collect();

        SchemaOverview {
            db_summary: self.build_db_summary(),
            messages,
            nodes,
            lint_findings,
            schedulability,
            signal_catalog: self.build_schema_signal_catalog(),
        }
    }

    /// Return exact bit-occupancy layout (cells, MSB/LSB markers, overlaps, utilization %) for `msg_id`.
    pub fn get_message_bit_layout(&self, msg_id: u32) -> FbResult<MessageBitLayout> {
        fb_schema::message_bit_layout(&self.db, msg_id).ok_or_else(|| {
            FbError::NotFound(format!(
                "message ID 0x{msg_id:X} ({msg_id}) not found in active database '{}'",
                self.db.name
            ))
        })
    }

    /// Semantically diff the active database against another schema document text.
    pub fn diff_schema_against_text(
        &self,
        other_filename: &str,
        other_text: &str,
    ) -> FbResult<Vec<SchemaDiffFinding>> {
        let other_db = fb_schema::parse_auto(other_filename, other_text)?;
        Ok(fb_schema::diff_databases(&self.db, &other_db))
    }

    // ========================================================================
    // 3. Trace Inspector & Waveform Oscilloscope
    // ========================================================================

    /// Auto-detect and load ASC / BLF / MF4 / TRC / Candump / PCAPNG / CSV / JSONL trace bytes,
    /// rebuild `SignalStore`, and return trace summary + signal catalog + per-ID bus stats.
    pub fn load_trace_bytes(
        &mut self,
        filename: &str,
        bytes: &[u8],
    ) -> FbResult<TraceLoadResponse> {
        let hint = if filename.trim().is_empty() {
            None
        } else {
            Some(filename)
        };
        let mut trace = fb_codec::detect_and_read_log(hint, bytes)?;
        let Some(origin) = trace.frames.iter().map(|f| f.timestamp_ns).min() else {
            return Err(FbError::Validation(format!(
                "no CAN frames found ({} format)",
                trace.metadata.source_format
            )));
        };
        for f in &mut trace.frames {
            f.timestamp_ns -= origin;
        }
        trace.metadata.start_epoch_ns = origin;
        self.trace = trace;
        self.trace_origin_ns = origin;
        self.trace_is_simulated = false;
        // The demo's names, verdicts and baseline say nothing about someone else's capture.
        if self.db_is_demo && !is_capture_of(&self.trace, &self.db) {
            self.db = BusDatabase {
                name: "No database loaded".into(),
                ..BusDatabase::default()
            };
            self.db_is_demo = false;
        }
        self.last_suite_report = None;
        self.baseline_trace = None;
        self.store = SignalStore::from_trace(&self.db, &self.trace);
        self.ev600_live_started = false;

        Ok(TraceLoadResponse {
            trace_summary: self.build_trace_summary(),
            signal_catalog: self.build_store_signal_catalog(),
            bus_stats: self.store.bus_stats().clone(),
            per_id_stats: self.store.id_stats().to_vec(),
        })
    }

    fn set_simulated_trace(&mut self, trace: TraceLog) {
        self.trace = trace;
        self.trace_origin_ns = 0;
        self.trace_is_simulated = true;
    }

    /// Make a user's database active, dropping a demo trace it doesn't describe.
    fn set_user_database(&mut self, db: BusDatabase) {
        self.db = db;
        self.db_is_demo = false;
        if self.trace_is_simulated && !is_capture_of(&self.trace, &self.db) {
            self.trace = TraceLog::default();
            self.trace_origin_ns = 0;
            self.baseline_trace = None;
        }
        self.last_suite_report = None;
    }

    /// Summary of the active trace (all zeros when none is loaded).
    pub fn get_trace_summary(&self) -> TraceSummary {
        self.build_trace_summary()
    }

    /// The active frames at the log's own timestamps.
    fn frames_at_log_time(&self) -> Cow<'_, [BusFrame]> {
        if self.trace_origin_ns == 0 {
            return Cow::Borrowed(&self.trace.frames);
        }
        let mut frames = self.trace.frames.clone();
        for f in &mut frames {
            f.timestamp_ns += self.trace_origin_ns;
        }
        Cow::Owned(frames)
    }

    /// Export active trace into any supported automotive binary or text log format, at the
    /// timestamps it was loaded with.
    pub fn export_trace_bytes(&self, format: &str) -> FbResult<Vec<u8>> {
        let frames = self.frames_at_log_time();
        match format.trim().to_ascii_lowercase().as_str() {
            "asc" => Ok(fb_codec::write_asc(&frames).into_bytes()),
            "candump" | "log" => Ok(fb_codec::write_candump(&frames).into_bytes()),
            "trc" => Ok(fb_codec::write_trc(&frames).into_bytes()),
            "blf" => fb_codec::write_blf(&frames),
            "mf4" | "mdf4" => fb_codec::write_mf4_can(&frames),
            "mf4-signals" | "mf4_signals" => self.store.export_mf4(Mf4WriteOptions::default()),
            "pcapng" => Ok(fb_codec::write_pcapng(&frames)),
            "csv" => Ok(fb_codec::write_frames_csv(&frames).into_bytes()),
            "csv-decoded" | "csv_decoded" => {
                Ok(fb_codec::write_decoded_csv(&self.db, &frames, true).into_bytes())
            }
            "jsonl" | "ndjson" => Ok(fb_codec::write_jsonl(&frames)?.into_bytes()),
            other => Err(FbError::Validation(format!(
                "unsupported trace export format '{other}' (expected asc, candump, trc, blf, mf4, mf4-signals, pcapng, csv, csv-decoded, jsonl)"
            ))),
        }
    }

    /// Virtualized paginated trace view with filtering by CAN ID (hex/dec), ECU/message/signal
    /// substring, channel, errors-only, and CAN-FD-only, with inline decoded signals.
    pub fn get_trace_page(
        &self,
        offset: usize,
        limit: usize,
        filter_json: &str,
    ) -> TracePageResponse {
        let filter: TraceFilter = if filter_json.trim().is_empty() {
            TraceFilter::default()
        } else {
            serde_json::from_str(filter_json).unwrap_or_default()
        };

        let id_matcher = filter
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| parse_id_filter(s, &self.trace.frames));

        let query_lower = filter
            .query
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());

        let capped_limit = limit.min(10_000);
        let mut filtered_count = 0usize;
        let mut rows = Vec::with_capacity(capped_limit.min(256));

        for (idx, frame) in self.trace.frames.iter().enumerate() {
            if let Some(ch) = filter.channel
                && frame.channel != ch
            {
                continue;
            }
            if filter.fd_only && !frame.fd {
                continue;
            }
            if let Some(ref matcher) = id_matcher
                && !matcher.matches(frame.id)
            {
                continue;
            }

            let msg_def = self.db.find_message(frame.id, frame.extended);
            let e2e_ok = msg_def
                .and_then(|m| m.e2e.as_ref())
                .map(|cfg| verify_frame_e2e(frame.payload(), cfg));

            if filter.errors_only {
                let has_err = frame.error_frame || e2e_ok == Some(false);
                if !has_err {
                    continue;
                }
            }

            if let Some(ref q) = query_lower {
                let id_hex_lower = format_can_id(frame.id, frame.extended).to_ascii_lowercase();
                let name_match = msg_def.is_some_and(|m| {
                    m.name.to_ascii_lowercase().contains(q)
                        || m.transmitter
                            .as_deref()
                            .is_some_and(|tx| tx.to_ascii_lowercase().contains(q))
                        || m.signals
                            .iter()
                            .any(|s| s.name.to_ascii_lowercase().contains(q))
                });
                if !name_match && !id_hex_lower.contains(q) {
                    continue;
                }
            }

            if filtered_count >= offset && rows.len() < capped_limit {
                rows.push(self.build_trace_row(idx, frame));
            }
            filtered_count += 1;
        }

        TracePageResponse {
            offset,
            limit: capped_limit,
            total_frames: self.trace.frames.len(),
            filtered_count,
            rows,
        }
    }

    /// Return all decoded signals in `SignalStore` with units, sample counts, and summary stats.
    pub fn get_signal_catalog(&self) -> Vec<SignalCatalogEntry> {
        self.build_store_signal_catalog()
    }

    /// Fast O(buckets * log N) mipmap-accelerated oscilloscope waveform query.
    /// If `end_ns == 0`, automatically spans the full signal `[first_ns, last_ns]`.
    pub fn get_waveform(
        &self,
        signal_path: &str,
        start_ns: u64,
        end_ns: u64,
        buckets: usize,
    ) -> FbResult<WaveformResponse> {
        let col = self.store.signal(signal_path).ok_or_else(|| {
            FbError::NotFound(format!("signal '{signal_path}' not found in SignalStore"))
        })?;
        let stats = col.stats;
        let (eff_start, eff_end) = if end_ns == 0 {
            if let Some(st) = stats {
                let hi = if st.last_ns <= st.first_ns {
                    st.first_ns.saturating_add(1)
                } else {
                    st.last_ns
                };
                (st.first_ns, hi)
            } else {
                (0, 1)
            }
        } else {
            let hi = if end_ns <= start_ns {
                start_ns.saturating_add(1)
            } else {
                end_ns
            };
            (start_ns, hi)
        };
        let eff_buckets = if buckets == 0 { 512 } else { buckets.min(8192) };
        let out_buckets = col.query_minmax(eff_start, eff_end, eff_buckets);

        Ok(WaveformResponse {
            signal_path: col.series.path.clone(),
            unit: col.series.unit.clone(),
            start_ns: eff_start,
            end_ns: eff_end,
            total_samples: col.len(),
            stats,
            buckets: out_buckets,
        })
    }

    /// Zero-order-hold value lookup across multiple signal paths at `timestamp_ns`
    /// (designed for dual oscilloscope cursors A/B).
    pub fn sample_signals_at(&self, timestamp_ns: u64, paths_json: &str) -> CursorSampleResponse {
        let paths: Vec<String> = if paths_json.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(paths_json).unwrap_or_default()
        };

        let samples = paths
            .into_iter()
            .map(|path| match self.store.signal(&path) {
                Some(col) => CursorSampleEntry {
                    path,
                    unit: col.series.unit.clone(),
                    value: col.value_at_ns(timestamp_ns),
                },
                None => CursorSampleEntry {
                    path,
                    unit: String::new(),
                    value: None,
                },
            })
            .collect();

        CursorSampleResponse {
            timestamp_ns,
            samples,
        }
    }

    /// Aggregate bus load and per-ID cycle-time/jitter/E2E telemetry.
    pub fn get_bus_stats(&self) -> BusStatsResponse {
        BusStatsResponse {
            bus: self.store.bus_stats().clone(),
            per_id: self.store.id_stats().to_vec(),
        }
    }

    // ========================================================================
    // 4. Restbus Simulator, EV-600 Live Twin, Fault Injection & FBS/CAPL
    // ========================================================================

    /// Run a complete deterministic EV-600 HIL scenario (`normal`, `hard_braking`,
    /// `thermal_overload`, `faulted_bms_crc`, `interactive`), index `SignalStore`,
    /// re-evaluate the active STL suite, and return full telemetry + verdicts.
    pub fn run_ev600_scenario(
        &mut self,
        scenario: &str,
        duration_ms: u64,
        seed: u64,
    ) -> FbResult<Ev600ScenarioResponse> {
        let sc = parse_ev600_scenario(scenario)?;
        let clamped_dur = duration_ms.clamp(100, 120_000);

        self.db = ev600_unified_database();
        self.db_is_demo = true;
        let sim_cfg = SimConfig {
            duration_ms: clamped_dur,
            seed,
            ..SimConfig::default()
        };
        let run = run_ev600_simulation(sc, sim_cfg)?;
        self.set_simulated_trace(TraceLog::from_frames(
            format!("ev600-{}", scenario_slug(sc)),
            run.frames,
        ));
        self.store = SignalStore::from_trace(&self.db, &self.trace);
        self.ev600_live_started = false;

        let suite_report = if !self.last_suite_source.trim().is_empty() {
            parse_suite(&self.last_suite_source).ok().map(|suite| {
                let rep = run_suite(&suite, &self.db, &self.trace, &EvalOptions::default());
                self.last_suite_report = Some(rep.clone());
                rep
            })
        } else {
            None
        };

        Ok(Ev600ScenarioResponse {
            scenario: scenario_slug(sc).to_string(),
            duration_ms: clamped_dur,
            seed,
            sim_summary: run.summary,
            final_state: run.final_state,
            trace_summary: self.build_trace_summary(),
            signal_catalog: self.build_store_signal_catalog(),
            suite_report,
        })
    }

    /// Step the interactive EV-600 live twin by `dt_ms` with partial or full JSON controls,
    /// append generated CAN/CAN-FD frames into the active trace & `SignalStore`, and return
    /// live dashboard telemetry + latest decoded frames.
    pub fn step_ev600_live(
        &mut self,
        dt_ms: u64,
        controls_json: &str,
    ) -> FbResult<Ev600TelemetrySnapshot> {
        let patch: Ev600LiveControlPatch = if controls_json.trim().is_empty() {
            Ev600LiveControlPatch::default()
        } else {
            serde_json::from_str(controls_json)
                .map_err(|e| FbError::Serde(format!("invalid EV-600 controls JSON: {e}")))?
        };

        if !self.ev600_live_started {
            if self.db.find_message_by_name("BMS_PackStatus").is_none() {
                self.db = ev600_unified_database();
                self.db_is_demo = true;
            }
            self.set_simulated_trace(TraceLog::from_frames("ev600-live", Vec::new()));
            self.store = SignalStore::default();
            self.ev600_live_started = true;
        }

        {
            let ctrl = self.ev600.controls_mut();
            if let Some(v) = patch.accel_pedal {
                ctrl.accel_pedal = v.clamp(0.0, 100.0);
            }
            if let Some(v) = patch.brake_pedal {
                ctrl.brake_pedal = v.clamp(0.0, 100.0);
            }
            if let Some(v) = patch.ambient_temp_c {
                ctrl.ambient_temp_c = v.clamp(-30.0, 60.0);
            }
            if let Some(v) = patch.gear {
                ctrl.gear = v.min(3);
            }
            if let Some(v) = patch.charge_mode {
                ctrl.charge_mode = v;
            }
            if let Some(v) = patch.inject_overheat {
                ctrl.inject_overheat = v;
            }
            if let Some(v) = patch.inject_crc_fault {
                ctrl.inject_crc_fault = v;
            }
            if let Some(v) = patch.inject_inverter_drop {
                ctrl.inject_inverter_drop = v;
            }
            if let Some(v) = patch.inject_bus_off {
                ctrl.inject_bus_off = v;
            }
        }

        let clamped_dt = dt_ms.min(5_000);
        let step_frames = if clamped_dt > 0 {
            self.ev600.step_ms(clamped_dt)?
        } else {
            Vec::new()
        };
        let step_frame_count = step_frames.len();

        // Check E2E integrity on newly transmitted frames
        let mut saw_e2e_frame = false;
        let mut step_e2e_ok = true;
        for f in &step_frames {
            if let Some(msg) = self.db.find_message(f.id, f.extended)
                && let Some(e2e_cfg) = &msg.e2e
            {
                saw_e2e_frame = true;
                if !verify_frame_e2e(f.payload(), e2e_cfg) {
                    step_e2e_ok = false;
                }
            }
        }

        if !step_frames.is_empty() {
            self.trace.frames.extend(step_frames.iter().cloned());
            if self.trace.frames.len() > MAX_LIVE_TRACE_FRAMES {
                let excess = self.trace.frames.len() - MAX_LIVE_TRACE_FRAMES;
                self.trace.frames.drain(0..excess);
            }
            refresh_trace_metadata(&mut self.trace);
            self.store = SignalStore::from_trace(&self.db, &self.trace);
        }

        let base_idx = self.trace.frames.len().saturating_sub(step_frames.len());
        let latest_start = step_frames.len().saturating_sub(24);
        let latest_frames: Vec<TraceRowDto> = step_frames[latest_start..]
            .iter()
            .enumerate()
            .map(|(i, f)| self.build_trace_row(base_idx + latest_start + i, f))
            .collect();

        let e2e_ok = if saw_e2e_frame {
            step_e2e_ok
        } else {
            !self.ev600.controls().inject_crc_fault && self.ev600.state().bms_e2e_errors == 0
        };

        Ok(self.build_ev600_telemetry(step_frame_count, e2e_ok, latest_frames))
    }

    /// Reset the interactive EV-600 digital twin back to `t = 0` and clear the live trace buffer.
    pub fn reset_ev600_live(&mut self) -> Ev600TelemetrySnapshot {
        self.ev600 = Ev600Twin::new(Ev600Scenario::Interactive, SimConfig::default());
        self.set_simulated_trace(TraceLog::from_frames("ev600-live", Vec::new()));
        self.store = SignalStore::default();
        self.ev600_live_started = true;
        self.build_ev600_telemetry(0, true, Vec::new())
    }

    /// Compile and run an `fbs` (Fieldbench Script) reactive co-simulation against the active DB.
    pub fn run_fbs_script(
        &mut self,
        source: &str,
        duration_ms: u64,
    ) -> FbResult<ScriptRunResponse> {
        self.execute_fbs_internal(source, duration_ms, None)
    }

    /// Transpile a Vector CAPL (`.can`) script into sandboxed `fbs` with structured warnings.
    pub fn transpile_capl(&self, source: &str) -> FbResult<CaplTranspileReport> {
        transpile_capl(source)
    }

    /// Transpile Vector CAPL -> FBS and execute the resulting co-simulation against the active DB.
    pub fn run_capl_script(
        &mut self,
        source: &str,
        duration_ms: u64,
    ) -> FbResult<ScriptRunResponse> {
        let report = transpile_capl(source)?;
        let fbs_src = report.fbs_source.clone();
        self.execute_fbs_internal(&fbs_src, duration_ms, Some(report))
    }

    fn execute_fbs_internal(
        &mut self,
        fbs_source: &str,
        duration_ms: u64,
        transpile_report: Option<CaplTranspileReport>,
    ) -> FbResult<ScriptRunResponse> {
        let clamped_dur = duration_ms.clamp(10, 60_000);
        let prog = compile_fbs(fbs_source)?;
        let rt = FbsRuntime::new(prog, Some(self.db.clone()), FbsConfig::default())?;
        let sim_cfg = SimConfig {
            duration_ms: clamped_dur,
            ..SimConfig::default()
        };
        let res =
            run_restbus_simulation(self.db.clone(), RestbusConfig::default(), sim_cfg, Some(rt))?;

        let fmt = if transpile_report.is_some() {
            "capl-sim"
        } else {
            "fbs-sim"
        };
        self.set_simulated_trace(TraceLog::from_frames(fmt, res.frames));
        self.store = SignalStore::from_trace(&self.db, &self.trace);
        self.ev600_live_started = false;

        let script_frames_count = *res.summary.ecu_tx_counts.get("Script").unwrap_or(&0);
        let total = self.trace.frames.len();
        let start = total.saturating_sub(24);
        let latest_frames: Vec<TraceRowDto> = self.trace.frames[start..]
            .iter()
            .enumerate()
            .map(|(i, f)| self.build_trace_row(start + i, f))
            .collect();

        Ok(ScriptRunResponse {
            duration_ms: clamped_dur,
            logs: res.summary.script_logs.clone(),
            assertions_passed: res.summary.script_assertions_passed,
            assertions_failed: res.summary.script_assertions_failed,
            sim_summary: res.summary,
            trace_summary: self.build_trace_summary(),
            frame_count: total,
            script_frames_count,
            latest_frames,
            transpile_report,
        })
    }

    // ========================================================================
    // 5. UDS / OBD-II Diagnostics Console
    // ========================================================================

    /// Inspect full live state of a Virtual ECU (`bms` or `inverter`): active session,
    /// unlocked security levels, decoded DID catalog, active DTCs, routines, and flash status.
    pub fn uds_get_state(&mut self, ecu: &str) -> FbResult<UdsEcuState> {
        let target = TargetEcu::parse(ecu)?;
        let clock = self.diag_clock_ns;
        let v_ecu = self.ecu_mut(target);
        Ok(snapshot_ecu_state(target, v_ecu, clock))
    }

    /// Parse raw hex UDS request bytes, route through real `IsoTpEcuTransport` -> `VirtualEcu`,
    /// append to `diag_history`, and return the exchange summary including ISO-TP frame count.
    pub fn uds_send_hex(&mut self, ecu: &str, hex_req: &str) -> FbResult<DiagExchangeDto> {
        let target = TargetEcu::parse(ecu)?;
        let req_bytes = decode_hex(hex_req)?;
        if req_bytes.is_empty() {
            return Err(FbError::Diagnostic(
                "UDS hex request must contain at least 1 byte (SID)".into(),
            ));
        }

        let ((), exchanges, wire_frames) =
            self.run_with_isotp(target, |client| -> FbResult<()> {
                let _ = client.send_raw(&req_bytes)?;
                Ok(())
            })?;

        let dto = self.record_exchanges(target, &exchanges, wire_frames);
        dto.into_iter().last().ok_or_else(|| {
            FbError::Diagnostic("no diagnostic exchange recorded by transport".into())
        })
    }

    /// Perform ISO 14229-1 SecurityAccess (`0x27`) handshake for odd `level` (`1`, `3`, or `5`),
    /// automatically entering the required non-default diagnostic session if needed.
    pub fn uds_unlock(&mut self, ecu: &str, level: u8) -> FbResult<UdsUnlockResponse> {
        let target = TargetEcu::parse(ecu)?;
        let algo = XorRotateSecurityAlgo::ev600();

        let (active_session, exchanges, wire_frames) =
            self.run_with_isotp(target, |client| -> FbResult<UdsSession> {
                let cur_session = client.transport().ecu.session();
                if level == 5 {
                    if !matches!(
                        cur_session,
                        UdsSession::Programming | UdsSession::SafetySystem
                    ) {
                        client.change_session(UdsSession::Programming)?;
                    }
                } else if cur_session == UdsSession::Default {
                    client.change_session(UdsSession::Extended)?;
                }
                client.security_unlock(level, &algo)?;
                Ok(client.transport().ecu.session())
            })?;

        let dtos = self.record_exchanges(target, &exchanges, wire_frames);
        let unlocked = self.ecu_ref(target).unlocked_security_level() >= level;

        Ok(UdsUnlockResponse {
            ecu: target.key().to_string(),
            level,
            unlocked,
            active_session,
            wire_frame_count: wire_frames,
            exchanges: dtos,
        })
    }

    /// Read all active/stored DTCs (`0x19 0x02 0xFF`) from the target ECU over ISO-TP.
    pub fn uds_read_dtcs(&mut self, ecu: &str) -> FbResult<UdsDtcsResponse> {
        let target = TargetEcu::parse(ecu)?;
        let (records, exchanges, wire_frames) = self
            .run_with_isotp(target, |client| -> FbResult<Vec<fb_diag::DtcRecord>> {
                client.read_dtcs(0xFF)
            })?;

        let dtos = self.record_exchanges(target, &exchanges, wire_frames);
        let db = self.ecu_ref(target).database();
        let dtcs: Vec<UdsDtcEntry> = records
            .into_iter()
            .map(|rec| format_dtc_entry(rec.code, rec.status, db))
            .collect();

        let exchange = dtos
            .into_iter()
            .last()
            .ok_or_else(|| FbError::Diagnostic("missing ReadDTCInformation exchange".into()))?;

        Ok(UdsDtcsResponse {
            ecu: target.key().to_string(),
            count: dtcs.len(),
            dtcs,
            exchange,
        })
    }

    /// Clear all DTCs (`0x14 0xFF 0xFF 0xFF`) on the target ECU over ISO-TP.
    pub fn uds_clear_dtcs(&mut self, ecu: &str) -> FbResult<UdsClearDtcsResponse> {
        let target = TargetEcu::parse(ecu)?;
        let ((), exchanges, wire_frames) = self
            .run_with_isotp(target, |client| -> FbResult<()> {
                client.clear_dtcs(0xFF_FFFF)
            })?;

        let dtos = self.record_exchanges(target, &exchanges, wire_frames);
        let exchange = dtos
            .into_iter()
            .last()
            .ok_or_else(|| FbError::Diagnostic("missing ClearDTC exchange".into()))?;

        let remaining_count = self.uds_get_state(target.key())?.active_dtcs.len();

        Ok(UdsClearDtcsResponse {
            ecu: target.key().to_string(),
            cleared: true,
            remaining_count,
            exchange,
        })
    }

    /// Execute a full ISO 14229-1 + ISO 15765-2 CAN-FD firmware flash (1..=256 KB, 256-byte
    /// transfer blocks so 64 KB performs 256 blocks with genuine `blockSequenceCounter` rollover
    /// `255 -> 0`, IEEE CRC-32 verification, Hard ECUReset, and updated `SW_VERSION` DID `0xF195`).
    pub fn uds_flash_demo(&mut self, ecu: &str, size_kb: usize) -> FbResult<UdsFlashDemoResponse> {
        let target = TargetEcu::parse(ecu)?;
        let max_kb = DEFAULT_FLASH_SIZE / 1024;
        if size_kb == 0 || size_kb > max_kb {
            return Err(FbError::Validation(format!(
                "size_kb must be in 1..={max_kb}, got {size_kb}"
            )));
        }

        self.flash_generation = self.flash_generation.saturating_add(1);
        let rev = self.flash_generation;
        let fw_tag = match target {
            TargetEcu::Bms => format!("FWVER:EV600-BMS-3.{rev}.0\0"),
            TargetEcu::Inverter => format!("FWVER:EV600-INV-3.{rev}.0\0"),
        };

        let image_len = size_kb * 1024;
        let mut image = vec![0u8; image_len];
        let header_len = fw_tag.len().min(image_len);
        image[..header_len].copy_from_slice(&fw_tag.as_bytes()[..header_len]);
        let mut rng = SplitMix64::new(0xF1A5_4000u64 ^ ((rev as u64) << 16) ^ (size_kb as u64));
        for chunk in image[header_len..].chunks_mut(8) {
            let word = rng.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }

        let algo = XorRotateSecurityAlgo::ev600();
        let (report, exchanges, wire_frames) =
            self.run_with_isotp(target, |client| -> FbResult<fb_diag::FlashReport> {
                client.flash_firmware(DEFAULT_FLASH_BASE, &image, 256, 1, &algo)
            })?;

        let exchanges_count = exchanges.len();
        let _ = self.record_exchanges(target, &exchanges, wire_frames);

        let clock = self.diag_clock_ns;
        let ecu_state = snapshot_ecu_state(target, self.ecu_mut(target), clock);
        let crc32_hex = format!("0x{:08X}", report.crc32);

        Ok(UdsFlashDemoResponse {
            ecu: target.key().to_string(),
            size_kb,
            report,
            crc32_hex,
            exchanges_count,
            ecu_state,
        })
    }

    /// Query an SAE J1979 OBD-II Mode 01 PID against the built-in `VirtualObdResponder`.
    pub fn obd_query_pid(&mut self, pid: u8) -> FbResult<ObdPidQueryResponse> {
        let req = vec![obd_mode::CURRENT_DATA, pid];
        let ts = self.diag_clock_ns;
        self.diag_clock_ns = self.diag_clock_ns.saturating_add(1_000_000);

        let rsp = self
            .obd_ecu
            .process_request(&req)
            .ok_or_else(|| FbError::Diagnostic("OBD-II responder returned no data".into()))?;
        let decoded = decode_obd_response(&rsp)?;

        let req_hex = encode_hex(&req);
        let rsp_hex = encode_hex(&rsp);

        let (name, value, unit, supported_pids, raw_hex, positive, nrc, summary) = match decoded {
            ObdResponse::CurrentData {
                pids,
                supported_pids,
            } => {
                if let Some(p) = pids.into_iter().next() {
                    let s = format!(
                        "OBD M01 PID 0x{:02X} ({}) = {:.3} {}",
                        p.pid, p.name, p.value, p.unit
                    )
                    .trim()
                    .to_string();
                    (
                        p.name,
                        Some(p.value),
                        p.unit,
                        supported_pids,
                        encode_hex(&p.raw),
                        true,
                        None,
                        s,
                    )
                } else {
                    let s = format!(
                        "OBD M01 PID 0x{pid:02X} supported PIDs ({} entries)",
                        supported_pids.len()
                    );
                    (
                        format!("SupportedPids_0x{pid:02X}"),
                        None,
                        String::new(),
                        supported_pids,
                        encode_hex(rsp.get(2..).unwrap_or(&[])),
                        true,
                        None,
                        s,
                    )
                }
            }
            ObdResponse::NegativeResponse { nrc, .. } => {
                let s = format!(
                    "OBD M01 PID 0x{pid:02X} -> NRC 0x{:02X} ({})",
                    nrc.code(),
                    nrc.name()
                );
                let ex = DiagExchange {
                    timestamp_ns: ts,
                    tx_id: OBD_FUNCTIONAL_TX_ID,
                    rx_id: OBD_PRIMARY_RX_ID,
                    request: req,
                    response: rsp,
                    service_name: "OBDMode01".to_string(),
                    positive: false,
                    nrc: Some(nrc),
                    summary: s.clone(),
                };
                self.push_single_diag_exchange("obd", ex, 2);
                return Err(FbError::Diagnostic(s));
            }
            other => {
                return Err(FbError::Diagnostic(format!(
                    "unexpected OBD-II Mode 01 response: {other:?}"
                )));
            }
        };

        let ex = DiagExchange {
            timestamp_ns: ts,
            tx_id: OBD_FUNCTIONAL_TX_ID,
            rx_id: OBD_PRIMARY_RX_ID,
            request: req,
            response: rsp,
            service_name: "OBDMode01".to_string(),
            positive,
            nrc,
            summary: summary.clone(),
        };
        self.push_single_diag_exchange("obd", ex, 2);

        Ok(ObdPidQueryResponse {
            mode: obd_mode::CURRENT_DATA,
            pid,
            pid_hex: format!("0x{pid:02X}"),
            name,
            value,
            unit,
            supported_pids,
            raw_hex,
            request_hex: req_hex,
            response_hex: rsp_hex,
            summary,
        })
    }

    /// Return complete recorded diagnostic exchange history across BMS, Inverter, and OBD-II.
    pub fn diag_history(&self) -> &[DiagExchangeDto] {
        &self.diag_history_rich
    }

    // ========================================================================
    // 6. STL Assertion Lab, Regression Diff & Compliance Reports
    // ========================================================================

    /// Parse a `.fbt` or JSON assertion suite, evaluate it against the active `BusDatabase`
    /// and `TraceLog`, store `last_suite_report`, and return the full `AssertionSuiteReport`.
    pub fn run_stl_suite(
        &mut self,
        fbt_source: &str,
        dt_ms: u64,
    ) -> FbResult<AssertionSuiteReport> {
        let suite = parse_suite(fbt_source)?;
        let opts = EvalOptions::default().with_dt_ms(dt_ms.max(1) as f64);
        let report = run_suite(&suite, &self.db, &self.trace, &opts);
        self.last_suite_source = fbt_source.to_string();
        self.last_suite_report = Some(report.clone());
        Ok(report)
    }

    /// Parse and evaluate a single STL/MTL formula against the active trace, returning
    /// verdict, quantitative robustness, violations/blame, and downsampled robustness trace.
    pub fn eval_single_stl(&self, formula: &str, dt_ms: u64) -> FbResult<SingleStlResponse> {
        let ast = parse_stl_detailed(formula).map_err(|e| FbError::Parse {
            format: "stl".to_string(),
            line: e.line,
            message: format!("col {}: {}", e.col, e.message),
        })?;
        let opts = EvalOptions::default().with_dt_ms(dt_ms.max(1) as f64);
        let res = fb_assert::evaluate_formula_on_trace(&ast, &self.db, &self.trace.frames, &opts)?;

        let mut robustness_buckets = Vec::new();
        if !res.timestamps_ns.is_empty() {
            let mut series = SignalSeries::new("robustness", "");
            for (&t, &v) in res.timestamps_ns.iter().zip(res.trace.iter()) {
                series.push(t, v, 0);
            }
            let t0 = *res.timestamps_ns.first().unwrap();
            let t1 = (*res.timestamps_ns.last().unwrap()).max(t0.saturating_add(1));
            robustness_buckets = series.downsample_minmax(t0, t1, 256);
        }

        Ok(SingleStlResponse {
            formula: formula.trim().to_string(),
            outcome: res.outcome,
            robustness: res.robustness,
            worst_time_ns: res.worst_time_ns,
            violations: res.violations,
            eval_time_us: res.eval_time_us,
            sample_count: res.timestamps_ns.len(),
            robustness_buckets,
        })
    }

    /// Run `fb_assert::diff::diff_traces` comparing `baseline_trace` vs active `trace`
    /// together with the active STL suite.
    pub fn diff_against_baseline(&self) -> FbResult<BaselineDiffResponse> {
        let baseline = self.baseline_trace.as_ref().ok_or_else(|| {
            FbError::NotFound(
                "no baseline trace set; call load_ev600_demo or set_current_as_baseline first"
                    .into(),
            )
        })?;
        let suite = if self.last_suite_source.trim().is_empty() {
            None
        } else {
            parse_suite(&self.last_suite_source).ok()
        };

        let report = diff::diff_traces(&self.db, baseline, &self.trace, suite.as_ref());
        let has_regressions = diff::diff_has_regressions(&report);
        Ok(BaselineDiffResponse {
            has_regressions,
            report,
        })
    }

    /// Save the active `TraceLog` as the regression baseline.
    pub fn set_current_as_baseline(&mut self) -> BaselineSetResponse {
        self.baseline_trace = Some(self.trace.clone());
        BaselineSetResponse {
            ok: true,
            baseline_frames: self.trace.frames.len(),
            duration_ns: self.trace.metadata.duration_ns,
        }
    }

    /// Export the most recent assertion suite evaluation as `junit`, `sarif`, `html`, or `markdown`.
    pub fn export_report(&mut self, kind: &str) -> FbResult<String> {
        if self.last_suite_report.is_none() && !self.last_suite_source.trim().is_empty() {
            let src = self.last_suite_source.clone();
            let _ = self.run_stl_suite(&src, 10)?;
        }
        let report = self.last_suite_report.as_ref().ok_or_else(|| {
            FbError::NotFound(
                "no STL suite report available; run run_stl_suite or load_ev600_demo first".into(),
            )
        })?;

        match kind.trim().to_ascii_lowercase().as_str() {
            "junit" | "xml" | "junit-xml" => Ok(reports::to_junit_xml(report)),
            "sarif" | "sarif-json" => Ok(reports::to_sarif_json(report)),
            "html" => {
                let series_map: BTreeMap<String, SignalSeries> = self
                    .store
                    .signal_paths()
                    .into_iter()
                    .filter_map(|p| {
                        self.store
                            .signal(p)
                            .map(|c| (p.to_string(), c.series.clone()))
                    })
                    .collect();
                Ok(reports::to_html_report(report, &series_map))
            }
            "markdown" | "md" => Ok(reports::to_markdown_summary(report)),
            other => Err(FbError::Validation(format!(
                "unsupported compliance report kind '{other}' (expected junit, sarif, html, markdown)"
            ))),
        }
    }

    // ========================================================================
    // 7. Offline License Verification
    // ========================================================================

    /// Verify an offline Ed25519 Fieldbench license key via `fb_license::verify_license_key`,
    /// update `self.license_status`, and return the enriched license status DTO.
    pub fn verify_license(&mut self, key: &str, now_epoch_s: u64) -> LicenseStatusDto {
        let status = fb_license::verify_license_key(key, now_epoch_s);
        self.license_status = status;
        self.license_status_dto()
    }

    /// Return the current active license status DTO.
    pub fn license_status_dto(&self) -> LicenseStatusDto {
        let tier = self.license_status.tier;
        let features = ALL_LICENSE_FEATURES
            .iter()
            .copied()
            .filter(|&f| tier.includes(f))
            .collect();
        LicenseStatusDto {
            status: self.license_status.clone(),
            tier_display: tier.display_name().to_string(),
            features,
        }
    }

    // ========================================================================
    // Internal Helpers
    // ========================================================================

    fn ecu_ref(&self, target: TargetEcu) -> &VirtualEcu {
        match target {
            TargetEcu::Bms => &self.bms_ecu,
            TargetEcu::Inverter => &self.inv_ecu,
        }
    }

    fn ecu_mut(&mut self, target: TargetEcu) -> &mut VirtualEcu {
        match target {
            TargetEcu::Bms => &mut self.bms_ecu,
            TargetEcu::Inverter => &mut self.inv_ecu,
        }
    }

    /// Temporarily move the target `VirtualEcu` into an `IsoTpEcuTransport::can_fd` wrapped by
    /// `UdsClient`, run `f`, and unconditionally restore the mutated `VirtualEcu` back onto `self`.
    fn run_with_isotp<R, F>(
        &mut self,
        target: TargetEcu,
        f: F,
    ) -> FbResult<(R, Vec<DiagExchange>, usize)>
    where
        F: FnOnce(&mut UdsClient<IsoTpEcuTransport>) -> FbResult<R>,
    {
        let start_clock = self.diag_clock_ns;
        let ecu_owned = std::mem::replace(
            self.ecu_mut(target),
            VirtualEcu::new(fb_core::DiagnosticDatabase::default()),
        );
        let mut transport = IsoTpEcuTransport::can_fd(ecu_owned);
        if start_clock > 0 {
            transport.advance_time_ns(start_clock);
        }

        let mut client = UdsClient::new(transport);
        let outcome = f(&mut client);
        let exchanges = client.transport().exchanges().to_vec();
        let wire_frames = client.transport().wire_frames().len();
        let next_clock = client.transport().now_ns().saturating_add(1_000_000);

        // Always restore the live VirtualEcu even if the UDS operation returned an error
        *self.ecu_mut(target) = client.transport.ecu;
        self.diag_clock_ns = next_clock;

        match outcome {
            Ok(val) => Ok((val, exchanges, wire_frames)),
            Err(err) => {
                // Still persist any recorded exchanges (e.g. NRC responses) in history
                if !exchanges.is_empty() {
                    let _ = self.record_exchanges(target, &exchanges, wire_frames);
                }
                Err(err)
            }
        }
    }

    fn record_exchanges(
        &mut self,
        target: TargetEcu,
        exchanges: &[DiagExchange],
        total_wire_frames: usize,
    ) -> Vec<DiagExchangeDto> {
        let ecu_key = target.key();
        let count = exchanges.len().max(1);
        let per_ex_frames = if exchanges.len() == 1 {
            total_wire_frames
        } else {
            total_wire_frames.div_ceil(count)
        };
        let mut out = Vec::with_capacity(exchanges.len());
        for ex in exchanges {
            let dto = self.push_single_diag_exchange(ecu_key, ex.clone(), per_ex_frames);
            out.push(dto);
        }
        out
    }

    fn push_single_diag_exchange(
        &mut self,
        ecu: &str,
        ex: DiagExchange,
        wire_frame_count: usize,
    ) -> DiagExchangeDto {
        let dto = DiagExchangeDto {
            ecu: ecu.to_string(),
            timestamp_ns: ex.timestamp_ns,
            tx_id: ex.tx_id,
            tx_id_hex: format!("0x{:03X}", ex.tx_id),
            rx_id: ex.rx_id,
            rx_id_hex: format!("0x{:03X}", ex.rx_id),
            request_hex: encode_hex(&ex.request),
            response_hex: encode_hex(&ex.response),
            service_name: ex.service_name.clone(),
            positive: ex.positive,
            nrc_code: ex.nrc.map(UdsNrc::code),
            nrc_name: ex.nrc.map(|n| n.name().to_string()),
            summary: ex.summary.clone(),
            wire_frame_count,
        };
        self.diag_history.push(ex);
        self.diag_history_rich.push(dto.clone());
        dto
    }

    fn build_db_summary(&self) -> DbSummary {
        let signal_count: usize = self.db.messages.iter().map(|m| m.signals.len()).sum();
        DbSummary {
            name: self.db.name.clone(),
            version: self.db.version.clone(),
            protocol: self.db.protocol,
            nominal_bitrate: self.db.nominal_bitrate,
            data_bitrate: self.db.data_bitrate,
            node_count: self.db.nodes.len(),
            message_count: self.db.messages.len(),
            signal_count,
            did_count: self.db.diag.dids.len(),
            dtc_count: self.db.diag.dtcs.len(),
            routine_count: self.db.diag.routines.len(),
            comment: self.db.comment.clone(),
        }
    }

    fn build_trace_summary(&self) -> TraceSummary {
        let bs = self.store.bus_stats();
        let duration_ns = if self.trace.metadata.duration_ns > 0 {
            self.trace.metadata.duration_ns
        } else {
            bs.duration_ns
        };
        TraceSummary {
            source_format: self.trace.metadata.source_format.clone(),
            frame_count: self.trace.frames.len(),
            start_ns: self.trace_origin_ns,
            duration_ns,
            duration_ms: duration_ns as f64 / 1_000_000.0,
            channels: self.trace.metadata.channels.clone(),
            classic_frames: bs.classic_frames,
            fd_frames: bs.fd_frames,
            error_frames: bs.error_frames,
            rtr_frames: bs.rtr_frames,
            avg_bus_load_pct: bs.avg_bus_load_pct,
            peak_1s_bus_load_pct: bs.peak_1s_bus_load_pct,
            unique_ids: self.store.id_stats().len(),
            decoded_signal_count: self.store.signal_count(),
            has_baseline: self.baseline_trace.is_some(),
        }
    }

    fn build_store_signal_catalog(&self) -> Vec<SignalCatalogEntry> {
        self.store
            .signal_paths()
            .into_iter()
            .filter_map(|path| {
                let col = self.store.signal(path)?;
                let (msg_name, sig_name) = path.split_once('.').unwrap_or(("", path));
                Some(SignalCatalogEntry {
                    path: path.to_string(),
                    message_name: msg_name.to_string(),
                    signal_name: sig_name.to_string(),
                    unit: col.series.unit.clone(),
                    sample_count: col.len(),
                    min: col.stats.map(|s| s.min),
                    max: col.stats.map(|s| s.max),
                    mean: col.stats.map(|s| s.mean),
                    rms: col.stats.map(|s| s.rms),
                    first_ns: col.stats.map(|s| s.first_ns),
                    last_ns: col.stats.map(|s| s.last_ns),
                })
            })
            .collect()
    }

    fn build_schema_signal_catalog(&self) -> Vec<SignalCatalogEntry> {
        let mut out = Vec::new();
        for msg in &self.db.messages {
            for sig in &msg.signals {
                let path = format!("{}.{}", msg.name, sig.name);
                if let Some(col) = self.store.signal(&path) {
                    out.push(SignalCatalogEntry {
                        path,
                        message_name: msg.name.clone(),
                        signal_name: sig.name.clone(),
                        unit: sig.unit.clone(),
                        sample_count: col.len(),
                        min: col.stats.map(|s| s.min),
                        max: col.stats.map(|s| s.max),
                        mean: col.stats.map(|s| s.mean),
                        rms: col.stats.map(|s| s.rms),
                        first_ns: col.stats.map(|s| s.first_ns),
                        last_ns: col.stats.map(|s| s.last_ns),
                    });
                } else {
                    out.push(SignalCatalogEntry {
                        path,
                        message_name: msg.name.clone(),
                        signal_name: sig.name.clone(),
                        unit: sig.unit.clone(),
                        sample_count: 0,
                        min: None,
                        max: None,
                        mean: None,
                        rms: None,
                        first_ns: None,
                        last_ns: None,
                    });
                }
            }
        }
        out
    }

    fn build_trace_row(&self, index: usize, frame: &BusFrame) -> TraceRowDto {
        let msg_def = self.db.find_message(frame.id, frame.extended);
        let decoded = fb_codec::decode_frame(&self.db, frame).ok().flatten();
        let (e2e_ok, e2e_status) = match msg_def.and_then(|m| m.e2e.as_ref()) {
            Some(cfg) => {
                if verify_frame_e2e(frame.payload(), cfg) {
                    (Some(true), Some("ok".to_string()))
                } else {
                    (Some(false), Some("crc_error".to_string()))
                }
            }
            None => (None, None),
        };

        TraceRowDto {
            index,
            timestamp_ns: frame.timestamp_ns,
            timestamp_ms: frame.timestamp_ns as f64 / 1_000_000.0,
            channel: frame.channel,
            id: frame.id,
            id_hex: format_can_id(frame.id, frame.extended),
            extended: frame.extended,
            fd: frame.fd,
            brs: frame.brs,
            esi: frame.esi,
            rtr: frame.rtr,
            error_frame: frame.error_frame,
            dir: frame.dir,
            len: frame.len,
            data_hex: format_hex_spaced(frame.payload()),
            message_name: msg_def.map(|m| m.name.clone()),
            transmitter: msg_def.and_then(|m| m.transmitter.clone()),
            signals: decoded.map(|d| d.signals).unwrap_or_default(),
            e2e_ok,
            e2e_status,
        }
    }

    fn build_ev600_telemetry(
        &self,
        step_frame_count: usize,
        e2e_ok: bool,
        latest_frames: Vec<TraceRowDto>,
    ) -> Ev600TelemetrySnapshot {
        let st = self.ev600.state();
        let bus_load_pct = self
            .ev600
            .bus()
            .bus_stats(st.time_ms.saturating_mul(1_000_000).max(1_000_000))
            .first()
            .map(|b| b.bus_load_pct)
            .unwrap_or(0.0);

        Ev600TelemetrySnapshot {
            time_ms: st.time_ms,
            speed_kmh: st.vehicle_speed_kmh,
            motor_rpm: st.motor_rpm,
            torque_cmd_nm: st.torque_cmd_nm,
            torque_actual_nm: st.torque_actual_nm,
            soc_pct: st.soc_pct,
            pack_voltage_v: st.pack_voltage_v,
            pack_current_a: st.pack_current_a,
            pack_temp_c: st.pack_temp_c,
            inverter_temp_c: st.inverter_temp_c,
            motor_temp_c: st.motor_temp_c,
            bus_load_pct,
            dtc_count: st.active_dtc_count,
            active_dtc_code: st.active_dtc_code,
            e2e_ok,
            bms_e2e_errors: st.bms_e2e_errors,
            thermal_derate: st.thermal_derate,
            contactor_state: st.contactor_state,
            system_state: st.system_state,
            abs_active: st.abs_active,
            brake_light_status: st.brake_light_status,
            controls: self.ev600.controls().clone(),
            step_frame_count,
            total_trace_frames: self.trace.frames.len(),
            latest_frames,
        }
    }
}

// ============================================================================
// Pure Helper Functions
// ============================================================================

fn format_can_id(id: u32, extended: bool) -> String {
    if extended {
        format!("0x{id:08X}")
    } else {
        format!("0x{id:03X}")
    }
}

fn format_hex_spaced(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02X}");
    }
    out
}

/// Verify frame E2E CRC consistently with the simulation/Restbus E2E engine.
fn verify_frame_e2e(payload: &[u8], cfg: &fb_core::E2eConfig) -> bool {
    fb_sim::e2e::verify_e2e_crc(payload, cfg)
}

/// Whether `trace` was plainly recorded from the bus `db` describes: several distinct IDs, every
/// one of them defined with the length on the wire. Lets an exported demo be opened again.
fn is_capture_of(trace: &TraceLog, db: &BusDatabase) -> bool {
    let shapes: BTreeSet<(u32, bool, usize)> = trace
        .frames
        .iter()
        .filter(|f| !f.error_frame)
        .map(|f| (f.id, f.extended, f.payload().len()))
        .collect();
    shapes.len() >= 3
        && shapes.iter().all(|&(id, extended, len)| {
            db.find_message(id, extended)
                .is_some_and(|m| usize::from(m.dlc) == len)
        })
}

fn refresh_trace_metadata(trace: &mut TraceLog) {
    let mut ch_set: BTreeSet<u8> = BTreeSet::new();
    for f in &trace.frames {
        ch_set.insert(f.channel);
    }
    trace.metadata.channels = ch_set.into_iter().collect();
    trace.metadata.frame_count = trace.frames.len();
    trace.metadata.duration_ns = match (trace.frames.first(), trace.frames.last()) {
        (Some(a), Some(b)) => b.timestamp_ns.saturating_sub(a.timestamp_ns),
        _ => 0,
    };
}

enum IdFilterMatch {
    Exact(u32),
    HexSubstring(String),
}

impl IdFilterMatch {
    fn matches(&self, id: u32) -> bool {
        match self {
            Self::Exact(target) => id == *target,
            Self::HexSubstring(sub) => {
                format!("{id:X}").contains(sub) || format!("{id}").contains(sub)
            }
        }
    }
}

fn parse_id_filter(raw: &str, frames: &[BusFrame]) -> IdFilterMatch {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        && let Ok(v) = u32::from_str_radix(hex, 16)
    {
        return IdFilterMatch::Exact(v);
    }
    let has_hex_alpha = trimmed
        .bytes()
        .any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'));
    if has_hex_alpha && let Ok(v) = u32::from_str_radix(trimmed, 16) {
        return IdFilterMatch::Exact(v);
    }
    if let Ok(dec_val) = trimmed.parse::<u32>() {
        if frames.iter().any(|f| f.id == dec_val) {
            return IdFilterMatch::Exact(dec_val);
        }
        if let Ok(hex_val) = u32::from_str_radix(trimmed, 16)
            && frames.iter().any(|f| f.id == hex_val)
        {
            return IdFilterMatch::Exact(hex_val);
        }
        return IdFilterMatch::Exact(dec_val);
    }
    IdFilterMatch::HexSubstring(trimmed.to_ascii_uppercase())
}

fn parse_ev600_scenario(raw: &str) -> FbResult<Ev600Scenario> {
    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
    match norm.as_str() {
        "normal" | "normal_drive_cycle" | "normaldrivecycle" => Ok(Ev600Scenario::NormalDriveCycle),
        "hard_braking" | "hard_braking_regen" | "hardbraking" | "hardbrakingregen" => {
            Ok(Ev600Scenario::HardBrakingRegen)
        }
        "thermal_overload" | "thermaloverload" | "overheat" => Ok(Ev600Scenario::ThermalOverload),
        "faulted_bms_crc" | "faultedbmscrc" | "bms_crc" | "crc_fault" => {
            Ok(Ev600Scenario::FaultedBmsCrc)
        }
        "interactive" => Ok(Ev600Scenario::Interactive),
        other => Err(FbError::Validation(format!(
            "unknown EV-600 scenario '{other}' (expected normal, hard_braking, thermal_overload, faulted_bms_crc, interactive)"
        ))),
    }
}

fn scenario_slug(s: Ev600Scenario) -> &'static str {
    match s {
        Ev600Scenario::NormalDriveCycle => "normal",
        Ev600Scenario::HardBrakingRegen => "hard_braking",
        Ev600Scenario::ThermalOverload => "thermal_overload",
        Ev600Scenario::FaultedBmsCrc => "faulted_bms_crc",
        Ev600Scenario::Interactive => "interactive",
    }
}

fn format_dtc_entry(code: u32, status: u8, db: &fb_core::DiagnosticDatabase) -> UdsDtcEntry {
    let display_code = DtcDef::format_j2012(code);
    let (description, severity) = db
        .dtcs
        .get(&code)
        .map(|d| (d.description.clone(), d.severity))
        .unwrap_or_else(|| ("Manufacturer-specific DTC".to_string(), 2));
    let status_flags = DtcStatusMask(status)
        .active_flags()
        .into_iter()
        .map(str::to_string)
        .collect();

    UdsDtcEntry {
        code,
        code_hex: format!("0x{code:06X}"),
        display_code,
        description,
        severity,
        status,
        status_hex: format!("0x{status:02X}"),
        status_flags,
    }
}

fn snapshot_ecu_state(target: TargetEcu, ecu: &mut VirtualEcu, now_ns: u64) -> UdsEcuState {
    let db = ecu.database().clone();
    let active_session = ecu.session();
    let unlocked_level = ecu.unlocked_security_level();
    let unlocked_security_levels = [1u8, 3, 5]
        .into_iter()
        .filter(|&lvl| unlocked_level >= lvl)
        .collect();

    // Read every configured DID without polluting diag_history
    let mut dids = Vec::with_capacity(db.dids.len());
    let mut sw_version = None;
    for (&did_id, def) in &db.dids {
        let req = [0x22, (did_id >> 8) as u8, (did_id & 0xFF) as u8];
        let (raw_hex, formatted, locked) = match ecu.process_request(&req, now_ns) {
            Some(rsp) if rsp.first() == Some(&0x62) && rsp.len() >= 3 => {
                let raw = &rsp[3..];
                let hex = encode_hex(raw);
                let fmt = match decode_did_value(&def.data_type, raw) {
                    Ok(val) => val.format_with_unit(&def.unit),
                    Err(_) => hex.clone(),
                };
                if did_id == uds_did::SW_VERSION {
                    sw_version = Some(
                        String::from_utf8_lossy(raw)
                            .trim_end_matches('\0')
                            .to_string(),
                    );
                }
                (Some(hex), fmt, false)
            }
            Some(rsp) if rsp.first() == Some(&0x7F) && rsp.len() >= 3 => {
                let nrc_name = UdsNrc::from_u8(rsp[2])
                    .map(UdsNrc::name)
                    .unwrap_or("locked");
                (None, format!("<{nrc_name}>"), true)
            }
            _ => (None, "<unavailable>".to_string(), true),
        };

        dids.push(UdsDidEntry {
            id: did_id,
            id_hex: format!("0x{did_id:04X}"),
            name: def.name.clone(),
            unit: def.unit.clone(),
            description: def.description.clone(),
            raw_hex,
            formatted,
            locked,
            writable: !def.write_sessions.is_empty(),
            write_security_level: def.write_security_level,
        });
    }

    // Read active DTCs without polluting diag_history
    let mut active_dtcs = Vec::new();
    if let Some(rsp) = ecu.process_request(&[0x19, 0x02, 0xFF], now_ns)
        && rsp.first() == Some(&0x59)
        && rsp.len() >= 3
    {
        for &[b0, b1, b2, status] in rsp[3..].as_chunks::<4>().0 {
            let code = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
            active_dtcs.push(format_dtc_entry(code, status, &db));
        }
    }

    let routines = db
        .routines
        .values()
        .map(|r| UdsRoutineEntry {
            id: r.id,
            id_hex: format!("0x{:04X}", r.id),
            name: r.name.clone(),
            description: r.description.clone(),
            required_security_level: r.required_security_level,
            allowed_sessions: r.allowed_sessions.clone(),
        })
        .collect();

    let flash_state = UdsFlashState {
        flash_base: ecu.flash_base(),
        flash_base_hex: format!("0x{:08X}", ecu.flash_base()),
        flash_size_bytes: ecu.flash_memory().len(),
        last_crc32: ecu.flash_crc32(),
        last_crc32_hex: format!("0x{:08X}", ecu.flash_crc32()),
        sw_version,
    };

    UdsEcuState {
        ecu_key: target.key().to_string(),
        ecu_name: db.ecu_name,
        tx_id: db.tx_id,
        tx_id_hex: format!("0x{:03X}", db.tx_id),
        rx_id: db.rx_id,
        rx_id_hex: format!("0x{:03X}", db.rx_id),
        active_session,
        unlocked_security_level: unlocked_level,
        unlocked_security_levels,
        reset_count: ecu.reset_count(),
        dtc_setting_enabled: ecu.dtc_setting_enabled(),
        comm_rx_enabled: ecu.comm_rx_enabled(),
        comm_tx_enabled: ecu.comm_tx_enabled(),
        dids,
        active_dtcs,
        routines,
        flash_state,
    }
}

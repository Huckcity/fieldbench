//! Declarative Diagnostic Campaign & Conformance Sequencer.
//!
//! Executes JSON-serializable multi-step diagnostic test campaigns (`DiagSequence`) against
//! any `DiagTransport` (and optional `VirtualObdResponder`), producing a structured
//! `DiagSequenceReport` with per-step pass/fail assertions, deterministic timings, and the
//! complete `Vec<DiagExchange>` wire transcript.

use crate::client::{DiagTransport, UdsClient};
use crate::ecu::{SecurityAlgo, did, routine};
use crate::obd2::{
    OBD_FUNCTIONAL_TX_ID, OBD_PRIMARY_RX_ID, ObdResponse, VirtualObdResponder, decode_obd_response,
    mode as obd_mode,
};
use crate::uds_pdu::{
    DtcSettingType, IoControlParam, ResetType, RoutineControlType, decode_did_value, decode_hex,
    encode_hex, sid,
};
use fb_core::{DiagExchange, FbError, FbResult, UdsNrc, UdsSession};
use serde::{Deserialize, Serialize};

fn default_dtc_mask() -> u8 {
    0xFF
}

fn default_all_dtcs() -> u32 {
    0xFFFFFF
}

fn default_flash_block() -> usize {
    256
}

fn default_sec_level() -> u8 {
    1
}

/// Single declarative step inside a `DiagSequence`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DiagStep {
    Session {
        session: UdsSession,
        #[serde(default)]
        suppress_pos_rsp: bool,
    },
    EcuReset {
        reset_type: ResetType,
    },
    TesterPresent {
        #[serde(default)]
        suppress_pos_rsp: bool,
    },
    Unlock {
        level: u8,
    },
    ReadDid {
        did: u16,
        #[serde(default)]
        expected_hex: Option<String>,
        #[serde(default)]
        expected_ascii: Option<String>,
        #[serde(default)]
        expected_numeric_range: Option<(f64, f64)>,
    },
    WriteDid {
        did: u16,
        data_hex: String,
    },
    ReadDtcs {
        #[serde(default = "default_dtc_mask")]
        status_mask: u8,
        #[serde(default)]
        assert_count: Option<usize>,
        #[serde(default)]
        assert_min_count: Option<usize>,
        #[serde(default)]
        assert_contains: Vec<String>,
    },
    ClearDtcs {
        #[serde(default = "default_all_dtcs")]
        group_of_dtc: u32,
    },
    ControlDtcSetting {
        setting: DtcSettingType,
        #[serde(default)]
        suppress_pos_rsp: bool,
    },
    IoControl {
        did: u16,
        control_param: IoControlParam,
        #[serde(default)]
        state_hex: String,
    },
    Routine {
        control_type: RoutineControlType,
        routine_id: u16,
        #[serde(default)]
        option_hex: String,
        #[serde(default)]
        expected_prefix_hex: Option<String>,
    },
    Flash {
        address: u32,
        image_hex: String,
        #[serde(default = "default_flash_block")]
        block_size: usize,
        #[serde(default = "default_sec_level")]
        security_level: u8,
    },
    RawHex {
        request_hex: String,
        #[serde(default)]
        expect_positive: Option<bool>,
        #[serde(default)]
        expect_nrc: Option<UdsNrc>,
        #[serde(default)]
        expect_no_response: bool,
        #[serde(default)]
        expect_response_prefix_hex: Option<String>,
    },
    SleepMs {
        ms: u64,
    },
    ObdPid {
        #[serde(default = "default_obd_mode")]
        mode: u8,
        pid: u8,
        #[serde(default)]
        expected_range: Option<(f64, f64)>,
    },
}

fn default_obd_mode() -> u8 {
    obd_mode::CURRENT_DATA
}

impl DiagStep {
    pub fn label(&self) -> String {
        match self {
            Self::Session {
                session,
                suppress_pos_rsp,
            } => format!(
                "Session({session:?}{})",
                if *suppress_pos_rsp {
                    ", suppressed"
                } else {
                    ""
                }
            ),
            Self::EcuReset { reset_type } => format!("EcuReset({reset_type:?})"),
            Self::TesterPresent { suppress_pos_rsp } => format!(
                "TesterPresent({})",
                if *suppress_pos_rsp {
                    "suppressed"
                } else {
                    "rsp"
                }
            ),
            Self::Unlock { level } => format!("SecurityUnlock(L{level})"),
            Self::ReadDid { did, .. } => format!("ReadDid(0x{did:04X})"),
            Self::WriteDid { did, .. } => format!("WriteDid(0x{did:04X})"),
            Self::ReadDtcs { status_mask, .. } => format!("ReadDtcs(mask=0x{status_mask:02X})"),
            Self::ClearDtcs { group_of_dtc } => format!("ClearDtcs(0x{group_of_dtc:06X})"),
            Self::ControlDtcSetting { setting, .. } => format!("ControlDtcSetting({setting:?})"),
            Self::IoControl {
                did, control_param, ..
            } => format!("IoControl(0x{did:04X}, {control_param:?})"),
            Self::Routine {
                control_type,
                routine_id,
                ..
            } => format!("Routine({control_type:?}, 0x{routine_id:04X})"),
            Self::Flash { address, .. } => format!("Flash(0x{address:08X})"),
            Self::RawHex { request_hex, .. } => format!("RawHex({request_hex})"),
            Self::SleepMs { ms } => format!("SleepMs({ms}ms)"),
            Self::ObdPid { mode, pid, .. } => format!("ObdPid(M0x{mode:02X}, PID 0x{pid:02X})"),
        }
    }
}

/// Declarative multi-step diagnostic test campaign.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagSequence {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub stop_on_failure: bool,
    pub steps: Vec<DiagStep>,
}

impl DiagSequence {
    pub fn from_json(json: &str) -> FbResult<Self> {
        serde_json::from_str(json)
            .map_err(|e| FbError::Serde(format!("failed to parse DiagSequence JSON: {e}")))
    }

    pub fn to_json(&self) -> FbResult<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| FbError::Serde(format!("failed to serialize DiagSequence JSON: {e}")))
    }

    /// Turnkey EV600 BMS End-of-Line diagnostic smoke test campaign.
    pub fn ev600_eol_smoke_test() -> Self {
        Self {
            name: "EV600-BMS-EOL-Smoke".to_string(),
            description: "Verify VIN, pack telemetry DIDs, DTC read/clear, security unlock, calibration write, self-test routine, and session recovery.".to_string(),
            stop_on_failure: false,
            steps: vec![
                DiagStep::ReadDid {
                    did: did::VIN,
                    expected_hex: None,
                    expected_ascii: Some("5YJEV6000TB000600".to_string()),
                    expected_numeric_range: None,
                },
                DiagStep::ReadDid {
                    did: did::BMS_PACK_VOLTAGE,
                    expected_hex: None,
                    expected_ascii: None,
                    expected_numeric_range: Some((350.0, 420.0)),
                },
                DiagStep::ReadDid {
                    did: did::BMS_PACK_SOC,
                    expected_hex: None,
                    expected_ascii: None,
                    expected_numeric_range: Some((0.0, 100.0)),
                },
                DiagStep::ReadDtcs {
                    status_mask: 0xFF,
                    assert_count: Some(3),
                    assert_min_count: None,
                    assert_contains: vec!["P0A80-4B".to_string(), "P0AA6-00".to_string()],
                },
                DiagStep::Session {
                    session: UdsSession::Extended,
                    suppress_pos_rsp: false,
                },
                DiagStep::Unlock { level: 1 },
                DiagStep::WriteDid {
                    did: did::BMS_CHARGE_CURRENT_LIMIT,
                    data_hex: "012C".to_string(), // 300 A
                },
                DiagStep::ReadDid {
                    did: did::BMS_CHARGE_CURRENT_LIMIT,
                    expected_hex: Some("012C".to_string()),
                    expected_ascii: None,
                    expected_numeric_range: Some((300.0, 300.0)),
                },
                DiagStep::ClearDtcs {
                    group_of_dtc: 0xFFFFFF,
                },
                DiagStep::ReadDtcs {
                    status_mask: 0xFF,
                    assert_count: Some(0),
                    assert_min_count: None,
                    assert_contains: vec![],
                },
                DiagStep::Routine {
                    control_type: RoutineControlType::Start,
                    routine_id: routine::SELF_TEST,
                    option_hex: String::new(),
                    expected_prefix_hex: Some("0100".to_string()), // pass=1, active_dtcs=0
                },
                DiagStep::Session {
                    session: UdsSession::Default,
                    suppress_pos_rsp: false,
                },
            ],
        }
    }
}

/// Execution outcome of a single step in a `DiagSequence`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagStepResult {
    pub step_index: usize,
    pub label: String,
    pub passed: bool,
    pub elapsed_ns: u64,
    pub detail: String,
    pub exchange_range: (usize, usize),
}

/// Full structured report produced by `DiagSequencer::run`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagSequenceReport {
    pub sequence_name: String,
    pub passed: bool,
    pub passed_steps: usize,
    pub failed_steps: usize,
    pub total_elapsed_ns: u64,
    pub steps: Vec<DiagStepResult>,
    pub exchanges: Vec<DiagExchange>,
}

/// Stateless diagnostic campaign runner.
#[derive(Debug, Default, Clone, Copy)]
pub struct DiagSequencer;

impl DiagSequencer {
    pub fn new() -> Self {
        Self
    }

    pub fn run<T: DiagTransport>(
        &self,
        seq: &DiagSequence,
        transport: &mut T,
        algo: &dyn SecurityAlgo,
        mut obd: Option<&mut VirtualObdResponder>,
    ) -> DiagSequenceReport {
        let start_ns = transport.now_ns();
        let initial_exchanges = transport.exchanges().len();
        let mut step_results = Vec::with_capacity(seq.steps.len());
        let mut extra_exchanges: Vec<DiagExchange> = Vec::new();
        let mut passed_steps = 0usize;
        let mut failed_steps = 0usize;

        for (idx, step) in seq.steps.iter().enumerate() {
            let step_t0 = transport.now_ns();
            let ex_start = transport.exchanges().len() - initial_exchanges + extra_exchanges.len();
            let outcome = self.exec_step(
                step,
                transport,
                algo,
                obd.as_deref_mut(),
                &mut extra_exchanges,
            );
            let step_t1 = transport.now_ns();
            let ex_end = transport.exchanges().len() - initial_exchanges + extra_exchanges.len();

            let (passed, detail) = match outcome {
                Ok(msg) => {
                    passed_steps += 1;
                    (true, msg)
                }
                Err(err) => {
                    failed_steps += 1;
                    (false, err.to_string())
                }
            };

            step_results.push(DiagStepResult {
                step_index: idx,
                label: step.label(),
                passed,
                elapsed_ns: step_t1.saturating_sub(step_t0),
                detail,
                exchange_range: (ex_start, ex_end),
            });

            if !passed && seq.stop_on_failure {
                break;
            }
        }

        let mut exchanges = transport.exchanges()[initial_exchanges..].to_vec();
        exchanges.extend(extra_exchanges);
        exchanges.sort_by_key(|e| e.timestamp_ns);

        DiagSequenceReport {
            sequence_name: seq.name.clone(),
            passed: failed_steps == 0 && passed_steps == seq.steps.len(),
            passed_steps,
            failed_steps,
            total_elapsed_ns: transport.now_ns().saturating_sub(start_ns),
            steps: step_results,
            exchanges,
        }
    }

    fn exec_step<T: DiagTransport>(
        &self,
        step: &DiagStep,
        transport: &mut T,
        algo: &dyn SecurityAlgo,
        obd: Option<&mut VirtualObdResponder>,
        extra_exchanges: &mut Vec<DiagExchange>,
    ) -> FbResult<String> {
        let mut client = UdsClient::new(TransportRef(transport));
        match step {
            DiagStep::Session {
                session,
                suppress_pos_rsp,
            } => {
                if *suppress_pos_rsp {
                    client.change_session_suppressed(*session)?;
                    Ok(format!("entered {session:?} (suppressed)"))
                } else {
                    let t = client.change_session(*session)?;
                    Ok(format!(
                        "entered {session:?} (P2={}ms, P2*={}ms)",
                        t.p2_ms,
                        t.p2_star_10ms as u32 * 10
                    ))
                }
            }
            DiagStep::EcuReset { reset_type } => {
                client.ecu_reset(*reset_type)?;
                Ok(format!("reset {reset_type:?} OK"))
            }
            DiagStep::TesterPresent { suppress_pos_rsp } => {
                client.tester_present(*suppress_pos_rsp)?;
                Ok("TesterPresent OK".into())
            }
            DiagStep::Unlock { level } => {
                client.security_unlock(*level, algo)?;
                Ok(format!("unlocked security level {level}"))
            }
            DiagStep::ReadDid {
                did,
                expected_hex,
                expected_ascii,
                expected_numeric_range,
            } => {
                let raw = client.read_did(*did)?;
                let raw_hex = encode_hex(&raw);
                if let Some(exp_hex) = expected_hex {
                    let exp_bytes = decode_hex(exp_hex)?;
                    if raw != exp_bytes {
                        return Err(FbError::Assertion(format!(
                            "DID 0x{did:04X} hex mismatch: expected {}, got {raw_hex}",
                            encode_hex(&exp_bytes)
                        )));
                    }
                }
                if let Some(exp_str) = expected_ascii {
                    let actual_str = String::from_utf8_lossy(&raw)
                        .trim_end_matches('\0')
                        .to_string();
                    if actual_str != *exp_str {
                        return Err(FbError::Assertion(format!(
                            "DID 0x{did:04X} ASCII mismatch: expected '{exp_str}', got '{actual_str}'"
                        )));
                    }
                }
                if let Some((lo, hi)) = expected_numeric_range {
                    let db = client.transport().database().ok_or_else(|| {
                        FbError::Assertion(format!(
                            "DID 0x{did:04X} numeric range assertion requires a DiagnosticDatabase"
                        ))
                    })?;
                    let def = db.dids.get(did).ok_or_else(|| {
                        FbError::Assertion(format!("DID 0x{did:04X} not found in database"))
                    })?;
                    let val = decode_did_value(&def.data_type, &raw)?;
                    let num = val.as_f64().ok_or_else(|| {
                        FbError::Assertion(format!("DID 0x{did:04X} is not numeric"))
                    })?;
                    if num < *lo || num > *hi {
                        return Err(FbError::Assertion(format!(
                            "DID 0x{did:04X} ({}) value {num} outside [{lo}, {hi}]",
                            def.name
                        )));
                    }
                    return Ok(format!(
                        "DID 0x{did:04X} ({}) = {}",
                        def.name,
                        val.format_with_unit(&def.unit)
                    ));
                }
                Ok(format!("DID 0x{did:04X} = {raw_hex}"))
            }
            DiagStep::WriteDid { did, data_hex } => {
                let bytes = decode_hex(data_hex)?;
                client.write_did(*did, &bytes)?;
                Ok(format!("wrote {} bytes to DID 0x{did:04X}", bytes.len()))
            }
            DiagStep::ReadDtcs {
                status_mask,
                assert_count,
                assert_min_count,
                assert_contains,
            } => {
                let dtcs = client.read_dtcs(*status_mask)?;
                let codes: Vec<String> = dtcs.iter().map(|d| d.display_code()).collect();
                if let Some(expected) = assert_count
                    && dtcs.len() != *expected
                {
                    return Err(FbError::Assertion(format!(
                        "DTC count mismatch: expected {expected}, got {} ({codes:?})",
                        dtcs.len()
                    )));
                }
                if let Some(min) = assert_min_count
                    && dtcs.len() < *min
                {
                    return Err(FbError::Assertion(format!(
                        "DTC count below minimum: expected >= {min}, got {} ({codes:?})",
                        dtcs.len()
                    )));
                }
                for req_code in assert_contains {
                    if !codes.iter().any(|c| c == req_code) {
                        return Err(FbError::Assertion(format!(
                            "expected DTC '{req_code}' not present in {codes:?}"
                        )));
                    }
                }
                Ok(format!("{} DTCs: {codes:?}", dtcs.len()))
            }
            DiagStep::ClearDtcs { group_of_dtc } => {
                client.clear_dtcs(*group_of_dtc)?;
                Ok(format!("cleared DTC group 0x{group_of_dtc:06X}"))
            }
            DiagStep::ControlDtcSetting {
                setting,
                suppress_pos_rsp,
            } => {
                client.control_dtc_setting(*setting, *suppress_pos_rsp)?;
                Ok(format!("DTC setting -> {setting:?}"))
            }
            DiagStep::IoControl {
                did,
                control_param,
                state_hex,
            } => {
                let state = decode_hex(state_hex)?;
                let res = client.io_control(*did, *control_param, &state)?;
                Ok(format!(
                    "IOControl 0x{did:04X} {control_param:?} -> {}",
                    encode_hex(&res)
                ))
            }
            DiagStep::Routine {
                control_type,
                routine_id,
                option_hex,
                expected_prefix_hex,
            } => {
                let opt = decode_hex(option_hex)?;
                let status = client.routine_control(*control_type, *routine_id, &opt)?;
                if let Some(exp) = expected_prefix_hex {
                    let exp_bytes = decode_hex(exp)?;
                    if !status.starts_with(&exp_bytes) {
                        return Err(FbError::Assertion(format!(
                            "Routine 0x{routine_id:04X} status {} does not start with {}",
                            encode_hex(&status),
                            encode_hex(&exp_bytes)
                        )));
                    }
                }
                Ok(format!(
                    "Routine 0x{routine_id:04X} status={}",
                    encode_hex(&status)
                ))
            }
            DiagStep::Flash {
                address,
                image_hex,
                block_size,
                security_level,
            } => {
                let image = decode_hex(image_hex)?;
                let report =
                    client.flash_firmware(*address, &image, *block_size, *security_level, algo)?;
                Ok(format!(
                    "flashed {}B in {} blocks (CRC 0x{:08X}, SW={:?})",
                    report.bytes_flashed,
                    report.blocks_transferred,
                    report.crc32,
                    report.sw_version_after
                ))
            }
            DiagStep::RawHex {
                request_hex,
                expect_positive,
                expect_nrc,
                expect_no_response,
                expect_response_prefix_hex,
            } => {
                let req = decode_hex(request_hex)?;
                let rsp = client.send_raw(&req)?;
                if *expect_no_response {
                    if let Some(got) = rsp {
                        return Err(FbError::Assertion(format!(
                            "expected no response, got {}",
                            encode_hex(&got)
                        )));
                    }
                    return Ok("no response as expected".into());
                }
                let rsp = rsp.ok_or_else(|| {
                    FbError::Assertion("expected response bytes, got no response".into())
                })?;
                let is_neg = rsp.first() == Some(&sid::NEGATIVE_RESPONSE) && rsp.len() >= 3;
                if let Some(want_pos) = expect_positive
                    && *want_pos == is_neg
                {
                    return Err(FbError::Assertion(format!(
                        "expected positive={want_pos}, got {}",
                        encode_hex(&rsp)
                    )));
                }
                if let Some(want_nrc) = expect_nrc
                    && (!is_neg || rsp[2] != want_nrc.code())
                {
                    return Err(FbError::Assertion(format!(
                        "expected NRC 0x{:02X} ({}), got {}",
                        want_nrc.code(),
                        want_nrc.name(),
                        encode_hex(&rsp)
                    )));
                }
                if let Some(pref_hex) = expect_response_prefix_hex {
                    let pref = decode_hex(pref_hex)?;
                    if !rsp.starts_with(&pref) {
                        return Err(FbError::Assertion(format!(
                            "response {} does not start with {}",
                            encode_hex(&rsp),
                            encode_hex(&pref)
                        )));
                    }
                }
                Ok(format!("response {}", encode_hex(&rsp)))
            }
            DiagStep::SleepMs { ms } => {
                client
                    .transport_mut()
                    .advance_time_ns(ms.saturating_mul(1_000_000));
                Ok(format!("advanced simulated clock by {ms} ms"))
            }
            DiagStep::ObdPid {
                mode,
                pid,
                expected_range,
            } => {
                let responder = obd.ok_or_else(|| {
                    FbError::Diagnostic(
                        "ObdPid step requires a VirtualObdResponder instance".into(),
                    )
                })?;
                let ts = client.transport().now_ns();
                let req = if *mode == obd_mode::FREEZE_FRAME {
                    vec![*mode, *pid, 0x00]
                } else {
                    vec![*mode, *pid]
                };
                let rsp = responder
                    .process_request(&req)
                    .ok_or_else(|| FbError::Diagnostic("OBD responder returned no data".into()))?;
                let decoded = decode_obd_response(&rsp)?;
                let (positive, nrc, summary, measured_val) = match &decoded {
                    ObdResponse::CurrentData { pids, .. } if !pids.is_empty() => {
                        let p = &pids[0];
                        (
                            true,
                            None,
                            format!(
                                "OBD M01 PID 0x{:02X} ({}) = {:.3} {}",
                                p.pid, p.name, p.value, p.unit
                            ),
                            Some(p.value),
                        )
                    }
                    ObdResponse::FreezeFrame { pid: p, .. } => (
                        true,
                        None,
                        format!(
                            "OBD M02 PID 0x{:02X} ({}) = {:.3} {}",
                            p.pid, p.name, p.value, p.unit
                        ),
                        Some(p.value),
                    ),
                    ObdResponse::NegativeResponse { nrc, .. } => (
                        false,
                        Some(*nrc),
                        format!(
                            "OBD M0x{mode:02X} PID 0x{pid:02X} -> NRC 0x{:02X}",
                            nrc.code()
                        ),
                        None,
                    ),
                    other => (true, None, format!("OBD response: {other:?}"), None),
                };

                extra_exchanges.push(DiagExchange {
                    timestamp_ns: ts,
                    tx_id: OBD_FUNCTIONAL_TX_ID,
                    rx_id: OBD_PRIMARY_RX_ID,
                    request: req,
                    response: rsp,
                    service_name: format!("OBDMode0x{mode:02X}"),
                    positive,
                    nrc,
                    summary: summary.clone(),
                });
                client.transport_mut().advance_time_ns(1_000_000);

                if !positive {
                    return Err(FbError::Assertion(summary));
                }
                if let Some((lo, hi)) = expected_range {
                    let v = measured_val.ok_or_else(|| {
                        FbError::Assertion(
                            "OBD response did not contain a numeric PID value".into(),
                        )
                    })?;
                    if v < *lo || v > *hi {
                        return Err(FbError::Assertion(format!(
                            "OBD PID 0x{pid:02X} value {v} outside [{lo}, {hi}]"
                        )));
                    }
                }
                Ok(summary)
            }
        }
    }
}

/// Internal `&mut T` adapter so `UdsClient` can borrow a caller's `DiagTransport`.
struct TransportRef<'a, T: DiagTransport>(&'a mut T);

impl<T: DiagTransport> DiagTransport for TransportRef<'_, T> {
    fn tx_id(&self) -> u32 {
        self.0.tx_id()
    }
    fn rx_id(&self) -> u32 {
        self.0.rx_id()
    }
    fn now_ns(&self) -> u64 {
        self.0.now_ns()
    }
    fn advance_time_ns(&mut self, delta_ns: u64) {
        self.0.advance_time_ns(delta_ns);
    }
    fn send_raw(&mut self, request: &[u8]) -> FbResult<Option<Vec<u8>>> {
        self.0.send_raw(request)
    }
    fn exchanges(&self) -> &[DiagExchange] {
        self.0.exchanges()
    }
    fn wire_frames(&self) -> &[fb_core::BusFrame] {
        self.0.wire_frames()
    }
    fn database(&self) -> Option<&fb_core::DiagnosticDatabase> {
        self.0.database()
    }
}

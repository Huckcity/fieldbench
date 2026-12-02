//! ISO 14229-1 Unified Diagnostic Services (UDS) wire PDU codec, DID physical value
//! decoder/encoder, and human-readable trace describer.

use fb_core::{DiagnosticDatabase, DidDataType, DtcDef, FbError, FbResult, UdsNrc, UdsSession};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Standard ISO 14229-1 Service Identifiers (SIDs).
pub mod sid {
    pub const DIAGNOSTIC_SESSION_CONTROL: u8 = 0x10;
    pub const ECU_RESET: u8 = 0x11;
    pub const CLEAR_DIAGNOSTIC_INFORMATION: u8 = 0x14;
    pub const READ_DTC_INFORMATION: u8 = 0x19;
    pub const READ_DATA_BY_IDENTIFIER: u8 = 0x22;
    pub const READ_MEMORY_BY_ADDRESS: u8 = 0x23;
    pub const SECURITY_ACCESS: u8 = 0x27;
    pub const COMMUNICATION_CONTROL: u8 = 0x28;
    pub const WRITE_DATA_BY_IDENTIFIER: u8 = 0x2E;
    pub const INPUT_OUTPUT_CONTROL_BY_IDENTIFIER: u8 = 0x2F;
    pub const ROUTINE_CONTROL: u8 = 0x31;
    pub const REQUEST_DOWNLOAD: u8 = 0x34;
    pub const TRANSFER_DATA: u8 = 0x36;
    pub const REQUEST_TRANSFER_EXIT: u8 = 0x37;
    pub const WRITE_MEMORY_BY_ADDRESS: u8 = 0x3D;
    pub const TESTER_PRESENT: u8 = 0x3E;
    pub const CONTROL_DTC_SETTING: u8 = 0x85;
    pub const NEGATIVE_RESPONSE: u8 = 0x7F;
    pub const POSITIVE_RESPONSE_OFFSET: u8 = 0x40;
    pub const SUPPRESS_POS_RSP_MASK: u8 = 0x80;
}

/// Returns the human-readable ISO 14229-1 service name for either a request SID
/// or its corresponding positive response SID (`req + 0x40`), or `0x7F`.
pub fn service_name(code: u8) -> &'static str {
    match code {
        sid::DIAGNOSTIC_SESSION_CONTROL | 0x50 => "DiagnosticSessionControl",
        sid::ECU_RESET | 0x51 => "ECUReset",
        sid::CLEAR_DIAGNOSTIC_INFORMATION | 0x54 => "ClearDiagnosticInformation",
        sid::READ_DTC_INFORMATION | 0x59 => "ReadDTCInformation",
        sid::READ_DATA_BY_IDENTIFIER | 0x62 => "ReadDataByIdentifier",
        sid::READ_MEMORY_BY_ADDRESS | 0x63 => "ReadMemoryByAddress",
        sid::SECURITY_ACCESS | 0x67 => "SecurityAccess",
        sid::COMMUNICATION_CONTROL | 0x68 => "CommunicationControl",
        sid::WRITE_DATA_BY_IDENTIFIER | 0x6E => "WriteDataByIdentifier",
        sid::INPUT_OUTPUT_CONTROL_BY_IDENTIFIER | 0x6F => "InputOutputControlByIdentifier",
        sid::ROUTINE_CONTROL | 0x71 => "RoutineControl",
        sid::REQUEST_DOWNLOAD | 0x74 => "RequestDownload",
        sid::TRANSFER_DATA | 0x76 => "TransferData",
        sid::REQUEST_TRANSFER_EXIT | 0x77 => "RequestTransferExit",
        sid::WRITE_MEMORY_BY_ADDRESS | 0x7D => "WriteMemoryByAddress",
        sid::TESTER_PRESENT | 0x7E => "TesterPresent",
        sid::CONTROL_DTC_SETTING | 0xC5 => "ControlDTCSetting",
        sid::NEGATIVE_RESPONSE => "NegativeResponse",
        _ => "UnknownService",
    }
}

/// Returns true if `sid` is a UDS request service that carries a subfunction byte with bit 7
/// (`suppressPosRspMsgIndicationBit`).
pub fn has_subfunction(req_sid: u8) -> bool {
    matches!(
        req_sid,
        sid::DIAGNOSTIC_SESSION_CONTROL
            | sid::ECU_RESET
            | sid::READ_DTC_INFORMATION
            | sid::SECURITY_ACCESS
            | sid::COMMUNICATION_CONTROL
            | sid::ROUTINE_CONTROL
            | sid::TESTER_PRESENT
            | sid::CONTROL_DTC_SETTING
    )
}

/// ISO 14229-1 §9.2.3 session timing parameters returned in `0x50`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTimings {
    /// P2Server_max in 1 ms resolution.
    pub p2_ms: u16,
    /// P2*Server_max in 10 ms resolution (e.g. `500` = 5,000 ms).
    pub p2_star_10ms: u16,
}

impl Default for SessionTimings {
    fn default() -> Self {
        Self {
            p2_ms: 50,
            p2_star_10ms: 500,
        }
    }
}

/// ISO 14229-1 `0x11` ECUReset subfunctions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ResetType {
    Hard = 0x01,
    KeyOffOn = 0x02,
    Soft = 0x03,
    EnableRapidPowerShutDown = 0x04,
    DisableRapidPowerShutDown = 0x05,
}

impl ResetType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Hard),
            0x02 => Some(Self::KeyOffOn),
            0x03 => Some(Self::Soft),
            0x04 => Some(Self::EnableRapidPowerShutDown),
            0x05 => Some(Self::DisableRapidPowerShutDown),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Hard => "HardReset",
            Self::KeyOffOn => "KeyOffOnReset",
            Self::Soft => "SoftReset",
            Self::EnableRapidPowerShutDown => "EnableRapidPowerShutDown",
            Self::DisableRapidPowerShutDown => "DisableRapidPowerShutDown",
        }
    }
}

/// ISO 14229-1 Table D.2 8-bit DTC status availability/filter mask helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct DtcStatusMask(pub u8);

impl DtcStatusMask {
    pub const TEST_FAILED: u8 = 0x01;
    pub const TEST_FAILED_THIS_OP_CYCLE: u8 = 0x02;
    pub const PENDING_DTC: u8 = 0x04;
    pub const CONFIRMED_DTC: u8 = 0x08;
    pub const TEST_NOT_COMPLETED_SINCE_LAST_CLEAR: u8 = 0x10;
    pub const TEST_FAILED_SINCE_LAST_CLEAR: u8 = 0x20;
    pub const TEST_NOT_COMPLETED_THIS_OP_CYCLE: u8 = 0x40;
    pub const WARNING_INDICATOR_REQUESTED: u8 = 0x80;
    pub const ALL: u8 = 0xFF;

    pub fn matches(self, mask: u8) -> bool {
        (self.0 & mask) != 0
    }

    pub fn active_flags(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.0 & Self::TEST_FAILED != 0 {
            out.push("testFailed");
        }
        if self.0 & Self::TEST_FAILED_THIS_OP_CYCLE != 0 {
            out.push("testFailedThisOpCycle");
        }
        if self.0 & Self::PENDING_DTC != 0 {
            out.push("pendingDTC");
        }
        if self.0 & Self::CONFIRMED_DTC != 0 {
            out.push("confirmedDTC");
        }
        if self.0 & Self::TEST_NOT_COMPLETED_SINCE_LAST_CLEAR != 0 {
            out.push("testNotCompletedSinceLastClear");
        }
        if self.0 & Self::TEST_FAILED_SINCE_LAST_CLEAR != 0 {
            out.push("testFailedSinceLastClear");
        }
        if self.0 & Self::TEST_NOT_COMPLETED_THIS_OP_CYCLE != 0 {
            out.push("testNotCompletedThisOpCycle");
        }
        if self.0 & Self::WARNING_INDICATOR_REQUESTED != 0 {
            out.push("warningIndicatorRequested");
        }
        out
    }
}

/// A 24-bit ISO 14229-1 DTC code paired with its 8-bit status byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DtcRecord {
    pub code: u32,
    pub status: u8,
}

impl DtcRecord {
    pub fn display_code(&self) -> String {
        DtcDef::format_j2012(self.code & 0x00FF_FFFF)
    }

    pub fn status_mask(&self) -> DtcStatusMask {
        DtcStatusMask(self.status)
    }
}

/// A single freeze-frame / snapshot record associated with a DTC (`0x19 0x04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtcSnapshotRecord {
    pub record_number: u8,
    pub dids: Vec<(u16, Vec<u8>)>,
}

/// A single extended data record associated with a DTC (`0x19 0x06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtcExtDataRecord {
    pub record_number: u8,
    pub data: Vec<u8>,
}

/// Sub-requests for `0x19` ReadDTCInformation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "subfunction", rename_all = "snake_case")]
pub enum ReadDtcRequest {
    ReportNumberByStatusMask { status_mask: u8 },
    ReportByStatusMask { status_mask: u8 },
    ReportSnapshotByDtcNumber { dtc: u32, record_number: u8 },
    ReportExtDataByDtcNumber { dtc: u32, record_number: u8 },
    ReportSupportedDtcs,
}

impl ReadDtcRequest {
    pub fn subfunction_code(&self) -> u8 {
        match self {
            Self::ReportNumberByStatusMask { .. } => 0x01,
            Self::ReportByStatusMask { .. } => 0x02,
            Self::ReportSnapshotByDtcNumber { .. } => 0x04,
            Self::ReportExtDataByDtcNumber { .. } => 0x06,
            Self::ReportSupportedDtcs => 0x0A,
        }
    }
}

/// Sub-responses for `0x59` ReadDTCInformation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "subfunction", rename_all = "snake_case")]
pub enum ReadDtcResponse {
    NumberByStatusMask {
        availability_mask: u8,
        format_id: u8,
        count: u16,
    },
    ByStatusMask {
        availability_mask: u8,
        dtcs: Vec<DtcRecord>,
    },
    SnapshotByDtcNumber {
        dtc: DtcRecord,
        /// Raw snapshot record bytes following the 4-byte DTC+status header.
        raw_records: Vec<u8>,
    },
    ExtDataByDtcNumber {
        dtc: DtcRecord,
        records: Vec<DtcExtDataRecord>,
    },
    SupportedDtcs {
        availability_mask: u8,
        dtcs: Vec<DtcRecord>,
    },
}

/// ISO 14229-1 `0x28` CommunicationControl subfunctions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum CommControlType {
    EnableRxAndTx = 0x00,
    EnableRxAndDisableTx = 0x01,
    DisableRxAndEnableTx = 0x02,
    DisableRxAndTx = 0x03,
}

impl CommControlType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::EnableRxAndTx),
            0x01 => Some(Self::EnableRxAndDisableTx),
            0x02 => Some(Self::DisableRxAndEnableTx),
            0x03 => Some(Self::DisableRxAndTx),
            _ => None,
        }
    }
}

/// ISO 14229-1 `0x2F` InputOutputControlByIdentifier parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum IoControlParam {
    ReturnControlToEcu = 0x00,
    ResetToDefault = 0x01,
    FreezeCurrentState = 0x02,
    ShortTermAdjustment = 0x03,
}

impl IoControlParam {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::ReturnControlToEcu),
            0x01 => Some(Self::ResetToDefault),
            0x02 => Some(Self::FreezeCurrentState),
            0x03 => Some(Self::ShortTermAdjustment),
            _ => None,
        }
    }
}

/// ISO 14229-1 `0x31` RoutineControl subfunctions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum RoutineControlType {
    Start = 0x01,
    Stop = 0x02,
    RequestResults = 0x03,
}

impl RoutineControlType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Start),
            0x02 => Some(Self::Stop),
            0x03 => Some(Self::RequestResults),
            _ => None,
        }
    }
}

/// ISO 14229-1 `0x85` ControlDTCSetting subfunctions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum DtcSettingType {
    On = 0x01,
    Off = 0x02,
}

impl DtcSettingType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::On),
            0x02 => Some(Self::Off),
            _ => None,
        }
    }
}

/// ISO 14229-1 AddressAndLengthFormatIdentifier (ALFID) used by `0x23`, `0x34`, `0x3D`.
/// High nibble = `size_len` (1..=4 bytes); low nibble = `addr_len` (1..=4 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Alfid {
    pub size_len: u8,
    pub addr_len: u8,
}

impl Alfid {
    pub const U32_U32: Self = Self {
        size_len: 4,
        addr_len: 4,
    };

    pub fn new(addr_len: u8, size_len: u8) -> FbResult<Self> {
        if !(1..=4).contains(&addr_len) || !(1..=4).contains(&size_len) {
            return Err(FbError::Diagnostic(format!(
                "invalid ALFID addr_len={addr_len} size_len={size_len} (must be 1..=4)"
            )));
        }
        Ok(Self { size_len, addr_len })
    }

    pub fn from_byte(b: u8) -> Option<Self> {
        let size_len = (b >> 4) & 0x0F;
        let addr_len = b & 0x0F;
        if (1..=4).contains(&addr_len) && (1..=4).contains(&size_len) {
            Some(Self { size_len, addr_len })
        } else {
            None
        }
    }

    pub fn to_byte(self) -> u8 {
        ((self.size_len & 0x0F) << 4) | (self.addr_len & 0x0F)
    }

    pub fn minimal_for(address: u32, size: u32) -> Self {
        let addr_len = minimal_be_bytes(address);
        let size_len = minimal_be_bytes(size);
        Self { size_len, addr_len }
    }

    pub fn push_addr_size(self, out: &mut Vec<u8>, address: u32, size: u32) {
        push_be_u32(out, address, self.addr_len);
        push_be_u32(out, size, self.size_len);
    }

    pub fn parse_addr_size(self, bytes: &[u8]) -> FbResult<(u32, u32, usize)> {
        let needed = (self.addr_len + self.size_len) as usize;
        if bytes.len() < needed {
            return Err(FbError::Diagnostic(format!(
                "truncated ALFID address/size: need {needed} bytes, got {}",
                bytes.len()
            )));
        }
        let addr = read_be_u32(&bytes[..self.addr_len as usize]);
        let size = read_be_u32(&bytes[self.addr_len as usize..needed]);
        Ok((addr, size, needed))
    }
}

fn minimal_be_bytes(v: u32) -> u8 {
    if v <= 0xFF {
        1
    } else if v <= 0xFFFF {
        2
    } else if v <= 0x00FF_FFFF {
        3
    } else {
        4
    }
}

fn push_be_u32(out: &mut Vec<u8>, val: u32, len: u8) {
    let bytes = val.to_be_bytes();
    let start = 4usize.saturating_sub(len as usize);
    out.extend_from_slice(&bytes[start..]);
}

fn read_be_u32(bytes: &[u8]) -> u32 {
    let mut v = 0u32;
    for &b in bytes {
        v = (v << 8) | (b as u32);
    }
    v
}

/// Typed ISO 14229-1 UDS Request PDU covering all 17 core services.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UdsRequest {
    DiagnosticSessionControl {
        session: UdsSession,
        suppress_pos_rsp: bool,
    },
    EcuReset {
        reset_type: ResetType,
        suppress_pos_rsp: bool,
    },
    ClearDiagnosticInformation {
        group_of_dtc: u32,
    },
    ReadDtcInformation {
        request: ReadDtcRequest,
        suppress_pos_rsp: bool,
    },
    ReadDataByIdentifier {
        dids: Vec<u16>,
    },
    ReadMemoryByAddress {
        alfid: Alfid,
        address: u32,
        size: u32,
    },
    SecurityAccessRequestSeed {
        level: u8,
        data_record: Vec<u8>,
        suppress_pos_rsp: bool,
    },
    SecurityAccessSendKey {
        level: u8,
        key: Vec<u8>,
        suppress_pos_rsp: bool,
    },
    CommunicationControl {
        control_type: CommControlType,
        comm_type: u8,
        suppress_pos_rsp: bool,
    },
    WriteDataByIdentifier {
        did: u16,
        data: Vec<u8>,
    },
    InputOutputControlByIdentifier {
        did: u16,
        control_param: IoControlParam,
        control_state: Vec<u8>,
    },
    RoutineControl {
        control_type: RoutineControlType,
        routine_id: u16,
        option_record: Vec<u8>,
        suppress_pos_rsp: bool,
    },
    RequestDownload {
        data_format_id: u8,
        alfid: Alfid,
        address: u32,
        size: u32,
    },
    TransferData {
        block_sequence_counter: u8,
        data: Vec<u8>,
    },
    RequestTransferExit {
        param_record: Vec<u8>,
    },
    WriteMemoryByAddress {
        alfid: Alfid,
        address: u32,
        size: u32,
        data: Vec<u8>,
    },
    TesterPresent {
        suppress_pos_rsp: bool,
    },
    ControlDtcSetting {
        setting_type: DtcSettingType,
        option_record: Vec<u8>,
        suppress_pos_rsp: bool,
    },
}

impl UdsRequest {
    pub fn sid(&self) -> u8 {
        match self {
            Self::DiagnosticSessionControl { .. } => sid::DIAGNOSTIC_SESSION_CONTROL,
            Self::EcuReset { .. } => sid::ECU_RESET,
            Self::ClearDiagnosticInformation { .. } => sid::CLEAR_DIAGNOSTIC_INFORMATION,
            Self::ReadDtcInformation { .. } => sid::READ_DTC_INFORMATION,
            Self::ReadDataByIdentifier { .. } => sid::READ_DATA_BY_IDENTIFIER,
            Self::ReadMemoryByAddress { .. } => sid::READ_MEMORY_BY_ADDRESS,
            Self::SecurityAccessRequestSeed { .. } | Self::SecurityAccessSendKey { .. } => {
                sid::SECURITY_ACCESS
            }
            Self::CommunicationControl { .. } => sid::COMMUNICATION_CONTROL,
            Self::WriteDataByIdentifier { .. } => sid::WRITE_DATA_BY_IDENTIFIER,
            Self::InputOutputControlByIdentifier { .. } => sid::INPUT_OUTPUT_CONTROL_BY_IDENTIFIER,
            Self::RoutineControl { .. } => sid::ROUTINE_CONTROL,
            Self::RequestDownload { .. } => sid::REQUEST_DOWNLOAD,
            Self::TransferData { .. } => sid::TRANSFER_DATA,
            Self::RequestTransferExit { .. } => sid::REQUEST_TRANSFER_EXIT,
            Self::WriteMemoryByAddress { .. } => sid::WRITE_MEMORY_BY_ADDRESS,
            Self::TesterPresent { .. } => sid::TESTER_PRESENT,
            Self::ControlDtcSetting { .. } => sid::CONTROL_DTC_SETTING,
        }
    }

    pub fn suppress_pos_rsp(&self) -> bool {
        match self {
            Self::DiagnosticSessionControl {
                suppress_pos_rsp, ..
            }
            | Self::EcuReset {
                suppress_pos_rsp, ..
            }
            | Self::ReadDtcInformation {
                suppress_pos_rsp, ..
            }
            | Self::SecurityAccessRequestSeed {
                suppress_pos_rsp, ..
            }
            | Self::SecurityAccessSendKey {
                suppress_pos_rsp, ..
            }
            | Self::CommunicationControl {
                suppress_pos_rsp, ..
            }
            | Self::RoutineControl {
                suppress_pos_rsp, ..
            }
            | Self::TesterPresent { suppress_pos_rsp }
            | Self::ControlDtcSetting {
                suppress_pos_rsp, ..
            } => *suppress_pos_rsp,
            _ => false,
        }
    }

    /// Encode this request into exact ISO 14229-1 wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let spr = |b: bool| if b { sid::SUPPRESS_POS_RSP_MASK } else { 0 };
        match self {
            Self::DiagnosticSessionControl {
                session,
                suppress_pos_rsp,
            } => {
                out.push(sid::DIAGNOSTIC_SESSION_CONTROL);
                out.push((*session as u8) | spr(*suppress_pos_rsp));
            }
            Self::EcuReset {
                reset_type,
                suppress_pos_rsp,
            } => {
                out.push(sid::ECU_RESET);
                out.push((*reset_type as u8) | spr(*suppress_pos_rsp));
            }
            Self::ClearDiagnosticInformation { group_of_dtc } => {
                out.push(sid::CLEAR_DIAGNOSTIC_INFORMATION);
                out.push(((group_of_dtc >> 16) & 0xFF) as u8);
                out.push(((group_of_dtc >> 8) & 0xFF) as u8);
                out.push((group_of_dtc & 0xFF) as u8);
            }
            Self::ReadDtcInformation {
                request,
                suppress_pos_rsp,
            } => {
                out.push(sid::READ_DTC_INFORMATION);
                out.push(request.subfunction_code() | spr(*suppress_pos_rsp));
                match request {
                    ReadDtcRequest::ReportNumberByStatusMask { status_mask }
                    | ReadDtcRequest::ReportByStatusMask { status_mask } => {
                        out.push(*status_mask);
                    }
                    ReadDtcRequest::ReportSnapshotByDtcNumber { dtc, record_number }
                    | ReadDtcRequest::ReportExtDataByDtcNumber { dtc, record_number } => {
                        out.push(((dtc >> 16) & 0xFF) as u8);
                        out.push(((dtc >> 8) & 0xFF) as u8);
                        out.push((dtc & 0xFF) as u8);
                        out.push(*record_number);
                    }
                    ReadDtcRequest::ReportSupportedDtcs => {}
                }
            }
            Self::ReadDataByIdentifier { dids } => {
                out.push(sid::READ_DATA_BY_IDENTIFIER);
                for &did in dids {
                    out.extend_from_slice(&did.to_be_bytes());
                }
            }
            Self::ReadMemoryByAddress {
                alfid,
                address,
                size,
            } => {
                out.push(sid::READ_MEMORY_BY_ADDRESS);
                out.push(alfid.to_byte());
                alfid.push_addr_size(&mut out, *address, *size);
            }
            Self::SecurityAccessRequestSeed {
                level,
                data_record,
                suppress_pos_rsp,
            } => {
                out.push(sid::SECURITY_ACCESS);
                out.push((*level & 0x7F) | spr(*suppress_pos_rsp));
                out.extend_from_slice(data_record);
            }
            Self::SecurityAccessSendKey {
                level,
                key,
                suppress_pos_rsp,
            } => {
                out.push(sid::SECURITY_ACCESS);
                out.push((*level & 0x7F) | spr(*suppress_pos_rsp));
                out.extend_from_slice(key);
            }
            Self::CommunicationControl {
                control_type,
                comm_type,
                suppress_pos_rsp,
            } => {
                out.push(sid::COMMUNICATION_CONTROL);
                out.push((*control_type as u8) | spr(*suppress_pos_rsp));
                out.push(*comm_type);
            }
            Self::WriteDataByIdentifier { did, data } => {
                out.push(sid::WRITE_DATA_BY_IDENTIFIER);
                out.extend_from_slice(&did.to_be_bytes());
                out.extend_from_slice(data);
            }
            Self::InputOutputControlByIdentifier {
                did,
                control_param,
                control_state,
            } => {
                out.push(sid::INPUT_OUTPUT_CONTROL_BY_IDENTIFIER);
                out.extend_from_slice(&did.to_be_bytes());
                out.push(*control_param as u8);
                out.extend_from_slice(control_state);
            }
            Self::RoutineControl {
                control_type,
                routine_id,
                option_record,
                suppress_pos_rsp,
            } => {
                out.push(sid::ROUTINE_CONTROL);
                out.push((*control_type as u8) | spr(*suppress_pos_rsp));
                out.extend_from_slice(&routine_id.to_be_bytes());
                out.extend_from_slice(option_record);
            }
            Self::RequestDownload {
                data_format_id,
                alfid,
                address,
                size,
            } => {
                out.push(sid::REQUEST_DOWNLOAD);
                out.push(*data_format_id);
                out.push(alfid.to_byte());
                alfid.push_addr_size(&mut out, *address, *size);
            }
            Self::TransferData {
                block_sequence_counter,
                data,
            } => {
                out.push(sid::TRANSFER_DATA);
                out.push(*block_sequence_counter);
                out.extend_from_slice(data);
            }
            Self::RequestTransferExit { param_record } => {
                out.push(sid::REQUEST_TRANSFER_EXIT);
                out.extend_from_slice(param_record);
            }
            Self::WriteMemoryByAddress {
                alfid,
                address,
                size,
                data,
            } => {
                out.push(sid::WRITE_MEMORY_BY_ADDRESS);
                out.push(alfid.to_byte());
                alfid.push_addr_size(&mut out, *address, *size);
                out.extend_from_slice(data);
            }
            Self::TesterPresent { suppress_pos_rsp } => {
                out.push(sid::TESTER_PRESENT);
                out.push(spr(*suppress_pos_rsp));
            }
            Self::ControlDtcSetting {
                setting_type,
                option_record,
                suppress_pos_rsp,
            } => {
                out.push(sid::CONTROL_DTC_SETTING);
                out.push((*setting_type as u8) | spr(*suppress_pos_rsp));
                out.extend_from_slice(option_record);
            }
        }
        out
    }

    /// Decode wire bytes into a typed `UdsRequest`.
    pub fn decode(bytes: &[u8]) -> FbResult<Self> {
        if bytes.is_empty() {
            return Err(FbError::Diagnostic("empty UDS request PDU".into()));
        }
        let s = bytes[0];
        match s {
            sid::DIAGNOSTIC_SESSION_CONTROL => {
                if bytes.len() != 2 {
                    return Err(FbError::Diagnostic(format!(
                        "0x10 DiagnosticSessionControl expects 2 bytes, got {}",
                        bytes.len()
                    )));
                }
                let suppress_pos_rsp = (bytes[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
                let sub = bytes[1] & 0x7F;
                let session = UdsSession::from_u8(sub).ok_or_else(|| {
                    FbError::Diagnostic(format!("unknown session subfunction 0x{sub:02X}"))
                })?;
                Ok(Self::DiagnosticSessionControl {
                    session,
                    suppress_pos_rsp,
                })
            }
            sid::ECU_RESET => {
                if bytes.len() != 2 {
                    return Err(FbError::Diagnostic(format!(
                        "0x11 ECUReset expects 2 bytes, got {}",
                        bytes.len()
                    )));
                }
                let suppress_pos_rsp = (bytes[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
                let sub = bytes[1] & 0x7F;
                let reset_type = ResetType::from_u8(sub).ok_or_else(|| {
                    FbError::Diagnostic(format!("unknown ECUReset subfunction 0x{sub:02X}"))
                })?;
                Ok(Self::EcuReset {
                    reset_type,
                    suppress_pos_rsp,
                })
            }
            sid::CLEAR_DIAGNOSTIC_INFORMATION => {
                if bytes.len() != 4 {
                    return Err(FbError::Diagnostic(format!(
                        "0x14 ClearDiagnosticInformation expects 4 bytes, got {}",
                        bytes.len()
                    )));
                }
                let group_of_dtc =
                    ((bytes[1] as u32) << 16) | ((bytes[2] as u32) << 8) | (bytes[3] as u32);
                Ok(Self::ClearDiagnosticInformation { group_of_dtc })
            }
            sid::READ_DTC_INFORMATION => {
                if bytes.len() < 2 {
                    return Err(FbError::Diagnostic("0x19 missing subfunction".into()));
                }
                let suppress_pos_rsp = (bytes[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
                let sub = bytes[1] & 0x7F;
                let request = match sub {
                    0x01 => {
                        if bytes.len() != 3 {
                            return Err(FbError::Diagnostic("0x19 0x01 expects 3 bytes".into()));
                        }
                        ReadDtcRequest::ReportNumberByStatusMask {
                            status_mask: bytes[2],
                        }
                    }
                    0x02 => {
                        if bytes.len() != 3 {
                            return Err(FbError::Diagnostic("0x19 0x02 expects 3 bytes".into()));
                        }
                        ReadDtcRequest::ReportByStatusMask {
                            status_mask: bytes[2],
                        }
                    }
                    0x04 => {
                        if bytes.len() != 6 {
                            return Err(FbError::Diagnostic("0x19 0x04 expects 6 bytes".into()));
                        }
                        let dtc = ((bytes[2] as u32) << 16)
                            | ((bytes[3] as u32) << 8)
                            | (bytes[4] as u32);
                        ReadDtcRequest::ReportSnapshotByDtcNumber {
                            dtc,
                            record_number: bytes[5],
                        }
                    }
                    0x06 => {
                        if bytes.len() != 6 {
                            return Err(FbError::Diagnostic("0x19 0x06 expects 6 bytes".into()));
                        }
                        let dtc = ((bytes[2] as u32) << 16)
                            | ((bytes[3] as u32) << 8)
                            | (bytes[4] as u32);
                        ReadDtcRequest::ReportExtDataByDtcNumber {
                            dtc,
                            record_number: bytes[5],
                        }
                    }
                    0x0A => {
                        if bytes.len() != 2 {
                            return Err(FbError::Diagnostic("0x19 0x0A expects 2 bytes".into()));
                        }
                        ReadDtcRequest::ReportSupportedDtcs
                    }
                    _ => {
                        return Err(FbError::Diagnostic(format!(
                            "unsupported 0x19 subfunction 0x{sub:02X}"
                        )));
                    }
                };
                Ok(Self::ReadDtcInformation {
                    request,
                    suppress_pos_rsp,
                })
            }
            sid::READ_DATA_BY_IDENTIFIER => {
                if bytes.len() < 3 || !(bytes.len() - 1).is_multiple_of(2) {
                    return Err(FbError::Diagnostic(format!(
                        "0x22 ReadDataByIdentifier invalid length {}",
                        bytes.len()
                    )));
                }
                let mut dids = Vec::with_capacity((bytes.len() - 1) / 2);
                for &[hi, lo] in bytes[1..].as_chunks::<2>().0 {
                    dids.push(u16::from_be_bytes([hi, lo]));
                }
                Ok(Self::ReadDataByIdentifier { dids })
            }
            sid::READ_MEMORY_BY_ADDRESS => {
                if bytes.len() < 2 {
                    return Err(FbError::Diagnostic("0x23 missing ALFID".into()));
                }
                let alfid = Alfid::from_byte(bytes[1]).ok_or_else(|| {
                    FbError::Diagnostic(format!("0x23 invalid ALFID 0x{:02X}", bytes[1]))
                })?;
                let (address, size, consumed) = alfid.parse_addr_size(&bytes[2..])?;
                if 2 + consumed != bytes.len() {
                    return Err(FbError::Diagnostic(
                        "0x23 trailing bytes after address/size".into(),
                    ));
                }
                Ok(Self::ReadMemoryByAddress {
                    alfid,
                    address,
                    size,
                })
            }
            sid::SECURITY_ACCESS => {
                if bytes.len() < 2 {
                    return Err(FbError::Diagnostic("0x27 missing subfunction".into()));
                }
                let suppress_pos_rsp = (bytes[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
                let level = bytes[1] & 0x7F;
                if level == 0 {
                    return Err(FbError::Diagnostic(
                        "0x27 security level cannot be 0".into(),
                    ));
                }
                if level % 2 == 1 {
                    Ok(Self::SecurityAccessRequestSeed {
                        level,
                        data_record: bytes[2..].to_vec(),
                        suppress_pos_rsp,
                    })
                } else {
                    Ok(Self::SecurityAccessSendKey {
                        level,
                        key: bytes[2..].to_vec(),
                        suppress_pos_rsp,
                    })
                }
            }
            sid::COMMUNICATION_CONTROL => {
                if bytes.len() != 3 {
                    return Err(FbError::Diagnostic(format!(
                        "0x28 CommunicationControl expects 3 bytes, got {}",
                        bytes.len()
                    )));
                }
                let suppress_pos_rsp = (bytes[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
                let sub = bytes[1] & 0x7F;
                let control_type = CommControlType::from_u8(sub).ok_or_else(|| {
                    FbError::Diagnostic(format!("unknown 0x28 control type 0x{sub:02X}"))
                })?;
                Ok(Self::CommunicationControl {
                    control_type,
                    comm_type: bytes[2],
                    suppress_pos_rsp,
                })
            }
            sid::WRITE_DATA_BY_IDENTIFIER => {
                if bytes.len() < 4 {
                    return Err(FbError::Diagnostic(format!(
                        "0x2E WriteDataByIdentifier expects >=4 bytes, got {}",
                        bytes.len()
                    )));
                }
                let did = u16::from_be_bytes([bytes[1], bytes[2]]);
                Ok(Self::WriteDataByIdentifier {
                    did,
                    data: bytes[3..].to_vec(),
                })
            }
            sid::INPUT_OUTPUT_CONTROL_BY_IDENTIFIER => {
                if bytes.len() < 4 {
                    return Err(FbError::Diagnostic(format!(
                        "0x2F IOControl expects >=4 bytes, got {}",
                        bytes.len()
                    )));
                }
                let did = u16::from_be_bytes([bytes[1], bytes[2]]);
                let control_param = IoControlParam::from_u8(bytes[3]).ok_or_else(|| {
                    FbError::Diagnostic(format!("unknown 0x2F control param 0x{:02X}", bytes[3]))
                })?;
                Ok(Self::InputOutputControlByIdentifier {
                    did,
                    control_param,
                    control_state: bytes[4..].to_vec(),
                })
            }
            sid::ROUTINE_CONTROL => {
                if bytes.len() < 4 {
                    return Err(FbError::Diagnostic(format!(
                        "0x31 RoutineControl expects >=4 bytes, got {}",
                        bytes.len()
                    )));
                }
                let suppress_pos_rsp = (bytes[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
                let sub = bytes[1] & 0x7F;
                let control_type = RoutineControlType::from_u8(sub).ok_or_else(|| {
                    FbError::Diagnostic(format!("unknown 0x31 subfunction 0x{sub:02X}"))
                })?;
                let routine_id = u16::from_be_bytes([bytes[2], bytes[3]]);
                Ok(Self::RoutineControl {
                    control_type,
                    routine_id,
                    option_record: bytes[4..].to_vec(),
                    suppress_pos_rsp,
                })
            }
            sid::REQUEST_DOWNLOAD => {
                if bytes.len() < 3 {
                    return Err(FbError::Diagnostic("0x34 RequestDownload truncated".into()));
                }
                let data_format_id = bytes[1];
                let alfid = Alfid::from_byte(bytes[2]).ok_or_else(|| {
                    FbError::Diagnostic(format!("0x34 invalid ALFID 0x{:02X}", bytes[2]))
                })?;
                let (address, size, consumed) = alfid.parse_addr_size(&bytes[3..])?;
                if 3 + consumed != bytes.len() {
                    return Err(FbError::Diagnostic(
                        "0x34 trailing bytes after address/size".into(),
                    ));
                }
                Ok(Self::RequestDownload {
                    data_format_id,
                    alfid,
                    address,
                    size,
                })
            }
            sid::TRANSFER_DATA => {
                if bytes.len() < 2 {
                    return Err(FbError::Diagnostic(
                        "0x36 missing blockSequenceCounter".into(),
                    ));
                }
                Ok(Self::TransferData {
                    block_sequence_counter: bytes[1],
                    data: bytes[2..].to_vec(),
                })
            }
            sid::REQUEST_TRANSFER_EXIT => Ok(Self::RequestTransferExit {
                param_record: bytes[1..].to_vec(),
            }),
            sid::WRITE_MEMORY_BY_ADDRESS => {
                if bytes.len() < 2 {
                    return Err(FbError::Diagnostic("0x3D missing ALFID".into()));
                }
                let alfid = Alfid::from_byte(bytes[1]).ok_or_else(|| {
                    FbError::Diagnostic(format!("0x3D invalid ALFID 0x{:02X}", bytes[1]))
                })?;
                let (address, size, consumed) = alfid.parse_addr_size(&bytes[2..])?;
                let data = bytes[2 + consumed..].to_vec();
                if data.len() != size as usize {
                    return Err(FbError::Diagnostic(format!(
                        "0x3D data length {} does not match size {}",
                        data.len(),
                        size
                    )));
                }
                Ok(Self::WriteMemoryByAddress {
                    alfid,
                    address,
                    size,
                    data,
                })
            }
            sid::TESTER_PRESENT => {
                if bytes.len() != 2 {
                    return Err(FbError::Diagnostic(format!(
                        "0x3E TesterPresent expects 2 bytes, got {}",
                        bytes.len()
                    )));
                }
                let suppress_pos_rsp = (bytes[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
                if (bytes[1] & 0x7F) != 0x00 {
                    return Err(FbError::Diagnostic(format!(
                        "0x3E invalid subfunction 0x{:02X}",
                        bytes[1] & 0x7F
                    )));
                }
                Ok(Self::TesterPresent { suppress_pos_rsp })
            }
            sid::CONTROL_DTC_SETTING => {
                if bytes.len() < 2 {
                    return Err(FbError::Diagnostic("0x85 missing subfunction".into()));
                }
                let suppress_pos_rsp = (bytes[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
                let sub = bytes[1] & 0x7F;
                let setting_type = DtcSettingType::from_u8(sub).ok_or_else(|| {
                    FbError::Diagnostic(format!("unknown 0x85 subfunction 0x{sub:02X}"))
                })?;
                Ok(Self::ControlDtcSetting {
                    setting_type,
                    option_record: bytes[2..].to_vec(),
                    suppress_pos_rsp,
                })
            }
            _ => Err(FbError::Diagnostic(format!(
                "unsupported UDS request SID 0x{s:02X}"
            ))),
        }
    }
}

/// Typed ISO 14229-1 UDS Response PDU covering positive responses and `0x7F` NegativeResponse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UdsResponse {
    DiagnosticSessionControl {
        session: UdsSession,
        timings: SessionTimings,
    },
    EcuReset {
        reset_type: ResetType,
        power_down_time: Option<u8>,
    },
    ClearDiagnosticInformation,
    ReadDtcInformation(ReadDtcResponse),
    /// Positive response `0x62`: `records` holds the exact `[did_hi, did_lo, data...]` bytes
    /// (supports both single-DID and multi-DID responses losslessly).
    ReadDataByIdentifier {
        records: Vec<u8>,
    },
    ReadMemoryByAddress {
        data: Vec<u8>,
    },
    SecurityAccessSeed {
        level: u8,
        seed: Vec<u8>,
    },
    SecurityAccessKeyAccepted {
        level: u8,
    },
    CommunicationControl {
        control_type: CommControlType,
    },
    WriteDataByIdentifier {
        did: u16,
    },
    InputOutputControlByIdentifier {
        did: u16,
        control_param: IoControlParam,
        status_record: Vec<u8>,
    },
    RoutineControl {
        control_type: RoutineControlType,
        routine_id: u16,
        status_record: Vec<u8>,
    },
    RequestDownload {
        max_number_of_block_length: u32,
    },
    TransferData {
        block_sequence_counter: u8,
        param_record: Vec<u8>,
    },
    RequestTransferExit {
        param_record: Vec<u8>,
    },
    WriteMemoryByAddress {
        alfid: Alfid,
        address: u32,
        size: u32,
    },
    TesterPresent,
    ControlDtcSetting {
        setting_type: DtcSettingType,
    },
    NegativeResponse {
        request_sid: u8,
        nrc: UdsNrc,
    },
}

impl UdsResponse {
    pub fn single_did(did: u16, data: &[u8]) -> Self {
        let mut records = Vec::with_capacity(2 + data.len());
        records.extend_from_slice(&did.to_be_bytes());
        records.extend_from_slice(data);
        Self::ReadDataByIdentifier { records }
    }

    pub fn is_positive(&self) -> bool {
        !matches!(self, Self::NegativeResponse { .. })
    }

    pub fn nrc(&self) -> Option<UdsNrc> {
        match self {
            Self::NegativeResponse { nrc, .. } => Some(*nrc),
            _ => None,
        }
    }

    /// Encode this response into exact ISO 14229-1 wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::DiagnosticSessionControl { session, timings } => {
                out.push(sid::DIAGNOSTIC_SESSION_CONTROL + sid::POSITIVE_RESPONSE_OFFSET);
                out.push(*session as u8);
                out.extend_from_slice(&timings.p2_ms.to_be_bytes());
                out.extend_from_slice(&timings.p2_star_10ms.to_be_bytes());
            }
            Self::EcuReset {
                reset_type,
                power_down_time,
            } => {
                out.push(sid::ECU_RESET + sid::POSITIVE_RESPONSE_OFFSET);
                out.push(*reset_type as u8);
                if let Some(t) = power_down_time {
                    out.push(*t);
                }
            }
            Self::ClearDiagnosticInformation => {
                out.push(sid::CLEAR_DIAGNOSTIC_INFORMATION + sid::POSITIVE_RESPONSE_OFFSET);
            }
            Self::ReadDtcInformation(sub) => {
                out.push(sid::READ_DTC_INFORMATION + sid::POSITIVE_RESPONSE_OFFSET);
                match sub {
                    ReadDtcResponse::NumberByStatusMask {
                        availability_mask,
                        format_id,
                        count,
                    } => {
                        out.push(0x01);
                        out.push(*availability_mask);
                        out.push(*format_id);
                        out.extend_from_slice(&count.to_be_bytes());
                    }
                    ReadDtcResponse::ByStatusMask {
                        availability_mask,
                        dtcs,
                    } => {
                        out.push(0x02);
                        out.push(*availability_mask);
                        for d in dtcs {
                            out.push(((d.code >> 16) & 0xFF) as u8);
                            out.push(((d.code >> 8) & 0xFF) as u8);
                            out.push((d.code & 0xFF) as u8);
                            out.push(d.status);
                        }
                    }
                    ReadDtcResponse::SnapshotByDtcNumber { dtc, raw_records } => {
                        out.push(0x04);
                        out.push(((dtc.code >> 16) & 0xFF) as u8);
                        out.push(((dtc.code >> 8) & 0xFF) as u8);
                        out.push((dtc.code & 0xFF) as u8);
                        out.push(dtc.status);
                        out.extend_from_slice(raw_records);
                    }
                    ReadDtcResponse::ExtDataByDtcNumber { dtc, records } => {
                        out.push(0x06);
                        out.push(((dtc.code >> 16) & 0xFF) as u8);
                        out.push(((dtc.code >> 8) & 0xFF) as u8);
                        out.push((dtc.code & 0xFF) as u8);
                        out.push(dtc.status);
                        for rec in records {
                            out.push(rec.record_number);
                            out.extend_from_slice(&rec.data);
                        }
                    }
                    ReadDtcResponse::SupportedDtcs {
                        availability_mask,
                        dtcs,
                    } => {
                        out.push(0x0A);
                        out.push(*availability_mask);
                        for d in dtcs {
                            out.push(((d.code >> 16) & 0xFF) as u8);
                            out.push(((d.code >> 8) & 0xFF) as u8);
                            out.push((d.code & 0xFF) as u8);
                            out.push(d.status);
                        }
                    }
                }
            }
            Self::ReadDataByIdentifier { records } => {
                out.push(sid::READ_DATA_BY_IDENTIFIER + sid::POSITIVE_RESPONSE_OFFSET);
                out.extend_from_slice(records);
            }
            Self::ReadMemoryByAddress { data } => {
                out.push(sid::READ_MEMORY_BY_ADDRESS + sid::POSITIVE_RESPONSE_OFFSET);
                out.extend_from_slice(data);
            }
            Self::SecurityAccessSeed { level, seed } => {
                out.push(sid::SECURITY_ACCESS + sid::POSITIVE_RESPONSE_OFFSET);
                out.push(*level);
                out.extend_from_slice(seed);
            }
            Self::SecurityAccessKeyAccepted { level } => {
                out.push(sid::SECURITY_ACCESS + sid::POSITIVE_RESPONSE_OFFSET);
                out.push(*level);
            }
            Self::CommunicationControl { control_type } => {
                out.push(sid::COMMUNICATION_CONTROL + sid::POSITIVE_RESPONSE_OFFSET);
                out.push(*control_type as u8);
            }
            Self::WriteDataByIdentifier { did } => {
                out.push(sid::WRITE_DATA_BY_IDENTIFIER + sid::POSITIVE_RESPONSE_OFFSET);
                out.extend_from_slice(&did.to_be_bytes());
            }
            Self::InputOutputControlByIdentifier {
                did,
                control_param,
                status_record,
            } => {
                out.push(sid::INPUT_OUTPUT_CONTROL_BY_IDENTIFIER + sid::POSITIVE_RESPONSE_OFFSET);
                out.extend_from_slice(&did.to_be_bytes());
                out.push(*control_param as u8);
                out.extend_from_slice(status_record);
            }
            Self::RoutineControl {
                control_type,
                routine_id,
                status_record,
            } => {
                out.push(sid::ROUTINE_CONTROL + sid::POSITIVE_RESPONSE_OFFSET);
                out.push(*control_type as u8);
                out.extend_from_slice(&routine_id.to_be_bytes());
                out.extend_from_slice(status_record);
            }
            Self::RequestDownload {
                max_number_of_block_length,
            } => {
                out.push(sid::REQUEST_DOWNLOAD + sid::POSITIVE_RESPONSE_OFFSET);
                let byte_len = if *max_number_of_block_length <= 0xFFFF {
                    2u8
                } else {
                    4u8
                };
                out.push(byte_len << 4);
                push_be_u32(&mut out, *max_number_of_block_length, byte_len);
            }
            Self::TransferData {
                block_sequence_counter,
                param_record,
            } => {
                out.push(sid::TRANSFER_DATA + sid::POSITIVE_RESPONSE_OFFSET);
                out.push(*block_sequence_counter);
                out.extend_from_slice(param_record);
            }
            Self::RequestTransferExit { param_record } => {
                out.push(sid::REQUEST_TRANSFER_EXIT + sid::POSITIVE_RESPONSE_OFFSET);
                out.extend_from_slice(param_record);
            }
            Self::WriteMemoryByAddress {
                alfid,
                address,
                size,
            } => {
                out.push(sid::WRITE_MEMORY_BY_ADDRESS + sid::POSITIVE_RESPONSE_OFFSET);
                out.push(alfid.to_byte());
                alfid.push_addr_size(&mut out, *address, *size);
            }
            Self::TesterPresent => {
                out.push(sid::TESTER_PRESENT + sid::POSITIVE_RESPONSE_OFFSET);
                out.push(0x00);
            }
            Self::ControlDtcSetting { setting_type } => {
                out.push(sid::CONTROL_DTC_SETTING + sid::POSITIVE_RESPONSE_OFFSET);
                out.push(*setting_type as u8);
            }
            Self::NegativeResponse { request_sid, nrc } => {
                out.push(sid::NEGATIVE_RESPONSE);
                out.push(*request_sid);
                out.push(nrc.code());
            }
        }
        out
    }

    /// Decode wire bytes into a typed `UdsResponse`.
    pub fn decode(bytes: &[u8]) -> FbResult<Self> {
        if bytes.is_empty() {
            return Err(FbError::Diagnostic("empty UDS response PDU".into()));
        }
        match bytes[0] {
            0x50 => {
                if bytes.len() != 6 {
                    return Err(FbError::Diagnostic(format!(
                        "0x50 response expects 6 bytes, got {}",
                        bytes.len()
                    )));
                }
                let session = UdsSession::from_u8(bytes[1]).ok_or_else(|| {
                    FbError::Diagnostic(format!("0x50 unknown session 0x{:02X}", bytes[1]))
                })?;
                let p2_ms = u16::from_be_bytes([bytes[2], bytes[3]]);
                let p2_star_10ms = u16::from_be_bytes([bytes[4], bytes[5]]);
                Ok(Self::DiagnosticSessionControl {
                    session,
                    timings: SessionTimings {
                        p2_ms,
                        p2_star_10ms,
                    },
                })
            }
            0x51 => {
                if bytes.len() < 2 || bytes.len() > 3 {
                    return Err(FbError::Diagnostic(format!(
                        "0x51 response expects 2..=3 bytes, got {}",
                        bytes.len()
                    )));
                }
                let reset_type = ResetType::from_u8(bytes[1]).ok_or_else(|| {
                    FbError::Diagnostic(format!("0x51 unknown reset type 0x{:02X}", bytes[1]))
                })?;
                let power_down_time = bytes.get(2).copied();
                Ok(Self::EcuReset {
                    reset_type,
                    power_down_time,
                })
            }
            0x54 => {
                if bytes.len() != 1 {
                    return Err(FbError::Diagnostic("0x54 expects 1 byte".into()));
                }
                Ok(Self::ClearDiagnosticInformation)
            }
            0x59 => {
                if bytes.len() < 2 {
                    return Err(FbError::Diagnostic("0x59 missing subfunction".into()));
                }
                match bytes[1] {
                    0x01 => {
                        if bytes.len() != 6 {
                            return Err(FbError::Diagnostic("0x59 0x01 expects 6 bytes".into()));
                        }
                        Ok(Self::ReadDtcInformation(
                            ReadDtcResponse::NumberByStatusMask {
                                availability_mask: bytes[2],
                                format_id: bytes[3],
                                count: u16::from_be_bytes([bytes[4], bytes[5]]),
                            },
                        ))
                    }
                    0x02 | 0x0A => {
                        if bytes.len() < 3 || !(bytes.len() - 3).is_multiple_of(4) {
                            return Err(FbError::Diagnostic(format!(
                                "0x59 0x{:02X} invalid length {}",
                                bytes[1],
                                bytes.len()
                            )));
                        }
                        let availability_mask = bytes[2];
                        let mut dtcs = Vec::with_capacity((bytes.len() - 3) / 4);
                        for &[b0, b1, b2, status] in bytes[3..].as_chunks::<4>().0 {
                            let code = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
                            dtcs.push(DtcRecord { code, status });
                        }
                        if bytes[1] == 0x02 {
                            Ok(Self::ReadDtcInformation(ReadDtcResponse::ByStatusMask {
                                availability_mask,
                                dtcs,
                            }))
                        } else {
                            Ok(Self::ReadDtcInformation(ReadDtcResponse::SupportedDtcs {
                                availability_mask,
                                dtcs,
                            }))
                        }
                    }
                    0x04 => {
                        if bytes.len() < 6 {
                            return Err(FbError::Diagnostic("0x59 0x04 truncated".into()));
                        }
                        let dtc = DtcRecord {
                            code: ((bytes[2] as u32) << 16)
                                | ((bytes[3] as u32) << 8)
                                | (bytes[4] as u32),
                            status: bytes[5],
                        };
                        Ok(Self::ReadDtcInformation(
                            ReadDtcResponse::SnapshotByDtcNumber {
                                dtc,
                                raw_records: bytes[6..].to_vec(),
                            },
                        ))
                    }
                    0x06 => {
                        if bytes.len() < 6 {
                            return Err(FbError::Diagnostic("0x59 0x06 truncated".into()));
                        }
                        let dtc = DtcRecord {
                            code: ((bytes[2] as u32) << 16)
                                | ((bytes[3] as u32) << 8)
                                | (bytes[4] as u32),
                            status: bytes[5],
                        };
                        let mut records = Vec::new();
                        if bytes.len() > 6 {
                            records.push(DtcExtDataRecord {
                                record_number: bytes[6],
                                data: bytes[7..].to_vec(),
                            });
                        }
                        Ok(Self::ReadDtcInformation(
                            ReadDtcResponse::ExtDataByDtcNumber { dtc, records },
                        ))
                    }
                    other => Err(FbError::Diagnostic(format!(
                        "0x59 unsupported subfunction 0x{other:02X}"
                    ))),
                }
            }
            0x62 => {
                if bytes.len() < 3 {
                    return Err(FbError::Diagnostic("0x62 response truncated".into()));
                }
                Ok(Self::ReadDataByIdentifier {
                    records: bytes[1..].to_vec(),
                })
            }
            0x63 => Ok(Self::ReadMemoryByAddress {
                data: bytes[1..].to_vec(),
            }),
            0x67 => {
                if bytes.len() < 2 {
                    return Err(FbError::Diagnostic("0x67 missing level".into()));
                }
                let level = bytes[1];
                if level % 2 == 1 {
                    Ok(Self::SecurityAccessSeed {
                        level,
                        seed: bytes[2..].to_vec(),
                    })
                } else {
                    if bytes.len() != 2 {
                        return Err(FbError::Diagnostic(
                            "0x67 sendKey positive response expects 2 bytes".into(),
                        ));
                    }
                    Ok(Self::SecurityAccessKeyAccepted { level })
                }
            }
            0x68 => {
                if bytes.len() != 2 {
                    return Err(FbError::Diagnostic("0x68 expects 2 bytes".into()));
                }
                let control_type = CommControlType::from_u8(bytes[1]).ok_or_else(|| {
                    FbError::Diagnostic(format!("0x68 unknown control type 0x{:02X}", bytes[1]))
                })?;
                Ok(Self::CommunicationControl { control_type })
            }
            0x6E => {
                if bytes.len() != 3 {
                    return Err(FbError::Diagnostic("0x6E expects 3 bytes".into()));
                }
                Ok(Self::WriteDataByIdentifier {
                    did: u16::from_be_bytes([bytes[1], bytes[2]]),
                })
            }
            0x6F => {
                if bytes.len() < 4 {
                    return Err(FbError::Diagnostic("0x6F truncated".into()));
                }
                let did = u16::from_be_bytes([bytes[1], bytes[2]]);
                let control_param = IoControlParam::from_u8(bytes[3]).ok_or_else(|| {
                    FbError::Diagnostic(format!("0x6F unknown control param 0x{:02X}", bytes[3]))
                })?;
                Ok(Self::InputOutputControlByIdentifier {
                    did,
                    control_param,
                    status_record: bytes[4..].to_vec(),
                })
            }
            0x71 => {
                if bytes.len() < 4 {
                    return Err(FbError::Diagnostic("0x71 truncated".into()));
                }
                let control_type = RoutineControlType::from_u8(bytes[1]).ok_or_else(|| {
                    FbError::Diagnostic(format!("0x71 unknown subfunction 0x{:02X}", bytes[1]))
                })?;
                let routine_id = u16::from_be_bytes([bytes[2], bytes[3]]);
                Ok(Self::RoutineControl {
                    control_type,
                    routine_id,
                    status_record: bytes[4..].to_vec(),
                })
            }
            0x74 => {
                if bytes.len() < 3 {
                    return Err(FbError::Diagnostic("0x74 truncated".into()));
                }
                let len_bytes = ((bytes[1] >> 4) & 0x0F) as usize;
                if !(1..=4).contains(&len_bytes) || bytes.len() != 2 + len_bytes {
                    return Err(FbError::Diagnostic(format!(
                        "0x74 invalid lengthFormatIdentifier 0x{:02X} for {} bytes",
                        bytes[1],
                        bytes.len()
                    )));
                }
                let max_number_of_block_length = read_be_u32(&bytes[2..2 + len_bytes]);
                Ok(Self::RequestDownload {
                    max_number_of_block_length,
                })
            }
            0x76 => {
                if bytes.len() < 2 {
                    return Err(FbError::Diagnostic("0x76 truncated".into()));
                }
                Ok(Self::TransferData {
                    block_sequence_counter: bytes[1],
                    param_record: bytes[2..].to_vec(),
                })
            }
            0x77 => Ok(Self::RequestTransferExit {
                param_record: bytes[1..].to_vec(),
            }),
            0x7D => {
                if bytes.len() < 2 {
                    return Err(FbError::Diagnostic("0x7D missing ALFID".into()));
                }
                let alfid = Alfid::from_byte(bytes[1]).ok_or_else(|| {
                    FbError::Diagnostic(format!("0x7D invalid ALFID 0x{:02X}", bytes[1]))
                })?;
                let (address, size, consumed) = alfid.parse_addr_size(&bytes[2..])?;
                if 2 + consumed != bytes.len() {
                    return Err(FbError::Diagnostic("0x7D trailing bytes".into()));
                }
                Ok(Self::WriteMemoryByAddress {
                    alfid,
                    address,
                    size,
                })
            }
            0x7E => {
                if bytes.len() != 2 || bytes[1] != 0x00 {
                    return Err(FbError::Diagnostic(
                        "0x7E invalid TesterPresent response".into(),
                    ));
                }
                Ok(Self::TesterPresent)
            }
            0xC5 => {
                if bytes.len() != 2 {
                    return Err(FbError::Diagnostic("0xC5 expects 2 bytes".into()));
                }
                let setting_type = DtcSettingType::from_u8(bytes[1]).ok_or_else(|| {
                    FbError::Diagnostic(format!("0xC5 unknown setting 0x{:02X}", bytes[1]))
                })?;
                Ok(Self::ControlDtcSetting { setting_type })
            }
            sid::NEGATIVE_RESPONSE => {
                if bytes.len() != 3 {
                    return Err(FbError::Diagnostic(format!(
                        "0x7F NegativeResponse expects 3 bytes, got {}",
                        bytes.len()
                    )));
                }
                let nrc = UdsNrc::from_u8(bytes[2]).ok_or_else(|| {
                    FbError::Diagnostic(format!("unknown UDS NRC 0x{:02X}", bytes[2]))
                })?;
                Ok(Self::NegativeResponse {
                    request_sid: bytes[1],
                    nrc,
                })
            }
            other => Err(FbError::Diagnostic(format!(
                "unsupported UDS response SID 0x{other:02X}"
            ))),
        }
    }
}

/// Decoded typed value of a DID payload using `fb_core::DidDataType`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum DidValue {
    Uint8(u8),
    Uint16(u16),
    Uint32(u32),
    Int16(i16),
    Float32(f32),
    Ascii(String),
    Bytes(Vec<u8>),
    Scaled { raw: i64, physical: f64 },
}

impl DidValue {
    pub fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::Uint8(v) => Some(v as f64),
            Self::Uint16(v) => Some(v as f64),
            Self::Uint32(v) => Some(v as f64),
            Self::Int16(v) => Some(v as f64),
            Self::Float32(v) => Some(v as f64),
            Self::Scaled { physical, .. } => Some(physical),
            Self::Ascii(_) | Self::Bytes(_) => None,
        }
    }

    pub fn format_with_unit(&self, unit: &str) -> String {
        let base = match self {
            Self::Uint8(v) => format!("{v}"),
            Self::Uint16(v) => format!("{v}"),
            Self::Uint32(v) => format!("{v}"),
            Self::Int16(v) => format!("{v}"),
            Self::Float32(v) => format!("{v:.3}"),
            Self::Ascii(s) => format!("\"{s}\""),
            Self::Bytes(b) => encode_hex(b),
            Self::Scaled { physical, .. } => format!("{physical:.2}"),
        };
        if unit.is_empty() {
            base
        } else {
            format!("{base} {unit}")
        }
    }
}

/// Returns the exact expected byte length for fixed-size `DidDataType`s, or `None` for
/// variable-length (`Ascii`, `Bytes`).
pub fn did_fixed_len(data_type: &DidDataType) -> Option<usize> {
    match data_type {
        DidDataType::Uint8 => Some(1),
        DidDataType::Uint16 | DidDataType::Int16 => Some(2),
        DidDataType::Uint32 | DidDataType::Float32 => Some(4),
        DidDataType::Scaled { byte_len, .. } => Some((*byte_len as usize).clamp(1, 8)),
        DidDataType::Ascii | DidDataType::Bytes => None,
    }
}

/// Decode big-endian DID wire bytes into a physical `DidValue`.
pub fn decode_did_value(data_type: &DidDataType, bytes: &[u8]) -> FbResult<DidValue> {
    match data_type {
        DidDataType::Uint8 => {
            if bytes.is_empty() {
                return Err(FbError::Diagnostic("Uint8 DID expects 1 byte".into()));
            }
            Ok(DidValue::Uint8(bytes[0]))
        }
        DidDataType::Uint16 => {
            if bytes.len() < 2 {
                return Err(FbError::Diagnostic("Uint16 DID expects 2 bytes".into()));
            }
            Ok(DidValue::Uint16(u16::from_be_bytes([bytes[0], bytes[1]])))
        }
        DidDataType::Uint32 => {
            if bytes.len() < 4 {
                return Err(FbError::Diagnostic("Uint32 DID expects 4 bytes".into()));
            }
            Ok(DidValue::Uint32(u32::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3],
            ])))
        }
        DidDataType::Int16 => {
            if bytes.len() < 2 {
                return Err(FbError::Diagnostic("Int16 DID expects 2 bytes".into()));
            }
            Ok(DidValue::Int16(i16::from_be_bytes([bytes[0], bytes[1]])))
        }
        DidDataType::Float32 => {
            if bytes.len() < 4 {
                return Err(FbError::Diagnostic("Float32 DID expects 4 bytes".into()));
            }
            Ok(DidValue::Float32(f32::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3],
            ])))
        }
        DidDataType::Ascii => {
            let trimmed = match bytes.iter().position(|&b| b == 0) {
                Some(idx) => &bytes[..idx],
                None => bytes,
            };
            Ok(DidValue::Ascii(
                String::from_utf8_lossy(trimmed).into_owned(),
            ))
        }
        DidDataType::Bytes => Ok(DidValue::Bytes(bytes.to_vec())),
        DidDataType::Scaled {
            byte_len,
            signed,
            factor,
            offset,
        } => {
            let n = (*byte_len as usize).clamp(1, 8);
            if bytes.len() < n {
                return Err(FbError::Diagnostic(format!(
                    "Scaled DID expects {n} bytes, got {}",
                    bytes.len()
                )));
            }
            let mut u = 0u64;
            for &b in &bytes[..n] {
                u = (u << 8) | (b as u64);
            }
            let raw = if *signed && n < 8 {
                fb_codec::sign_extend(u, (n * 8) as u16)
            } else {
                u as i64
            };
            let physical = (raw as f64) * (*factor) + (*offset);
            Ok(DidValue::Scaled { raw, physical })
        }
    }
}

/// Encode a typed `DidValue` into big-endian wire bytes according to `DidDataType`.
pub fn encode_did_value(data_type: &DidDataType, value: &DidValue) -> FbResult<Vec<u8>> {
    match (data_type, value) {
        (DidDataType::Uint8, DidValue::Uint8(v)) => Ok(vec![*v]),
        (DidDataType::Uint16, DidValue::Uint16(v)) => Ok(v.to_be_bytes().to_vec()),
        (DidDataType::Uint32, DidValue::Uint32(v)) => Ok(v.to_be_bytes().to_vec()),
        (DidDataType::Int16, DidValue::Int16(v)) => Ok(v.to_be_bytes().to_vec()),
        (DidDataType::Float32, DidValue::Float32(v)) => Ok(v.to_be_bytes().to_vec()),
        (DidDataType::Ascii, DidValue::Ascii(s)) => Ok(s.as_bytes().to_vec()),
        (DidDataType::Bytes, DidValue::Bytes(b)) => Ok(b.clone()),
        (
            DidDataType::Scaled {
                byte_len,
                signed,
                factor,
                offset,
            },
            val,
        ) => {
            let n = (*byte_len as usize).clamp(1, 8);
            let raw: i64 = match *val {
                DidValue::Scaled { raw, .. } => raw,
                _ => {
                    let phys = val.as_f64().ok_or_else(|| {
                        FbError::Diagnostic("cannot encode non-numeric DidValue as Scaled".into())
                    })?;
                    let f = if *factor == 0.0 { 1.0 } else { *factor };
                    ((phys - *offset) / f).round() as i64
                }
            };
            let raw_u = if *signed {
                raw as u64
            } else {
                raw.max(0) as u64
            };
            let full = raw_u.to_be_bytes();
            Ok(full[8 - n..].to_vec())
        }
        _ => Err(FbError::Diagnostic(format!(
            "mismatched DidDataType {:?} and DidValue {:?}",
            data_type, value
        ))),
    }
}

/// Decode a multi-DID `0x62` payload using known DID definitions from `db`.
pub fn split_multi_did_response(
    records: &[u8],
    expected_dids: &[u16],
    db: &DiagnosticDatabase,
) -> FbResult<Vec<(u16, Vec<u8>)>> {
    let mut out = Vec::with_capacity(expected_dids.len());
    let mut pos = 0usize;
    for (idx, &expected_did) in expected_dids.iter().enumerate() {
        if pos + 2 > records.len() {
            return Err(FbError::Diagnostic(format!(
                "truncated multi-DID response at DID 0x{expected_did:04X}"
            )));
        }
        let wire_did = u16::from_be_bytes([records[pos], records[pos + 1]]);
        if wire_did != expected_did {
            return Err(FbError::Diagnostic(format!(
                "multi-DID response mismatch: expected 0x{expected_did:04X}, got 0x{wire_did:04X}"
            )));
        }
        pos += 2;
        let value_len = if let Some(def) = db.dids.get(&wire_did) {
            if let Some(fixed) = did_fixed_len(&def.data_type) {
                fixed
            } else if idx + 1 == expected_dids.len() {
                records.len().saturating_sub(pos)
            } else {
                // Variable-length DID not at the end: scan for next expected DID marker.
                let next_bytes = expected_dids[idx + 1].to_be_bytes();
                records[pos..]
                    .windows(2)
                    .position(|w| w == next_bytes)
                    .ok_or_else(|| {
                        FbError::Diagnostic(format!(
                            "cannot delimit variable-length DID 0x{wire_did:04X}"
                        ))
                    })?
            }
        } else if idx + 1 == expected_dids.len() {
            records.len().saturating_sub(pos)
        } else {
            return Err(FbError::Diagnostic(format!(
                "unknown length for DID 0x{wire_did:04X} in multi-DID response"
            )));
        };
        if pos + value_len > records.len() {
            return Err(FbError::Diagnostic(format!(
                "truncated data for DID 0x{wire_did:04X}"
            )));
        }
        out.push((wire_did, records[pos..pos + value_len].to_vec()));
        pos += value_len;
    }
    Ok(out)
}

/// Human-readable one-line PDU decoder for trace views and the Diagnostics Console.
/// Never panics on empty, truncated, or corrupted byte slices.
pub fn describe_pdu(pdu: &[u8], db: Option<&DiagnosticDatabase>) -> String {
    if pdu.is_empty() {
        return "<empty PDU>".to_string();
    }
    let s = pdu[0];
    if s == sid::NEGATIVE_RESPONSE {
        if pdu.len() < 3 {
            return format!("NegativeResponse (truncated: {})", encode_hex(pdu));
        }
        let req_sid = pdu[1];
        let nrc_raw = pdu[2];
        let nrc_name = UdsNrc::from_u8(nrc_raw)
            .map(UdsNrc::name)
            .unwrap_or("unknownNRC");
        return format!(
            "NegativeResponse: {} (0x{req_sid:02X}) -> NRC 0x{nrc_raw:02X} ({nrc_name})",
            service_name(req_sid)
        );
    }

    // Try positive response descriptions first
    match s {
        0x50 => {
            if pdu.len() >= 6 {
                let sess = UdsSession::from_u8(pdu[1])
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_else(|| format!("0x{:02X}", pdu[1]));
                let p2 = u16::from_be_bytes([pdu[2], pdu[3]]);
                let p2s = u16::from_be_bytes([pdu[4], pdu[5]]) as u32 * 10;
                return format!("DiagnosticSessionControl+ session={sess} P2={p2}ms P2*={p2s}ms");
            }
        }
        0x51 if pdu.len() >= 2 => {
            let rt = ResetType::from_u8(pdu[1])
                .map(ResetType::name)
                .unwrap_or("Unknown");
            return format!("ECUReset+ {rt}");
        }
        0x54 => return "ClearDiagnosticInformation+ OK".to_string(),
        0x59 if pdu.len() >= 2 => match pdu[1] {
            0x01 if pdu.len() >= 6 => {
                let count = u16::from_be_bytes([pdu[4], pdu[5]]);
                return format!("ReadDTCInformation+ count={count} mask=0x{:02X}", pdu[2]);
            }
            0x02 | 0x0A if pdu.len() >= 3 => {
                let mut parts = Vec::new();
                for &[b0, b1, b2, st] in pdu[3..].as_chunks::<4>().0 {
                    let code = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
                    let j = DtcDef::format_j2012(code);
                    if let Some(def) = db.and_then(|d| d.dtcs.get(&code)) {
                        parts.push(format!("{j}({},0x{st:02X})", def.description));
                    } else {
                        parts.push(format!("{j}(0x{st:02X})"));
                    }
                }
                let kind = if pdu[1] == 0x02 {
                    "active"
                } else {
                    "supported"
                };
                return format!(
                    "ReadDTCInformation+ {kind}[{}]: {}",
                    parts.len(),
                    if parts.is_empty() {
                        "none".to_string()
                    } else {
                        parts.join(", ")
                    }
                );
            }
            0x04 | 0x06 if pdu.len() >= 6 => {
                let code = ((pdu[2] as u32) << 16) | ((pdu[3] as u32) << 8) | (pdu[4] as u32);
                let kind = if pdu[1] == 0x04 {
                    "snapshot"
                } else {
                    "extData"
                };
                return format!(
                    "ReadDTCInformation+ {kind} {} status=0x{:02X} ({}B)",
                    DtcDef::format_j2012(code),
                    pdu[5],
                    pdu.len() - 6
                );
            }
            _ => {}
        },
        0x62 if pdu.len() >= 3 => {
            let did = u16::from_be_bytes([pdu[1], pdu[2]]);
            let val_bytes = &pdu[3..];
            if let Some(def) = db.and_then(|d| d.dids.get(&did)) {
                if let Ok(val) = decode_did_value(&def.data_type, val_bytes) {
                    return format!(
                        "ReadDataByIdentifier+ 0x{did:04X} ({}) = {}",
                        def.name,
                        val.format_with_unit(&def.unit)
                    );
                }
                return format!(
                    "ReadDataByIdentifier+ 0x{did:04X} ({}) raw={}",
                    def.name,
                    encode_hex(val_bytes)
                );
            }
            return format!(
                "ReadDataByIdentifier+ 0x{did:04X} = {}",
                encode_hex(val_bytes)
            );
        }
        0x63 => {
            return format!("ReadMemoryByAddress+ {} bytes", pdu.len().saturating_sub(1));
        }
        0x67 if pdu.len() >= 2 => {
            let lvl = pdu[1];
            if lvl % 2 == 1 {
                return format!("SecurityAccess+ seed(L{lvl})={}", encode_hex(&pdu[2..]));
            }
            return format!("SecurityAccess+ keyAccepted(L{lvl})");
        }
        0x68 if pdu.len() >= 2 => {
            return format!("CommunicationControl+ mode=0x{:02X}", pdu[1]);
        }
        0x6E if pdu.len() >= 3 => {
            let did = u16::from_be_bytes([pdu[1], pdu[2]]);
            let name = db
                .and_then(|d| d.dids.get(&did))
                .map(|d| format!(" ({})", d.name))
                .unwrap_or_default();
            return format!("WriteDataByIdentifier+ 0x{did:04X}{name} OK");
        }
        0x6F if pdu.len() >= 4 => {
            let did = u16::from_be_bytes([pdu[1], pdu[2]]);
            return format!(
                "InputOutputControl+ 0x{did:04X} param=0x{:02X} state={}",
                pdu[3],
                encode_hex(&pdu[4..])
            );
        }
        0x71 if pdu.len() >= 4 => {
            let rid = u16::from_be_bytes([pdu[2], pdu[3]]);
            let rname = db
                .and_then(|d| d.routines.get(&rid))
                .map(|r| format!(" ({})", r.name))
                .unwrap_or_default();
            return format!(
                "RoutineControl+ sub=0x{:02X} 0x{rid:04X}{rname} status={}",
                pdu[1],
                encode_hex(&pdu[4..])
            );
        }
        0x74 if pdu.len() >= 3 => {
            let n = ((pdu[1] >> 4) & 0x0F) as usize;
            if (1..=4).contains(&n) && pdu.len() >= 2 + n {
                let mbl = read_be_u32(&pdu[2..2 + n]);
                return format!("RequestDownload+ maxBlockLen={mbl}");
            }
        }
        0x76 if pdu.len() >= 2 => {
            return format!("TransferData+ bsc={}", pdu[1]);
        }
        0x77 => {
            return format!("RequestTransferExit+ param={}", encode_hex(&pdu[1..]));
        }
        0x7D => {
            return format!("WriteMemoryByAddress+ {}", encode_hex(&pdu[1..]));
        }
        0x7E => return "TesterPresent+ OK".to_string(),
        0xC5 if pdu.len() >= 2 => {
            let st = if pdu[1] == 0x01 { "ON" } else { "OFF" };
            return format!("ControlDTCSetting+ {st}");
        }
        _ => {}
    }

    // Request descriptions
    match s {
        sid::DIAGNOSTIC_SESSION_CONTROL if pdu.len() >= 2 => {
            let spr = (pdu[1] & 0x80) != 0;
            let sub = pdu[1] & 0x7F;
            let sess = UdsSession::from_u8(sub)
                .map(|v| format!("{v:?}"))
                .unwrap_or_else(|| format!("0x{sub:02X}"));
            format!(
                "DiagnosticSessionControl -> {sess}{}",
                if spr { " [suppressPosRsp]" } else { "" }
            )
        }
        sid::ECU_RESET if pdu.len() >= 2 => {
            let spr = (pdu[1] & 0x80) != 0;
            let sub = pdu[1] & 0x7F;
            let rt = ResetType::from_u8(sub)
                .map(ResetType::name)
                .unwrap_or("Unknown");
            format!(
                "ECUReset -> {rt}{}",
                if spr { " [suppressPosRsp]" } else { "" }
            )
        }
        sid::CLEAR_DIAGNOSTIC_INFORMATION if pdu.len() >= 4 => {
            let grp = ((pdu[1] as u32) << 16) | ((pdu[2] as u32) << 8) | (pdu[3] as u32);
            format!("ClearDiagnosticInformation group=0x{grp:06X}")
        }
        sid::READ_DTC_INFORMATION if pdu.len() >= 2 => {
            let sub = pdu[1] & 0x7F;
            format!(
                "ReadDTCInformation sub=0x{sub:02X} {}",
                encode_hex(&pdu[2..])
            )
        }
        sid::READ_DATA_BY_IDENTIFIER if pdu.len() >= 3 => {
            let mut list = Vec::new();
            for &[hi, lo] in pdu[1..].as_chunks::<2>().0 {
                let did = u16::from_be_bytes([hi, lo]);
                if let Some(def) = db.and_then(|d| d.dids.get(&did)) {
                    list.push(format!("0x{did:04X}({})", def.name));
                } else {
                    list.push(format!("0x{did:04X}"));
                }
            }
            format!("ReadDataByIdentifier [{}]", list.join(", "))
        }
        sid::READ_MEMORY_BY_ADDRESS => {
            format!("ReadMemoryByAddress {}", encode_hex(&pdu[1..]))
        }
        sid::SECURITY_ACCESS if pdu.len() >= 2 => {
            let lvl = pdu[1] & 0x7F;
            if lvl % 2 == 1 {
                format!("SecurityAccess requestSeed(L{lvl})")
            } else {
                format!("SecurityAccess sendKey(L{lvl}) {}", encode_hex(&pdu[2..]))
            }
        }
        sid::COMMUNICATION_CONTROL if pdu.len() >= 3 => {
            format!(
                "CommunicationControl ctrl=0x{:02X} comm=0x{:02X}",
                pdu[1] & 0x7F,
                pdu[2]
            )
        }
        sid::WRITE_DATA_BY_IDENTIFIER if pdu.len() >= 3 => {
            let did = u16::from_be_bytes([pdu[1], pdu[2]]);
            let name = db
                .and_then(|d| d.dids.get(&did))
                .map(|d| format!("({})", d.name))
                .unwrap_or_default();
            format!(
                "WriteDataByIdentifier 0x{did:04X}{name} = {}",
                encode_hex(&pdu[3..])
            )
        }
        sid::INPUT_OUTPUT_CONTROL_BY_IDENTIFIER if pdu.len() >= 4 => {
            let did = u16::from_be_bytes([pdu[1], pdu[2]]);
            format!(
                "InputOutputControl 0x{did:04X} param=0x{:02X} {}",
                pdu[3],
                encode_hex(&pdu[4..])
            )
        }
        sid::ROUTINE_CONTROL if pdu.len() >= 4 => {
            let rid = u16::from_be_bytes([pdu[2], pdu[3]]);
            let rname = db
                .and_then(|d| d.routines.get(&rid))
                .map(|r| format!("({})", r.name))
                .unwrap_or_default();
            format!(
                "RoutineControl sub=0x{:02X} 0x{rid:04X}{rname}",
                pdu[1] & 0x7F
            )
        }
        sid::REQUEST_DOWNLOAD if pdu.len() >= 3 => {
            if let Some(alfid) = Alfid::from_byte(pdu[2])
                && let Ok((addr, size, _)) = alfid.parse_addr_size(&pdu[3..])
            {
                return format!("RequestDownload addr=0x{addr:08X} size={size}B");
            }
            format!("RequestDownload {}", encode_hex(&pdu[1..]))
        }
        sid::TRANSFER_DATA if pdu.len() >= 2 => {
            format!("TransferData bsc={} ({}B)", pdu[1], pdu.len() - 2)
        }
        sid::REQUEST_TRANSFER_EXIT => {
            format!("RequestTransferExit {}", encode_hex(&pdu[1..]))
        }
        sid::WRITE_MEMORY_BY_ADDRESS => {
            format!("WriteMemoryByAddress ({}B)", pdu.len().saturating_sub(1))
        }
        sid::TESTER_PRESENT => {
            let spr = pdu.get(1).is_some_and(|b| (b & 0x80) != 0);
            format!(
                "TesterPresent{}",
                if spr { " [suppressPosRsp]" } else { "" }
            )
        }
        sid::CONTROL_DTC_SETTING if pdu.len() >= 2 => {
            let sub = pdu[1] & 0x7F;
            let st = match sub {
                0x01 => "ON",
                0x02 => "OFF",
                _ => "?",
            };
            format!("ControlDTCSetting {st}")
        }
        _ => format!("{} [{}]", service_name(s), encode_hex(pdu)),
    }
}

/// Format bytes as uppercase hex string without spaces (e.g. `1003`).
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut s, "{b:02X}");
    }
    s
}

/// Decode hex string (ignoring whitespace, `0x` prefixes, and underscores) into bytes.
pub fn decode_hex(input: &str) -> FbResult<Vec<u8>> {
    let cleaned: String = input
        .replace("0x", "")
        .replace("0X", "")
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_' && *c != ':' && *c != '-')
        .collect();
    if !cleaned.len().is_multiple_of(2) {
        return Err(FbError::Diagnostic(format!(
            "odd-length hex string: '{input}'"
        )));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])
            .ok_or_else(|| FbError::Diagnostic(format!("invalid hex char in '{input}'")))?;
        let lo = hex_nibble(bytes[i + 1])
            .ok_or_else(|| FbError::Diagnostic(format!("invalid hex char in '{input}'")))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Standard IEEE 802.3 CRC-32 (reflected polynomial `0xEDB88320`).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

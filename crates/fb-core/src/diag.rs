use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[repr(u8)]
pub enum UdsSession {
    #[default]
    Default = 0x01,
    Programming = 0x02,
    Extended = 0x03,
    SafetySystem = 0x04,
}

impl UdsSession {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Default),
            0x02 => Some(Self::Programming),
            0x03 => Some(Self::Extended),
            0x04 => Some(Self::SafetySystem),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum UdsNrc {
    GeneralReject = 0x10,
    ServiceNotSupported = 0x11,
    SubFunctionNotSupported = 0x12,
    IncorrectMessageLengthOrInvalidFormat = 0x13,
    ResponseTooLong = 0x14,
    BusyRepeatRequest = 0x21,
    ConditionsNotCorrect = 0x22,
    RequestSequenceError = 0x24,
    RequestOutOfRange = 0x31,
    SecurityAccessDenied = 0x33,
    InvalidKey = 0x35,
    ExceededNumberOfAttempts = 0x36,
    RequiredTimeDelayNotExpired = 0x37,
    UploadDownloadNotAccepted = 0x70,
    TransferDataSuspended = 0x71,
    GeneralProgrammingFailure = 0x72,
    WrongBlockSequenceCounter = 0x73,
    RequestCorrectlyReceivedResponsePending = 0x78,
    SubFunctionNotSupportedInActiveSession = 0x7E,
    ServiceNotSupportedInActiveSession = 0x7F,
}

impl UdsNrc {
    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x10 => Some(Self::GeneralReject),
            0x11 => Some(Self::ServiceNotSupported),
            0x12 => Some(Self::SubFunctionNotSupported),
            0x13 => Some(Self::IncorrectMessageLengthOrInvalidFormat),
            0x14 => Some(Self::ResponseTooLong),
            0x21 => Some(Self::BusyRepeatRequest),
            0x22 => Some(Self::ConditionsNotCorrect),
            0x24 => Some(Self::RequestSequenceError),
            0x31 => Some(Self::RequestOutOfRange),
            0x33 => Some(Self::SecurityAccessDenied),
            0x35 => Some(Self::InvalidKey),
            0x36 => Some(Self::ExceededNumberOfAttempts),
            0x37 => Some(Self::RequiredTimeDelayNotExpired),
            0x70 => Some(Self::UploadDownloadNotAccepted),
            0x71 => Some(Self::TransferDataSuspended),
            0x72 => Some(Self::GeneralProgrammingFailure),
            0x73 => Some(Self::WrongBlockSequenceCounter),
            0x78 => Some(Self::RequestCorrectlyReceivedResponsePending),
            0x7E => Some(Self::SubFunctionNotSupportedInActiveSession),
            0x7F => Some(Self::ServiceNotSupportedInActiveSession),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::GeneralReject => "generalReject",
            Self::ServiceNotSupported => "serviceNotSupported",
            Self::SubFunctionNotSupported => "subFunctionNotSupported",
            Self::IncorrectMessageLengthOrInvalidFormat => "incorrectMessageLengthOrInvalidFormat",
            Self::ResponseTooLong => "responseTooLong",
            Self::BusyRepeatRequest => "busyRepeatRequest",
            Self::ConditionsNotCorrect => "conditionsNotCorrect",
            Self::RequestSequenceError => "requestSequenceError",
            Self::RequestOutOfRange => "requestOutOfRange",
            Self::SecurityAccessDenied => "securityAccessDenied",
            Self::InvalidKey => "invalidKey",
            Self::ExceededNumberOfAttempts => "exceededNumberOfAttempts",
            Self::RequiredTimeDelayNotExpired => "requiredTimeDelayNotExpired",
            Self::UploadDownloadNotAccepted => "uploadDownloadNotAccepted",
            Self::TransferDataSuspended => "transferDataSuspended",
            Self::GeneralProgrammingFailure => "generalProgrammingFailure",
            Self::WrongBlockSequenceCounter => "wrongBlockSequenceCounter",
            Self::RequestCorrectlyReceivedResponsePending => {
                "requestCorrectlyReceivedResponsePending"
            }
            Self::SubFunctionNotSupportedInActiveSession => {
                "subFunctionNotSupportedInActiveSession"
            }
            Self::ServiceNotSupportedInActiveSession => "serviceNotSupportedInActiveSession",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DidDataType {
    Uint8,
    Uint16,
    Uint32,
    Int16,
    Float32,
    Ascii,
    Bytes,
    Scaled {
        byte_len: u8,
        signed: bool,
        factor: f64,
        offset: f64,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DidDef {
    pub id: u16,
    pub name: String,
    pub data_type: DidDataType,
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub read_sessions: Vec<UdsSession>,
    #[serde(default)]
    pub write_sessions: Vec<UdsSession>,
    #[serde(default)]
    pub write_security_level: u8,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtcDef {
    pub code: u32,
    pub display_code: String,
    pub description: String,
    #[serde(default)]
    pub severity: u8,
}

impl DtcDef {
    /// Formats a 24-bit ISO 14229 DTC integer into SAE J2012 string (e.g. `0x010412` -> `P0104-12`).
    pub fn format_j2012(code: u32) -> String {
        let high = ((code >> 16) & 0xFF) as u8;
        let mid = ((code >> 8) & 0xFF) as u8;
        let ftb = (code & 0xFF) as u8;
        let prefix = match high >> 6 {
            0 => 'P',
            1 => 'C',
            2 => 'B',
            _ => 'U',
        };
        let d1 = (high >> 4) & 0x03;
        let d2 = high & 0x0F;
        let d3 = (mid >> 4) & 0x0F;
        let d4 = mid & 0x0F;
        format!("{prefix}{d1}{d2:X}{d3:X}{d4:X}-{ftb:02X}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutineDef {
    pub id: u16,
    pub name: String,
    #[serde(default)]
    pub allowed_sessions: Vec<UdsSession>,
    #[serde(default)]
    pub required_security_level: u8,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct DiagnosticDatabase {
    #[serde(default)]
    pub ecu_name: String,
    #[serde(default = "default_tx_id")]
    pub tx_id: u32,
    #[serde(default = "default_rx_id")]
    pub rx_id: u32,
    #[serde(default)]
    pub extended_id: bool,
    #[serde(default)]
    pub dids: BTreeMap<u16, DidDef>,
    #[serde(default)]
    pub dtcs: BTreeMap<u32, DtcDef>,
    #[serde(default)]
    pub routines: BTreeMap<u16, RoutineDef>,
}

fn default_tx_id() -> u32 {
    0x7E0
}
fn default_rx_id() -> u32 {
    0x7E8
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagExchange {
    pub timestamp_ns: u64,
    pub tx_id: u32,
    pub rx_id: u32,
    pub request: Vec<u8>,
    pub response: Vec<u8>,
    pub service_name: String,
    pub positive: bool,
    #[serde(default)]
    pub nrc: Option<UdsNrc>,
    pub summary: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dtc_j2012_formatting_all_prefixes() {
        assert_eq!(DtcDef::format_j2012(0x012345), "P0123-45");
        assert_eq!(DtcDef::format_j2012(0x410011), "C0100-11");
        assert_eq!(DtcDef::format_j2012(0x92AB02), "B12AB-02");
        assert_eq!(DtcDef::format_j2012(0xC10087), "U0100-87");
    }

    #[test]
    fn uds_nrc_roundtrip() {
        for nrc in [
            UdsNrc::ServiceNotSupported,
            UdsNrc::SecurityAccessDenied,
            UdsNrc::InvalidKey,
            UdsNrc::ExceededNumberOfAttempts,
            UdsNrc::WrongBlockSequenceCounter,
        ] {
            assert_eq!(UdsNrc::from_u8(nrc.code()), Some(nrc));
        }
    }
}

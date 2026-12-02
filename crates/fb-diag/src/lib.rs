//! **Fieldbench Engine 3 (`fb-diag`)** — ISO 14229-1 UDS Client & Virtual ECU Server,
//! ISO 15765-2 Classic CAN & CAN-FD ISO-TP Framing, SAE J1979 OBD-II Decoder & Responder,
//! ASAM MCD-1 XCP-on-CAN Calibration & DAQ Engine, and Declarative Diagnostic Sequencer.
//!
//! 100% deterministic and WASM32-compatible.

pub mod client;
pub mod ecu;
pub mod obd2;
pub mod sequence;
pub mod uds_pdu;
pub mod xcp;

pub use client::{
    DiagTransport, DirectEcuTransport, FlashReport, IsoTpConfig, IsoTpEcuTransport, UdsClient,
    frame_uds_request, make_flow_control_frame, reassemble_uds_frames, round_can_fd_len,
};
pub use ecu::{
    DEFAULT_FLASH_BASE, DEFAULT_FLASH_SIZE, DEFAULT_RAM_BASE, DEFAULT_RAM_SIZE,
    DEFAULT_S3_TIMEOUT_NS, DEFAULT_SECURITY_DELAY_NS, DownloadState, RoutineHandler,
    RoutineRuntimeState, SecurityAlgo, StoredDtc, VirtualEcu, XorRotateSecurityAlgo, did, routine,
};
pub use fb_core::{
    DiagExchange, DiagnosticDatabase, DidDataType, DidDef, DtcDef, RoutineDef, UdsNrc, UdsSession,
};
pub use obd2::{
    OBD_FUNCTIONAL_TX_ID, OBD_PRIMARY_RX_ID, OBD_PRIMARY_TX_ID, ObdDecodedPid, ObdPidDef,
    ObdResponse, PidFormula, STANDARD_OBD_PIDS, VirtualObdResponder, decode_obd_response,
    decode_supported_pids_mask, encode_supported_pids_mask, format_obd_dtc,
    is_supported_pids_query, mode as obd_mode, parse_obd_dtc, pid_definition,
};
pub use sequence::{DiagSequence, DiagSequenceReport, DiagSequencer, DiagStep, DiagStepResult};
pub use uds_pdu::{
    Alfid, CommControlType, DidValue, DtcExtDataRecord, DtcRecord, DtcSettingType,
    DtcSnapshotRecord, DtcStatusMask, IoControlParam, ReadDtcRequest, ReadDtcResponse, ResetType,
    RoutineControlType, SessionTimings, UdsRequest, UdsResponse, crc32_ieee, decode_did_value,
    decode_hex, describe_pdu, did_fixed_len, encode_did_value, encode_hex, has_subfunction,
    service_name, sid, split_multi_did_response,
};
pub use xcp::{
    DaqList, DecodedDaqDto, Odt, OdtEntry, XCP_CHECKSUM_CRC32, XcpCommModeInfo, XcpConnectInfo,
    XcpError, XcpMaster, XcpSlave, XcpStatus, xcp_cmd, xcp_pid, xcp_resource, xcp_session_status,
};

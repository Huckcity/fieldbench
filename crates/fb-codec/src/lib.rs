//! Fieldbench Engine 2 (`fb-codec`):
//! - Fast bit-exact CAN / CAN-FD wire codec (`bits`)
//! - AUTOSAR R22-11 E2E Protection Profiles P01/02/04/05/06/07/11 & exact spec CRCs (`e2e`)
//! - ISO 15765-2 (ISO-TP) multi-frame CAN & CAN-FD transport state machine (`isotp`)
//! - SAE J1939-21 IDs, BAM/CMDT multi-packet transport & DM1/DM2 DTC codec (`j1939`)
//! - Automotive Ethernet SOME/IP, SOME/IP-SD & ISO 13400-2 DoIP codecs (`someip`)
//! - Native binary & ASCII trace/measurement logs: ASC, Candump, TRC, BLF, ASAM MDF4, PCAPNG, CSV/JSONL (`logs`)
//! - Indexed columnar `SignalStore` with O(log N) min/max mipmap pyramids & bus telemetry (`store`)
//!
//! Frozen spine surface preserved verbatim at crate root:
//! `unpack_raw_u64`, `pack_raw_u64`, `sign_extend`, `decode_signal`, `encode_signal`,
//! `decode_frame_with_msg`, `decode_frame`, `encode_frame`, `extract_signal_series`.

pub mod bits;
pub mod e2e;
pub mod isotp;
pub mod j1939;
pub mod logs;
pub mod someip;
pub mod store;

// Re-export frozen spine functions & fast codec API at crate root
pub use bits::{
    CompiledDatabase, EncodeMode, check_signal_range, decode_frame, decode_frame_with_e2e,
    decode_frame_with_e2e_stateless, decode_frame_with_msg, decode_signal, encode_frame,
    encode_frame_with_mode, encode_signal, encode_signal_with_mode, extract_signal_series,
    pack_raw_bits, pack_raw_u64, raw_to_physical, sign_extend, unpack_raw_bits, unpack_raw_u64,
};

// Re-export primary domain types for ergonomic downstream usage
pub use e2e::{
    E2eCheckResult, E2eCheckStatus, E2eChecker, E2eDataIdMode, E2eProtector, autosar_crc8,
    check_e2e_stateless, counter_delta, crc8_h2f, crc8_sae_j1850, crc16_ccitt_false, crc32_p4,
    crc64_ecma, profile_counter_modulus,
};
pub use isotp::{
    FlowStatus, IsoTpAddressing, IsoTpConfig, IsoTpEndpoint, IsoTpError, IsoTpEvent, IsoTpRouter,
    can_fd_pad_len, ns_to_st_min, roundtrip_isotp, st_min_to_ns,
};
pub use j1939::{
    DmLampStatus, DmMessage, FlashState, J1939Dtc, J1939Event, J1939Id, J1939Transport,
    J1939TransportMode, LampState, decode_dm1_dm2, encode_bam, encode_dm1_dm2,
    roundtrip_j1939_cmdt,
};
pub use logs::{
    BlfWriteOptions, LogFormat, Mf4WriteOptions, detect_and_read_log, detect_log_format, read_asc,
    read_blf, read_candump, read_frames_csv, read_jsonl, read_mf4_can, read_mf4_signals,
    read_pcapng, read_trc, write_asc, write_blf, write_blf_with_options, write_candump,
    write_decoded_csv, write_frames_csv, write_jsonl, write_mf4_can, write_mf4_can_with_options,
    write_mf4_signals, write_mf4_signals_with_options, write_pcapng, write_trc, write_trc_v1_1,
};
pub use someip::{
    DoIpMessage, DoIpPayload, SomeIpMessageType, SomeIpPacket, SomeIpReturnCode, SomeIpSdEntry,
    SomeIpSdEntryType, SomeIpSdOption, SomeIpSdPayload,
};
pub use store::{BusLoadStats, ColumnarSignal, FrameIdStats, MinMaxPyramid, SignalStore};

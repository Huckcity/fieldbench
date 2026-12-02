//! Unit & integration tests for ISO 14229-1 PDU wire codec, DID physical value codec,
//! human-readable trace decoder, CRC-32, and ISO 15765-2 Classic CAN / CAN-FD ISO-TP framing.

use fb_core::{BusFrame, DidDataType, FrameDir, UdsNrc, UdsSession};
use fb_diag::{
    Alfid, CommControlType, DidValue, DtcExtDataRecord, DtcRecord, DtcSettingType, DtcStatusMask,
    IoControlParam, IsoTpConfig, ReadDtcRequest, ReadDtcResponse, ResetType, RoutineControlType,
    SessionTimings, UdsRequest, UdsResponse, VirtualEcu, crc32_ieee, decode_did_value, decode_hex,
    describe_pdu, did, encode_did_value, encode_hex, frame_uds_request, has_subfunction,
    make_flow_control_frame, reassemble_uds_frames, round_can_fd_len, service_name, sid,
    split_multi_did_response,
};

#[test]
fn uds_request_roundtrip_all_17_services() {
    let cases: Vec<UdsRequest> = vec![
        UdsRequest::DiagnosticSessionControl {
            session: UdsSession::Extended,
            suppress_pos_rsp: false,
        },
        UdsRequest::DiagnosticSessionControl {
            session: UdsSession::Programming,
            suppress_pos_rsp: true,
        },
        UdsRequest::EcuReset {
            reset_type: ResetType::Hard,
            suppress_pos_rsp: false,
        },
        UdsRequest::EcuReset {
            reset_type: ResetType::Soft,
            suppress_pos_rsp: true,
        },
        UdsRequest::ClearDiagnosticInformation {
            group_of_dtc: 0xFFFFFF,
        },
        UdsRequest::ReadDtcInformation {
            request: ReadDtcRequest::ReportNumberByStatusMask { status_mask: 0x09 },
            suppress_pos_rsp: false,
        },
        UdsRequest::ReadDtcInformation {
            request: ReadDtcRequest::ReportByStatusMask { status_mask: 0xFF },
            suppress_pos_rsp: false,
        },
        UdsRequest::ReadDtcInformation {
            request: ReadDtcRequest::ReportSnapshotByDtcNumber {
                dtc: 0x0A804B,
                record_number: 0x01,
            },
            suppress_pos_rsp: false,
        },
        UdsRequest::ReadDtcInformation {
            request: ReadDtcRequest::ReportExtDataByDtcNumber {
                dtc: 0x0AA600,
                record_number: 0xFF,
            },
            suppress_pos_rsp: false,
        },
        UdsRequest::ReadDtcInformation {
            request: ReadDtcRequest::ReportSupportedDtcs,
            suppress_pos_rsp: true,
        },
        UdsRequest::ReadDataByIdentifier {
            dids: vec![0xF190, 0xD001, 0xD003],
        },
        UdsRequest::ReadMemoryByAddress {
            alfid: Alfid::new(4, 2).unwrap(),
            address: 0x2000_0100,
            size: 64,
        },
        UdsRequest::SecurityAccessRequestSeed {
            level: 0x01,
            data_record: vec![],
            suppress_pos_rsp: false,
        },
        UdsRequest::SecurityAccessSendKey {
            level: 0x02,
            key: vec![0xDE, 0xAD, 0xBE, 0xEF],
            suppress_pos_rsp: false,
        },
        UdsRequest::CommunicationControl {
            control_type: CommControlType::DisableRxAndTx,
            comm_type: 0x01,
            suppress_pos_rsp: true,
        },
        UdsRequest::WriteDataByIdentifier {
            did: 0xD020,
            data: vec![0x01, 0x2C],
        },
        UdsRequest::InputOutputControlByIdentifier {
            did: 0xD010,
            control_param: IoControlParam::ShortTermAdjustment,
            control_state: vec![0x50],
        },
        UdsRequest::RoutineControl {
            control_type: RoutineControlType::Start,
            routine_id: 0xFF00,
            option_record: vec![0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00],
            suppress_pos_rsp: false,
        },
        UdsRequest::RequestDownload {
            data_format_id: 0x00,
            alfid: Alfid::U32_U32,
            address: 0x0800_0000,
            size: 65536,
        },
        UdsRequest::TransferData {
            block_sequence_counter: 0xFF,
            data: vec![0xAA; 16],
        },
        UdsRequest::RequestTransferExit {
            param_record: vec![0x12, 0x34, 0x56, 0x78],
        },
        UdsRequest::WriteMemoryByAddress {
            alfid: Alfid::new(4, 1).unwrap(),
            address: 0x2000_0010,
            size: 4,
            data: vec![1, 2, 3, 4],
        },
        UdsRequest::TesterPresent {
            suppress_pos_rsp: true,
        },
        UdsRequest::ControlDtcSetting {
            setting_type: DtcSettingType::Off,
            option_record: vec![],
            suppress_pos_rsp: false,
        },
    ];

    for req in cases {
        let wire = req.encode();
        assert_eq!(wire[0], req.sid());
        let back = UdsRequest::decode(&wire).expect("request decode");
        assert_eq!(back, req);
    }
}

#[test]
fn uds_response_roundtrip_all_variants() {
    let cases: Vec<UdsResponse> = vec![
        UdsResponse::DiagnosticSessionControl {
            session: UdsSession::Extended,
            timings: SessionTimings {
                p2_ms: 50,
                p2_star_10ms: 500,
            },
        },
        UdsResponse::EcuReset {
            reset_type: ResetType::Hard,
            power_down_time: None,
        },
        UdsResponse::EcuReset {
            reset_type: ResetType::EnableRapidPowerShutDown,
            power_down_time: Some(5),
        },
        UdsResponse::ClearDiagnosticInformation,
        UdsResponse::ReadDtcInformation(ReadDtcResponse::NumberByStatusMask {
            availability_mask: 0xFF,
            format_id: 0x01,
            count: 3,
        }),
        UdsResponse::ReadDtcInformation(ReadDtcResponse::ByStatusMask {
            availability_mask: 0xFF,
            dtcs: vec![
                DtcRecord {
                    code: 0x0A804B,
                    status: 0x0B,
                },
                DtcRecord {
                    code: 0x0AA600,
                    status: 0x89,
                },
            ],
        }),
        UdsResponse::ReadDtcInformation(ReadDtcResponse::SnapshotByDtcNumber {
            dtc: DtcRecord {
                code: 0x0A804B,
                status: 0x0B,
            },
            raw_records: vec![0x01, 0x01, 0xD0, 0x01, 0x0F, 0x7C],
        }),
        UdsResponse::ReadDtcInformation(ReadDtcResponse::ExtDataByDtcNumber {
            dtc: DtcRecord {
                code: 0x0A804B,
                status: 0x0B,
            },
            records: vec![DtcExtDataRecord {
                record_number: 0x01,
                data: vec![0x04, 0x0C, 0x02],
            }],
        }),
        UdsResponse::ReadDtcInformation(ReadDtcResponse::SupportedDtcs {
            availability_mask: 0xFF,
            dtcs: vec![DtcRecord {
                code: 0xC10087,
                status: 0x00,
            }],
        }),
        UdsResponse::single_did(0xF190, b"5YJEV6000TB000600"),
        UdsResponse::ReadMemoryByAddress {
            data: vec![0x11, 0x22, 0x33, 0x44],
        },
        UdsResponse::SecurityAccessSeed {
            level: 0x01,
            seed: vec![0x12, 0x34, 0x56, 0x78],
        },
        UdsResponse::SecurityAccessKeyAccepted { level: 0x02 },
        UdsResponse::CommunicationControl {
            control_type: CommControlType::EnableRxAndTx,
        },
        UdsResponse::WriteDataByIdentifier { did: 0xD020 },
        UdsResponse::InputOutputControlByIdentifier {
            did: 0xD010,
            control_param: IoControlParam::ShortTermAdjustment,
            status_record: vec![0x64],
        },
        UdsResponse::RoutineControl {
            control_type: RoutineControlType::Start,
            routine_id: 0x0201,
            status_record: vec![0x01, 0x00],
        },
        UdsResponse::RequestDownload {
            max_number_of_block_length: 4096,
        },
        UdsResponse::TransferData {
            block_sequence_counter: 0x00,
            param_record: vec![],
        },
        UdsResponse::RequestTransferExit {
            param_record: vec![0xCB, 0xF4, 0x39, 0x26],
        },
        UdsResponse::WriteMemoryByAddress {
            alfid: Alfid::U32_U32,
            address: 0x2000_0000,
            size: 16,
        },
        UdsResponse::TesterPresent,
        UdsResponse::ControlDtcSetting {
            setting_type: DtcSettingType::On,
        },
        UdsResponse::NegativeResponse {
            request_sid: sid::SECURITY_ACCESS,
            nrc: UdsNrc::InvalidKey,
        },
    ];

    for rsp in cases {
        let wire = rsp.encode();
        let back = UdsResponse::decode(&wire).expect("response decode");
        assert_eq!(back, rsp);
    }
}

#[test]
fn alfid_encoding_all_valid_sizes_and_rejections() {
    for addr_len in 1..=4u8 {
        for size_len in 1..=4u8 {
            let a = Alfid::new(addr_len, size_len).unwrap();
            let b = a.to_byte();
            assert_eq!(Alfid::from_byte(b), Some(a));
            let addr = (1u32 << (addr_len * 8 - 1)) - 1;
            let size = (1u32 << (size_len * 8 - 1)) - 1;
            let mut buf = Vec::new();
            a.push_addr_size(&mut buf, addr, size);
            assert_eq!(buf.len(), (addr_len + size_len) as usize);
            let (d_addr, d_size, used) = a.parse_addr_size(&buf).unwrap();
            assert_eq!((d_addr, d_size, used), (addr, size, buf.len()));
        }
    }
    assert_eq!(Alfid::from_byte(0x00), None);
    assert_eq!(Alfid::from_byte(0x04), None);
    assert_eq!(Alfid::from_byte(0x40), None);
    assert_eq!(Alfid::from_byte(0x54), None);
    assert!(Alfid::new(0, 4).is_err());
    assert!(Alfid::new(4, 5).is_err());
}

#[test]
fn did_value_decode_encode_all_data_types() {
    // Uint8
    let b = encode_did_value(&DidDataType::Uint8, &DidValue::Uint8(0x5A)).unwrap();
    assert_eq!(b, vec![0x5A]);
    assert_eq!(
        decode_did_value(&DidDataType::Uint8, &b).unwrap(),
        DidValue::Uint8(0x5A)
    );

    // Uint16
    let b = encode_did_value(&DidDataType::Uint16, &DidValue::Uint16(0x1234)).unwrap();
    assert_eq!(b, vec![0x12, 0x34]);
    assert_eq!(
        decode_did_value(&DidDataType::Uint16, &b).unwrap(),
        DidValue::Uint16(0x1234)
    );

    // Uint32
    let b = encode_did_value(&DidDataType::Uint32, &DidValue::Uint32(0xDEAD_BEEF)).unwrap();
    assert_eq!(
        decode_did_value(&DidDataType::Uint32, &b).unwrap(),
        DidValue::Uint32(0xDEAD_BEEF)
    );

    // Int16 negative
    let b = encode_did_value(&DidDataType::Int16, &DidValue::Int16(-1234)).unwrap();
    assert_eq!(
        decode_did_value(&DidDataType::Int16, &b).unwrap(),
        DidValue::Int16(-1234)
    );

    // Float32
    let b = encode_did_value(&DidDataType::Float32, &DidValue::Float32(42.5)).unwrap();
    assert_eq!(
        decode_did_value(&DidDataType::Float32, &b).unwrap(),
        DidValue::Float32(42.5)
    );

    // Ascii with NUL trimming
    let val = decode_did_value(&DidDataType::Ascii, b"EV600\0\0").unwrap();
    assert_eq!(val, DidValue::Ascii("EV600".into()));
    assert_eq!(val.format_with_unit(""), "\"EV600\"");

    // Bytes
    let b = encode_did_value(&DidDataType::Bytes, &DidValue::Bytes(vec![1, 2, 3])).unwrap();
    assert_eq!(
        decode_did_value(&DidDataType::Bytes, &b).unwrap(),
        DidValue::Bytes(vec![1, 2, 3])
    );

    // Signed Scaled (-42.5 A)
    let dt_signed = DidDataType::Scaled {
        byte_len: 2,
        signed: true,
        factor: 0.1,
        offset: 0.0,
    };
    let b = encode_did_value(
        &dt_signed,
        &DidValue::Scaled {
            raw: -425,
            physical: -42.5,
        },
    )
    .unwrap();
    let decoded = decode_did_value(&dt_signed, &b).unwrap();
    assert_eq!(decoded.as_f64().unwrap(), -42.5);
    assert_eq!(decoded.format_with_unit("A"), "-42.50 A");

    // Unsigned Scaled with offset (temp 34 degC -> raw 74)
    let dt_temp = DidDataType::Scaled {
        byte_len: 1,
        signed: false,
        factor: 1.0,
        offset: -40.0,
    };
    let decoded = decode_did_value(&dt_temp, &[74]).unwrap();
    assert_eq!(decoded.as_f64().unwrap(), 34.0);
}

#[test]
fn multi_did_response_splitting_with_database() {
    let ecu = VirtualEcu::ev600_bms();
    let mut records = Vec::new();
    records.extend_from_slice(&did::BMS_PACK_VOLTAGE.to_be_bytes());
    records.extend_from_slice(&3964u16.to_be_bytes());
    records.extend_from_slice(&did::BMS_MAX_CELL_TEMP.to_be_bytes());
    records.push(74);
    records.extend_from_slice(&did::VIN.to_be_bytes());
    records.extend_from_slice(b"5YJEV6000TB000600");

    let split = split_multi_did_response(
        &records,
        &[did::BMS_PACK_VOLTAGE, did::BMS_MAX_CELL_TEMP, did::VIN],
        ecu.database(),
    )
    .unwrap();
    assert_eq!(split.len(), 3);
    assert_eq!(
        split[0],
        (did::BMS_PACK_VOLTAGE, 3964u16.to_be_bytes().to_vec())
    );
    assert_eq!(split[1], (did::BMS_MAX_CELL_TEMP, vec![74]));
    assert_eq!(split[2], (did::VIN, b"5YJEV6000TB000600".to_vec()));
}

#[test]
fn describe_pdu_renders_human_readable_requests_and_responses() {
    let ecu = VirtualEcu::ev600_bms();
    let db = ecu.database();

    assert_eq!(describe_pdu(&[], None), "<empty PDU>");
    assert!(describe_pdu(&[0x10, 0x03], Some(db)).contains("Extended"));
    assert!(describe_pdu(&[0x10, 0x83], Some(db)).contains("suppressPosRsp"));
    assert!(describe_pdu(&[0x50, 0x03, 0x00, 0x32, 0x01, 0xF4], Some(db)).contains("P2=50ms"));
    assert!(describe_pdu(&[0x62, 0xD0, 0x01, 0x0F, 0x7C], Some(db)).contains("396.40 V"));
    assert!(describe_pdu(&[0x7F, 0x27, 0x35], Some(db)).contains("invalidKey"));
    assert!(
        describe_pdu(&[0x59, 0x02, 0xFF, 0x0A, 0x80, 0x4B, 0x0B], Some(db)).contains("P0A80-4B")
    );
    assert!(describe_pdu(&[0x71, 0x01, 0xFF, 0x00, 0x00], Some(db)).contains("EraseMemory"));
    assert_eq!(service_name(0x22), "ReadDataByIdentifier");
    assert_eq!(service_name(0x62), "ReadDataByIdentifier");
    assert!(has_subfunction(sid::TESTER_PRESENT));
    assert!(!has_subfunction(sid::READ_DATA_BY_IDENTIFIER));
}

#[test]
fn crc32_ieee_and_hex_helpers_match_standard_vectors() {
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32_ieee(b""), 0x0000_0000);
    assert_eq!(encode_hex(&[0x10, 0x03, 0xAF]), "1003AF");
    assert_eq!(decode_hex("0x10 0x03_af").unwrap(), vec![0x10, 0x03, 0xAF]);
    assert!(decode_hex("123").is_err());
    assert!(decode_hex("ZZ").is_err());
}

#[test]
fn dtc_status_mask_flags_and_j2012_display() {
    let rec = DtcRecord {
        code: 0x0A804B,
        status: DtcStatusMask::TEST_FAILED
            | DtcStatusMask::CONFIRMED_DTC
            | DtcStatusMask::WARNING_INDICATOR_REQUESTED,
    };
    assert_eq!(rec.display_code(), "P0A80-4B");
    let flags = rec.status_mask().active_flags();
    assert_eq!(
        flags,
        vec!["testFailed", "confirmedDTC", "warningIndicatorRequested"]
    );
    assert!(rec.status_mask().matches(DtcStatusMask::CONFIRMED_DTC));
    assert!(!rec.status_mask().matches(DtcStatusMask::PENDING_DTC));
}

#[test]
fn isotp_classic_can_single_and_multiframe_with_sn_rollover() {
    let cfg = IsoTpConfig::classic_can();

    // Single frame (<= 7 bytes)
    let sf_payload = vec![0x22, 0xF1, 0x90];
    let sf = frame_uds_request(0x7E0, &sf_payload, &cfg, 1000, FrameDir::Tx).unwrap();
    assert_eq!(sf.len(), 1);
    assert_eq!(sf[0].len, 8);
    assert_eq!(sf[0].data[0], 0x03);
    assert_eq!(reassemble_uds_frames(&sf, 0x7E0).unwrap(), sf_payload);

    // Multi-frame (> 120 bytes => > 16 CFs => SN rolls over 15 -> 0 -> 1!)
    let payload: Vec<u8> = (0..150u8).collect();
    let frames = frame_uds_request(0x7E0, &payload, &cfg, 0, FrameDir::Tx).unwrap();
    // FF carries 6 bytes, remaining 144 bytes / 7 = 21 CFs => 22 frames total
    assert_eq!(frames.len(), 22);
    assert_eq!(frames[0].data[0] >> 4, 0x01);
    // Check SN wraps from 0x2F (frame 15) to 0x20 (frame 16) to 0x21 (frame 17)
    assert_eq!(frames[15].data[0], 0x2F);
    assert_eq!(frames[16].data[0], 0x20);
    assert_eq!(frames[17].data[0], 0x21);
    assert_eq!(reassemble_uds_frames(&frames, 0x7E0).unwrap(), payload);
}

#[test]
fn isotp_can_fd_two_byte_sf_and_multiframe_and_32bit_ff_escape() {
    let cfg = IsoTpConfig::can_fd();
    assert_eq!(round_can_fd_len(9), 12);
    assert_eq!(round_can_fd_len(33), 48);
    assert_eq!(round_can_fd_len(62), 64);

    // CAN-FD Single Frame with 2-byte PCI escape (payload 20 bytes -> 22B padded to 24B DLC)
    let sf_fd: Vec<u8> = (0..20u8).collect();
    let frames = frame_uds_request(0x7E4, &sf_fd, &cfg, 0, FrameDir::Tx).unwrap();
    assert_eq!(frames.len(), 1);
    assert!(frames[0].fd);
    assert_eq!(frames[0].len, 24);
    assert_eq!(frames[0].data[0], 0x00);
    assert_eq!(frames[0].data[1], 20);
    assert_eq!(reassemble_uds_frames(&frames, 0x7E4).unwrap(), sf_fd);

    // > 4095 bytes payload exercises ISO 15765-2:2016 32-bit FF escape (0x10 0x00 len32)
    let big_payload: Vec<u8> = (0..5000usize).map(|i| (i * 37) as u8).collect();
    let big_frames = frame_uds_request(0x7E4, &big_payload, &cfg, 0, FrameDir::Tx).unwrap();
    assert_eq!(big_frames[0].data[0], 0x10);
    assert_eq!(big_frames[0].data[1], 0x00);
    assert_eq!(
        u32::from_be_bytes([
            big_frames[0].data[2],
            big_frames[0].data[3],
            big_frames[0].data[4],
            big_frames[0].data[5],
        ]),
        5000
    );
    assert_eq!(
        reassemble_uds_frames(&big_frames, 0x7E4).unwrap(),
        big_payload
    );
}

#[test]
fn isotp_reassembly_ignores_flow_control_and_rejects_bad_sn() {
    let cfg = IsoTpConfig::classic_can();
    let payload: Vec<u8> = (0..30u8).collect();
    let mut frames = frame_uds_request(0x7E0, &payload, &cfg, 0, FrameDir::Tx).unwrap();

    // Interleave FC frame on rx_id AND on tx_id; reassembler must ignore FC frames
    let fc_rx = make_flow_control_frame(0x7E8, 0, 8, 0, &cfg, 100, FrameDir::Rx);
    frames.insert(1, fc_rx);
    assert_eq!(reassemble_uds_frames(&frames, 0x7E0).unwrap(), payload);

    // Corrupt CF #2 sequence number (change SN=2 to SN=5) -> must error
    frames[3].data[0] = 0x25;
    assert!(reassemble_uds_frames(&frames, 0x7E0).is_err());

    // Empty or wrong ID -> must error
    let dummy = BusFrame::can(0, 0, 0x123, &[0x02, 0x10, 0x01]);
    assert!(reassemble_uds_frames(&[dummy], 0x7E0).is_err());
}

#[test]
fn uds_request_decode_rejects_empty_truncated_and_unknown_sids() {
    let invalid: &[&[u8]] = &[
        &[],
        &[0x99, 0x01],
        &[0x10],
        &[0x10, 0x09],
        &[0x10, 0x01, 0x00],
        &[0x11, 0x99],
        &[0x14, 0xFF, 0xFF],
        &[0x19],
        &[0x19, 0x02],
        &[0x19, 0x04, 0x01, 0x02],
        &[0x19, 0x0A, 0x00],
        &[0x22, 0xF1],
        &[0x22, 0xF1, 0x90, 0x00],
        &[0x23, 0x00, 0x01],
        &[0x27, 0x00],
        &[0x28, 0x00],
        &[0x2E, 0xF1, 0x90],
        &[0x2F, 0xD0, 0x10, 0x09],
        &[0x31, 0x01, 0x02],
        &[0x34, 0x00, 0x00],
        &[0x36],
        &[0x3D, 0x11, 0x10, 0x04, 0xAA], // size=4 but only 1 data byte
        &[0x3E, 0x01],
        &[0x85, 0x09],
    ];
    for raw in invalid {
        assert!(
            UdsRequest::decode(raw).is_err(),
            "expected decode error for {raw:02X?}"
        );
    }
}

#[test]
fn uds_response_decode_rejects_empty_truncated_and_unknown_sids() {
    let invalid: &[&[u8]] = &[
        &[],
        &[0xEE, 0x00],
        &[0x50, 0x01, 0x00],
        &[0x51, 0x09],
        &[0x54, 0x00],
        &[0x59, 0x01, 0xFF],
        &[0x59, 0x02, 0xFF, 0x01, 0x02],
        &[0x62, 0xF1],
        &[0x67, 0x02, 0x00],
        &[0x6E, 0xF1],
        &[0x74, 0x20, 0x10],
        &[0x76],
        &[0x7E, 0x01],
        &[0x7F, 0x22],
        &[0x7F, 0x22, 0xFE],
    ];
    for raw in invalid {
        assert!(
            UdsResponse::decode(raw).is_err(),
            "expected response decode error for {raw:02X?}"
        );
    }
}

#[test]
fn did_value_decode_rejects_short_buffers_and_mismatched_encode_types() {
    assert!(decode_did_value(&DidDataType::Uint8, &[]).is_err());
    assert!(decode_did_value(&DidDataType::Uint16, &[0x01]).is_err());
    assert!(decode_did_value(&DidDataType::Uint32, &[0x01, 0x02]).is_err());
    assert!(decode_did_value(&DidDataType::Int16, &[0x01]).is_err());
    assert!(decode_did_value(&DidDataType::Float32, &[0x01, 0x02, 0x03]).is_err());
    assert!(encode_did_value(&DidDataType::Uint16, &DidValue::Ascii("bad".into())).is_err());
}

#[test]
fn did_scaled_4byte_signed_and_unsigned_precision() {
    let dt_s32 = DidDataType::Scaled {
        byte_len: 4,
        signed: true,
        factor: 0.001,
        offset: -10.0,
    };
    let raw = (-50_000i32).to_be_bytes();
    let v = decode_did_value(&dt_s32, &raw).unwrap();
    assert!((v.as_f64().unwrap() - (-60.0)).abs() < 1e-6);

    let re_encoded = encode_did_value(&dt_s32, &DidValue::Float32(-60.0)).unwrap();
    assert_eq!(re_encoded, raw);
}

#[test]
fn isotp_extended_29bit_can_id_framing_and_reassembly() {
    let mut cfg = IsoTpConfig::classic_can();
    cfg.extended_id = true;
    let payload: Vec<u8> = (0..45u8).collect();
    let frames = frame_uds_request(0x18DA_F110, &payload, &cfg, 500, FrameDir::Tx).unwrap();
    assert!(frames.iter().all(|f| f.extended && f.id == 0x18DA_F110));
    assert_eq!(
        reassemble_uds_frames(&frames, 0x18DA_F110).unwrap(),
        payload
    );
}

#[test]
fn isotp_no_padding_exact_dlc_classic_and_can_fd() {
    let mut cfg_can = IsoTpConfig::classic_can();
    cfg_can.pad_byte = None;
    let sf = frame_uds_request(0x7E0, &[0x10, 0x03], &cfg_can, 0, FrameDir::Tx).unwrap();
    assert_eq!(sf[0].len, 3);
    assert_eq!(reassemble_uds_frames(&sf, 0x7E0).unwrap(), vec![0x10, 0x03]);

    let mut cfg_fd = IsoTpConfig::can_fd();
    cfg_fd.pad_byte = None;
    let sf_fd = frame_uds_request(0x7E0, &[0x22, 0xF1, 0x90], &cfg_fd, 0, FrameDir::Tx).unwrap();
    assert_eq!(sf_fd[0].len, 4);
    assert_eq!(
        reassemble_uds_frames(&sf_fd, 0x7E0).unwrap(),
        vec![0x22, 0xF1, 0x90]
    );
}

#[test]
fn isotp_rejects_empty_payload_and_truncated_sf_and_incomplete_cf() {
    let cfg = IsoTpConfig::classic_can();
    assert!(frame_uds_request(0x7E0, &[], &cfg, 0, FrameDir::Tx).is_err());

    // SF declaring 7 bytes in a 3-byte frame -> error
    let trunc_sf = BusFrame::can(0, 0, 0x7E0, &[0x07, 0x10, 0x03]);
    assert!(reassemble_uds_frames(&[trunc_sf], 0x7E0).is_err());

    // FF declaring 20 bytes with no following CFs -> incomplete error
    let orphan_ff = BusFrame::can(0, 0, 0x7E0, &[0x10, 0x14, 1, 2, 3, 4, 5, 6]);
    assert!(reassemble_uds_frames(&[orphan_ff], 0x7E0).is_err());
}

#[test]
fn describe_pdu_all_services_without_database_coverage() {
    let samples: &[&[u8]] = &[
        &[0x11, 0x01],
        &[0x14, 0xFF, 0xFF, 0xFF],
        &[0x19, 0x01, 0xFF],
        &[0x22, 0xF1, 0x90],
        &[0x23, 0x44, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04],
        &[0x27, 0x01],
        &[0x27, 0x02, 0xAA, 0xBB, 0xCC, 0xDD],
        &[0x28, 0x03, 0x01],
        &[0x2E, 0xD0, 0x20, 0x01, 0x2C],
        &[0x2F, 0xD0, 0x10, 0x03, 0x50],
        &[0x31, 0x01, 0x02, 0x01],
        &[
            0x34, 0x00, 0x44, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
        ],
        &[0x36, 0x01, 0xDE, 0xAD],
        &[0x37, 0x12, 0x34, 0x56, 0x78],
        &[
            0x3D, 0x44, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xFF,
        ],
        &[0x3E, 0x80],
        &[0x85, 0x02],
        &[0x51, 0x01],
        &[0x54],
        &[0x59, 0x01, 0xFF, 0x01, 0x00, 0x03],
        &[0x63, 0xAA, 0xBB],
        &[0x67, 0x01, 0x11, 0x22, 0x33, 0x44],
        &[0x67, 0x02],
        &[0x68, 0x03],
        &[0x6E, 0xD0, 0x20],
        &[0x6F, 0xD0, 0x10, 0x03, 0x50],
        &[0x74, 0x20, 0x10, 0x00],
        &[0x76, 0x01],
        &[0x77, 0xCB, 0xF4, 0x39, 0x26],
        &[0x7D, 0x44, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
        &[0x7E, 0x00],
        &[0xC5, 0x02],
    ];
    for pdu in samples {
        let text = describe_pdu(pdu, None);
        assert!(!text.is_empty());
        assert!(!text.contains("UnknownService"));
    }
}

use fb_codec::j1939::{MAX_J1939_TP_SIZE, PGN_DM1, PGN_TP_CM, PGN_TP_DT};
use fb_codec::someip::{
    DOIP_VERSION_2012, DOIP_VERSION_2019, SOMEIP_SD_METHOD_ID, SOMEIP_SD_SERVICE_ID,
};
use fb_codec::{
    DmLampStatus, DmMessage, DoIpMessage, DoIpPayload, FlashState, J1939Dtc, J1939Event, J1939Id,
    J1939Transport, J1939TransportMode, LampState, SomeIpMessageType, SomeIpPacket,
    SomeIpReturnCode, SomeIpSdEntry, SomeIpSdEntryType, SomeIpSdOption, SomeIpSdPayload,
    decode_dm1_dm2, encode_bam, encode_dm1_dm2, roundtrip_j1939_cmdt,
};
use fb_core::BusFrame;

// ============================================================================
// SAE J1939-21 ID, BAM, CMDT & DM1/DM2 Conformance Tests
// ============================================================================

#[test]
fn j1939_id_pdu1_and_pdu2_decomposition_composition() {
    // EEC1: priority=3, PGN=61444 (0x00F004, PDU2), SA=0x00 -> 0x0CF00400
    let eec1 = J1939Id::from_can_id(0x0CF0_0400);
    assert_eq!(eec1.priority, 3);
    assert!(!eec1.edp);
    assert!(!eec1.dp);
    assert_eq!(eec1.pf, 0xF0);
    assert_eq!(eec1.ps, 0x04);
    assert_eq!(eec1.sa, 0x00);
    assert!(eec1.is_pdu2());
    assert!(!eec1.is_pdu1());
    assert_eq!(eec1.pgn(), 61444);
    assert_eq!(eec1.da(), None);
    assert_eq!(eec1.to_can_id(), 0x0CF0_0400);
    assert_eq!(J1939Id::from_pgn(3, 61444, 0x00, None), eec1);

    // TP.CM peer-to-peer: priority=7, PGN=60416 (0x00EC00, PDU1), DA=0x21, SA=0x00 -> 0x1CEC2100
    let tp_cm = J1939Id::from_can_id(0x1CEC_2100);
    assert_eq!(tp_cm.priority, 7);
    assert!(tp_cm.is_pdu1());
    assert_eq!(tp_cm.pgn(), PGN_TP_CM);
    assert_eq!(tp_cm.da(), Some(0x21));
    assert_eq!(tp_cm.sa, 0x00);
    assert_eq!(J1939Id::from_pgn(7, PGN_TP_CM, 0x00, Some(0x21)), tp_cm);
}

#[test]
fn j1939_bam_roundtrip_min_mid_and_max_1785_bytes() {
    for &size in &[9usize, 26, 200, MAX_J1939_TP_SIZE] {
        let payload: Vec<u8> = (0..size).map(|i| ((i * 19 + 5) & 0xFF) as u8).collect();
        let frames = encode_bam(PGN_DM1, 0x00, 6, &payload, 1_000_000, 50_000_000, 0).unwrap();
        assert_eq!(frames.len(), 1 + size.div_ceil(7));

        let mut rx = J1939Transport::passive();
        let mut got = None;
        for f in &frames {
            for ev in rx.on_frame(f, f.timestamp_ns) {
                if let J1939Event::MessageReceived {
                    pgn,
                    sa,
                    da,
                    mode,
                    payload,
                    ..
                } = ev
                {
                    assert_eq!(pgn, PGN_DM1);
                    assert_eq!(sa, 0x00);
                    assert_eq!(da, 0xFF);
                    assert_eq!(mode, J1939TransportMode::Bam);
                    got = Some(payload);
                }
            }
        }
        assert_eq!(got.unwrap(), payload);
    }

    // Invalid BAM lengths (<9 or >1785) must error
    assert!(encode_bam(PGN_DM1, 0, 6, &[1, 2, 3, 4, 5, 6, 7, 8], 0, 0, 0).is_err());
    assert!(encode_bam(PGN_DM1, 0, 6, &vec![0u8; MAX_J1939_TP_SIZE + 1], 0, 0, 0).is_err());
}

#[test]
fn j1939_cmdt_windowed_burst_and_max_1785_bytes() {
    for &(size, burst) in &[(15usize, 2u8), (63, 3), (350, 7), (MAX_J1939_TP_SIZE, 16)] {
        let payload: Vec<u8> = (0..size).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
        let (wire, reassembled) =
            roundtrip_j1939_cmdt(0x00FEEC, 0x00, 0xF9, burst, &payload).unwrap();
        assert_eq!(reassembled, payload);
        // Verify wire trace contains RTS (16), CTS (17), DT, and EndOfMsgAck (19)
        assert!(
            wire.iter()
                .any(|f| J1939Id::from_can_id(f.id).pgn() == PGN_TP_CM && f.data[0] == 16)
        );
        assert!(
            wire.iter()
                .any(|f| J1939Id::from_can_id(f.id).pgn() == PGN_TP_CM && f.data[0] == 17)
        );
        assert!(
            wire.iter()
                .any(|f| J1939Id::from_can_id(f.id).pgn() == PGN_TP_DT)
        );
        assert!(
            wire.iter()
                .any(|f| J1939Id::from_can_id(f.id).pgn() == PGN_TP_CM && f.data[0] == 19)
        );
    }
}

#[test]
fn j1939_cmdt_conn_abort_and_timeout() {
    let mut tx = J1939Transport::node(0x10, 4);
    let _rts = tx
        .start_cmdt_tx(0x00FEEC, 0x20, 6, &[0xAA; 20], 0, 0)
        .unwrap();

    // Inject ConnAbort from responder 0x20 -> 0x10
    let abort_id = J1939Id::from_pgn(7, PGN_TP_CM, 0x20, Some(0x10)).to_can_id();
    let abort_frame = BusFrame::can_ext(
        10_000_000,
        0,
        abort_id,
        &[255, 1, 0xFF, 0xFF, 0xFF, 0xEC, 0xFE, 0x00],
    );
    let evs = tx.on_frame(&abort_frame, 10_000_000);
    assert!(evs.contains(&J1939Event::Aborted {
        pgn: 0x00FEEC,
        sa: 0x20,
        da: 0x10,
        reason: 1
    }));

    // Start new session and verify deterministic timeout via poll(now_ns)
    let _rts2 = tx
        .start_cmdt_tx(0x00FEEC, 0x20, 6, &[0xBB; 20], 100_000_000, 0)
        .unwrap();
    assert!(tx.poll(1_000_000_000).is_empty());
    let timeout_evs = tx.poll(2_000_000_000);
    assert!(
        timeout_evs
            .iter()
            .any(|e| matches!(e, J1939Event::Aborted { reason: 3, .. }))
    );
}

#[test]
fn j1939_dm1_dm2_zero_one_and_multi_dtc_over_bam() {
    // 0 DTCs
    let empty_dm = DmMessage {
        lamps: DmLampStatus::default(),
        dtcs: vec![],
    };
    let enc0 = encode_dm1_dm2(&empty_dm);
    assert_eq!(enc0.len(), 8);
    let dec0 = decode_dm1_dm2(&enc0).unwrap();
    assert_eq!(dec0, empty_dm);

    // 1 DTC with max 19-bit SPN (524287), FMI=31, CM=true, OC=127
    let single_dm = DmMessage {
        lamps: DmLampStatus {
            mil: LampState::On,
            rsl: LampState::Off,
            awl: LampState::On,
            protect: LampState::NotAvailable,
            mil_flash: FlashState::FastFlash,
            rsl_flash: FlashState::Unavailable,
            awl_flash: FlashState::SlowFlash,
            protect_flash: FlashState::Unavailable,
        },
        dtcs: vec![J1939Dtc {
            spn: 524_287,
            fmi: 30, // (spn=524287, fmi=31, cm=true, oc=127) == 0xFFFFFFFF Not-Available sentinel in J1939-73
            cm: true,
            oc: 126,
        }],
    };
    let enc1 = encode_dm1_dm2(&single_dm);
    assert_eq!(enc1.len(), 8);
    assert_eq!(decode_dm1_dm2(&enc1).unwrap(), single_dm);

    // 4 DTCs (18 bytes) transported over BAM and decoded back!
    let multi_dm = DmMessage {
        lamps: single_dm.lamps,
        dtcs: vec![
            J1939Dtc {
                spn: 190,
                fmi: 0,
                cm: false,
                oc: 3,
            },
            J1939Dtc {
                spn: 110,
                fmi: 16,
                cm: false,
                oc: 12,
            },
            J1939Dtc {
                spn: 3031,
                fmi: 4,
                cm: false,
                oc: 1,
            },
            J1939Dtc {
                spn: 520192,
                fmi: 14,
                cm: false,
                oc: 42,
            },
        ],
    };
    let enc_multi = encode_dm1_dm2(&multi_dm);
    assert_eq!(enc_multi.len(), 18);
    let bam_frames = encode_bam(PGN_DM1, 0x00, 6, &enc_multi, 0, 50_000_000, 0).unwrap();
    let mut rx = J1939Transport::passive();
    let mut rx_payload = None;
    for f in &bam_frames {
        for ev in rx.on_frame(f, f.timestamp_ns) {
            if let J1939Event::MessageReceived { payload, .. } = ev {
                rx_payload = Some(payload);
            }
        }
    }
    assert_eq!(decode_dm1_dm2(&rx_payload.unwrap()).unwrap(), multi_dm);
}

// ============================================================================
// Automotive Ethernet SOME/IP, SOME/IP-SD & ISO 13400-2 DoIP Tests
// ============================================================================

#[test]
fn someip_packet_roundtrip_and_concatenated_stream() {
    let p1 = SomeIpPacket {
        service_id: 0x1234,
        method_id: 0x0042,
        client_id: 0x0010,
        session_id: 0x0001,
        protocol_version: 0x01,
        interface_version: 0x02,
        message_type: SomeIpMessageType::Request,
        return_code: SomeIpReturnCode::Ok,
        payload: vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02],
    };
    let p2 = SomeIpPacket {
        service_id: 0x1234,
        method_id: 0x0042,
        client_id: 0x0010,
        session_id: 0x0001,
        protocol_version: 0x01,
        interface_version: 0x02,
        message_type: SomeIpMessageType::Response,
        return_code: SomeIpReturnCode::UnknownMethod,
        payload: vec![],
    };

    let mut wire = p1.encode();
    assert_eq!(wire.len(), 16 + 6);
    wire.extend_from_slice(&p2.encode());

    let decoded = SomeIpPacket::decode_stream(&wire).unwrap();
    assert_eq!(decoded, vec![p1, p2]);

    // Truncated / bad length errors
    assert!(SomeIpPacket::decode(&wire[..10]).is_err());
    let mut bad = wire[..16].to_vec();
    bad[4..8].copy_from_slice(&4u32.to_be_bytes()); // length < 8 invalid
    assert!(SomeIpPacket::decode(&bad).is_err());
}

#[test]
fn someip_sd_entries_and_ipv4_ipv6_config_options_roundtrip() {
    let sd = SomeIpSdPayload {
        reboot_flag: true,
        unicast_flag: true,
        explicit_init_flag: false,
        entries: vec![
            SomeIpSdEntry {
                entry_type: SomeIpSdEntryType::OfferService,
                index_1st_option: 0,
                index_2nd_option: 1,
                num_options_1: 1,
                num_options_2: 1,
                service_id: 0x4001,
                instance_id: 0x0001,
                major_version: 1,
                ttl: 3,
                minor_version: 42,
                eventgroup_id: None,
                counter: None,
            },
            SomeIpSdEntry {
                entry_type: SomeIpSdEntryType::SubscribeEventgroup,
                index_1st_option: 0,
                index_2nd_option: 0,
                num_options_1: 1,
                num_options_2: 0,
                service_id: 0x4001,
                instance_id: 0x0001,
                major_version: 1,
                ttl: 10,
                minor_version: 0x0002_0105,
                eventgroup_id: Some(0x0105),
                counter: Some(2),
            },
        ],
        options: vec![
            SomeIpSdOption::Ipv4Endpoint {
                addr: [192, 168, 10, 50],
                l4_proto: 17, // UDP
                port: 30509,
            },
            SomeIpSdOption::Configuration {
                data: b"\x07key=val\x00".to_vec(),
            },
            SomeIpSdOption::Ipv6Endpoint {
                addr: [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                l4_proto: 6, // TCP
                port: 30510,
            },
        ],
    };

    let sd_bytes = sd.encode();
    let pkt = SomeIpPacket {
        service_id: SOMEIP_SD_SERVICE_ID,
        method_id: SOMEIP_SD_METHOD_ID,
        client_id: 0x0000,
        session_id: 0x0001,
        protocol_version: 0x01,
        interface_version: 0x01,
        message_type: SomeIpMessageType::Notification,
        return_code: SomeIpReturnCode::Ok,
        payload: sd_bytes,
    };
    assert!(pkt.is_sd());
    let wire = pkt.encode();
    let pkt_back = SomeIpPacket::decode(&wire).unwrap();
    let sd_back = SomeIpSdPayload::decode(&pkt_back.payload).unwrap();
    assert_eq!(sd_back, sd);
}

#[test]
fn doip_all_message_types_roundtrip_and_header_validation() {
    let cases = vec![
        DoIpMessage::new(
            DOIP_VERSION_2012,
            DoIpPayload::GenericHeaderNack { nack_code: 0x00 },
        ),
        DoIpMessage::new(DOIP_VERSION_2012, DoIpPayload::VehicleIdRequest),
        DoIpMessage::new(
            DOIP_VERSION_2012,
            DoIpPayload::VehicleIdRequestByEid {
                eid: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
            },
        ),
        DoIpMessage::new(
            DOIP_VERSION_2012,
            DoIpPayload::VehicleIdRequestByVin {
                vin: *b"WVWZZZ1JZXW000001",
            },
        ),
        DoIpMessage::new(
            DOIP_VERSION_2019,
            DoIpPayload::VehicleAnnouncement {
                vin: *b"1HGCM82633A004352",
                logical_address: 0x0010,
                eid: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
                gid: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                further_action: 0x00,
                vin_gid_sync_status: Some(0x00),
            },
        ),
        DoIpMessage::new(
            DOIP_VERSION_2019,
            DoIpPayload::RoutingActivationRequest {
                source_address: 0x0E80,
                activation_type: 0x00,
                oem_specific: Some(0x1234_5678),
            },
        ),
        DoIpMessage::new(
            DOIP_VERSION_2019,
            DoIpPayload::RoutingActivationResponse {
                tester_address: 0x0E80,
                entity_address: 0x0010,
                response_code: 0x10,
                oem_specific: None,
            },
        ),
        DoIpMessage::new(DOIP_VERSION_2012, DoIpPayload::AliveCheckRequest),
        DoIpMessage::new(
            DOIP_VERSION_2012,
            DoIpPayload::AliveCheckResponse {
                source_address: 0x0E80,
            },
        ),
        DoIpMessage::new(
            DOIP_VERSION_2019,
            DoIpPayload::DiagnosticMessage {
                source_address: 0x0E80,
                target_address: 0x0010,
                user_data: vec![0x22, 0xF1, 0x90],
            },
        ),
        DoIpMessage::new(
            DOIP_VERSION_2019,
            DoIpPayload::DiagnosticPositiveAck {
                source_address: 0x0010,
                target_address: 0x0E80,
                ack_code: 0x00,
                previous_data: vec![0x22, 0xF1, 0x90],
            },
        ),
        DoIpMessage::new(
            DOIP_VERSION_2019,
            DoIpPayload::DiagnosticNegativeAck {
                source_address: 0x0010,
                target_address: 0x0E80,
                nack_code: 0x03,
                previous_data: vec![0x22],
            },
        ),
        DoIpMessage::new(
            DOIP_VERSION_2019,
            DoIpPayload::Raw {
                payload_type: 0x4001,
                data: vec![1, 2, 3, 4],
            },
        ),
    ];

    for msg in cases {
        let bytes = msg.encode();
        assert_eq!(bytes[0] ^ bytes[1], 0xFF);
        let back = DoIpMessage::decode(&bytes).unwrap();
        assert_eq!(back, msg);
    }

    // Bad inverse version byte must fail
    let mut bad = DoIpMessage::new(DOIP_VERSION_2012, DoIpPayload::AliveCheckRequest).encode();
    bad[1] = 0x00;
    assert!(DoIpMessage::decode(&bad).is_err());
}

#[test]
fn j1939_id_edp_and_dp_extended_data_pages() {
    let id = J1939Id {
        priority: 6,
        edp: true,
        dp: true,
        pf: 0xF1,
        ps: 0x23,
        sa: 0x45,
    };
    let can_id = id.to_can_id();
    let back = J1939Id::from_can_id(can_id);
    assert_eq!(back, id);
    assert_eq!(back.pgn(), 0x3F123);
    assert_eq!(J1939Id::from_pgn(6, 0x3F123, 0x45, None), id);
}

#[test]
fn j1939_bam_out_of_order_sequence_and_t1_timeout_abort() {
    let frames = encode_bam(PGN_DM1, 0x00, 6, &[0x55; 20], 0, 50_000_000, 0).unwrap();
    let mut rx = J1939Transport::passive();
    // Feed TP.CM_BAM
    assert!(rx.on_frame(&frames[0], 0).is_empty());
    // Feed packet #2 instead of #1 -> Aborted
    let evs = rx.on_frame(&frames[2], 50_000_000);
    assert!(
        evs.iter()
            .any(|e| matches!(e, J1939Event::Aborted { reason: 5, .. }))
    );

    // Feed TP.CM_BAM again and let T1 (750ms) expire via poll()
    assert!(rx.on_frame(&frames[0], 100_000_000).is_empty());
    assert!(rx.poll(800_000_000).is_empty());
    let to = rx.poll(900_000_000);
    assert!(
        to.iter()
            .any(|e| matches!(e, J1939Event::Aborted { reason: 3, .. }))
    );
}

#[test]
fn j1939_cmdt_cts_hold_zero_packets_extends_deadline() {
    let mut tx = J1939Transport::node(0x10, 4);
    let _rts = tx
        .start_cmdt_tx(0x00FEEC, 0x20, 6, &[0x42; 21], 0, 0)
        .unwrap();

    // Responder sends CTS(0, 0xFF) = hold connection at t = 1s
    let cts_id = J1939Id::from_pgn(7, PGN_TP_CM, 0x20, Some(0x10)).to_can_id();
    let hold = BusFrame::can_ext(
        1_000_000_000,
        0,
        cts_id,
        &[17, 0, 0xFF, 0xFF, 0xFF, 0xEC, 0xFE, 0x00],
    );
    assert!(tx.on_frame(&hold, 1_000_000_000).is_empty());
    // Must NOT time out at 1.5s because CTS hold extended T3 by 1.25s to 2.25s
    assert!(tx.poll(1_500_000_000).is_empty());

    // Now send CTS(3, 1) -> emits all 3 DT packets!
    let go = BusFrame::can_ext(
        1_600_000_000,
        0,
        cts_id,
        &[17, 3, 1, 0xFF, 0xFF, 0xEC, 0xFE, 0x00],
    );
    let evs = tx.on_frame(&go, 1_600_000_000);
    assert_eq!(evs.len(), 3);
}

#[test]
fn j1939_cmdt_passive_rejects_tx_and_global_da_rejected() {
    let mut passive = J1939Transport::passive();
    assert!(
        passive
            .start_cmdt_tx(0x00FEEC, 0x20, 6, &[1; 15], 0, 0)
            .is_err()
    );

    let mut node = J1939Transport::node(0x10, 4);
    assert!(
        node.start_cmdt_tx(0x00FEEC, 0xFF, 6, &[1; 15], 0, 0)
            .is_err()
    );
    assert!(
        node.start_cmdt_tx(0x00FEEC, 0x20, 6, &[1; 5], 0, 0)
            .is_err()
    );
}

#[test]
fn j1939_dm1_dm2_short_payload_error_and_sentinel_skip() {
    assert!(decode_dm1_dm2(&[0, 0, 0, 0, 0]).is_err());
    // Payload with 1 valid DTC followed by 0xFFFFFFFF unused slot
    let raw = [
        0x40, 0x00, // MIL On
        0xBE, 0x00, 0x03, 0x05, // SPN=190, FMI=3, CM=false, OC=5
        0xFF, 0xFF, 0xFF, 0xFF, // sentinel ignored
    ];
    let dm = decode_dm1_dm2(&raw).unwrap();
    assert_eq!(dm.lamps.mil, LampState::On);
    assert_eq!(dm.dtcs.len(), 1);
    assert_eq!(dm.dtcs[0].spn, 190);
    assert_eq!(dm.dtcs[0].fmi, 3);
    assert_eq!(dm.dtcs[0].oc, 5);
}

#[test]
fn someip_all_message_type_and_return_code_mappings() {
    let types = [
        SomeIpMessageType::Request,
        SomeIpMessageType::RequestNoReturn,
        SomeIpMessageType::Notification,
        SomeIpMessageType::Response,
        SomeIpMessageType::Error,
        SomeIpMessageType::TpRequest,
        SomeIpMessageType::TpRequestNoReturn,
        SomeIpMessageType::TpNotification,
        SomeIpMessageType::TpResponse,
        SomeIpMessageType::TpError,
        SomeIpMessageType::Unknown(0x77),
    ];
    for t in types {
        assert_eq!(SomeIpMessageType::from_u8(t.to_u8()), t);
    }
    let codes = [
        SomeIpReturnCode::Ok,
        SomeIpReturnCode::NotOk,
        SomeIpReturnCode::UnknownService,
        SomeIpReturnCode::UnknownMethod,
        SomeIpReturnCode::NotReady,
        SomeIpReturnCode::NotReachable,
        SomeIpReturnCode::Timeout,
        SomeIpReturnCode::WrongProtocolVersion,
        SomeIpReturnCode::WrongInterfaceVersion,
        SomeIpReturnCode::MalformedMessage,
        SomeIpReturnCode::WrongMessageType,
        SomeIpReturnCode::Other(0x2F),
    ];
    for c in codes {
        assert_eq!(SomeIpReturnCode::from_u8(c.to_u8()), c);
    }
}

#[test]
fn someip_sd_find_service_and_subscribe_ack_entries() {
    let sd = SomeIpSdPayload {
        reboot_flag: false,
        unicast_flag: true,
        explicit_init_flag: true,
        entries: vec![
            SomeIpSdEntry {
                entry_type: SomeIpSdEntryType::FindService,
                index_1st_option: 0,
                index_2nd_option: 0,
                num_options_1: 0,
                num_options_2: 0,
                service_id: 0xFFFF,
                instance_id: 0xFFFF,
                major_version: 0xFF,
                ttl: 0x00FF_FFFF,
                minor_version: 0xFFFF_FFFF,
                eventgroup_id: None,
                counter: None,
            },
            SomeIpSdEntry {
                entry_type: SomeIpSdEntryType::SubscribeEventgroupAck,
                index_1st_option: 0,
                index_2nd_option: 0,
                num_options_1: 0,
                num_options_2: 0,
                service_id: 0x1234,
                instance_id: 0x0001,
                major_version: 1,
                ttl: 5,
                minor_version: 0x0003_000A,
                eventgroup_id: Some(0x000A),
                counter: Some(3),
            },
        ],
        options: vec![SomeIpSdOption::Unknown {
            option_type: 0x24,
            data: vec![0x00, 0x01, 0x02],
        }],
    };
    let enc = sd.encode();
    let dec = SomeIpSdPayload::decode(&enc).unwrap();
    assert_eq!(dec, sd);
}

#[test]
fn someip_sd_malformed_lengths_rejected() {
    // Too short
    assert!(SomeIpSdPayload::decode(&[0; 8]).is_err());
    // Entries len not multiple of 16
    let mut bad = vec![0u8; 16];
    bad[4..8].copy_from_slice(&5u32.to_be_bytes());
    assert!(SomeIpSdPayload::decode(&bad).is_err());
    // Truncated options array
    let mut bad_opt = vec![0u8; 16];
    bad_opt[8..12].copy_from_slice(&100u32.to_be_bytes());
    assert!(SomeIpSdPayload::decode(&bad_opt).is_err());
}

#[test]
fn doip_invalid_payload_lengths_rejected() {
    // Helper to build raw DoIP header + body
    let make = |ptype: u16, body: &[u8]| -> Vec<u8> {
        let mut v = vec![0x02, 0xFD];
        v.extend_from_slice(&ptype.to_be_bytes());
        v.extend_from_slice(&(body.len() as u32).to_be_bytes());
        v.extend_from_slice(body);
        v
    };
    assert!(DoIpMessage::decode(&make(0x0000, &[])).is_err());
    assert!(DoIpMessage::decode(&make(0x0001, &[1])).is_err());
    assert!(DoIpMessage::decode(&make(0x0002, &[1, 2])).is_err());
    assert!(DoIpMessage::decode(&make(0x0003, &[1, 2, 3])).is_err());
    assert!(DoIpMessage::decode(&make(0x0004, &[0; 10])).is_err());
    assert!(DoIpMessage::decode(&make(0x0005, &[0; 3])).is_err());
    assert!(DoIpMessage::decode(&make(0x0006, &[0; 3])).is_err());
    assert!(DoIpMessage::decode(&make(0x0007, &[1])).is_err());
    assert!(DoIpMessage::decode(&make(0x0008, &[1])).is_err());
    assert!(DoIpMessage::decode(&make(0x8001, &[1, 2])).is_err());
    assert!(DoIpMessage::decode(&make(0x8002, &[1, 2, 3])).is_err());
    assert!(DoIpMessage::decode(&make(0x8003, &[1, 2, 3])).is_err());
}

#[test]
fn doip_announcement_without_sync_byte_and_routing_response_with_oem() {
    let ann = DoIpMessage::new(
        DOIP_VERSION_2012,
        DoIpPayload::VehicleAnnouncement {
            vin: *b"JT2BF22K1W0123456",
            logical_address: 0x0020,
            eid: [1, 2, 3, 4, 5, 6],
            gid: [6, 5, 4, 3, 2, 1],
            further_action: 0x10,
            vin_gid_sync_status: None,
        },
    );
    assert_eq!(DoIpMessage::decode(&ann.encode()).unwrap(), ann);

    let rres = DoIpMessage::new(
        DOIP_VERSION_2019,
        DoIpPayload::RoutingActivationResponse {
            tester_address: 0x0E00,
            entity_address: 0x0020,
            response_code: 0x10,
            oem_specific: Some(0xCAFE_BABE),
        },
    );
    assert_eq!(DoIpMessage::decode(&rres.encode()).unwrap(), rres);
}

#[test]
fn j1939_dtc_all_32_fmi_and_conversion_method_roundtrip() {
    for fmi in 0..32u8 {
        let dtc = J1939Dtc {
            spn: (fmi as u32) * 16_383,
            fmi,
            cm: fmi % 2 == 1,
            oc: (fmi * 3) & 0x7F,
        };
        assert_eq!(J1939Dtc::decode(dtc.encode()), dtc);
    }
}

#[test]
fn j1939_lamp_all_4_states_and_4_flash_modes_roundtrip() {
    let states = [
        LampState::Off,
        LampState::On,
        LampState::Reserved,
        LampState::NotAvailable,
    ];
    let flashes = [
        FlashState::SlowFlash,
        FlashState::FastFlash,
        FlashState::Reserved,
        FlashState::Unavailable,
    ];
    for i in 0..4 {
        let l = DmLampStatus {
            mil: states[i],
            rsl: states[(i + 1) % 4],
            awl: states[(i + 2) % 4],
            protect: states[(i + 3) % 4],
            mil_flash: flashes[i],
            rsl_flash: flashes[(i + 1) % 4],
            awl_flash: flashes[(i + 2) % 4],
            protect_flash: flashes[(i + 3) % 4],
        };
        assert_eq!(DmLampStatus::decode(l.encode()), l);
    }
}

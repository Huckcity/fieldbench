//! Declarative Diagnostic Sequencer end-to-end campaigns & 500-corpus malformed PDU fuzzing
//! proving zero panics across UDS, ISO-TP, OBD-II, XCP, and Virtual ECU state machines.

use fb_core::{BusFrame, SplitMix64, UdsNrc, UdsSession};
use fb_diag::{
    DEFAULT_FLASH_BASE, DiagSequence, DiagSequencer, DiagStep, DirectEcuTransport, DtcSettingType,
    IoControlParam, IsoTpEcuTransport, ResetType, RoutineControlType, UdsRequest, UdsResponse,
    VirtualEcu, VirtualObdResponder, XcpSlave, XorRotateSecurityAlgo, decode_obd_response,
    describe_pdu, did, encode_hex, obd_mode, reassemble_uds_frames, routine,
};

#[test]
fn sequencer_ev600_eol_smoke_test_direct_transport() {
    let seq = DiagSequence::ev600_eol_smoke_test();
    let algo = XorRotateSecurityAlgo::ev600();
    let mut transport = DirectEcuTransport::new(VirtualEcu::ev600_bms());

    let report = DiagSequencer::new().run(&seq, &mut transport, &algo, None);
    assert!(report.passed, "failed steps: {:#?}", report.steps);
    assert_eq!(report.passed_steps, seq.steps.len());
    assert_eq!(report.failed_steps, 0);
    assert!(report.exchanges.len() >= seq.steps.len());
    assert!(report.total_elapsed_ns > 0);
}

#[test]
fn sequencer_ev600_eol_smoke_test_over_real_isotp_can_fd_transport() {
    let seq = DiagSequence::ev600_eol_smoke_test();
    let algo = XorRotateSecurityAlgo::ev600();
    let mut transport = IsoTpEcuTransport::can_fd(VirtualEcu::ev600_bms());

    let report = DiagSequencer::new().run(&seq, &mut transport, &algo, None);
    assert!(report.passed, "failed steps: {:#?}", report.steps);
    assert!(!transport.to_trace_log().frames.is_empty());
}

#[test]
fn sequencer_json_roundtrip_full_campaign_all_step_types() {
    let mut fw_img = b"FWVER:EV600-SEQ-4.0\0".to_vec();
    fw_img.resize(1024, 0xA5);

    let seq = DiagSequence {
        name: "Full-All-Step-Campaign".into(),
        description: "Exercises every DiagStep variant including Flash, RawHex, SleepMs S3 timeout, IOControl, and ObdPid.".into(),
        stop_on_failure: true,
        steps: vec![
            DiagStep::Session {
                session: UdsSession::Extended,
                suppress_pos_rsp: false,
            },
            DiagStep::Unlock { level: 1 },
            DiagStep::ControlDtcSetting {
                setting: DtcSettingType::Off,
                suppress_pos_rsp: true,
            },
            DiagStep::IoControl {
                did: did::BMS_COOLING_FAN_DUTY,
                control_param: IoControlParam::ShortTermAdjustment,
                state_hex: "50".into(),
            },
            DiagStep::ReadDid {
                did: did::BMS_COOLING_FAN_DUTY,
                expected_hex: Some("50".into()),
                expected_ascii: None,
                expected_numeric_range: Some((80.0, 80.0)),
            },
            DiagStep::TesterPresent {
                suppress_pos_rsp: true,
            },
            // Suppressed positive request expects no response
            DiagStep::RawHex {
                request_hex: "3E80".into(),
                expect_positive: None,
                expect_nrc: None,
                expect_no_response: true,
                expect_response_prefix_hex: None,
            },
            // Advance 6,000 ms (> 5,000 ms S3 timeout!) -> session reverts to Default & relocks!
            DiagStep::SleepMs { ms: 6_000 },
            // Verify WriteDataByIdentifier now returns NRC 0x7F (ServiceNotSupportedInActiveSession)
            DiagStep::RawHex {
                request_hex: "2ED020012C".into(),
                expect_positive: Some(false),
                expect_nrc: Some(UdsNrc::ServiceNotSupportedInActiveSession),
                expect_no_response: false,
                expect_response_prefix_hex: Some("7F2E7F".into()),
            },
            // OBD-II PIDs inside the same campaign
            DiagStep::ObdPid {
                mode: obd_mode::CURRENT_DATA,
                pid: 0x05, // Coolant Temp 88 degC
                expected_range: Some((70.0, 110.0)),
            },
            DiagStep::ObdPid {
                mode: obd_mode::CURRENT_DATA,
                pid: 0x5B, // HV Pack Remaining Life 82%
                expected_range: Some((50.0, 100.0)),
            },
            DiagStep::ObdPid {
                mode: obd_mode::FREEZE_FRAME,
                pid: 0x0C, // Freeze-frame RPM 3400
                expected_range: Some((3000.0, 4000.0)),
            },
            // Full Flash step!
            DiagStep::Flash {
                address: DEFAULT_FLASH_BASE,
                image_hex: encode_hex(&fw_img),
                block_size: 256,
                security_level: 1,
            },
            // Verify post-flash SW version DID
            DiagStep::ReadDid {
                did: did::SW_VERSION,
                expected_hex: None,
                expected_ascii: Some("EV600-SEQ-4.0".into()),
                expected_numeric_range: None,
            },
            DiagStep::ClearDtcs {
                group_of_dtc: 0xFFFFFF,
            },
            DiagStep::Routine {
                control_type: RoutineControlType::Start,
                routine_id: routine::SELF_TEST,
                option_hex: String::new(),
                expected_prefix_hex: Some("0100".into()),
            },
            DiagStep::EcuReset {
                reset_type: ResetType::Soft,
            },
        ],
    };

    // Roundtrip through JSON
    let json = seq.to_json().unwrap();
    let parsed = DiagSequence::from_json(&json).unwrap();
    assert_eq!(parsed, seq);

    let algo = XorRotateSecurityAlgo::ev600();
    let mut transport = IsoTpEcuTransport::can_fd(VirtualEcu::ev600_bms());
    let mut obd = VirtualObdResponder::ev600_hybrid();

    let report = DiagSequencer::new().run(&parsed, &mut transport, &algo, Some(&mut obd));
    assert!(report.passed, "campaign failed: {:#?}", report.steps);
    assert_eq!(report.passed_steps, parsed.steps.len());
    assert_eq!(report.failed_steps, 0);
    // Transcript includes both UDS and OBD exchanges
    assert!(
        report
            .exchanges
            .iter()
            .any(|e| e.service_name == "OBDMode0x01")
    );
    assert!(
        report
            .exchanges
            .iter()
            .any(|e| e.service_name == "RequestDownload")
    );
}

#[test]
fn sequencer_stop_on_failure_halts_immediately_and_reports_exact_error() {
    let seq = DiagSequence {
        name: "StopOnFail".into(),
        description: String::new(),
        stop_on_failure: true,
        steps: vec![
            DiagStep::ReadDid {
                did: did::VIN,
                expected_hex: None,
                expected_ascii: Some("WRONG_VIN_VALUE".into()),
                expected_numeric_range: None,
            },
            DiagStep::Session {
                session: UdsSession::Extended,
                suppress_pos_rsp: false,
            },
        ],
    };
    let algo = XorRotateSecurityAlgo::ev600();
    let mut transport = DirectEcuTransport::new(VirtualEcu::ev600_bms());
    let report = DiagSequencer::new().run(&seq, &mut transport, &algo, None);

    assert!(!report.passed);
    assert_eq!(report.passed_steps, 0);
    assert_eq!(report.failed_steps, 1);
    assert_eq!(report.steps.len(), 1);
    assert!(report.steps[0].detail.contains("ASCII mismatch"));
}

#[test]
fn sequencer_continue_on_failure_runs_all_steps_and_tallies_pass_fail() {
    let seq = DiagSequence {
        name: "ContinueOnFail".into(),
        description: String::new(),
        stop_on_failure: false,
        steps: vec![
            DiagStep::ReadDid {
                did: did::BMS_PACK_VOLTAGE,
                expected_hex: None,
                expected_ascii: None,
                expected_numeric_range: Some((100.0, 200.0)), // Fail (actual is 396.4 V)
            },
            DiagStep::ReadDtcs {
                status_mask: 0xFF,
                assert_count: Some(99), // Fail (actual is 3)
                assert_min_count: None,
                assert_contains: vec![],
            },
            DiagStep::ReadDid {
                did: did::VIN,
                expected_hex: None,
                expected_ascii: Some("5YJEV6000TB000600".into()), // Pass
                expected_numeric_range: None,
            },
        ],
    };
    let algo = XorRotateSecurityAlgo::ev600();
    let mut transport = DirectEcuTransport::new(VirtualEcu::ev600_bms());
    let report = DiagSequencer::new().run(&seq, &mut transport, &algo, None);

    assert!(!report.passed);
    assert_eq!(report.steps.len(), 3);
    assert_eq!(report.passed_steps, 1);
    assert_eq!(report.failed_steps, 2);
    assert!(!report.steps[0].passed);
    assert!(!report.steps[1].passed);
    assert!(report.steps[2].passed);
}

#[test]
fn fuzz_500_mutated_byte_streams_uds_pdu_and_virtual_ecu_zero_panics() {
    let mut rng = SplitMix64::new(0xFA22_2026_1422_9001);
    let mut ecu = VirtualEcu::ev600_bms();
    let db = ecu.database().clone();

    let corpus_seeds: &[&[u8]] = &[
        &[0x10, 0x03],
        &[0x11, 0x01],
        &[0x14, 0xFF, 0xFF, 0xFF],
        &[0x19, 0x02, 0xFF],
        &[0x19, 0x04, 0x0A, 0x80, 0x4B, 0x01],
        &[0x22, 0xF1, 0x90],
        &[0x23, 0x44, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10],
        &[0x27, 0x01],
        &[0x27, 0x02, 0x00, 0x00, 0x00, 0x00],
        &[0x28, 0x03, 0x01],
        &[0x2E, 0xD0, 0x20, 0x01, 0x2C],
        &[0x2F, 0xD0, 0x10, 0x03, 0x50],
        &[0x31, 0x01, 0xFF, 0x00],
        &[
            0x34, 0x00, 0x44, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        ],
        &[0x36, 0x01, 0xAA, 0xBB],
        &[0x37, 0x12, 0x34, 0x56, 0x78],
        &[
            0x3D, 0x44, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xAA, 0xBB,
        ],
        &[0x3E, 0x80],
        &[0x7F, 0x22, 0x31],
        &[0x85, 0x02],
    ];

    for iter in 0..500u64 {
        let mut buf = if iter % 3 == 0 {
            // Pure random length 0..=32 bytes
            let len = rng.next_range(33) as usize;
            (0..len)
                .map(|_| (rng.next_u32() & 0xFF) as u8)
                .collect::<Vec<_>>()
        } else {
            // Mutate a valid seed PDU (truncate, extend, flip bits, randomize bytes)
            let base = corpus_seeds[(iter as usize) % corpus_seeds.len()];
            let mut v = base.to_vec();
            match rng.next_range(4) {
                0 if !v.is_empty() => {
                    let cut = rng.next_range(v.len() as u64) as usize;
                    v.truncate(cut);
                }
                1 => {
                    let extra = rng.next_range(12) as usize;
                    for _ in 0..extra {
                        v.push((rng.next_u32() & 0xFF) as u8);
                    }
                }
                2 if !v.is_empty() => {
                    let idx = rng.next_range(v.len() as u64) as usize;
                    v[idx] ^= 1u8 << (rng.next_range(8) as u8);
                }
                _ => {
                    for b in &mut v {
                        if rng.next_bool(0.35) {
                            *b = (rng.next_u32() & 0xFF) as u8;
                        }
                    }
                }
            }
            v
        };

        // Feed into every UDS decoder, describer, and live Virtual ECU state machine
        let _ = UdsRequest::decode(&buf);
        let _ = UdsResponse::decode(&buf);
        let desc = describe_pdu(&buf, Some(&db));
        assert!(!desc.is_empty());
        let _ = describe_pdu(&buf, None);

        if let Some(rsp) = ecu.process_request(&buf, iter * 100_000_000) {
            let rsp_desc = describe_pdu(&rsp, Some(&db));
            assert!(!rsp_desc.is_empty());
            // Every response emitted by VirtualEcu MUST be valid decodable UdsResponse!
            UdsResponse::decode(&rsp).unwrap_or_else(|e| {
                panic!("VirtualEcu emitted undecodable response {rsp:02X?} for req {buf:02X?}: {e}")
            });
        }
        buf.clear();
    }
}

#[test]
fn fuzz_500_mutated_byte_streams_obd2_xcp_and_isotp_zero_panics() {
    let mut rng = SplitMix64::new(0xFA22_2026_1979);
    let mut obd = VirtualObdResponder::ev600_hybrid();
    let mut xcp = XcpSlave::ev600_cal();
    // Connect XCP half the time so both connected and disconnected handlers are fuzzed
    let _ = xcp.process_cro(&[0xFF, 0x00]);

    for iter in 0..500u64 {
        let len = rng.next_range(24) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| (rng.next_u32() & 0xFF) as u8).collect();

        // OBD-II decoder & virtual responder
        let _ = decode_obd_response(&bytes);
        if let Some(rsp) = obd.process_request(&bytes) {
            let _ = decode_obd_response(&rsp);
        }

        // XCP slave CRO handler
        let xcp_rsp = xcp.process_cro(&bytes);
        assert!(!xcp_rsp.is_empty());

        // ISO-TP reassembler with mutated 1..=4 BusFrames
        let n_frames = (rng.next_range(4) + 1) as usize;
        let mut frames = Vec::with_capacity(n_frames);
        for fidx in 0..n_frames {
            let flen = rng.next_range(16) as usize;
            let payload: Vec<u8> = (0..flen).map(|_| (rng.next_u32() & 0xFF) as u8).collect();
            let f = if flen > 8 {
                BusFrame::can_fd(iter * 1000 + fidx as u64, 0, 0x7E0, false, true, &payload)
            } else {
                BusFrame::can(iter * 1000 + fidx as u64, 0, 0x7E0, &payload)
            };
            frames.push(f);
        }
        let _ = reassemble_uds_frames(&frames, 0x7E0);
    }
}

#[test]
fn sequencer_raw_hex_expect_positive_and_prefix_failure_detection() {
    let seq = DiagSequence {
        name: "RawHexChecks".into(),
        description: String::new(),
        stop_on_failure: false,
        steps: vec![
            // Sending unknown SID 0x99 expecting positive=true MUST fail
            DiagStep::RawHex {
                request_hex: "9901".into(),
                expect_positive: Some(true),
                expect_nrc: None,
                expect_no_response: false,
                expect_response_prefix_hex: None,
            },
            // Sending 0x3E 0x00 expecting wrong prefix 0x50 MUST fail
            DiagStep::RawHex {
                request_hex: "3E00".into(),
                expect_positive: Some(true),
                expect_nrc: None,
                expect_no_response: false,
                expect_response_prefix_hex: Some("50".into()),
            },
            // Sending 0x3E 0x00 expecting exact prefix 7E00 MUST pass
            DiagStep::RawHex {
                request_hex: "3E00".into(),
                expect_positive: Some(true),
                expect_nrc: None,
                expect_no_response: false,
                expect_response_prefix_hex: Some("7E00".into()),
            },
        ],
    };
    let algo = XorRotateSecurityAlgo::ev600();
    let mut transport = DirectEcuTransport::new(VirtualEcu::ev600_bms());
    let report = DiagSequencer::new().run(&seq, &mut transport, &algo, None);
    assert!(!report.passed);
    assert_eq!(report.passed_steps, 1);
    assert_eq!(report.failed_steps, 2);
}

#[test]
fn sequencer_obd_pid_out_of_range_and_missing_responder_failure() {
    let seq = DiagSequence {
        name: "ObdChecks".into(),
        description: String::new(),
        stop_on_failure: false,
        steps: vec![DiagStep::ObdPid {
            mode: obd_mode::CURRENT_DATA,
            pid: 0x05, // Actual coolant temp is 88 degC
            expected_range: Some((0.0, 50.0)),
        }],
    };
    let algo = XorRotateSecurityAlgo::ev600();
    let mut transport = DirectEcuTransport::new(VirtualEcu::ev600_bms());

    // Missing OBD responder -> clean step failure
    let r1 = DiagSequencer::new().run(&seq, &mut transport, &algo, None);
    assert!(!r1.passed);
    assert!(r1.steps[0].detail.contains("VirtualObdResponder"));

    // Out-of-range value -> clean assertion failure
    let mut obd = VirtualObdResponder::ev600_hybrid();
    let r2 = DiagSequencer::new().run(&seq, &mut transport, &algo, Some(&mut obd));
    assert!(!r2.passed);
    assert!(r2.steps[0].detail.contains("outside"));
}

#[test]
fn sequencer_read_dtcs_assert_contains_and_min_count() {
    let seq = DiagSequence {
        name: "DtcContains".into(),
        description: String::new(),
        stop_on_failure: false,
        steps: vec![
            DiagStep::ReadDtcs {
                status_mask: 0xFF,
                assert_count: None,
                assert_min_count: Some(2),
                assert_contains: vec!["P0A80-4B".into(), "P0A0A-13".into()],
            },
            DiagStep::ReadDtcs {
                status_mask: 0xFF,
                assert_count: None,
                assert_min_count: None,
                assert_contains: vec!["P9999-00".into()], // Not present -> fails
            },
        ],
    };
    let algo = XorRotateSecurityAlgo::ev600();
    let mut transport = DirectEcuTransport::new(VirtualEcu::ev600_bms());
    let report = DiagSequencer::new().run(&seq, &mut transport, &algo, None);
    assert_eq!(report.passed_steps, 1);
    assert_eq!(report.failed_steps, 1);
    assert!(report.steps[0].passed);
    assert!(!report.steps[1].passed);
}

#[test]
fn sequencer_exchange_transcript_records_correct_can_ids_and_timestamps() {
    let seq = DiagSequence {
        name: "TranscriptAudit".into(),
        description: String::new(),
        stop_on_failure: true,
        steps: vec![
            DiagStep::Session {
                session: UdsSession::Extended,
                suppress_pos_rsp: false,
            },
            DiagStep::ReadDid {
                did: did::SW_VERSION,
                expected_hex: None,
                expected_ascii: Some("EV600-INV-1.9.3".into()),
                expected_numeric_range: None,
            },
            DiagStep::RawHex {
                request_hex: "229999".into(),
                expect_positive: Some(false),
                expect_nrc: Some(UdsNrc::RequestOutOfRange),
                expect_no_response: false,
                expect_response_prefix_hex: None,
            },
        ],
    };
    let algo = XorRotateSecurityAlgo::ev600();
    let mut transport = IsoTpEcuTransport::classic_can(VirtualEcu::ev600_inverter());
    let report = DiagSequencer::new().run(&seq, &mut transport, &algo, None);

    assert!(report.passed);
    assert_eq!(report.exchanges.len(), 3);
    assert!(
        report
            .exchanges
            .iter()
            .all(|e| e.tx_id == 0x7E0 && e.rx_id == 0x7E8)
    );
    assert!(report.exchanges[0].positive);
    assert!(report.exchanges[1].positive);
    assert!(!report.exchanges[2].positive);
    assert_eq!(report.exchanges[2].nrc, Some(UdsNrc::RequestOutOfRange));
    // Monotonically increasing timestamps
    assert!(report.exchanges[0].timestamp_ns < report.exchanges[1].timestamp_ns);
    assert!(report.exchanges[1].timestamp_ns < report.exchanges[2].timestamp_ns);
}

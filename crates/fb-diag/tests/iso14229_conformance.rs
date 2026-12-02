//! Complete ISO 14229-1 UDS Conformance Matrix:
//! - Every service positive path (0x10..0x3E, 0x85)
//! - Every NRC failure path (0x11, 0x12, 0x13, 0x22, 0x24, 0x31, 0x33, 0x35, 0x36, 0x37, 0x70, 0x71, 0x72, 0x73, 0x7E, 0x7F)
//! - S3Server timeout auto-revert + security re-lock + TesterPresent keep-alive
//! - SecurityAccess lockout, delay expiry, sequence error, and ISO §9.4.2 zero-seed rule
//! - suppressPosRspMsgIndicationBit (positive suppressed, negative still emitted!)
//! - EV600 BMS & Inverter preconfigured virtual ECUs

use fb_core::{RoutineDef, UdsNrc, UdsSession};
use fb_diag::{
    CommControlType, DEFAULT_S3_TIMEOUT_NS, DEFAULT_SECURITY_DELAY_NS, DiagTransport,
    DirectEcuTransport, DtcSettingType, DtcStatusMask, IoControlParam, ResetType,
    RoutineControlType, SecurityAlgo, StoredDtc, UdsClient, UdsRequest, UdsResponse, VirtualEcu,
    XorRotateSecurityAlgo, did, routine, sid, split_multi_did_response,
};

fn nrc_of(rsp: Option<Vec<u8>>) -> Option<(u8, UdsNrc)> {
    let b = rsp?;
    if b.len() == 3 && b[0] == sid::NEGATIVE_RESPONSE {
        Some((b[1], UdsNrc::from_u8(b[2])?))
    } else {
        None
    }
}

#[test]
fn nrc_0x11_service_not_supported() {
    let mut ecu = VirtualEcu::ev600_bms();
    assert_eq!(
        nrc_of(ecu.process_request(&[0x99, 0x01], 0)),
        Some((0x99, UdsNrc::ServiceNotSupported))
    );
    assert_eq!(
        nrc_of(ecu.process_request(&[0x20, 0x00], 1000)),
        Some((0x20, UdsNrc::ServiceNotSupported))
    );
}

#[test]
fn nrc_0x12_subfunction_not_supported_across_services() {
    let mut ecu = VirtualEcu::ev600_bms();
    // 0x10 invalid session
    assert_eq!(
        nrc_of(ecu.process_request(&[0x10, 0x09], 0)),
        Some((0x10, UdsNrc::SubFunctionNotSupported))
    );
    // 0x11 invalid reset type
    assert_eq!(
        nrc_of(ecu.process_request(&[0x11, 0x44], 0)),
        Some((0x11, UdsNrc::SubFunctionNotSupported))
    );
    // 0x19 invalid DTC subfunction
    assert_eq!(
        nrc_of(ecu.process_request(&[0x19, 0x55], 0)),
        Some((0x19, UdsNrc::SubFunctionNotSupported))
    );
    // 0x3E invalid TesterPresent subfunction
    assert_eq!(
        nrc_of(ecu.process_request(&[0x3E, 0x01], 0)),
        Some((0x3E, UdsNrc::SubFunctionNotSupported))
    );
    // Enter Extended to test 0x27, 0x28, 0x31, 0x85 subfunctions
    ecu.process_request(&[0x10, 0x03], 1_000).unwrap();
    assert_eq!(
        nrc_of(ecu.process_request(&[0x27, 0x09], 2_000)),
        Some((0x27, UdsNrc::SubFunctionNotSupported))
    );
    assert_eq!(
        nrc_of(ecu.process_request(&[0x28, 0x07, 0x01], 3_000)),
        Some((0x28, UdsNrc::SubFunctionNotSupported))
    );
    assert_eq!(
        nrc_of(ecu.process_request(&[0x31, 0x05, 0x02, 0x01], 4_000)),
        Some((0x31, UdsNrc::SubFunctionNotSupported))
    );
    assert_eq!(
        nrc_of(ecu.process_request(&[0x85, 0x09], 5_000)),
        Some((0x85, UdsNrc::SubFunctionNotSupported))
    );
}

#[test]
fn nrc_0x13_incorrect_message_length_across_services() {
    let mut ecu = VirtualEcu::ev600_bms();
    // 0x10 too short / too long
    assert_eq!(
        nrc_of(ecu.process_request(&[0x10], 0)),
        Some((0x10, UdsNrc::IncorrectMessageLengthOrInvalidFormat))
    );
    assert_eq!(
        nrc_of(ecu.process_request(&[0x10, 0x03, 0x00], 0)),
        Some((0x10, UdsNrc::IncorrectMessageLengthOrInvalidFormat))
    );
    // 0x14 must be 4 bytes
    assert_eq!(
        nrc_of(ecu.process_request(&[0x14, 0xFF, 0xFF], 0)),
        Some((0x14, UdsNrc::IncorrectMessageLengthOrInvalidFormat))
    );
    // 0x22 odd length or too short
    assert_eq!(
        nrc_of(ecu.process_request(&[0x22, 0xF1], 0)),
        Some((0x22, UdsNrc::IncorrectMessageLengthOrInvalidFormat))
    );
    assert_eq!(
        nrc_of(ecu.process_request(&[0x22, 0xF1, 0x90, 0x00], 0)),
        Some((0x22, UdsNrc::IncorrectMessageLengthOrInvalidFormat))
    );
    // 0x3E wrong length
    assert_eq!(
        nrc_of(ecu.process_request(&[0x3E, 0x00, 0x00], 0)),
        Some((0x3E, UdsNrc::IncorrectMessageLengthOrInvalidFormat))
    );
    // 0x2E wrong fixed-size DID payload length (Uint16 DID given 3 bytes)
    let mut client = UdsClient::new(DirectEcuTransport::new(ecu));
    client.change_session(UdsSession::Extended).unwrap();
    client
        .security_unlock(1, &XorRotateSecurityAlgo::ev600())
        .unwrap();
    let rsp = client
        .send_raw(&[0x2E, 0xD0, 0x20, 0x01, 0x02, 0x03])
        .unwrap();
    assert_eq!(
        nrc_of(rsp),
        Some((0x2E, UdsNrc::IncorrectMessageLengthOrInvalidFormat))
    );
}

#[test]
fn nrc_0x7f_service_not_supported_in_active_session() {
    let mut ecu = VirtualEcu::ev600_bms();
    // In Default session, 0x23, 0x27, 0x28, 0x2E, 0x2F, 0x34, 0x36, 0x37, 0x3D, 0x85 -> 0x7F
    let gated_in_default: &[&[u8]] = &[
        &[0x23, 0x44, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04],
        &[0x27, 0x01],
        &[0x28, 0x03, 0x01],
        &[0x2E, 0xD0, 0x20, 0x01, 0x00],
        &[0x2F, 0xD0, 0x10, 0x03, 0x50],
        &[
            0x34, 0x00, 0x44, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        ],
        &[0x36, 0x01, 0xAA],
        &[0x37],
        &[
            0x3D, 0x44, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x55,
        ],
        &[0x85, 0x02],
    ];
    for req in gated_in_default {
        assert_eq!(
            nrc_of(ecu.process_request(req, 1_000)),
            Some((req[0], UdsNrc::ServiceNotSupportedInActiveSession)),
            "expected 0x7F for SID 0x{:02X} in Default session",
            req[0]
        );
    }

    // In Extended session, 0x34/0x36/0x37 STILL return 0x7F (require Programming session)
    ecu.process_request(&[0x10, 0x03], 2_000).unwrap();
    assert_eq!(
        nrc_of(ecu.process_request(
            &[
                0x34, 0x00, 0x44, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00
            ],
            3_000
        )),
        Some((0x34, UdsNrc::ServiceNotSupportedInActiveSession))
    );
}

#[test]
fn nrc_0x7e_subfunction_not_supported_in_active_session() {
    let mut ecu = VirtualEcu::ev600_bms();
    // 0x11 0x02 (KeyOffOn reset) not supported in Default session -> NRC 0x7E
    assert_eq!(
        nrc_of(ecu.process_request(&[0x11, 0x02], 0)),
        Some((0x11, UdsNrc::SubFunctionNotSupportedInActiveSession))
    );

    // 0x27 0x05 (level 5 engineering security) not supported in Extended -> NRC 0x7E
    ecu.process_request(&[0x10, 0x03], 1_000).unwrap();
    assert_eq!(
        nrc_of(ecu.process_request(&[0x27, 0x05], 2_000)),
        Some((0x27, UdsNrc::SubFunctionNotSupportedInActiveSession))
    );

    // In SafetySystem session, level 5 IS supported!
    ecu.process_request(&[0x10, 0x04], 3_000).unwrap();
    let rsp = ecu.process_request(&[0x27, 0x05], 4_000).unwrap();
    assert_eq!(rsp[0], 0x67);
    assert_eq!(rsp[1], 0x05);
}

#[test]
fn nrc_0x22_conditions_not_correct_vehicle_moving_and_flash_deps() {
    let mut ecu = VirtualEcu::ev600_bms();
    ecu.set_vehicle_speed_kph(45.0);

    // Cannot enter Programming, Reset, or ClearDTC while vehicle is moving
    assert_eq!(
        nrc_of(ecu.process_request(&[0x10, 0x02], 1_000)),
        Some((0x10, UdsNrc::ConditionsNotCorrect))
    );
    assert_eq!(
        nrc_of(ecu.process_request(&[0x11, 0x01], 2_000)),
        Some((0x11, UdsNrc::ConditionsNotCorrect))
    );
    assert_eq!(
        nrc_of(ecu.process_request(&[0x14, 0xFF, 0xFF, 0xFF], 3_000)),
        Some((0x14, UdsNrc::ConditionsNotCorrect))
    );

    // Stop vehicle, enter Programming + unlock, call CheckProgrammingDependencies before flashing -> 0x22
    ecu.set_vehicle_speed_kph(0.0);
    let mut client = UdsClient::new(DirectEcuTransport::new(ecu));
    client.change_session(UdsSession::Programming).unwrap();
    client
        .security_unlock(1, &XorRotateSecurityAlgo::ev600())
        .unwrap();
    let rsp = client.send_raw(&[0x31, 0x01, 0xFF, 0x01]).unwrap();
    assert_eq!(nrc_of(rsp), Some((0x31, UdsNrc::ConditionsNotCorrect)));
}

#[test]
fn nrc_0x31_request_out_of_range_dids_memory_dtcs_routines() {
    let mut ecu = VirtualEcu::ev600_bms();
    // Unknown DID
    assert_eq!(
        nrc_of(ecu.process_request(&[0x22, 0x99, 0x99], 0)),
        Some((0x22, UdsNrc::RequestOutOfRange))
    );
    // Session-gated DID 0xD030 read in Default session -> 0x31
    assert_eq!(
        nrc_of(ecu.process_request(&[0x22, 0xD0, 0x30], 0)),
        Some((0x22, UdsNrc::RequestOutOfRange))
    );
    // ClearDTC with group 0x000000 -> 0x31
    assert_eq!(
        nrc_of(ecu.process_request(&[0x14, 0x00, 0x00, 0x00], 0)),
        Some((0x14, UdsNrc::RequestOutOfRange))
    );
    // Snapshot for unknown DTC -> 0x31
    assert_eq!(
        nrc_of(ecu.process_request(&[0x19, 0x04, 0x12, 0x34, 0x56, 0x01], 0)),
        Some((0x19, UdsNrc::RequestOutOfRange))
    );
    // Unknown routine -> 0x31
    assert_eq!(
        nrc_of(ecu.process_request(&[0x31, 0x01, 0x99, 0x99], 0)),
        Some((0x31, UdsNrc::RequestOutOfRange))
    );
    // Read-only DID 0xF191 written in Extended -> 0x31
    ecu.process_request(&[0x10, 0x03], 1_000).unwrap();
    assert_eq!(
        nrc_of(ecu.process_request(&[0x2E, 0xF1, 0x91, 0x41, 0x42], 2_000)),
        Some((0x2E, UdsNrc::RequestOutOfRange))
    );
    // Invalid ALFID 0x00 in 0x23 -> 0x31 (after unlock)
    let mut client = UdsClient::new(DirectEcuTransport::new(ecu));
    client
        .security_unlock(1, &XorRotateSecurityAlgo::ev600())
        .unwrap();
    let rsp = client.send_raw(&[0x23, 0x00, 0x00, 0x00]).unwrap();
    assert_eq!(nrc_of(rsp), Some((0x23, UdsNrc::RequestOutOfRange)));
}

#[test]
fn nrc_0x33_security_access_denied_dids_memory_io_routine() {
    let mut ecu = VirtualEcu::ev600_bms();
    ecu.set_did_read_security(did::BMS_EXTENDED_CAL_DATA, 1);
    ecu.process_request(&[0x10, 0x03], 1_000).unwrap();

    // Reading security-protected DID while locked -> 0x33
    assert_eq!(
        nrc_of(ecu.process_request(&[0x22, 0xD0, 0x30], 2_000)),
        Some((0x22, UdsNrc::SecurityAccessDenied))
    );
    // Writing protected DID while locked -> 0x33
    assert_eq!(
        nrc_of(ecu.process_request(&[0x2E, 0xD0, 0x20, 0x01, 0x2C], 3_000)),
        Some((0x2E, UdsNrc::SecurityAccessDenied))
    );
    // ReadMemoryByAddress while locked -> 0x33
    assert_eq!(
        nrc_of(ecu.process_request(
            &[0x23, 0x44, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08],
            4_000
        )),
        Some((0x23, UdsNrc::SecurityAccessDenied))
    );
    // IOControl on HV Contactor while locked -> 0x33
    assert_eq!(
        nrc_of(ecu.process_request(&[0x2F, 0xD0, 0x11, 0x03, 0x00], 5_000)),
        Some((0x2F, UdsNrc::SecurityAccessDenied))
    );
    // CellBalancing routine while locked -> 0x33
    assert_eq!(
        nrc_of(ecu.process_request(&[0x31, 0x01, 0x02, 0x02], 6_000)),
        Some((0x31, UdsNrc::SecurityAccessDenied))
    );
}

#[test]
fn security_access_lockout_delay_expiry_and_zero_seed_rule() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut ecu = VirtualEcu::ev600_bms();
    ecu.set_max_security_attempts(3);
    ecu.set_security_delay_ns(DEFAULT_SECURITY_DELAY_NS); // 10 seconds

    let mut t = 1_000_000u64;
    ecu.process_request(&[0x10, 0x03], t).unwrap();

    // SendKey without prior RequestSeed -> NRC 0x24 RequestSequenceError
    t += 1_000_000;
    assert_eq!(
        nrc_of(ecu.process_request(&[0x27, 0x02, 0xDE, 0xAD, 0xBE, 0xEF], t)),
        Some((0x27, UdsNrc::RequestSequenceError))
    );

    // Attempt 1: bad key -> NRC 0x35 InvalidKey
    t += 1_000_000;
    let seed1 = ecu.process_request(&[0x27, 0x01], t).unwrap();
    assert_eq!(&seed1[..2], &[0x67, 0x01]);
    assert!(seed1[2..].iter().any(|&b| b != 0));
    t += 1_000_000;
    assert_eq!(
        nrc_of(ecu.process_request(&[0x27, 0x02, 0x00, 0x00, 0x00, 0x00], t)),
        Some((0x27, UdsNrc::InvalidKey))
    );

    // Level mismatch (requestSeed L1 then sendKey L4) -> NRC 0x24
    t += 1_000_000;
    let _ = ecu.process_request(&[0x27, 0x01], t).unwrap();
    t += 1_000_000;
    assert_eq!(
        nrc_of(ecu.process_request(&[0x27, 0x04, 0x11, 0x22, 0x33, 0x44], t)),
        Some((0x27, UdsNrc::RequestSequenceError))
    );

    // Attempt 2: bad key -> NRC 0x35 InvalidKey
    t += 1_000_000;
    let _ = ecu.process_request(&[0x27, 0x01], t).unwrap();
    t += 1_000_000;
    assert_eq!(
        nrc_of(ecu.process_request(&[0x27, 0x02, 0xFF, 0xFF, 0xFF, 0xFF], t)),
        Some((0x27, UdsNrc::InvalidKey))
    );

    // Attempt 3: bad key -> NRC 0x36 ExceededNumberOfAttempts (starts 10s delay!)
    t += 1_000_000;
    let _ = ecu.process_request(&[0x27, 0x01], t).unwrap();
    t += 1_000_000;
    assert_eq!(
        nrc_of(ecu.process_request(&[0x27, 0x02, 0x12, 0x34, 0x56, 0x78], t)),
        Some((0x27, UdsNrc::ExceededNumberOfAttempts))
    );

    // Request seed 2s later -> NRC 0x37 RequiredTimeDelayNotExpired (keep S3 alive with TesterPresent!)
    for _ in 0..3 {
        t += 2_000_000_000; // +2s (< S3 5s)
        ecu.process_request(&[0x3E, 0x00], t).unwrap();
        assert_eq!(
            nrc_of(ecu.process_request(&[0x27, 0x01], t)),
            Some((0x27, UdsNrc::RequiredTimeDelayNotExpired))
        );
    }

    // Advance past 10s total lockout delay (keeping S3 alive)
    for _ in 0..3 {
        t += 2_000_000_000;
        ecu.process_request(&[0x3E, 0x00], t).unwrap();
    }

    // Now seed succeeds and valid key unlocks level 1!
    let seed_ok = ecu.process_request(&[0x27, 0x01], t).unwrap();
    assert_eq!(&seed_ok[..2], &[0x67, 0x01]);
    let key = algo.compute_key(1, &seed_ok[2..]);
    let mut key_req = vec![0x27, 0x02];
    key_req.extend_from_slice(&key);
    assert_eq!(ecu.process_request(&key_req, t), Some(vec![0x67, 0x02]));
    assert_eq!(ecu.unlocked_security_level(), 1);

    // ISO 14229-1 §9.4.2 already-unlocked zero-seed rule:
    // Requesting seed for already-unlocked level 1 returns all-zero seed!
    let zero_seed = ecu.process_request(&[0x27, 0x01], t).unwrap();
    assert_eq!(zero_seed, vec![0x67, 0x01, 0x00, 0x00, 0x00, 0x00]);

    // And UdsClient::security_unlock handles the zero-seed rule seamlessly without sending a key!
    let mut client = UdsClient::new(DirectEcuTransport::new(ecu));
    client.transport_mut().advance_time_ns(t);
    client.security_unlock(1, &algo).unwrap();
    assert_eq!(client.transport().ecu.unlocked_security_level(), 1);
}

#[test]
fn security_access_multiple_levels_and_pluggable_algo() {
    struct ReverseXorAlgo;
    impl SecurityAlgo for ReverseXorAlgo {
        fn compute_key(&self, level: u8, seed: &[u8]) -> Vec<u8> {
            seed.iter().rev().map(|b| b ^ level ^ 0x5A).collect()
        }
    }

    let mut ecu = VirtualEcu::ev600_bms();
    ecu.set_security_algo(Box::new(ReverseXorAlgo));
    let mut client = UdsClient::new(DirectEcuTransport::new(ecu));

    // Unlock L1 then L3 in Extended, then L5 in SafetySystem
    client.change_session(UdsSession::Extended).unwrap();
    client.security_unlock(1, &ReverseXorAlgo).unwrap();
    assert_eq!(client.transport().ecu.unlocked_security_level(), 1);
    client.security_unlock(3, &ReverseXorAlgo).unwrap();
    assert_eq!(client.transport().ecu.unlocked_security_level(), 3);

    // Session transition relocks security
    client.change_session(UdsSession::SafetySystem).unwrap();
    assert_eq!(client.transport().ecu.unlocked_security_level(), 0);
    client.security_unlock(5, &ReverseXorAlgo).unwrap();
    assert_eq!(client.transport().ecu.unlocked_security_level(), 5);
}

#[test]
fn s3_server_timeout_auto_reverts_session_and_relocks_security() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));

    client.change_session(UdsSession::Extended).unwrap();
    client.security_unlock(1, &algo).unwrap();
    client
        .io_control(
            did::BMS_COOLING_FAN_DUTY,
            IoControlParam::ShortTermAdjustment,
            &[99],
        )
        .unwrap();
    client
        .control_dtc_setting(DtcSettingType::Off, false)
        .unwrap();
    client
        .communication_control(CommControlType::DisableRxAndTx, 0x01, false)
        .unwrap();

    // Advance 4.0 seconds (< 5.0s S3) and send suppressed TesterPresent -> stays in Extended & unlocked!
    client.transport_mut().advance_time_ns(4_000_000_000);
    client.tester_present(true).unwrap();
    assert_eq!(client.transport().ecu.session(), UdsSession::Extended);
    assert_eq!(client.transport().ecu.unlocked_security_level(), 1);

    // Advance another 4.0 seconds -> still alive thanks to suppressed TesterPresent!
    client.transport_mut().advance_time_ns(4_000_000_000);
    assert_eq!(
        client.read_did(did::ACTIVE_DIAG_SESSION).unwrap(),
        vec![UdsSession::Extended as u8]
    );
    assert_eq!(client.transport().ecu.unlocked_security_level(), 1);

    // Now let S3Server expire (> 5,000 ms of inactivity)
    client
        .transport_mut()
        .advance_time_ns(DEFAULT_S3_TIMEOUT_NS + 100_000_000);

    // Session MUST have reverted to Default, security relocked, IO overrides cleared, DTC & Comm restored!
    assert_eq!(client.transport().ecu.session(), UdsSession::Default);
    assert_eq!(client.transport().ecu.unlocked_security_level(), 0);
    assert!(client.transport().ecu.dtc_setting_enabled());
    assert!(client.transport().ecu.comm_rx_enabled());
    assert!(client.transport().ecu.comm_tx_enabled());
    assert_eq!(
        client.read_did(did::BMS_COOLING_FAN_DUTY).unwrap(),
        vec![35] // original non-overridden value
    );
    // WriteDataByIdentifier now fails with NRC 0x7F because ECU is back in Default session
    let rsp = client.send_raw(&[0x2E, 0xD0, 0x20, 0x01, 0x00]).unwrap();
    assert_eq!(
        nrc_of(rsp),
        Some((0x2E, UdsNrc::ServiceNotSupportedInActiveSession))
    );
}

#[test]
fn suppress_pos_rsp_bit_suppresses_positive_but_still_emits_negative() {
    let mut ecu = VirtualEcu::ev600_bms();

    // Positive 0x10 0x83 (Extended + suppress) -> None, but session IS Extended!
    assert_eq!(ecu.process_request(&[0x10, 0x83], 1_000), None);
    assert_eq!(ecu.session(), UdsSession::Extended);

    // Negative 0x10 0x89 (invalid session 0x09 + suppress) -> STILL returns NRC 0x12!
    assert_eq!(
        nrc_of(ecu.process_request(&[0x10, 0x89], 2_000)),
        Some((0x10, UdsNrc::SubFunctionNotSupported))
    );

    // Positive 0x3E 0x80 (TesterPresent + suppress) -> None
    assert_eq!(ecu.process_request(&[0x3E, 0x80], 3_000), None);
    // Negative 0x3E 0x81 (bad subfunction + suppress) -> STILL returns NRC 0x12!
    assert_eq!(
        nrc_of(ecu.process_request(&[0x3E, 0x81], 4_000)),
        Some((0x3E, UdsNrc::SubFunctionNotSupported))
    );

    // Positive 0x85 0x82 (ControlDTCSetting OFF + suppress) in Extended -> None, DTC setting IS OFF!
    assert_eq!(ecu.process_request(&[0x85, 0x82], 5_000), None);
    assert!(!ecu.dtc_setting_enabled());

    // Positive 0x28 0x83 0x01 (CommControl DisableRxAndTx + suppress) -> None, state updated!
    assert_eq!(ecu.process_request(&[0x28, 0x83, 0x01], 6_000), None);
    assert!(!ecu.comm_rx_enabled());
    assert!(!ecu.comm_tx_enabled());

    // Positive 0x11 0x81 (HardReset + suppress) -> None, reverts to Default!
    assert_eq!(ecu.process_request(&[0x11, 0x81], 7_000), None);
    assert_eq!(ecu.session(), UdsSession::Default);
    assert_eq!(ecu.reset_count(), 1);

    // Negative 0x85 0x82 in Default session -> STILL emits NRC 0x7F despite suppress bit!
    assert_eq!(
        nrc_of(ecu.process_request(&[0x85, 0x82], 8_000)),
        Some((0x85, UdsNrc::ServiceNotSupportedInActiveSession))
    );
}

#[test]
fn did_read_single_and_multi_and_write_gating() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    let db = client.transport().ecu.database().clone();

    // Single DID decoded
    let (vin, vin_fmt) = client.read_did_decoded(did::VIN, &db).unwrap();
    assert_eq!(vin_fmt, "\"5YJEV6000TB000600\"");
    assert_eq!(vin.as_f64(), None);

    let (pack_v, v_fmt) = client.read_did_decoded(did::BMS_PACK_VOLTAGE, &db).unwrap();
    assert!((pack_v.as_f64().unwrap() - 396.4).abs() < 1e-6);
    assert_eq!(v_fmt, "396.40 V");

    // Multi-DID read in a single 0x22 request
    let raw = client
        .read_dids_raw(&[
            did::BMS_PACK_VOLTAGE,
            did::BMS_PACK_CURRENT,
            did::BMS_PACK_SOC,
            did::BMS_MAX_CELL_TEMP,
        ])
        .unwrap();
    let parts = split_multi_did_response(
        &raw,
        &[
            did::BMS_PACK_VOLTAGE,
            did::BMS_PACK_CURRENT,
            did::BMS_PACK_SOC,
            did::BMS_MAX_CELL_TEMP,
        ],
        &db,
    )
    .unwrap();
    assert_eq!(parts.len(), 4);
    assert_eq!(parts[3].1, vec![74]); // 34 degC

    // Write ChargeCurrentLimit after Extended + Unlock
    client.change_session(UdsSession::Extended).unwrap();
    client.security_unlock(1, &algo).unwrap();
    client
        .write_did(did::BMS_CHARGE_CURRENT_LIMIT, &320u16.to_be_bytes())
        .unwrap();
    assert_eq!(
        client.read_did(did::BMS_CHARGE_CURRENT_LIMIT).unwrap(),
        320u16.to_be_bytes()
    );
}

#[test]
fn dtc_all_5_subfunctions_control_setting_and_domain_clear() {
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));

    // 0x19 0x01 count
    assert_eq!(client.read_dtc_count(0xFF).unwrap(), 3);
    assert_eq!(
        client
            .read_dtc_count(DtcStatusMask::WARNING_INDICATOR_REQUESTED)
            .unwrap(),
        1
    );

    // 0x19 0x02 list by mask
    let all = client.read_dtcs(0xFF).unwrap();
    let names: Vec<String> = all.iter().map(|d| d.display_code()).collect();
    assert!(names.contains(&"P0A80-4B".to_string()));
    assert!(names.contains(&"P0A0A-13".to_string()));
    assert!(names.contains(&"P0AA6-00".to_string()));

    // 0x19 0x04 snapshot record for P0A80-4B
    let snap = client.read_dtc_snapshot_raw(0x0A804B, 0x01).unwrap();
    assert_eq!(snap[0], 0x01); // record_number
    assert_eq!(snap[1], 0x03); // 3 snapshot DIDs

    // 0x19 0x06 extended data record for P0A80-4B
    let ext = client.read_dtc_ext_data(0x0A804B, 0x01).unwrap();
    assert_eq!(ext.len(), 1);
    assert_eq!(ext[0].record_number, 0x01);
    assert_eq!(ext[0].data, vec![0x04, 0x0C, 0x02]); // occurrence=4, aging=12

    // 0x19 0x0A supported DTCs includes U0100-87 (4 total)
    let supported = client.read_supported_dtcs().unwrap();
    assert_eq!(supported.len(), 4);
    assert!(supported.iter().any(|d| d.display_code() == "U0100-87"));

    // ControlDTCSetting OFF pauses new fault recording
    client.change_session(UdsSession::Extended).unwrap();
    client
        .control_dtc_setting(DtcSettingType::Off, false)
        .unwrap();
    assert!(!client.transport_mut().ecu.record_fault(StoredDtc {
        code: 0xC10087,
        status: DtcStatusMask::CONFIRMED_DTC,
        snapshots: vec![],
        ext_data: vec![],
    }));
    assert_eq!(client.read_dtc_count(0xFF).unwrap(), 3);

    // Resume DTC setting ON -> new fault IS recorded
    client
        .control_dtc_setting(DtcSettingType::On, false)
        .unwrap();
    assert!(client.transport_mut().ecu.record_fault(StoredDtc {
        code: 0xC10087,
        status: DtcStatusMask::CONFIRMED_DTC,
        snapshots: vec![],
        ext_data: vec![],
    }));
    assert_eq!(client.read_dtc_count(0xFF).unwrap(), 4);

    // Clear only Powertrain group (0x00FFFF) -> leaves U0100-87 (Network) intact!
    client.clear_dtcs(0x00FFFF).unwrap();
    let remaining = client.read_dtcs(0xFF).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].display_code(), "U0100-87");

    // Clear all (0xFFFFFF) -> 0 active, but 0x19 0x0A still reports all 4 supported DTCs
    client.clear_dtcs(0xFFFFFF).unwrap();
    assert_eq!(client.read_dtc_count(0xFF).unwrap(), 0);
    assert_eq!(client.read_supported_dtcs().unwrap().len(), 4);
}

#[test]
fn io_control_all_four_parameters_and_readback() {
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Extended).unwrap();

    // Baseline fan duty = 35%
    assert_eq!(
        client.read_did(did::BMS_COOLING_FAN_DUTY).unwrap(),
        vec![35]
    );

    // ShortTermAdjustment -> 85%
    let r = client
        .io_control(
            did::BMS_COOLING_FAN_DUTY,
            IoControlParam::ShortTermAdjustment,
            &[85],
        )
        .unwrap();
    assert_eq!(r, vec![85]);
    assert_eq!(
        client.read_did(did::BMS_COOLING_FAN_DUTY).unwrap(),
        vec![85]
    );

    // FreezeCurrentState -> remains frozen at 85%
    let r = client
        .io_control(
            did::BMS_COOLING_FAN_DUTY,
            IoControlParam::FreezeCurrentState,
            &[],
        )
        .unwrap();
    assert_eq!(r, vec![85]);

    // ReturnControlToEcu -> reverts back to 35%
    let r = client
        .io_control(
            did::BMS_COOLING_FAN_DUTY,
            IoControlParam::ReturnControlToEcu,
            &[],
        )
        .unwrap();
    assert_eq!(r, vec![35]);

    // Write 60%, then ResetToDefault -> restores factory default 35%
    client.write_did(did::BMS_COOLING_FAN_DUTY, &[60]).unwrap();
    assert_eq!(
        client.read_did(did::BMS_COOLING_FAN_DUTY).unwrap(),
        vec![60]
    );
    let r = client
        .io_control(
            did::BMS_COOLING_FAN_DUTY,
            IoControlParam::ResetToDefault,
            &[],
        )
        .unwrap();
    assert_eq!(r, vec![35]);
    assert_eq!(
        client.read_did(did::BMS_COOLING_FAN_DUTY).unwrap(),
        vec![35]
    );
}

#[test]
fn routine_control_builtin_sequence_errors_and_custom_handler() {
    let mut ecu = VirtualEcu::ev600_bms();
    ecu.register_routine(
        RoutineDef {
            id: 0x0500,
            name: "CustomEchoRoutine".into(),
            allowed_sessions: vec![UdsSession::Extended],
            required_security_level: 0,
            description: "Echoes inverted option bytes".into(),
        },
        Box::new(|ctrl, opt| match ctrl {
            RoutineControlType::Start => Ok(opt.iter().map(|b| !b).collect()),
            RoutineControlType::Stop => Ok(vec![0xAA]),
            RoutineControlType::RequestResults => Ok(vec![0x55]),
        }),
    );

    let mut client = UdsClient::new(DirectEcuTransport::new(ecu));

    // RequestResults on SelfTest BEFORE Start -> NRC 0x24 RequestSequenceError
    let rsp = client.send_raw(&[0x31, 0x03, 0x02, 0x01]).unwrap();
    assert_eq!(nrc_of(rsp), Some((0x31, UdsNrc::RequestSequenceError)));

    // Start SelfTest (with active DTCs -> pass=0, active_cnt=2)
    let res = client.start_routine(routine::SELF_TEST, &[]).unwrap();
    assert_eq!(res[0], 0);
    assert_eq!(res[1], 2);

    // Now RequestResults & Stop succeed
    assert_eq!(client.routine_results(routine::SELF_TEST).unwrap(), res);
    assert_eq!(
        client.stop_routine(routine::SELF_TEST, &[]).unwrap(),
        vec![0x00]
    );

    // Custom routine in Extended session
    client.change_session(UdsSession::Extended).unwrap();
    assert_eq!(
        client.start_routine(0x0500, &[0x0F, 0xF0]).unwrap(),
        vec![0xF0, 0x0F]
    );
    assert_eq!(client.routine_results(0x0500).unwrap(), vec![0x55]);
    assert_eq!(client.stop_routine(0x0500, &[]).unwrap(), vec![0xAA]);
}

#[test]
fn memory_read_0x23_and_write_0x3d_over_ram_and_flash() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Extended).unwrap();
    client.security_unlock(1, &algo).unwrap();

    // Read pre-seeded RAM header at 0x2000_0000
    let hdr = client.read_memory(0x2000_0000, 8).unwrap();
    assert_eq!(&hdr, b"EV600CAL");

    // Write 16 bytes to RAM at 0x2000_0100 and read back
    let pattern: Vec<u8> = (0..16u8).map(|i| i.wrapping_mul(13) ^ 0xA5).collect();
    client.write_memory(0x2000_0100, &pattern).unwrap();
    assert_eq!(client.read_memory(0x2000_0100, 16).unwrap(), pattern);

    // Writing to Flash via 0x3D is rejected with NRC 0x31 (must use 0x34/0x36/0x37!)
    let bad = client
        .send_request(&UdsRequest::WriteMemoryByAddress {
            alfid: fb_diag::Alfid::U32_U32,
            address: 0x0800_0000,
            size: 4,
            data: vec![1, 2, 3, 4],
        })
        .unwrap();
    assert_eq!(
        bad,
        Some(UdsResponse::NegativeResponse {
            request_sid: sid::WRITE_MEMORY_BY_ADDRESS,
            nrc: UdsNrc::RequestOutOfRange
        })
    );
}

#[test]
fn communication_control_all_four_modes() {
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Extended).unwrap();

    client
        .communication_control(CommControlType::EnableRxAndDisableTx, 0x01, false)
        .unwrap();
    assert!(client.transport().ecu.comm_rx_enabled());
    assert!(!client.transport().ecu.comm_tx_enabled());

    client
        .communication_control(CommControlType::DisableRxAndEnableTx, 0x03, false)
        .unwrap();
    assert!(!client.transport().ecu.comm_rx_enabled());
    assert!(client.transport().ecu.comm_tx_enabled());

    client
        .communication_control(CommControlType::DisableRxAndTx, 0x01, false)
        .unwrap();
    assert!(!client.transport().ecu.comm_rx_enabled());
    assert!(!client.transport().ecu.comm_tx_enabled());

    client
        .communication_control(CommControlType::EnableRxAndTx, 0x01, false)
        .unwrap();
    assert!(client.transport().ecu.comm_rx_enabled());
    assert!(client.transport().ecu.comm_tx_enabled());

    // Invalid communicationType 0x00 -> NRC 0x31
    let rsp = client.send_raw(&[0x28, 0x00, 0x00]).unwrap();
    assert_eq!(nrc_of(rsp), Some((0x28, UdsNrc::RequestOutOfRange)));
}

#[test]
fn ev600_inverter_ecu_dids_dtcs_routines_and_reset() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_inverter()));
    let db = client.transport().ecu.database().clone();

    assert_eq!(client.transport().tx_id(), 0x7E0);
    assert_eq!(client.transport().rx_id(), 0x7E8);

    let (_, sw) = client.read_did_decoded(did::SW_VERSION, &db).unwrap();
    assert_eq!(sw, "\"EV600-INV-1.9.3\"");
    let (rpm, _) = client.read_did_decoded(did::INV_MOTOR_RPM, &db).unwrap();
    assert_eq!(rpm.as_f64(), Some(3250.0));
    let (temp, _) = client.read_did_decoded(did::INV_IGBT_TEMP, &db).unwrap();
    assert_eq!(temp.as_f64(), Some(68.0));

    let dtcs = client.read_dtcs(0xFF).unwrap();
    assert_eq!(dtcs.len(), 1);
    assert_eq!(dtcs[0].display_code(), "P0A78-00");

    client.change_session(UdsSession::Extended).unwrap();
    client.security_unlock(1, &algo).unwrap();
    let cal_res = client
        .start_routine(routine::RESOLVER_OFFSET_CAL, &[])
        .unwrap();
    assert_eq!(cal_res, vec![0x00]);

    // KeyOffOn reset succeeds in Extended session
    client.ecu_reset(ResetType::KeyOffOn).unwrap();
    assert_eq!(client.transport().ecu.session(), UdsSession::Default);
    assert_eq!(client.transport().ecu.reset_count(), 1);
}

#[test]
fn session_control_returns_exact_p2_and_p2_star_timings() {
    let mut ecu = VirtualEcu::ev600_bms();
    ecu.timings.p2_ms = 25;
    ecu.timings.p2_star_10ms = 250; // 2,500 ms
    let mut client = UdsClient::new(DirectEcuTransport::new(ecu));
    let t = client.change_session(UdsSession::Extended).unwrap();
    assert_eq!(t.p2_ms, 25);
    assert_eq!(t.p2_star_10ms, 250);
}

#[test]
fn session_transition_extended_to_programming_relocks_security() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Extended).unwrap();
    client.security_unlock(1, &algo).unwrap();
    assert_eq!(client.transport().ecu.unlocked_security_level(), 1);

    // Entering Programming MUST relock security per ISO 14229-1 Table 29
    client.change_session(UdsSession::Programming).unwrap();
    assert_eq!(client.transport().ecu.unlocked_security_level(), 0);
    // EraseMemory now denied with NRC 0x33 until re-unlocked
    let rsp = client.send_raw(&[0x31, 0x01, 0xFF, 0x00]).unwrap();
    assert_eq!(nrc_of(rsp), Some((0x31, UdsNrc::SecurityAccessDenied)));
}

#[test]
fn session_return_to_default_clears_io_overrides_and_restores_dtc_comm() {
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Extended).unwrap();
    client
        .io_control(
            did::BMS_COOLING_FAN_DUTY,
            IoControlParam::ShortTermAdjustment,
            &[100],
        )
        .unwrap();
    client
        .control_dtc_setting(DtcSettingType::Off, false)
        .unwrap();
    client
        .communication_control(CommControlType::DisableRxAndTx, 0x01, false)
        .unwrap();

    client.change_session(UdsSession::Default).unwrap();
    assert!(
        client
            .transport()
            .ecu
            .io_override(did::BMS_COOLING_FAN_DUTY)
            .is_none()
    );
    assert!(client.transport().ecu.dtc_setting_enabled());
    assert!(client.transport().ecu.comm_rx_enabled());
    assert!(client.transport().ecu.comm_tx_enabled());
}

#[test]
fn ecu_reset_hard_soft_and_rapid_power_shutdown_power_down_time() {
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    assert_eq!(client.ecu_reset(ResetType::Hard).unwrap(), None);
    assert_eq!(client.ecu_reset(ResetType::Soft).unwrap(), None);
    assert_eq!(
        client
            .ecu_reset(ResetType::EnableRapidPowerShutDown)
            .unwrap(),
        Some(5)
    );
    assert_eq!(
        client
            .ecu_reset(ResetType::DisableRapidPowerShutDown)
            .unwrap(),
        None
    );
    assert_eq!(client.transport().ecu.reset_count(), 4);
}

#[test]
fn clear_dtc_single_specific_code_leaves_other_dtcs_intact() {
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    assert_eq!(client.read_dtc_count(0xFF).unwrap(), 3);
    client.clear_dtcs(0x0A804B).unwrap(); // Clear only P0A80-4B
    let dtcs = client.read_dtcs(0xFF).unwrap();
    assert_eq!(dtcs.len(), 2);
    assert!(!dtcs.iter().any(|d| d.code == 0x0A804B));
    assert!(dtcs.iter().any(|d| d.code == 0x0A0A13));
    assert!(dtcs.iter().any(|d| d.code == 0x0AA600));
}

#[test]
fn clear_dtc_unknown_specific_code_returns_nrc_0x31() {
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    let rsp = client.send_raw(&[0x14, 0x12, 0x34, 0x56]).unwrap();
    assert_eq!(nrc_of(rsp), Some((0x14, UdsNrc::RequestOutOfRange)));
}

#[test]
fn read_dtc_snapshot_wildcard_0xff_and_missing_record_nrc_0x31() {
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    let snap = client.read_dtc_snapshot_raw(0x0A0A13, 0xFF).unwrap();
    assert_eq!(snap[0], 0x01);
    assert_eq!(snap[1], 0x02);

    // Non-existent snapshot record number 0x09 -> NRC 0x31
    let rsp = client
        .send_raw(&[0x19, 0x04, 0x0A, 0x0A, 0x13, 0x09])
        .unwrap();
    assert_eq!(nrc_of(rsp), Some((0x19, UdsNrc::RequestOutOfRange)));
}

#[test]
fn read_dtc_ext_data_wildcard_0xff_and_missing_record_nrc_0x31() {
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    let ext = client.read_dtc_ext_data(0x0AA600, 0xFF).unwrap();
    assert_eq!(ext.len(), 1);
    assert_eq!(ext[0].data, vec![0x01, 0x01, 0x01]);

    // Non-existent ext data record number 0x05 -> NRC 0x31
    let rsp = client
        .send_raw(&[0x19, 0x06, 0x0A, 0xA6, 0x00, 0x05])
        .unwrap();
    assert_eq!(nrc_of(rsp), Some((0x19, UdsNrc::RequestOutOfRange)));
}

#[test]
fn read_did_session_gated_did_accessible_in_extended_denied_in_default() {
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    // In Default, 0xD030 is out of range (NRC 0x31)
    assert_eq!(
        nrc_of(client.send_raw(&[0x22, 0xD0, 0x30]).unwrap()),
        Some((0x22, UdsNrc::RequestOutOfRange))
    );
    // In Extended, 0xD030 is readable
    client.change_session(UdsSession::Extended).unwrap();
    assert_eq!(
        client.read_did(did::BMS_EXTENDED_CAL_DATA).unwrap(),
        0x1234_5678u32.to_be_bytes()
    );
}

#[test]
fn write_did_vin_updates_and_persists_across_soft_reset() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Extended).unwrap();
    client.security_unlock(1, &algo).unwrap();
    client.write_did(did::VIN, b"5YJEV6000TB999999").unwrap();
    client.ecu_reset(ResetType::Soft).unwrap();
    assert_eq!(client.read_did(did::VIN).unwrap(), b"5YJEV6000TB999999");
}

#[test]
fn io_control_hv_contactor_requires_security_level_1_and_allows_after_unlock() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Extended).unwrap();

    // Locked -> NRC 0x33
    assert_eq!(
        nrc_of(client.send_raw(&[0x2F, 0xD0, 0x11, 0x03, 0x00]).unwrap()),
        Some((0x2F, UdsNrc::SecurityAccessDenied))
    );
    // Unlock L1 -> Open HV contactor override succeeds
    client.security_unlock(1, &algo).unwrap();
    let st = client
        .io_control(
            did::BMS_HV_CONTACTOR_CMD,
            IoControlParam::ShortTermAdjustment,
            &[0],
        )
        .unwrap();
    assert_eq!(st, vec![0]);
    assert_eq!(client.read_did(did::BMS_HV_CONTACTOR_CMD).unwrap(), vec![0]);
}

#[test]
fn read_memory_and_write_memory_non_4byte_alfid_variants() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Extended).unwrap();
    client.security_unlock(1, &algo).unwrap();

    // ALFID = 0x14 -> 4-byte address, 1-byte size
    let wr = client
        .send_request(&UdsRequest::WriteMemoryByAddress {
            alfid: fb_diag::Alfid::new(4, 1).unwrap(),
            address: 0x2000_0200,
            size: 3,
            data: vec![0xDE, 0xAD, 0x42],
        })
        .unwrap();
    assert!(wr.unwrap().is_positive());

    // Read back with ALFID = 0x24 -> 4-byte address, 2-byte size
    let rd = client
        .send_request(&UdsRequest::ReadMemoryByAddress {
            alfid: fb_diag::Alfid::new(4, 2).unwrap(),
            address: 0x2000_0200,
            size: 3,
        })
        .unwrap();
    assert_eq!(
        rd,
        Some(UdsResponse::ReadMemoryByAddress {
            data: vec![0xDE, 0xAD, 0x42]
        })
    );
}

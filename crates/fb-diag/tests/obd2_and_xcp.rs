//! SAE J1979 OBD-II (Modes 01/02/03/04/07/09/0A, 56 standard PIDs, supported-PID bitmasks)
//! and ASAM MCD-1 XCP-on-CAN (Calibration RAM, CRC-32 Checksum, Dynamic DAQ/ODT Streaming).

use fb_core::UdsNrc;
use fb_diag::{
    ObdResponse, STANDARD_OBD_PIDS, VirtualObdResponder, XCP_CHECKSUM_CRC32, XcpError, XcpMaster,
    XcpSlave, crc32_ieee, decode_obd_response, decode_supported_pids_mask,
    encode_supported_pids_mask, format_obd_dtc, obd_mode, parse_obd_dtc, pid_definition, xcp_cmd,
    xcp_pid, xcp_resource, xcp_session_status,
};

// ============================================================================
// SAE J1979 OBD-II Tests
// ============================================================================

#[test]
fn obd2_builtin_table_has_at_least_45_standard_pids_and_all_roundtrip() {
    assert!(
        STANDARD_OBD_PIDS.len() >= 45,
        "expected >= 45 standard SAE J1979 PIDs, got {}",
        STANDARD_OBD_PIDS.len()
    );
    let mut obd = VirtualObdResponder::ev600_hybrid();
    for def in STANDARD_OBD_PIDS {
        let res = obd.query_mode01_pid(def.pid).unwrap_or_else(|e| {
            panic!("failed querying PID 0x{:02X} ({}): {e}", def.pid, def.name)
        });
        assert_eq!(res.pid, def.pid);
        assert_eq!(res.raw.len(), def.data_bytes as usize);
        assert!(
            res.value >= def.min - 1e-6 && res.value <= def.max + 1e-6,
            "PID 0x{:02X} ({}) value {} outside [{}, {}]",
            def.pid,
            def.name,
            res.value,
            def.min,
            def.max
        );
    }
}

#[test]
fn obd2_mode01_exact_sae_j1979_physical_formulas() {
    // 0x04 Engine Load: A * 100 / 255
    assert!((pid_definition(0x04).unwrap().decode(&[128]).unwrap() - 50.196_078).abs() < 1e-4);
    // 0x05 Coolant Temp: A - 40
    assert_eq!(pid_definition(0x05).unwrap().decode(&[130]).unwrap(), 90.0);
    // 0x06..0x09 Fuel Trims: (A - 128) * 100 / 128
    for pid in 0x06..=0x09 {
        assert_eq!(pid_definition(pid).unwrap().decode(&[128]).unwrap(), 0.0);
        assert_eq!(pid_definition(pid).unwrap().decode(&[192]).unwrap(), 50.0);
        assert_eq!(pid_definition(pid).unwrap().decode(&[64]).unwrap(), -50.0);
    }
    // 0x0B MAP: A kPa
    assert_eq!(pid_definition(0x0B).unwrap().decode(&[101]).unwrap(), 101.0);
    // 0x0C RPM: (256*A + B) / 4
    assert_eq!(
        pid_definition(0x0C).unwrap().decode(&[0x1B, 0x58]).unwrap(),
        1750.0
    );
    // 0x0D Vehicle Speed: A km/h
    assert_eq!(pid_definition(0x0D).unwrap().decode(&[120]).unwrap(), 120.0);
    // 0x0E Timing Advance: A / 2 - 64
    assert_eq!(pid_definition(0x0E).unwrap().decode(&[158]).unwrap(), 15.0);
    // 0x0F Intake Air Temp: A - 40
    assert_eq!(pid_definition(0x0F).unwrap().decode(&[65]).unwrap(), 25.0);
    // 0x10 MAF: (256*A + B) / 100
    assert_eq!(
        pid_definition(0x10).unwrap().decode(&[0x07, 0x32]).unwrap(),
        18.42
    );
    // 0x11 Throttle Position: A * 100 / 255
    assert!((pid_definition(0x11).unwrap().decode(&[255]).unwrap() - 100.0).abs() < 1e-6);
    // 0x1F Run Time: 256*A + B
    assert_eq!(
        pid_definition(0x1F).unwrap().decode(&[0x01, 0x2C]).unwrap(),
        300.0
    );
    // 0x23 Fuel Rail Gauge Pressure: (256*A + B) * 10 kPa
    assert_eq!(
        pid_definition(0x23).unwrap().decode(&[0x0D, 0xD4]).unwrap(),
        35_400.0
    );
    // 0x2F Fuel Level: A * 100 / 255
    assert!((pid_definition(0x2F).unwrap().decode(&[0]).unwrap()).abs() < 1e-6);
    // 0x32 Evap Vapor Pressure (signed i16 / 4)
    assert_eq!(
        pid_definition(0x32)
            .unwrap()
            .decode(&(-400i16).to_be_bytes())
            .unwrap(),
        -100.0
    );
    // 0x33 Barometric Pressure
    assert_eq!(pid_definition(0x33).unwrap().decode(&[100]).unwrap(), 100.0);
    // 0x42 Control Module Voltage: (256*A + B) / 1000
    assert_eq!(
        pid_definition(0x42).unwrap().decode(&[0x37, 0x2D]).unwrap(),
        14.125
    );
    // 0x46 Ambient Temp
    assert_eq!(pid_definition(0x46).unwrap().decode(&[62]).unwrap(), 22.0);
    // 0x5B HV Battery Pack Remaining Life: A * 100 / 255
    assert!((pid_definition(0x5B).unwrap().decode(&[204]).unwrap() - 80.0).abs() < 1e-6);
    // 0x5C Oil Temp
    assert_eq!(pid_definition(0x5C).unwrap().decode(&[135]).unwrap(), 95.0);
}

#[test]
fn obd2_supported_pids_bitmask_encode_decode_all_banks() {
    let sample = &[0x01u8, 0x05, 0x0C, 0x0D, 0x10, 0x20];
    let mask = encode_supported_pids_mask(0x00, sample);
    // Bit 31 (PID 0x01) = 0x80..., Bit 0 (PID 0x20) = ...0x01
    assert_eq!(mask[0] & 0x80, 0x80);
    assert_eq!(mask[3] & 0x01, 0x01);
    assert_eq!(decode_supported_pids_mask(0x00, &mask), sample);

    // Query live VirtualObdResponder across banks 0x00, 0x20, 0x40, 0x60
    let mut obd = VirtualObdResponder::ev600_hybrid();
    for (base, must_contain) in [
        (0x00u8, &[0x05u8, 0x0C, 0x0D, 0x20][..]),
        (0x20, &[0x23, 0x2F, 0x33, 0x40]),
        (0x40, &[0x42, 0x46, 0x5B, 0x5C, 0x60]),
        (0x60, &[0x61, 0x62, 0x63, 0x67]),
    ] {
        let rsp = obd
            .process_request(&[obd_mode::CURRENT_DATA, base])
            .unwrap();
        match decode_obd_response(&rsp).unwrap() {
            ObdResponse::CurrentData { supported_pids, .. } => {
                for &p in must_contain {
                    assert!(
                        supported_pids.contains(&p),
                        "bank 0x{base:02X} missing PID 0x{p:02X}"
                    );
                }
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }
}

#[test]
fn obd2_mode01_multi_pid_request_and_decode() {
    let mut obd = VirtualObdResponder::ev600_hybrid();
    let rsp = obd
        .process_request(&[obd_mode::CURRENT_DATA, 0x05, 0x0C, 0x0D, 0x5B])
        .unwrap();
    match decode_obd_response(&rsp).unwrap() {
        ObdResponse::CurrentData { pids, .. } => {
            assert_eq!(pids.len(), 4);
            assert_eq!(pids[0].pid, 0x05);
            assert_eq!(pids[0].value, 88.0);
            assert_eq!(pids[1].pid, 0x0C);
            assert_eq!(pids[1].value, 2150.0);
            assert_eq!(pids[2].pid, 0x0D);
            assert_eq!(pids[2].value, 84.0);
            assert_eq!(pids[3].pid, 0x5B);
            assert!((pids[3].value - 82.0).abs() < 0.5);
        }
        other => panic!("expected CurrentData, got {other:?}"),
    }
}

#[test]
fn obd2_mode02_freeze_frame_read() {
    let mut obd = VirtualObdResponder::ev600_hybrid();
    let rsp = obd
        .process_request(&[obd_mode::FREEZE_FRAME, 0x0C, 0x00])
        .unwrap();
    match decode_obd_response(&rsp).unwrap() {
        ObdResponse::FreezeFrame { frame_number, pid } => {
            assert_eq!(frame_number, 0);
            assert_eq!(pid.pid, 0x0C);
            assert_eq!(pid.value, 3400.0);
        }
        other => panic!("expected FreezeFrame, got {other:?}"),
    }
}

#[test]
fn obd2_two_byte_j2012_dtc_codec_all_prefixes() {
    for (s, raw) in [
        ("P0115", 0x0115u16),
        ("P0A80", 0x0A80),
        ("C1234", 0x5234),
        ("B2ABC", 0xAABC),
        ("U0100", 0xC100),
    ] {
        assert_eq!(parse_obd_dtc(s), Some(raw));
        assert_eq!(format_obd_dtc(raw), s);
    }
    assert_eq!(parse_obd_dtc("X0100"), None);
    assert_eq!(parse_obd_dtc("P01"), None);
}

#[test]
fn obd2_modes_03_07_0a_and_04_clear_preserves_permanent_dtcs() {
    let mut obd = VirtualObdResponder::ev600_hybrid();

    // Mode 03 Stored DTCs
    let m03 = decode_obd_response(&obd.process_request(&[0x03]).unwrap()).unwrap();
    assert_eq!(
        m03,
        ObdResponse::StoredDtcs(vec!["P0A80".into(), "P0115".into()])
    );

    // Mode 07 Pending DTCs
    let m07 = decode_obd_response(&obd.process_request(&[0x07]).unwrap()).unwrap();
    assert_eq!(m07, ObdResponse::PendingDtcs(vec!["P0A0A".into()]));

    // Mode 0A Permanent DTCs
    let m0a = decode_obd_response(&obd.process_request(&[0x0A]).unwrap()).unwrap();
    assert_eq!(m0a, ObdResponse::PermanentDtcs(vec!["P0AA6".into()]));

    // Mode 04 Clear -> clears stored, pending, freeze-frame; Permanent DTCs MUST remain!
    let m04 = decode_obd_response(&obd.process_request(&[0x04]).unwrap()).unwrap();
    assert_eq!(m04, ObdResponse::ClearDtcsOk);

    assert_eq!(
        decode_obd_response(&obd.process_request(&[0x03]).unwrap()).unwrap(),
        ObdResponse::StoredDtcs(vec![])
    );
    assert_eq!(
        decode_obd_response(&obd.process_request(&[0x07]).unwrap()).unwrap(),
        ObdResponse::PendingDtcs(vec![])
    );
    assert_eq!(
        decode_obd_response(&obd.process_request(&[0x0A]).unwrap()).unwrap(),
        ObdResponse::PermanentDtcs(vec!["P0AA6".into()])
    );
    // Freeze frame also cleared
    assert!(matches!(
        decode_obd_response(&obd.process_request(&[0x02, 0x0C, 0x00]).unwrap()).unwrap(),
        ObdResponse::NegativeResponse {
            nrc: UdsNrc::RequestOutOfRange,
            ..
        }
    ));
}

#[test]
fn obd2_mode09_vin_cal_id_ecu_name_and_supported_mask() {
    let mut obd = VirtualObdResponder::ev600_hybrid();

    // 0x09 0x00 Supported InfoTypes
    match decode_obd_response(&obd.process_request(&[0x09, 0x00]).unwrap()).unwrap() {
        ObdResponse::VehicleInfo {
            supported_info_types,
            ..
        } => {
            assert_eq!(supported_info_types, vec![0x02, 0x04, 0x0A]);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // 0x09 0x02 VIN
    match decode_obd_response(&obd.process_request(&[0x09, 0x02]).unwrap()).unwrap() {
        ObdResponse::VehicleInfo { text, .. } => {
            assert_eq!(text.as_deref(), Some("5YJEV6000TB000600"));
        }
        other => panic!("unexpected: {other:?}"),
    }

    // 0x09 0x04 Calibration ID
    match decode_obd_response(&obd.process_request(&[0x09, 0x04]).unwrap()).unwrap() {
        ObdResponse::VehicleInfo { text, .. } => {
            assert_eq!(text.as_deref(), Some("FB_EV600_CAL_021"));
        }
        other => panic!("unexpected: {other:?}"),
    }

    // 0x09 0x0A ECU Name
    match decode_obd_response(&obd.process_request(&[0x09, 0x0A]).unwrap()).unwrap() {
        ObdResponse::VehicleInfo { text, .. } => {
            assert_eq!(text.as_deref(), Some("FIELDBENCH-ECM-EV600"));
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn obd2_negative_responses_for_unsupported_mode_and_pid() {
    let mut obd = VirtualObdResponder::ev600_hybrid();
    assert_eq!(
        decode_obd_response(&obd.process_request(&[0x08, 0x01]).unwrap()).unwrap(),
        ObdResponse::NegativeResponse {
            mode: 0x08,
            nrc: UdsNrc::ServiceNotSupported
        }
    );
    assert_eq!(
        decode_obd_response(&obd.process_request(&[0x01, 0xFE]).unwrap()).unwrap(),
        ObdResponse::NegativeResponse {
            mode: 0x01,
            nrc: UdsNrc::RequestOutOfRange
        }
    );
    assert_eq!(
        decode_obd_response(&obd.process_request(&[0x01]).unwrap()).unwrap(),
        ObdResponse::NegativeResponse {
            mode: 0x01,
            nrc: UdsNrc::IncorrectMessageLengthOrInvalidFormat
        }
    );
}

#[test]
fn obd2_dynamic_pid_update_reflected_immediately() {
    let mut obd = VirtualObdResponder::ev600_hybrid();
    obd.set_pid_physical(0x0C, 5425.0).unwrap();
    obd.set_pid_physical(0x05, 107.0).unwrap();
    assert_eq!(obd.query_mode01_pid(0x0C).unwrap().value, 5425.0);
    assert_eq!(obd.query_mode01_pid(0x05).unwrap().value, 107.0);
}

// ============================================================================
// ASAM MCD-1 XCP-on-CAN Calibration & DAQ Tests
// ============================================================================

#[test]
fn xcp_connect_status_comm_mode_info_synch_and_disconnect() {
    let mut slave = XcpSlave::ev600_cal();
    let mut master = XcpMaster::new();

    // Commands before CONNECT are denied
    assert_eq!(
        slave.process_cro(&[xcp_cmd::GET_STATUS]),
        vec![xcp_pid::ERR, XcpError::AccessDenied as u8]
    );

    // CONNECT
    let info = master.connect(&mut slave).unwrap();
    assert!(slave.is_connected());
    assert_eq!(info.resource, xcp_resource::CAL_PAG | xcp_resource::DAQ);
    assert_eq!(info.max_cto, 8);
    assert_eq!(info.max_dto, 8);
    assert_eq!(info.protocol_version, 1);

    // GET_STATUS
    let status = master.get_status(&mut slave).unwrap();
    assert_eq!(status.session_status, 0x00);

    // GET_COMM_MODE_INFO
    let comm = master.get_comm_mode_info(&mut slave).unwrap();
    assert_eq!(comm.max_bs, 0x10);

    // SYNCH MUST answer with ERR_CMD_SYNCH (0xFE 0x00)
    master.synch(&mut slave).unwrap();

    // DISCONNECT
    master.disconnect(&mut slave).unwrap();
    assert!(!slave.is_connected());
    assert!(master.wire_frames.len() >= 8);
}

#[test]
fn xcp_short_upload_and_set_mta_upload_auto_increment() {
    let mut slave = XcpSlave::ev600_cal();
    let mut master = XcpMaster::new();
    master.connect(&mut slave).unwrap();

    // SHORT_UPLOAD 7 bytes from 0x2000_0000 (RPM=2400, Torque=1850, DcBus=3965, Temp=64)
    let bytes = master.short_upload(&mut slave, 0x2000_0000, 0, 7).unwrap();
    assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), 2400);
    assert_eq!(i16::from_le_bytes([bytes[2], bytes[3]]), 1850);
    assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), 3965);
    assert_eq!(bytes[6], 64);
    assert_eq!(slave.mta(), (0, 0x2000_0007));

    // SET_MTA + sequential UPLOAD auto-increments MTA across calibration table
    master.set_mta(&mut slave, 0x2000_0100, 0).unwrap();
    let first4 = master.upload(&mut slave, 4).unwrap();
    let next4 = master.upload(&mut slave, 4).unwrap();
    assert_eq!(u16::from_le_bytes([first4[0], first4[1]]), 100);
    assert_eq!(u16::from_le_bytes([first4[2], first4[3]]), 125);
    assert_eq!(u16::from_le_bytes([next4[0], next4[1]]), 150);
    assert_eq!(u16::from_le_bytes([next4[2], next4[3]]), 175);
}

#[test]
fn xcp_download_chunked_calibration_write_read_and_crc32_checksum() {
    let mut slave = XcpSlave::ev600_cal();
    let mut master = XcpMaster::new();
    master.connect(&mut slave).unwrap();

    // Write a 64-byte calibration map over Classic CAN (6-byte DOWNLOAD chunks)
    let cal_blob: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(7) ^ 0x3C).collect();
    master
        .write_memory(&mut slave, 0x2000_0400, &cal_blob)
        .unwrap();

    // Read back via chunked UPLOAD
    let readback = master.read_memory(&mut slave, 0x2000_0400, 64).unwrap();
    assert_eq!(readback, cal_blob);

    // BUILD_CHECKSUM computes exact IEEE CRC-32 (type 0x09)
    let (ctype, csum) = master.build_checksum(&mut slave, 0x2000_0400, 64).unwrap();
    assert_eq!(ctype, XCP_CHECKSUM_CRC32);
    assert_eq!(csum, crc32_ieee(&cal_blob));

    // Mutate 1 byte in RAM -> checksum changes!
    slave.write_ram(0x2000_0410, &[cal_blob[16] ^ 0xFF]);
    let (_, csum2) = master.build_checksum(&mut slave, 0x2000_0400, 64).unwrap();
    assert_ne!(csum2, csum);
}

#[test]
fn xcp_can_fd_64byte_high_throughput_calibration_transfer() {
    let mut slave = XcpSlave::can_fd(0x554, 0x555, 0x2000_0000, 64 * 1024);
    let mut master = XcpMaster::new();
    let info = master.connect(&mut slave).unwrap();
    assert_eq!(info.max_cto, 64);
    assert_eq!(info.max_dto, 64);

    let data: Vec<u8> = (0..250u8).collect();
    master.write_memory(&mut slave, 0x2000_1000, &data).unwrap();
    let back = master.read_memory(&mut slave, 0x2000_1000, 250).unwrap();
    assert_eq!(back, data);
    // In CAN-FD, 250 bytes takes only ceil(250/62)=5 DOWNLOADs + ceil(250/63)=4 UPLOADs
    assert!(master.wire_frames.len() < 30);
    assert!(master.wire_frames.iter().all(|f| f.fd && f.brs));
}

#[test]
fn xcp_dynamic_daq_allocation_and_cyclic_odt_dto_streaming() {
    let mut slave = XcpSlave::ev600_cal();
    let mut master = XcpMaster::new();
    master.connect(&mut slave).unwrap();

    // Configure 1 DAQ list with 1 ODT holding 3 entries:
    // Entry 0: 0x2000_0000 (2B MotorRPM)
    // Entry 1: 0x2000_0002 (2B Torque)
    // Entry 2: 0x2000_0004 (2B DcBusV)
    master.free_daq(&mut slave).unwrap();
    master.alloc_daq(&mut slave, 1).unwrap();
    master.alloc_odt(&mut slave, 0, 1).unwrap();
    master.alloc_odt_entry(&mut slave, 0, 0, 3).unwrap();

    // SET_DAQ_PTR to (list=0, odt=0, entry=0); WRITE_DAQ auto-increments entry index!
    master.set_daq_ptr(&mut slave, 0, 0, 0).unwrap();
    master
        .write_daq(&mut slave, 0xFF, 2, 0, 0x2000_0000)
        .unwrap();
    master
        .write_daq(&mut slave, 0xFF, 2, 0, 0x2000_0002)
        .unwrap();
    master
        .write_daq(&mut slave, 0xFF, 2, 0, 0x2000_0004)
        .unwrap();

    // Bind DAQ list 0 to event channel 1 (10 ms cyclic), prescaler 1
    master
        .set_daq_list_mode(&mut slave, 0x00, 0, 1, 1, 0)
        .unwrap();
    // Select list 0 (mode=0x02) -> returns first_pid = 0
    let first_pid = master.start_stop_daq_list(&mut slave, 0x02, 0).unwrap();
    assert_eq!(first_pid, 0);
    // Start all selected synchronously (mode=0x01)
    master.start_stop_synch(&mut slave, 0x01).unwrap();

    // GET_STATUS reports DAQ_RUNNING bit (0x40)
    let st = master.get_status(&mut slave).unwrap();
    assert_ne!(st.session_status & xcp_session_status::DAQ_RUNNING, 0);

    // Tick event channel 1 -> emits DTO frame with live RAM values
    let frames1 = slave.sample_daq_event(1, 10_000_000);
    assert_eq!(frames1.len(), 1);
    assert_eq!(frames1[0].id, 0x555);
    let dto1 = XcpMaster::decode_daq_frame(&frames1[0]).unwrap();
    assert_eq!(dto1.pid, 0);
    assert_eq!(u16::from_le_bytes([dto1.data[0], dto1.data[1]]), 2400);
    assert_eq!(i16::from_le_bytes([dto1.data[2], dto1.data[3]]), 1850);
    assert_eq!(u16::from_le_bytes([dto1.data[4], dto1.data[5]]), 3965);

    // Update live calibration RAM -> next cyclic DTO reflects new values immediately!
    slave.write_ram(0x2000_0000, &4800u16.to_le_bytes());
    slave.write_ram(0x2000_0002, &(-320i16).to_le_bytes());
    let frames2 = slave.sample_daq_event(1, 20_000_000);
    let dto2 = XcpMaster::decode_daq_frame(&frames2[0]).unwrap();
    assert_eq!(u16::from_le_bytes([dto2.data[0], dto2.data[1]]), 4800);
    assert_eq!(i16::from_le_bytes([dto2.data[2], dto2.data[3]]), -320);

    // Unbound event channel produces no frames
    assert!(slave.sample_daq_event(99, 25_000_000).is_empty());

    // Stop all DAQ synchronously (mode=0x00)
    master.start_stop_synch(&mut slave, 0x00).unwrap();
    assert_eq!(
        master.get_status(&mut slave).unwrap().session_status & xcp_session_status::DAQ_RUNNING,
        0
    );
    assert!(slave.sample_daq_event(1, 30_000_000).is_empty());
}

#[test]
fn xcp_daq_multi_list_multi_odt_and_prescaler_divider() {
    let mut slave = XcpSlave::ev600_cal();
    let mut master = XcpMaster::new();
    master.connect(&mut slave).unwrap();

    // 2 DAQ lists: List 0 has 2 ODTs (PID 0, 1) prescaler=1; List 1 has 1 ODT (PID 2) prescaler=3
    master.free_daq(&mut slave).unwrap();
    master.alloc_daq(&mut slave, 2).unwrap();
    master.alloc_odt(&mut slave, 0, 2).unwrap();
    master.alloc_odt(&mut slave, 1, 1).unwrap();
    master.alloc_odt_entry(&mut slave, 0, 0, 1).unwrap();
    master.alloc_odt_entry(&mut slave, 0, 1, 1).unwrap();
    master.alloc_odt_entry(&mut slave, 1, 0, 1).unwrap();

    master.set_daq_ptr(&mut slave, 0, 0, 0).unwrap();
    master
        .write_daq(&mut slave, 0xFF, 2, 0, 0x2000_0000)
        .unwrap();
    master.set_daq_ptr(&mut slave, 0, 1, 0).unwrap();
    master
        .write_daq(&mut slave, 0xFF, 2, 0, 0x2000_0004)
        .unwrap();
    master.set_daq_ptr(&mut slave, 1, 0, 0).unwrap();
    master
        .write_daq(&mut slave, 0xFF, 1, 0, 0x2000_0006)
        .unwrap();

    master.set_daq_list_mode(&mut slave, 0, 0, 0, 1, 0).unwrap();
    master.set_daq_list_mode(&mut slave, 0, 1, 0, 3, 0).unwrap();

    assert_eq!(master.start_stop_daq_list(&mut slave, 0x01, 0).unwrap(), 0);
    assert_eq!(master.start_stop_daq_list(&mut slave, 0x01, 1).unwrap(), 2);

    // Tick 0: both list 0 (2 ODTs) and list 1 (1 ODT) fire -> 3 DTO frames (PIDs 0, 1, 2)
    let t0 = slave.sample_daq_event(0, 0);
    assert_eq!(t0.len(), 3);
    assert_eq!(t0[0].data[0], 0);
    assert_eq!(t0[1].data[0], 1);
    assert_eq!(t0[2].data[0], 2);

    // Tick 1 & 2: only list 0 fires (prescaler 3 skips list 1) -> 2 DTO frames each
    assert_eq!(slave.sample_daq_event(0, 10_000_000).len(), 2);
    assert_eq!(slave.sample_daq_event(0, 20_000_000).len(), 2);

    // Tick 3: prescaler 3 fires list 1 again -> 3 DTO frames
    assert_eq!(slave.sample_daq_event(0, 30_000_000).len(), 3);
}

#[test]
fn xcp_error_codes_conformance_unknown_range_sequence_daq_overflow() {
    let mut slave = XcpSlave::ev600_cal();
    let mut master = XcpMaster::new();
    master.connect(&mut slave).unwrap();

    // Unknown command -> CmdUnknown
    assert_eq!(
        slave.process_cro(&[0x99]),
        vec![xcp_pid::ERR, XcpError::CmdUnknown as u8]
    );
    // Out-of-range RAM address -> OutOfRange
    assert!(master.short_upload(&mut slave, 0x9999_0000, 0, 4).is_err());
    // WRITE_DAQ without SET_DAQ_PTR -> Sequence
    assert_eq!(
        slave.process_cro(&[xcp_cmd::WRITE_DAQ, 0xFF, 2, 0, 0, 0, 0, 0x20]),
        vec![xcp_pid::ERR, XcpError::Sequence as u8]
    );
    // ODT payload overflow (> max_dto - 1 = 7 bytes on Classic CAN) -> DaqConfig
    master.free_daq(&mut slave).unwrap();
    master.alloc_daq(&mut slave, 1).unwrap();
    master.alloc_odt(&mut slave, 0, 1).unwrap();
    master.alloc_odt_entry(&mut slave, 0, 0, 2).unwrap();
    master.set_daq_ptr(&mut slave, 0, 0, 0).unwrap();
    master
        .write_daq(&mut slave, 0xFF, 4, 0, 0x2000_0000)
        .unwrap();
    // Adding 4 more bytes (4+4=8 > 7) must fail with DaqConfig!
    let a = 0x2000_0004u32.to_le_bytes();
    assert_eq!(
        slave.process_cro(&[xcp_cmd::WRITE_DAQ, 0xFF, 4, 0, a[0], a[1], a[2], a[3]]),
        vec![xcp_pid::ERR, XcpError::DaqConfig as u8]
    );
    // Invalid START_STOP_SYNCH mode -> ModeNotValid
    assert_eq!(
        slave.process_cro(&[xcp_cmd::START_STOP_SYNCH, 0x09]),
        vec![xcp_pid::ERR, XcpError::ModeNotValid as u8]
    );
}

#[test]
fn obd2_mode01_catalyst_o2_lambda_fuel_rate_and_torque_pids() {
    // 0x14 O2 sensor voltage: A / 200.0
    assert!((pid_definition(0x14).unwrap().decode(&[150, 0xFF]).unwrap() - 0.75).abs() < 1e-6);
    // 0x3C Catalyst temp: (256*A + B) / 10 - 40
    assert!((pid_definition(0x3C).unwrap().decode(&[0x17, 0x70]).unwrap() - 560.0).abs() < 1e-6);
    // 0x44 Commanded Lambda: (256*A + B) * 2 / 65536
    assert!((pid_definition(0x44).unwrap().decode(&[0x80, 0x00]).unwrap() - 1.0).abs() < 1e-6);
    // 0x5E Fuel Rate: (256*A + B) / 20
    assert!((pid_definition(0x5E).unwrap().decode(&[0x00, 0xC8]).unwrap() - 10.0).abs() < 1e-6);
    // 0x61 Driver demand torque: A - 125
    assert_eq!(pid_definition(0x61).unwrap().decode(&[165]).unwrap(), 40.0);
    // 0x62 Actual torque: A - 125 (can be negative regen/engine braking)
    assert_eq!(pid_definition(0x62).unwrap().decode(&[100]).unwrap(), -25.0);
    // 0x63 Reference torque: 256*A + B
    assert_eq!(
        pid_definition(0x63).unwrap().decode(&[0x01, 0xC2]).unwrap(),
        450.0
    );
    // 0x67 Coolant sensor 1: B - 40
    assert_eq!(
        pid_definition(0x67).unwrap().decode(&[0x01, 130]).unwrap(),
        90.0
    );
}

#[test]
fn obd2_mode02_rejects_nonzero_frame_number_with_nrc_0x31() {
    let mut obd = VirtualObdResponder::ev600_hybrid();
    let rsp = obd
        .process_request(&[obd_mode::FREEZE_FRAME, 0x0C, 0x02])
        .unwrap();
    assert_eq!(
        decode_obd_response(&rsp).unwrap(),
        ObdResponse::NegativeResponse {
            mode: obd_mode::FREEZE_FRAME,
            nrc: UdsNrc::RequestOutOfRange
        }
    );
}

#[test]
fn obd2_mode09_rejects_unsupported_info_type_and_bad_length() {
    let mut obd = VirtualObdResponder::ev600_hybrid();
    assert_eq!(
        decode_obd_response(&obd.process_request(&[0x09, 0x99]).unwrap()).unwrap(),
        ObdResponse::NegativeResponse {
            mode: 0x09,
            nrc: UdsNrc::RequestOutOfRange
        }
    );
    assert_eq!(
        decode_obd_response(&obd.process_request(&[0x09]).unwrap()).unwrap(),
        ObdResponse::NegativeResponse {
            mode: 0x09,
            nrc: UdsNrc::IncorrectMessageLengthOrInvalidFormat
        }
    );
}

#[test]
fn obd2_supported_pids_bitmask_custom_sparse_subset() {
    let sparse = &[0x21u8, 0x2F, 0x33, 0x40];
    let mask = encode_supported_pids_mask(0x20, sparse);
    assert_eq!(decode_supported_pids_mask(0x20, &mask), sparse);
    // PIDs outside [base+1 .. base+0x20] are ignored
    let out_of_window = encode_supported_pids_mask(0x20, &[0x01, 0x20, 0x41]);
    assert_eq!(out_of_window, [0, 0, 0, 0]);
}

#[test]
fn xcp_disconnect_stops_active_daq_and_requires_reconnect() {
    let mut slave = XcpSlave::ev600_cal();
    let mut master = XcpMaster::new();
    master.connect(&mut slave).unwrap();
    master.free_daq(&mut slave).unwrap();
    master.alloc_daq(&mut slave, 1).unwrap();
    master.alloc_odt(&mut slave, 0, 1).unwrap();
    master.alloc_odt_entry(&mut slave, 0, 0, 1).unwrap();
    master.set_daq_ptr(&mut slave, 0, 0, 0).unwrap();
    master
        .write_daq(&mut slave, 0xFF, 2, 0, 0x2000_0000)
        .unwrap();
    master.set_daq_list_mode(&mut slave, 0, 0, 0, 1, 0).unwrap();
    master.start_stop_daq_list(&mut slave, 0x01, 0).unwrap();
    assert!(slave.is_daq_running());

    master.disconnect(&mut slave).unwrap();
    assert!(!slave.is_connected());
    assert!(!slave.is_daq_running());
    assert!(slave.sample_daq_event(0, 1_000).is_empty());
    assert!(master.get_status(&mut slave).is_err());
}

#[test]
fn xcp_alloc_daq_twice_without_free_daq_returns_sequence_error() {
    let mut slave = XcpSlave::ev600_cal();
    let mut master = XcpMaster::new();
    master.connect(&mut slave).unwrap();
    master.alloc_daq(&mut slave, 1).unwrap();
    // Second ALLOC_DAQ without FREE_DAQ -> Sequence error
    assert_eq!(
        slave.process_cro(&[xcp_cmd::ALLOC_DAQ, 0x00, 0x01, 0x00]),
        vec![xcp_pid::ERR, XcpError::Sequence as u8]
    );
    master.free_daq(&mut slave).unwrap();
    master.alloc_daq(&mut slave, 2).unwrap();
    assert_eq!(slave.daq_lists().len(), 2);
}

#[test]
fn xcp_start_stop_synch_selective_stop_mode_0x02() {
    let mut slave = XcpSlave::ev600_cal();
    let mut master = XcpMaster::new();
    master.connect(&mut slave).unwrap();
    master.free_daq(&mut slave).unwrap();
    master.alloc_daq(&mut slave, 2).unwrap();
    for l in 0..2 {
        master.alloc_odt(&mut slave, l, 1).unwrap();
        master.alloc_odt_entry(&mut slave, l, 0, 1).unwrap();
        master.set_daq_ptr(&mut slave, l, 0, 0).unwrap();
        master
            .write_daq(&mut slave, 0xFF, 2, 0, 0x2000_0000)
            .unwrap();
        master.set_daq_list_mode(&mut slave, 0, l, 0, 1, 0).unwrap();
        master.start_stop_daq_list(&mut slave, 0x01, l).unwrap();
    }
    assert_eq!(slave.sample_daq_event(0, 100).len(), 2);

    // Select only list 0, then START_STOP_SYNCH(0x02 = stop selected) -> list 1 keeps running!
    master.start_stop_daq_list(&mut slave, 0x02, 0).unwrap();
    master.start_stop_synch(&mut slave, 0x02).unwrap();
    let remaining = slave.sample_daq_event(0, 200);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].data[0], 1); // PID of list 1
}

#[test]
fn xcp_decode_daq_frame_ignores_res_err_ev_serv_packets() {
    for reserved_pid in [xcp_pid::RES, xcp_pid::ERR, xcp_pid::EV, xcp_pid::SERV] {
        let f = fb_core::BusFrame::can(0, 0, 0x555, &[reserved_pid, 0x00, 0x01]);
        assert_eq!(XcpMaster::decode_daq_frame(&f), None);
    }
    let valid = fb_core::BusFrame::can(42, 0, 0x555, &[0x03, 0xAA, 0xBB]);
    let d = XcpMaster::decode_daq_frame(&valid).unwrap();
    assert_eq!(d.timestamp_ns, 42);
    assert_eq!(d.pid, 0x03);
    assert_eq!(d.data, vec![0xAA, 0xBB]);
}

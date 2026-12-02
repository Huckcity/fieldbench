use fb_core::{BusDatabase, BusFrame, FrameDir, MessageDef, SignalDef, TraceLog};
use fb_live::{
    ARPHRD_CAN, CAN_EFF_FLAG, CAN_ERR_FLAG, CAN_MTU, CAN_RTR_FLAG, CANFD_BRS, CANFD_ESI, CANFD_FDF,
    CANFD_MTU, LiveBusHandle, LiveSession, LiveSessionConfig, ReplayConfig, ReplayTransport,
    RollingBusLoad, SignalComparator, SlcanBitrate, SlcanCommand, SlcanStreamBridge,
    SocketCanInterface, TriggerCondition, TriggerRecorder, TriggerState, VirtualBus,
    decode_can_frame_16, decode_canfd_frame_72, decode_slcan_frame, decode_socketcan_bytes,
    encode_can_frame_16, encode_canfd_frame_72, encode_slcan_frame,
    encode_slcan_frame_with_timestamp,
};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn make_inverter_db() -> BusDatabase {
    let mut msg = MessageDef::new(0x210, "InverterStatus", 8);
    let mut rpm = SignalDef::new("MotorRpm", 0, 16);
    rpm.factor = 1.0;
    rpm.unit = "rpm".to_string();

    let mut temp = SignalDef::new("IgbtTemp", 16, 8);
    temp.factor = 1.0;
    temp.offset = -40.0;
    temp.unit = "degC".to_string();

    msg.signals.push(rpm);
    msg.signals.push(temp);

    BusDatabase {
        name: "EV600_Live".to_string(),
        nominal_bitrate: 500_000,
        messages: vec![msg],
        ..Default::default()
    }
}

fn encode_inverter_frame(db: &BusDatabase, ts_ns: u64, rpm: f64, temp_c: f64) -> BusFrame {
    let msg = db.find_message_by_name("InverterStatus").unwrap();
    let mut vals = BTreeMap::new();
    vals.insert("MotorRpm".to_string(), rpm);
    vals.insert("IgbtTemp".to_string(), temp_c);
    fb_codec::encode_frame(msg, &vals, ts_ns, 0).unwrap()
}

// ============================================================================
// 1. Lawicel SLCAN Codec & Async Duplex Stream Bridge Tests
// ============================================================================

#[test]
fn slcan_classic_std_ext_and_rtr_exact_wire_format_roundtrip() {
    let std_frame = BusFrame::can(0, 0, 0x123, &[0xDE, 0xAD, 0xBE, 0xEF]);
    let wire_std = encode_slcan_frame(&std_frame).unwrap();
    assert_eq!(wire_std, "t1234DEADBEEF\r");
    assert_eq!(decode_slcan_frame(&wire_std).unwrap(), std_frame);

    let ext_frame = BusFrame::can_ext(
        0,
        0,
        0x18FEF100,
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
    );
    let wire_ext = encode_slcan_frame(&ext_frame).unwrap();
    assert_eq!(wire_ext, "T18FEF10080102030405060708\r");
    assert_eq!(decode_slcan_frame(&wire_ext).unwrap(), ext_frame);

    let mut std_rtr = BusFrame::can(0, 0, 0x456, &[]);
    std_rtr.rtr = true;
    std_rtr.len = 3;
    let wire_rtr = encode_slcan_frame(&std_rtr).unwrap();
    assert_eq!(wire_rtr, "r4563\r");
    assert_eq!(decode_slcan_frame(&wire_rtr).unwrap(), std_rtr);

    let mut ext_rtr = BusFrame::can_ext(0, 0, 0x1234_5678, &[]);
    ext_rtr.rtr = true;
    ext_rtr.len = 8;
    let wire_ertr = encode_slcan_frame(&ext_rtr).unwrap();
    assert_eq!(wire_ertr, "R123456788\r");
    assert_eq!(decode_slcan_frame(&wire_ertr).unwrap(), ext_rtr);
}

#[test]
fn slcan_canfd_std_ext_brs_and_all_fd_dlc_lengths() {
    let fd_lengths = [0usize, 1, 4, 8, 12, 16, 20, 24, 32, 48, 64];
    for &len in &fd_lengths {
        let payload: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        for (extended, brs, expected_prefix) in [
            (false, false, 'd'),
            (true, false, 'D'),
            (false, true, 'b'),
            (true, true, 'B'),
        ] {
            let id = if extended { 0x1ABC_DEF1 } else { 0x2A5 };
            let frame = BusFrame::can_fd(0, 0, id, extended, brs, &payload);
            let wire = encode_slcan_frame(&frame).unwrap();
            assert!(
                wire.starts_with(expected_prefix),
                "expected '{expected_prefix}' for {wire}"
            );
            assert!(wire.ends_with('\r'));
            let decoded = decode_slcan_frame(&wire).unwrap();
            assert_eq!(decoded, frame);
        }
    }
}

#[test]
fn slcan_optional_16bit_millisecond_timestamp_roundtrip() {
    let frame = BusFrame::can(0, 0, 0x321, &[0x11, 0x22]);
    let wire = encode_slcan_frame_with_timestamp(&frame, Some(0x1A2B)).unwrap();
    assert_eq!(wire, "t321211221A2B\r");

    let decoded = decode_slcan_frame(&wire).unwrap();
    assert_eq!(decoded.id, 0x321);
    assert_eq!(decoded.payload(), &[0x11, 0x22]);
    assert_eq!(decoded.timestamp_ns, 0x1A2B_u64 * 1_000_000);
}

#[test]
fn slcan_control_commands_encode_decode_all_variants() {
    let bitrates = [
        (SlcanBitrate::K10, "S0\r", 10_000),
        (SlcanBitrate::K20, "S1\r", 20_000),
        (SlcanBitrate::K50, "S2\r", 50_000),
        (SlcanBitrate::K100, "S3\r", 100_000),
        (SlcanBitrate::K125, "S4\r", 125_000),
        (SlcanBitrate::K250, "S5\r", 250_000),
        (SlcanBitrate::K500, "S6\r", 500_000),
        (SlcanBitrate::K800, "S7\r", 800_000),
        (SlcanBitrate::M1, "S8\r", 1_000_000),
    ];
    for (rate, expected_wire, bps) in bitrates {
        assert_eq!(rate.bps(), bps);
        assert_eq!(SlcanBitrate::from_bps(bps).unwrap(), rate);
        let cmd = SlcanCommand::SetBitrate(rate);
        assert_eq!(cmd.encode().unwrap(), expected_wire);
        assert_eq!(SlcanCommand::decode(expected_wire).unwrap(), cmd);
    }

    let simple_cmds = [
        (SlcanCommand::Open, "O\r"),
        (SlcanCommand::ListenOnly, "L\r"),
        (SlcanCommand::Close, "C\r"),
        (SlcanCommand::SetTimestamp(false), "Z0\r"),
        (SlcanCommand::SetTimestamp(true), "Z1\r"),
        (SlcanCommand::Version, "V\r"),
        (SlcanCommand::SerialNumber, "N\r"),
        (SlcanCommand::ReadStatusFlags, "F\r"),
    ];
    for (cmd, expected_wire) in simple_cmds {
        assert_eq!(cmd.encode().unwrap(), expected_wire);
        assert_eq!(SlcanCommand::decode(expected_wire).unwrap(), cmd);
    }

    assert!(SlcanBitrate::from_bps(333_333).is_err());
    assert!(SlcanCommand::decode("S9\r").is_err());
    assert!(SlcanCommand::decode("Z2\r").is_err());
}

#[test]
fn slcan_rejects_invalid_frames_ids_dlcs_and_unsupported_flags() {
    let bad_lines = [
        "",
        "X1234AABB",     // unknown prefix
        "t8001AA",       // 11-bit ID > 0x7FF
        "T200000001AA",  // 29-bit ID > 0x1FFFFFFF
        "t1009AABB",     // classic DLC > 8
        "t1002AA",       // payload too short
        "t1002AABBCC",   // payload wrong length (6 chars instead of 4 or 8)
        "t1002GGHH",     // invalid hex payload
        "t10",           // truncated header
        "b123F00112233", // FD DLC=15 needs 64 bytes (128 hex chars)
    ];
    for line in bad_lines {
        assert!(
            decode_slcan_frame(line).is_err(),
            "malformed SLCAN line '{line}' should fail"
        );
    }

    let mut fd_rtr = BusFrame::can_fd(0, 0, 0x100, false, false, &[]);
    fd_rtr.rtr = true;
    assert!(encode_slcan_frame(&fd_rtr).is_err());

    let mut err_frame = BusFrame::can(0, 0, 0x001, &[0]);
    err_frame.error_frame = true;
    assert!(encode_slcan_frame(&err_frame).is_err());
}

#[tokio::test]
async fn slcan_stream_bridge_over_tokio_duplex_init_tx_and_rx() {
    let (bridge_io, mut adapter_io) = tokio::io::duplex(4096);
    let bridge = SlcanStreamBridge::new(bridge_io, 2, "slcan0", 250_000);

    // 1. Run standard adapter initialization sequence
    bridge
        .init_adapter(SlcanBitrate::K500, false, true)
        .await
        .unwrap();
    let mut init_buf = [0u8; 10];
    adapter_io.read_exact(&mut init_buf).await.unwrap();
    assert_eq!(&init_buf, b"C\rS6\rZ1\rO\r");
    assert_eq!(bridge.stats().bitrate, 500_000);

    // 2. Transmit a CAN-FD BRS frame from bridge -> adapter
    let tx_frame = BusFrame::can_fd(0, 2, 0x123, false, true, &[0xAA; 12]);
    bridge.send_frame(&tx_frame).await.unwrap();
    let expected_wire = encode_slcan_frame(&tx_frame).unwrap();
    let mut tx_buf = vec![0u8; expected_wire.len()];
    adapter_io.read_exact(&mut tx_buf).await.unwrap();
    assert_eq!(String::from_utf8(tx_buf).unwrap(), expected_wire);
    assert_eq!(bridge.stats().tx_frames, 1);

    // 3. Inject RX frames (with bare ACK `\r` + version reply + classic + FD BRS) from adapter -> bridge
    adapter_io
        .write_all(b"\rV1013\rt3212CAFE0100\rB18FEF100900112233445566778899AABB\r")
        .await
        .unwrap();
    adapter_io.flush().await.unwrap();

    let rx1 = tokio::time::timeout(Duration::from_secs(2), bridge.recv_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx1.id, 0x321);
    assert_eq!(rx1.channel, 2);
    assert_eq!(rx1.dir, FrameDir::Rx);
    assert_eq!(rx1.payload(), &[0xCA, 0xFE]);
    assert_eq!(rx1.timestamp_ns, 0x0100 * 1_000_000);

    let rx2 = tokio::time::timeout(Duration::from_secs(2), bridge.recv_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx2.id, 0x18FEF100);
    assert!(rx2.extended && rx2.fd && rx2.brs);
    assert_eq!(rx2.len, 12);
    assert_eq!(rx2.channel, 2);
    assert_eq!(bridge.stats().rx_frames, 2);
    assert_eq!(bridge.stats().errors, 0);

    bridge.shutdown().await.unwrap();
}

#[tokio::test]
async fn slcan_stream_bridge_counts_bel_and_corrupt_lines_and_keeps_running() {
    let (bridge_io, mut adapter_io) = tokio::io::duplex(4096);
    let bridge = SlcanStreamBridge::new(bridge_io, 0, "slcan-noisy", 500_000);

    // Send BEL NACK, malformed frame, then valid frame
    adapter_io
        .write_all(b"\x07tZZZ1AA\rt1002BEEF\r")
        .await
        .unwrap();
    adapter_io.flush().await.unwrap();

    let rx = tokio::time::timeout(Duration::from_secs(2), bridge.recv_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx.id, 0x100);
    assert_eq!(rx.payload(), &[0xBE, 0xEF]);
    assert_eq!(bridge.stats().errors, 2);
    assert_eq!(bridge.stats().rx_frames, 1);

    bridge.shutdown().await.unwrap();
}

#[tokio::test]
async fn slcan_stream_bridge_as_live_bus_handle_sends_close_on_shutdown() {
    let (bridge_io, mut adapter_io) = tokio::io::duplex(4096);
    let handle = LiveBusHandle::new(SlcanStreamBridge::new(bridge_io, 0, "slcan-h", 500_000));

    handle.close().await.unwrap();
    let mut close_cmd = [0u8; 2];
    adapter_io.read_exact(&mut close_cmd).await.unwrap();
    assert_eq!(&close_cmd, b"C\r");
    assert!(!handle.is_active());
    assert!(handle.send(BusFrame::can(0, 0, 0x100, &[1])).await.is_err());
}

// ============================================================================
// 2. Linux SocketCAN 16B / 72B Kernel ABI & Sysfs Discovery Tests
// ============================================================================

#[test]
fn socketcan_can_frame_16_classic_std_and_ext_bit_exact_abi() {
    let std_frame = BusFrame::can(12_345, 1, 0x3A7, &[0x10, 0x20, 0x30, 0x40, 0x50]);
    let raw = encode_can_frame_16(&std_frame).unwrap();
    assert_eq!(raw.len(), CAN_MTU);
    assert_eq!(u32::from_ne_bytes(raw[0..4].try_into().unwrap()), 0x3A7);
    assert_eq!(raw[4], 5);
    assert_eq!(&raw[5..8], &[0, 0, 0]);
    assert_eq!(&raw[8..13], &[0x10, 0x20, 0x30, 0x40, 0x50]);
    assert_eq!(&raw[13..16], &[0, 0, 0]);
    assert_eq!(decode_can_frame_16(&raw, 12_345, 1).unwrap(), std_frame);

    let ext_frame = BusFrame::can_ext(99_999, 0, 0x18FEF100, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let raw_ext = encode_can_frame_16(&ext_frame).unwrap();
    let raw_can_id = u32::from_ne_bytes(raw_ext[0..4].try_into().unwrap());
    assert_eq!(raw_can_id, 0x18FEF100 | CAN_EFF_FLAG);
    assert_eq!(decode_can_frame_16(&raw_ext, 99_999, 0).unwrap(), ext_frame);
}

#[test]
fn socketcan_can_frame_16_rtr_and_error_frame_flags_roundtrip() {
    let mut rtr = BusFrame::can(500, 0, 0x200, &[]);
    rtr.rtr = true;
    rtr.len = 6;
    let raw_rtr = encode_can_frame_16(&rtr).unwrap();
    let can_id_rtr = u32::from_ne_bytes(raw_rtr[0..4].try_into().unwrap());
    assert_eq!(can_id_rtr, 0x200 | CAN_RTR_FLAG);
    assert_eq!(raw_rtr[4], 6);
    assert_eq!(decode_can_frame_16(&raw_rtr, 500, 0).unwrap(), rtr);

    let mut err_f = BusFrame::can(700, 0, 0x004, &[0, 0x08, 0, 0, 0, 0, 0, 0]);
    err_f.error_frame = true;
    let raw_err = encode_can_frame_16(&err_f).unwrap();
    let can_id_err = u32::from_ne_bytes(raw_err[0..4].try_into().unwrap());
    assert_eq!(can_id_err, 0x004 | CAN_ERR_FLAG);
    assert_eq!(decode_can_frame_16(&raw_err, 700, 0).unwrap(), err_f);
}

#[test]
fn socketcan_canfd_frame_72_brs_esi_fdf_64b_bit_exact_abi() {
    let payload: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(3)).collect();
    let mut fd_frame = BusFrame::can_fd(888_888, 2, 0x18DA_F110, true, true, &payload);
    fd_frame.esi = true;

    let raw = encode_canfd_frame_72(&fd_frame).unwrap();
    assert_eq!(raw.len(), CANFD_MTU);
    let can_id = u32::from_ne_bytes(raw[0..4].try_into().unwrap());
    assert_eq!(can_id, 0x18DA_F110 | CAN_EFF_FLAG);
    assert_eq!(raw[4], 64);
    assert_eq!(raw[5], CANFD_BRS | CANFD_ESI | CANFD_FDF);
    assert_eq!(&raw[6..8], &[0, 0]);
    assert_eq!(&raw[8..72], payload.as_slice());

    let decoded = decode_canfd_frame_72(&raw, 888_888, 2).unwrap();
    assert_eq!(decoded, fd_frame);
}

#[test]
fn socketcan_decode_dispatch_and_validation_errors() {
    let classic = BusFrame::can(10, 0, 0x100, &[1, 2, 3]);
    let raw16 = encode_can_frame_16(&classic).unwrap();
    assert_eq!(decode_socketcan_bytes(&raw16, 10, 0).unwrap(), classic);

    let fd = BusFrame::can_fd(20, 0, 0x100, false, false, &[9; 16]);
    let raw72 = encode_canfd_frame_72(&fd).unwrap();
    assert_eq!(decode_socketcan_bytes(&raw72, 20, 0).unwrap(), fd);

    // Invalid buffer lengths rejected
    assert!(decode_socketcan_bytes(&[0u8; 15], 0, 0).is_err());
    assert!(decode_socketcan_bytes(&[0u8; 32], 0, 0).is_err());

    // FD frame rejected by 16-byte encoder; RTR rejected by 72-byte encoder
    assert!(encode_can_frame_16(&fd).is_err());
    let mut bad_rtr = BusFrame::can_fd(0, 0, 0x100, false, false, &[]);
    bad_rtr.rtr = true;
    assert!(encode_canfd_frame_72(&bad_rtr).is_err());

    // Out-of-range len in raw structs rejected on decode
    let mut bad16 = raw16;
    bad16[4] = 9;
    assert!(decode_can_frame_16(&bad16, 0, 0).is_err());

    let mut bad72 = raw72;
    bad72[4] = 65;
    assert!(decode_canfd_frame_72(&bad72, 0, 0).is_err());
}

#[test]
fn socketcan_sysfs_discovery_filters_arphrd_280_and_parses_metadata() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("fb-sysfs-{}-{}", std::process::id(), nanos));

    let make_iface = |name: &str, arphrd: u16, mtu: u32, operstate: &str, flags: &str, hw: bool| {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("type"), format!("{arphrd}\n")).unwrap();
        std::fs::write(dir.join("mtu"), format!("{mtu}\n")).unwrap();
        std::fs::write(dir.join("operstate"), format!("{operstate}\n")).unwrap();
        std::fs::write(dir.join("flags"), format!("{flags}\n")).unwrap();
        if hw {
            std::fs::create_dir_all(dir.join("device")).unwrap();
        }
    };

    make_iface("eth0", 1, 1500, "up", "0x1003", true);
    make_iface("lo", 772, 65536, "unknown", "0x9", false);
    make_iface("can0", ARPHRD_CAN, 72, "up", "0x1", true);
    make_iface("vcan0", ARPHRD_CAN, 16, "unknown", "0x81", false);
    make_iface("can1", ARPHRD_CAN, 16, "down", "0x0", true);

    let found = SocketCanInterface::enumerate_in_sysfs(&root).unwrap();
    assert_eq!(found.len(), 3);

    assert_eq!(found[0].name, "can0");
    assert!(found[0].supports_fd);
    assert!(found[0].is_up);
    assert!(!found[0].is_virtual);

    assert_eq!(found[1].name, "can1");
    assert!(!found[1].supports_fd);
    assert!(!found[1].is_up);
    assert!(!found[1].is_virtual);

    assert_eq!(found[2].name, "vcan0");
    assert!(!found[2].supports_fd);
    assert!(found[2].is_up); // IFF_UP set in flags even though operstate == "unknown"
    assert!(found[2].is_virtual);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn socketcan_host_enumerate_succeeds_without_root() {
    let ifaces = SocketCanInterface::enumerate().expect("rootless sysfs enumeration");
    for iface in ifaces {
        assert!(!iface.name.is_empty());
        assert!(iface.mtu >= CAN_MTU as u32);
    }
}

// ============================================================================
// 3. TriggerRecorder, RollingBusLoad, & LiveSession Tests
// ============================================================================

#[test]
fn trigger_recorder_can_id_pre_ring_wrap_and_post_capture_chronological() {
    let mut rec = TriggerRecorder::new(
        4,
        3,
        TriggerCondition::CanId {
            id: 0x555,
            extended: Some(false),
        },
    );
    assert_eq!(rec.state(), TriggerState::Armed);
    assert!(rec.build_trace().is_none());

    // Feed 10 pre-trigger frames -> ring buffer keeps only the 4 most recent (indices 6..=9)
    for i in 0..10u64 {
        let f = BusFrame::can(i * 1000, 0, 0x100 + i as u32, &[i as u8]);
        assert_eq!(rec.push(&f, None), TriggerState::Armed);
    }
    assert_eq!(rec.pre_buffered_len(), 4);

    // Fire trigger at ts = 10_000
    let trig = BusFrame::can(10_000, 0, 0x555, &[0xFF]);
    assert_eq!(rec.push(&trig, None), TriggerState::Capturing);
    assert_eq!(rec.trigger_index(), Some(4));

    // Feed 5 post-trigger frames; recorder should stop after 3
    for i in 1..=5u64 {
        let f = BusFrame::can(10_000 + i * 1000, 0, 0x200 + i as u32, &[i as u8]);
        let st = rec.push(&f, None);
        if i < 3 {
            assert_eq!(st, TriggerState::Capturing);
        } else {
            assert_eq!(st, TriggerState::Complete);
        }
    }
    assert!(rec.is_complete());
    assert_eq!(rec.post_captured_len(), 3);

    let trace = rec.build_trace().expect("captured trace");
    assert_eq!(trace.frames.len(), 8); // 4 pre + 1 trigger + 3 post
    let timestamps: Vec<u64> = trace.frames.iter().map(|f| f.timestamp_ns).collect();
    assert_eq!(
        timestamps,
        vec![6000, 7000, 8000, 9000, 10_000, 11_000, 12_000, 13_000]
    );
    assert_eq!(trace.frames[4].id, 0x555);
}

#[test]
fn trigger_recorder_error_frame_with_zero_post_completes_immediately() {
    let mut rec = TriggerRecorder::new(2, 0, TriggerCondition::ErrorFrame);
    rec.push(&BusFrame::can(100, 0, 0x100, &[1]), None);
    rec.push(&BusFrame::can(200, 0, 0x101, &[2]), None);

    let mut err_f = BusFrame::can(300, 0, 0x004, &[0; 8]);
    err_f.error_frame = true;
    assert_eq!(rec.push(&err_f, None), TriggerState::Complete);

    let trace = rec.take_trace().expect("trace");
    assert_eq!(trace.frames.len(), 3);
    assert!(trace.frames[2].error_frame);
    // `take_trace` re-arms cleanly
    assert_eq!(rec.state(), TriggerState::Armed);
    assert_eq!(rec.pre_buffered_len(), 0);
}

#[test]
fn trigger_recorder_decoded_signal_threshold_captures_fault_window() {
    let db = make_inverter_db();
    let mut rec = TriggerRecorder::new(
        2,
        2,
        TriggerCondition::SignalThreshold {
            message_name: Some("InverterStatus".to_string()),
            signal_name: "IgbtTemp".to_string(),
            comparator: SignalComparator::Gt,
            threshold: 95.0,
        },
    );

    let temps = [60.0, 75.0, 88.0, 96.0, 102.0, 104.0, 105.0];
    for (idx, &t) in temps.iter().enumerate() {
        let frame = encode_inverter_frame(&db, (idx as u64 + 1) * 10_000_000, 3000.0, t);
        rec.push_with_db(&frame, Some(&db));
    }

    assert!(rec.is_complete());
    let trace = rec.build_trace().unwrap();
    assert_eq!(trace.frames.len(), 5); // 2 pre (75, 88) + trigger (96) + 2 post (102, 104)
    let captured_temps: Vec<f64> = trace
        .frames
        .iter()
        .map(|f| {
            let dec = fb_codec::decode_frame(&db, f).unwrap().unwrap();
            dec.signals
                .iter()
                .find(|s| s.name == "IgbtTemp")
                .unwrap()
                .physical
        })
        .collect();
    assert_eq!(captured_temps, vec![75.0, 88.0, 96.0, 102.0, 104.0]);
}

#[test]
fn trigger_condition_mask_combinators_and_all_comparators() {
    assert!(SignalComparator::Gt.eval(10.0, 9.0));
    assert!(!SignalComparator::Gt.eval(9.0, 9.0));
    assert!(SignalComparator::Ge.eval(9.0, 9.0));
    assert!(SignalComparator::Lt.eval(8.0, 9.0));
    assert!(SignalComparator::Le.eval(9.0, 9.0));
    assert!(SignalComparator::Eq.eval(42.0, 42.0));
    assert!(SignalComparator::Ne.eval(42.0, 43.0));

    let cond = TriggerCondition::All(vec![
        TriggerCondition::CanIdMask {
            id: 0x7E0,
            mask: 0x7F0,
        },
        TriggerCondition::Any(vec![
            TriggerCondition::CanId {
                id: 0x7E8,
                extended: Some(false),
            },
            TriggerCondition::CanId {
                id: 0x7EA,
                extended: Some(false),
            },
        ]),
    ]);

    assert!(cond.matches(&BusFrame::can(0, 0, 0x7E8, &[]), None));
    assert!(!cond.matches(&BusFrame::can(0, 0, 0x7E1, &[]), None));
    assert!(!cond.matches(&BusFrame::can(0, 0, 0x100, &[]), None));
}

#[test]
fn rolling_bus_load_matches_iso11898_air_time_and_evicts_stale_window() {
    let mut load = RollingBusLoad::new(500_000, None, 1_000_000_000);
    assert_eq!(load.bus_load_percent(), 0.0);

    // 100 classic 11-bit 8-byte frames inside 1 second:
    // Each worst-case frame is 135 bits = 270 us at 500 kbps => 100 frames = 27 ms = 2.7% load.
    for i in 0..100u64 {
        let f = BusFrame::can(i * 10_000_000, 0, 0x100, &[0xAA; 8]);
        load.push_frame(&f);
    }
    assert_eq!(load.frames_in_window(), 100);
    assert!((load.bus_load_percent() - 2.7).abs() < 1e-6);
    assert!((load.frame_rate_hz() - 100.0).abs() < 1e-6);

    // Advance 3 seconds later with 1 frame -> all 100 prior frames evicted
    let later = BusFrame::can(3_500_000_000, 0, 0x100, &[0xAA; 8]);
    load.push_frame(&later);
    assert_eq!(load.frames_in_window(), 1);
    assert!((load.bus_load_percent() - 0.027).abs() < 1e-6);
}

#[test]
fn rolling_bus_load_resets_cleanly_on_backward_timestamp_jump() {
    let mut load = RollingBusLoad::new(500_000, None, 1_000_000_000);
    load.push_frame(&BusFrame::can(5_000_000_000, 0, 0x100, &[0; 8]));
    load.push_frame(&BusFrame::can(5_100_000_000, 0, 0x100, &[0; 8]));
    assert_eq!(load.frames_in_window(), 2);

    // Jump backwards > 1 window (like replay loop or seek_ns(0))
    load.push_frame(&BusFrame::can(100_000_000, 0, 0x100, &[0; 8]));
    assert_eq!(load.frames_in_window(), 1);
}

#[tokio::test]
async fn live_session_virtual_bus_decoding_latest_signals_and_bus_load() {
    let db = make_inverter_db();
    let bus = VirtualBus::new("vcan-session", 64);
    let handle = bus.open_handle().unwrap();

    let mut session = LiveSession::new(handle).with_database(db.clone());

    // Publish 2 known InverterStatus frames + 1 unknown ID frame
    let f1 = encode_inverter_frame(&db, 100_000_000, 2400.0, 62.0);
    let f2 = BusFrame::can(200_000_000, 0, 0x777, &[1, 2, 3]);
    let f3 = encode_inverter_frame(&db, 300_000_000, 4800.0, 78.0);
    bus.inject(f1).unwrap();
    bus.inject(f2).unwrap();
    bus.inject(f3).unwrap();

    let ev1 = session.next_event().await.unwrap();
    assert_eq!(ev1.decoded.as_ref().unwrap().message_name, "InverterStatus");
    assert_eq!(
        session.latest_signal("InverterStatus.MotorRpm"),
        Some(2400.0)
    );
    assert_eq!(session.latest_signal("InverterStatus.IgbtTemp"), Some(62.0));

    let ev2 = session.next_event().await.unwrap();
    assert!(ev2.decoded.is_none());

    let ev3 = session.next_event().await.unwrap();
    assert!(ev3.decoded.is_some());
    assert!(ev3.bus_load_percent > 0.0);
    assert_eq!(
        session.latest_signal("InverterStatus.MotorRpm"),
        Some(4800.0)
    );
    assert_eq!(session.latest_signal("InverterStatus.IgbtTemp"), Some(78.0));

    let stats = session.stats();
    assert_eq!(stats.frames_received, 3);
    assert_eq!(stats.frames_decoded, 2);
    assert!(stats.bus_load_percent > 0.0);
}

#[tokio::test]
async fn live_session_over_replay_transport_triggers_and_captures_trace() {
    let db = make_inverter_db();
    let frames: Vec<BusFrame> = [1000.0, 2000.0, 5200.0, 6100.0, 5800.0]
        .into_iter()
        .enumerate()
        .map(|(i, rpm)| encode_inverter_frame(&db, (i as u64) * 10_000_000, rpm, 70.0))
        .collect();
    let trace = TraceLog::from_frames("sim", frames);

    let replay = ReplayTransport::new(
        trace,
        ReplayConfig {
            speed: 0.0,
            looping: false,
            ..Default::default()
        },
    )
    .unwrap();
    let recorder = TriggerRecorder::new(
        1,
        2,
        TriggerCondition::SignalThreshold {
            message_name: None,
            signal_name: "MotorRpm".to_string(),
            comparator: SignalComparator::Ge,
            threshold: 5000.0,
        },
    );

    let mut session =
        LiveSession::with_config(LiveBusHandle::new(replay), LiveSessionConfig::default())
            .with_database(db)
            .with_recorder(recorder);

    for _ in 0..5 {
        let _ = session.next_event().await.unwrap();
    }

    assert!(session.recorder().unwrap().is_complete());
    let captured = session.take_captured_trace().expect("captured trace");
    assert_eq!(captured.frames.len(), 4); // 1 pre (2000) + trigger (5200) + 2 post (6100, 5800)
    assert_eq!(captured.frames[0].timestamp_ns, 10_000_000);
    assert_eq!(captured.frames[3].timestamp_ns, 40_000_000);
}

#[tokio::test]
async fn live_session_send_and_close_update_counters() {
    let bus = VirtualBus::new("vcan-tx", 16);
    let mut observer = bus.subscribe().unwrap();
    let mut session = LiveSession::new(bus.open_handle().unwrap());

    let out = BusFrame::can(10_000, 0, 0x300, &[0x12, 0x34]);
    session.send(out.clone()).await.unwrap();
    assert_eq!(session.stats().frames_sent, 1);

    let seen = observer.recv().await.unwrap();
    assert_eq!(seen, out);

    session.close().await.unwrap();
    assert!(!session.stats().transport.active);
}

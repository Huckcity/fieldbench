use fb_core::{BusFrame, FrameDir, TraceLog};
use fb_live::{
    FBCN_HEADER_LEN, FBCN_MAGIC, FBCN_VERSION, LiveBusHandle, ReplayConfig, ReplayTransport,
    TcpCanClient, TcpCanServer, UdpCanBridge, VirtualBus, VirtualBusConfig, decode_net_frame,
    encode_net_frame, read_tcp_frame, validate_replay_speed,
};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

fn make_trace(count: usize, step_ns: u64) -> TraceLog {
    let frames: Vec<BusFrame> = (0..count)
        .map(|i| {
            BusFrame::can(
                (i as u64) * step_ns,
                (i % 2) as u8,
                0x100 + (i as u32),
                &[(i & 0xFF) as u8, ((i >> 8) & 0xFF) as u8, 0xAA, 0x55],
            )
        })
        .collect();
    TraceLog::from_frames("synthetic", frames)
}

// ============================================================================
// 1. VirtualBus Tests
// ============================================================================

#[tokio::test]
async fn virtual_bus_multi_subscriber_fanout_and_multi_producer() {
    let bus = VirtualBus::new("vcan0", 128);
    let mut s1 = bus.subscribe().unwrap();
    let mut s2 = bus.subscribe().unwrap();
    let mut s3 = bus.subscribe().unwrap();
    assert_eq!(bus.subscriber_count(), 3);

    let b_a = bus.clone();
    let b_b = bus.clone();
    let p1 = tokio::spawn(async move {
        for i in 0..10u32 {
            b_a.publish(BusFrame::can(i as u64 * 1000, 0, 0x100 + i, &[i as u8]))
                .unwrap();
        }
    });
    let p2 = tokio::spawn(async move {
        for i in 0..10u32 {
            b_b.publish(BusFrame::can(i as u64 * 1000, 1, 0x200 + i, &[i as u8]))
                .unwrap();
        }
    });
    p1.await.unwrap();
    p2.await.unwrap();

    for sub in [&mut s1, &mut s2, &mut s3] {
        let mut ids = Vec::new();
        for _ in 0..20 {
            ids.push(sub.recv().await.unwrap().id);
        }
        ids.sort_unstable();
        assert_eq!(ids.len(), 20);
        assert_eq!(ids[0], 0x100);
        assert_eq!(ids[19], 0x209);
    }

    let stats = bus.stats();
    assert_eq!(stats.tx_frames, 20);
    assert_eq!(stats.rx_frames, 60);
    assert_eq!(stats.dropped_frames, 0);
    assert!(stats.active);
}

#[tokio::test]
async fn virtual_bus_channel_filter_on_bus_and_per_subscriber() {
    // Bus-wide filter accepts only channel 1
    let filtered_bus = VirtualBus::with_config(VirtualBusConfig {
        channel_name: "vcan1".to_string(),
        channel: 1,
        channel_filter: Some(1),
        ..Default::default()
    });
    let mut sub = filtered_bus.subscribe().unwrap();
    assert_eq!(
        filtered_bus
            .publish(BusFrame::can(10, 0, 0x111, &[1]))
            .unwrap(),
        0
    );
    assert_eq!(
        filtered_bus
            .publish(BusFrame::can(20, 1, 0x222, &[2]))
            .unwrap(),
        1
    );
    let rx = sub.recv().await.unwrap();
    assert_eq!(rx.id, 0x222);
    assert_eq!(rx.channel, 1);

    // Per-subscriber channel filter on unfiltered bus
    let bus = VirtualBus::new("vcan-all", 32);
    let mut sub_ch2 = bus.subscribe_channel(2).unwrap();
    bus.publish(BusFrame::can(1, 0, 0x100, &[0])).unwrap();
    bus.publish(BusFrame::can(2, 1, 0x101, &[1])).unwrap();
    bus.publish(BusFrame::can(3, 2, 0x102, &[2])).unwrap();

    let got = sub_ch2.recv().await.unwrap();
    assert_eq!(got.id, 0x102);
    assert_eq!(got.channel, 2);
}

#[tokio::test]
async fn virtual_bus_loopback_injection_sets_rx_and_preserves_raw() {
    let bus = VirtualBus::new("vcan0", 32);
    let mut sub = bus.subscribe().unwrap();

    let mut f = BusFrame::can(500, 0, 0x321, &[0xDE, 0xAD]);
    f.dir = FrameDir::Tx;
    bus.inject(f.clone()).unwrap();
    let got_rx = sub.recv().await.unwrap();
    assert_eq!(got_rx.dir, FrameDir::Rx);
    assert_eq!(got_rx.id, 0x321);

    bus.inject_raw(f).unwrap();
    let got_tx = sub.recv().await.unwrap();
    assert_eq!(got_tx.dir, FrameDir::Tx);
}

#[tokio::test]
async fn virtual_bus_lag_records_dropped_frames_and_recovers() {
    let bus = VirtualBus::new("vcan-tiny", 2);
    let mut sub = bus.subscribe().unwrap();

    for i in 0..8u32 {
        bus.publish(BusFrame::can(i as u64, 0, 0x100 + i, &[i as u8]))
            .unwrap();
    }

    let (frame, lagged) = sub.recv_with_lag().await.unwrap();
    assert_eq!(lagged, 6);
    assert_eq!(frame.id, 0x106);
    assert_eq!(bus.stats().dropped_frames, 6);

    let (last, lagged2) = sub.recv_with_lag().await.unwrap();
    assert_eq!(lagged2, 0);
    assert_eq!(last.id, 0x107);
}

#[tokio::test]
async fn virtual_bus_endpoint_live_bus_handle_roundtrip() {
    let bus = VirtualBus::new("vcan-handle", 64);
    let handle_a: LiveBusHandle = bus.open_handle().unwrap();
    let handle_b: LiveBusHandle = bus.open_handle().unwrap();

    let frame = BusFrame::can_fd(12_345, 0, 0x18FEF100, true, true, &[0x5A; 16]);
    handle_a.send(frame.clone()).await.unwrap();

    let got_b = handle_b.recv().await.unwrap();
    assert_eq!(got_b, frame);
    assert_eq!(handle_a.name(), "vcan-handle");
    assert!(handle_a.is_active());
}

#[tokio::test]
async fn virtual_bus_close_wakes_blocked_subscribers_and_blocks_publish() {
    let bus = VirtualBus::new("vcan-close", 16);
    let mut sub = bus.subscribe().unwrap();

    let waiter = tokio::spawn(async move { sub.recv().await });
    tokio::time::sleep(Duration::from_millis(10)).await;
    bus.close();

    let res = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("subscriber should wake on close")
        .unwrap();
    assert!(res.is_err());
    assert!(!bus.stats().active);
    assert!(bus.publish(BusFrame::can(0, 0, 0x100, &[1])).is_err());
}

#[tokio::test]
async fn virtual_bus_try_recv_nonblocking() {
    let bus = VirtualBus::new("vcan-try", 16);
    let mut sub = bus.subscribe().unwrap();
    assert!(sub.try_recv().unwrap().is_none());

    bus.publish(BusFrame::can(99, 0, 0x444, &[7, 8])).unwrap();
    let got = sub.try_recv().unwrap().expect("expected frame");
    assert_eq!(got.id, 0x444);
    assert!(sub.try_recv().unwrap().is_none());
}

// ============================================================================
// 2. ReplayTransport & ReplayController Tests
// ============================================================================

#[tokio::test]
async fn replay_burst_mode_emits_every_frame_in_order_then_eof() {
    let trace = make_trace(250, 1_000_000);
    let replay = ReplayTransport::new(
        trace.clone(),
        ReplayConfig {
            speed: 0.0,
            looping: false,
            ..Default::default()
        },
    )
    .unwrap();

    for expected in &trace.frames {
        let got = tokio::time::timeout(Duration::from_secs(2), replay.recv_frame())
            .await
            .expect("burst frame timeout")
            .unwrap();
        assert_eq!(&got, expected);
    }

    // Next recv returns EOF error cleanly
    let eof = tokio::time::timeout(Duration::from_secs(1), replay.recv_frame())
        .await
        .expect("EOF timeout");
    assert!(eof.is_err());
    assert!(replay.controller().state().finished);
    assert_eq!(replay.stats().rx_frames, 250);
}

#[tokio::test]
async fn replay_looping_wraps_and_tracks_loop_count() {
    let trace = make_trace(4, 1_000_000);
    let replay = ReplayTransport::new(
        trace,
        ReplayConfig {
            speed: 0.0,
            looping: true,
            ..Default::default()
        },
    )
    .unwrap();

    let mut received_ids = Vec::new();
    for _ in 0..10 {
        let f = tokio::time::timeout(Duration::from_secs(1), replay.recv_frame())
            .await
            .unwrap()
            .unwrap();
        received_ids.push(f.id);
    }
    assert_eq!(
        received_ids,
        vec![
            0x100, 0x101, 0x102, 0x103, 0x100, 0x101, 0x102, 0x103, 0x100, 0x101
        ]
    );
    assert!(replay.controller().state().loops_completed >= 2);
    replay.stop();
}

#[tokio::test]
async fn replay_start_paused_step_frame_and_seek_ns() {
    let trace = make_trace(6, 10_000_000); // 0ms, 10ms, 20ms, 30ms, 40ms, 50ms
    let replay = ReplayTransport::new(
        trace,
        ReplayConfig {
            speed: 1.0,
            looping: false,
            start_paused: true,
            ..Default::default()
        },
    )
    .unwrap();
    let ctrl = replay.controller();
    assert!(ctrl.state().paused);

    // Nothing should emit while paused without step
    assert!(
        tokio::time::timeout(Duration::from_millis(30), replay.recv_frame())
            .await
            .is_err()
    );

    // Step frame 0
    ctrl.step_frame();
    let f0 = tokio::time::timeout(Duration::from_secs(1), replay.recv_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f0.id, 0x100);
    assert_eq!(f0.timestamp_ns, 0);

    // Seek to 25ms -> resolves to frame index 3 (30ms)
    let idx = ctrl.seek_ns(25_000_000);
    assert_eq!(idx, 3);
    ctrl.step_frame();
    let f3 = tokio::time::timeout(Duration::from_secs(1), replay.recv_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f3.id, 0x103);
    assert_eq!(f3.timestamp_ns, 30_000_000);

    // Seek back to 0ns and step again
    assert_eq!(ctrl.seek_ns(0), 0);
    ctrl.step_frame();
    let f0_again = tokio::time::timeout(Duration::from_secs(1), replay.recv_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f0_again.id, 0x100);

    ctrl.stop();
}

#[tokio::test]
async fn replay_live_pause_and_resume() {
    let trace = make_trace(6, 30_000_000); // 30ms apart
    let replay = ReplayTransport::new(
        trace,
        ReplayConfig {
            speed: 1.0,
            looping: false,
            ..Default::default()
        },
    )
    .unwrap();
    let ctrl = replay.controller();

    let first = tokio::time::timeout(Duration::from_secs(1), replay.recv_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.id, 0x100);

    ctrl.pause();
    assert!(ctrl.state().paused);
    // Wait longer than 2 frame intervals to ensure paused playback emits nothing
    assert!(
        tokio::time::timeout(Duration::from_millis(80), replay.recv_frame())
            .await
            .is_err()
    );

    // Resume at burst speed and drain remaining 5 frames
    ctrl.set_speed(0.0).unwrap();
    ctrl.resume();
    assert!(ctrl.state().playing);

    for expected_idx in 1..6u32 {
        let got = tokio::time::timeout(Duration::from_secs(1), replay.recv_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.id, 0x100 + expected_idx);
    }
}

#[tokio::test]
async fn replay_accurate_inter_frame_pacing_respects_speed_multiplier() {
    // 5 frames spaced 25 ms apart => 100 ms total trace span
    // At 2.0x speed => expected wall duration ~50 ms
    let trace = make_trace(5, 25_000_000);
    let start = Instant::now();
    let replay = ReplayTransport::new(
        trace,
        ReplayConfig {
            speed: 2.0,
            looping: false,
            ..Default::default()
        },
    )
    .unwrap();

    for i in 0..5u32 {
        let f = tokio::time::timeout(Duration::from_secs(2), replay.recv_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f.id, 0x100 + i);
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(38),
        "2x replay finished too fast: {elapsed:?} (expected ~50ms)"
    );
    assert!(
        elapsed < Duration::from_millis(400),
        "2x replay took way too long: {elapsed:?}"
    );
}

#[tokio::test]
async fn replay_from_bytes_parses_asc_and_candump_via_fb_codec() {
    let trace = make_trace(5, 5_000_000);

    let asc_text = fb_codec::write_asc(&trace.frames);
    let replay_asc = ReplayTransport::from_bytes(
        Some("bench.asc"),
        asc_text.as_bytes(),
        ReplayConfig {
            speed: 0.0,
            ..Default::default()
        },
    )
    .unwrap();
    for expected in &trace.frames {
        let got = replay_asc.recv_frame().await.unwrap();
        assert_eq!(got.id, expected.id);
        assert_eq!(got.payload(), expected.payload());
    }

    let candump_text = fb_codec::write_candump(&trace.frames);
    let replay_cd = ReplayTransport::from_bytes(
        Some("capture.log"),
        candump_text.as_bytes(),
        ReplayConfig {
            speed: 0.0,
            ..Default::default()
        },
    )
    .unwrap();
    for expected in &trace.frames {
        let got = replay_cd.recv_frame().await.unwrap();
        assert_eq!(got.id, expected.id);
        assert_eq!(got.payload(), expected.payload());
    }
}

#[tokio::test]
async fn replay_speed_validation_rejects_out_of_range_values() {
    assert!(validate_replay_speed(0.0).is_ok());
    assert!(validate_replay_speed(0.1).is_ok());
    assert!(validate_replay_speed(1.0).is_ok());
    assert!(validate_replay_speed(100.0).is_ok());

    for bad in [-1.0, 0.05, 0.099, 100.01, f64::NAN, f64::INFINITY] {
        assert!(
            validate_replay_speed(bad).is_err(),
            "speed {bad} should be rejected"
        );
    }

    let trace = make_trace(2, 1_000_000);
    assert!(
        ReplayTransport::new(
            trace.clone(),
            ReplayConfig {
                speed: 250.0,
                ..Default::default()
            }
        )
        .is_err()
    );

    let ok = ReplayTransport::new(
        trace,
        ReplayConfig {
            speed: 1.0,
            start_paused: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(ok.controller().set_speed(0.01).is_err());
    ok.stop();
}

#[tokio::test]
async fn replay_handle_send_is_read_only_and_empty_trace_exits_cleanly() {
    let empty = TraceLog::from_frames("empty", Vec::new());
    let handle = LiveBusHandle::new(ReplayTransport::new(empty, ReplayConfig::default()).unwrap());

    assert!(handle.send(BusFrame::can(0, 0, 0x100, &[1])).await.is_err());
    assert!(
        tokio::time::timeout(Duration::from_secs(1), handle.recv())
            .await
            .unwrap()
            .is_err()
    );
}

// ============================================================================
// 3. FBCN Binary Codec, UDP-CAN, & TCP-CAN Network Bridge Tests
// ============================================================================

#[test]
fn net_frame_binary_codec_roundtrip_all_flags_and_payload_sizes() {
    let mut frames = vec![
        BusFrame::can(1_234_567_890, 0, 0x7FF, &[0x11, 0x22, 0x33, 0x44]),
        BusFrame::can_ext(9_876_543_210, 3, 0x18FEF100, &[1, 2, 3, 4, 5, 6, 7, 8]),
        BusFrame::can_fd(555_555, 2, 0x123, false, true, &[0xAB; 64]),
        BusFrame::can_fd(777_777, 1, 0x1ABC_DEF0, true, false, &[0xCD; 24]),
    ];

    let mut rtr = BusFrame::can(42, 0, 0x333, &[]);
    rtr.rtr = true;
    rtr.len = 4;
    rtr.dir = FrameDir::Tx;
    frames.push(rtr);

    let mut err_f = BusFrame::can(999, 0, 0x004, &[0x00, 0x08, 0, 0, 0, 0, 0, 0]);
    err_f.error_frame = true;
    err_f.dir = FrameDir::Sim;
    frames.push(err_f);

    let mut fd_esi = BusFrame::can_fd(888, 0, 0x200, false, true, &[0xEE; 12]);
    fd_esi.esi = true;
    frames.push(fd_esi);

    for f in frames {
        let encoded = encode_net_frame(&f).unwrap();
        assert_eq!(&encoded[0..4], &FBCN_MAGIC);
        assert_eq!(encoded[4], FBCN_VERSION);
        assert_eq!(encoded.len(), FBCN_HEADER_LEN + f.len as usize + 2);
        let decoded = decode_net_frame(&encoded).unwrap();
        assert_eq!(decoded, f);
    }
}

#[test]
fn net_frame_rejects_bad_magic_version_length_and_crc_bit_flips() {
    let frame = BusFrame::can(100_000, 1, 0x246, &[0xDE, 0xAD, 0xBE, 0xEF]);
    let valid = encode_net_frame(&frame).unwrap();

    // Flip every single byte one by one and confirm decode rejects it!
    for i in 0..valid.len() {
        let mut corrupted = valid.clone();
        corrupted[i] ^= 0x01;
        assert!(
            decode_net_frame(&corrupted).is_err(),
            "corrupted byte at offset {i} was unexpectedly accepted!"
        );
    }

    // Truncated packet
    assert!(decode_net_frame(&valid[..valid.len() - 1]).is_err());
    // Extra trailing byte
    let mut extended = valid.clone();
    extended.push(0x00);
    assert!(decode_net_frame(&extended).is_err());
}

#[tokio::test]
async fn udp_can_bridge_real_localhost_bidirectional_transfer() {
    let a = UdpCanBridge::bind("127.0.0.1:0", None).await.unwrap();
    let b = UdpCanBridge::bind("127.0.0.1:0", a.local_addr().unwrap())
        .await
        .unwrap();
    a.set_peer_addr(b.local_addr().unwrap());

    let f1 = BusFrame::can(1_000_000, 0, 0x101, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let f2 = BusFrame::can_fd(2_000_000, 1, 0x18DAF110, true, true, &[0x7E; 64]);

    a.send_frame(&f1).await.unwrap();
    let (got1, src1) = tokio::time::timeout(Duration::from_secs(2), b.recv_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got1, f1);
    assert_eq!(src1, a.local_addr().unwrap());

    b.send_frame(&f2).await.unwrap();
    let (got2, src2) = tokio::time::timeout(Duration::from_secs(2), a.recv_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got2, f2);
    assert_eq!(src2, b.local_addr().unwrap());

    assert_eq!(a.stats().tx_frames, 1);
    assert_eq!(a.stats().rx_frames, 1);
    assert_eq!(b.stats().tx_frames, 1);
    assert_eq!(b.stats().rx_frames, 1);
}

#[tokio::test]
async fn udp_can_bridge_rejects_corrupted_crc_and_continues_receiving() {
    let rx_bridge = UdpCanBridge::bind("127.0.0.1:0", None).await.unwrap();
    let target = rx_bridge.local_addr().unwrap();
    let raw_sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let good_frame = BusFrame::can(42_000, 0, 0x500, &[0xCA, 0xFE, 0xBA, 0xBE]);
    let mut corrupt_pkt = encode_net_frame(&good_frame).unwrap();
    let last = corrupt_pkt.len() - 1;
    corrupt_pkt[last] ^= 0xFF; // corrupt CRC-16

    raw_sender.send_to(&corrupt_pkt, target).await.unwrap();
    let err = tokio::time::timeout(Duration::from_secs(2), rx_bridge.recv_frame())
        .await
        .unwrap()
        .unwrap_err();
    assert!(err.to_string().contains("CRC-16"));
    assert_eq!(rx_bridge.stats().errors, 1);

    // Bridge stays healthy for subsequent valid packets
    let valid_pkt = encode_net_frame(&good_frame).unwrap();
    raw_sender.send_to(&valid_pkt, target).await.unwrap();
    let (got, _) = tokio::time::timeout(Duration::from_secs(2), rx_bridge.recv_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, good_frame);
    assert_eq!(rx_bridge.stats().rx_frames, 1);
}

#[tokio::test]
async fn tcp_can_server_and_client_multi_frame_bidirectional_transfer() {
    let server = TcpCanServer::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr();
    let client = TcpCanClient::connect(addr).await.unwrap();

    // Wait briefly for server accept loop to register client
    for _ in 0..50 {
        if server.client_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(server.client_count(), 1);

    // Client -> Server: 30 frames (mix of Classic + CAN-FD)
    for i in 0..30u32 {
        let frame = if i % 2 == 0 {
            BusFrame::can(i as u64 * 1000, 0, 0x100 + i, &[i as u8; 8])
        } else {
            BusFrame::can_fd(
                i as u64 * 1000,
                1,
                0x18FF_0000 + i,
                true,
                true,
                &[i as u8; 32],
            )
        };
        client.send_frame(&frame).await.unwrap();
    }
    for i in 0..30u32 {
        let got = tokio::time::timeout(Duration::from_secs(2), server.recv_frame())
            .await
            .unwrap()
            .unwrap();
        if i % 2 == 0 {
            assert_eq!(got.id, 0x100 + i);
            assert_eq!(got.len, 8);
        } else {
            assert_eq!(got.id, 0x18FF_0000 + i);
            assert_eq!(got.len, 32);
            assert!(got.fd && got.brs);
        }
    }

    // Server -> Client: 10 frames
    for i in 0..10u32 {
        let frame = BusFrame::can(900_000 + i as u64, 0, 0x700 + i, &[0xAA, i as u8]);
        assert_eq!(server.send_frame(&frame).await.unwrap(), 1);
    }
    for i in 0..10u32 {
        let got = tokio::time::timeout(Duration::from_secs(2), client.recv_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.id, 0x700 + i);
    }

    assert_eq!(client.stats().tx_frames, 30);
    assert_eq!(client.stats().rx_frames, 10);
    assert_eq!(server.stats().rx_frames, 30);
    assert_eq!(server.stats().tx_frames, 10);

    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn tcp_can_reconnect_safe_eof_handling() {
    let server = TcpCanServer::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr();

    // First client connects, sends one frame, then closes cleanly
    let client = TcpCanClient::connect(addr).await.unwrap();
    let f1 = BusFrame::can(100, 0, 0x111, &[1, 2]);
    client.send_frame(&f1).await.unwrap();
    let got1 = tokio::time::timeout(Duration::from_secs(2), server.recv_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got1, f1);

    client.shutdown().await.unwrap();
    assert!(!client.is_connected());

    // Server cleans up disconnected client slot without crashing
    for _ in 0..50 {
        if server.client_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(server.client_count(), 0);

    // Same client reconnects cleanly and continues exchanging frames
    client.reconnect().await.unwrap();
    assert!(client.is_connected());

    let f2 = BusFrame::can(200, 0, 0x222, &[3, 4]);
    client.send_frame(&f2).await.unwrap();
    let got2 = tokio::time::timeout(Duration::from_secs(2), server.recv_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got2, f2);

    // Server shutdown triggers clean EOF on client recv_frame()
    server.shutdown().await.unwrap();
    let eof_err = tokio::time::timeout(Duration::from_secs(2), client.recv_frame())
        .await
        .unwrap()
        .unwrap_err();
    assert!(eof_err.to_string().contains("EOF") || !client.is_connected());
    assert!(!client.is_connected());
}

#[tokio::test]
async fn tcp_read_frame_distinguishes_clean_eof_from_truncated_packet_and_oversize_len() {
    // Clean EOF at boundary -> Ok(None)
    let mut empty: &[u8] = &[];
    assert!(read_tcp_frame(&mut empty).await.unwrap().is_none());

    // Truncated packet mid-body -> Err
    let mut truncated: &[u8] = &[0x00, 0x1A, b'F', b'B', b'C', b'N'];
    assert!(read_tcp_frame(&mut truncated).await.is_err());

    // Oversized length prefix (> FBCN_MAX_PACKET_LEN) -> Err
    let mut oversized: &[u8] = &[0xFF, 0xFF, 0x00, 0x00];
    assert!(read_tcp_frame(&mut oversized).await.is_err());
}

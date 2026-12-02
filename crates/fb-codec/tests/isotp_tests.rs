use fb_codec::{
    FlowStatus, IsoTpAddressing, IsoTpConfig, IsoTpEndpoint, IsoTpError, IsoTpEvent, IsoTpRouter,
    can_fd_pad_len, ns_to_st_min, roundtrip_isotp, st_min_to_ns,
};
use fb_core::BusFrame;

fn pair_classic() -> (IsoTpConfig, IsoTpConfig) {
    (
        IsoTpConfig::classic(0x7E0, 0x7E8),
        IsoTpConfig::classic(0x7E8, 0x7E0),
    )
}

fn pair_fd(tx_dl: u8) -> (IsoTpConfig, IsoTpConfig) {
    (
        IsoTpConfig::can_fd(0x7E0, 0x7E8, tx_dl),
        IsoTpConfig::can_fd(0x7E8, 0x7E0, tx_dl),
    )
}

fn pattern_bytes(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect()
}

#[test]
fn can_fd_pad_len_table() {
    for l in 0..=8 {
        assert_eq!(can_fd_pad_len(l), l);
    }
    assert_eq!(can_fd_pad_len(9), 12);
    assert_eq!(can_fd_pad_len(12), 12);
    assert_eq!(can_fd_pad_len(13), 16);
    assert_eq!(can_fd_pad_len(17), 20);
    assert_eq!(can_fd_pad_len(21), 24);
    assert_eq!(can_fd_pad_len(25), 32);
    assert_eq!(can_fd_pad_len(33), 48);
    assert_eq!(can_fd_pad_len(49), 64);
    assert_eq!(can_fd_pad_len(64), 64);
}

#[test]
fn st_min_conversion_ms_us_and_reserved() {
    assert_eq!(st_min_to_ns(0), 0);
    assert_eq!(st_min_to_ns(1), 1_000_000);
    assert_eq!(st_min_to_ns(127), 127_000_000);
    assert_eq!(st_min_to_ns(0xF1), 100_000);
    assert_eq!(st_min_to_ns(0xF5), 500_000);
    assert_eq!(st_min_to_ns(0xF9), 900_000);
    // Reserved ranges map to 127 ms per ISO 15765-2
    assert_eq!(st_min_to_ns(0x80), 127_000_000);
    assert_eq!(st_min_to_ns(0xF0), 127_000_000);
    assert_eq!(st_min_to_ns(0xFA), 127_000_000);

    assert_eq!(ns_to_st_min(0), 0);
    assert_eq!(ns_to_st_min(300_000), 0xF3);
    assert_eq!(ns_to_st_min(5_000_000), 5);
    assert_eq!(ns_to_st_min(500_000_000), 127);
}

#[test]
fn sf_classic_all_valid_lengths_1_to_7_padded_0xcc() {
    for len in 1..=7 {
        let (tx_cfg, rx_cfg) = pair_classic();
        let data = pattern_bytes(len);
        let (frames, rx) = roundtrip_isotp(tx_cfg, rx_cfg, &data).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].len, 8);
        assert_eq!(frames[0].data[0], len as u8);
        for &pad in &frames[0].data[1 + len..8] {
            assert_eq!(pad, 0xCC);
        }
        assert_eq!(rx, data);
    }
}

#[test]
fn sf_classic_unpadded() {
    let (mut tx_cfg, rx_cfg) = pair_classic();
    tx_cfg.padding = None;
    let data = vec![0x22, 0xF1, 0x90];
    let (frames, rx) = roundtrip_isotp(tx_cfg, rx_cfg, &data).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len, 4);
    assert_eq!(rx, data);
}

#[test]
fn sf_can_fd_classic_pci_and_2byte_escape_pci() {
    for &tx_dl in &[12u8, 16, 20, 24, 32, 48, 64] {
        // Length 5 uses 1-byte PCI
        let (tx_cfg, rx_cfg) = pair_fd(tx_dl);
        let small = pattern_bytes(5);
        let (f_small, r_small) = roundtrip_isotp(tx_cfg.clone(), rx_cfg.clone(), &small).unwrap();
        assert_eq!(f_small.len(), 1);
        assert_eq!(f_small[0].data[0], 5);
        assert_eq!(r_small, small);

        // Max FD SF length (tx_dl - 2) uses 2-byte escape PCI [0x00, len]
        let max_sf = (tx_dl as usize) - 2;
        let big = pattern_bytes(max_sf);
        let (f_big, r_big) = roundtrip_isotp(tx_cfg, rx_cfg, &big).unwrap();
        assert_eq!(f_big.len(), 1);
        assert!(f_big[0].fd);
        assert_eq!(f_big[0].len, tx_dl);
        assert_eq!(f_big[0].data[0], 0x00);
        assert_eq!(f_big[0].data[1], max_sf as u8);
        assert_eq!(r_big, big);
    }
}

#[test]
fn sf_can_fd_rounds_frame_length_up_with_0xcc_padding() {
    let (tx_cfg, rx_cfg) = pair_fd(64);
    // 13 bytes payload + 2-byte PCI = 15 bytes -> rounds up to CAN-FD DLC len 16 with 1 pad byte 0xCC
    let data = pattern_bytes(13);
    let (frames, rx) = roundtrip_isotp(tx_cfg, rx_cfg, &data).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len, 16);
    assert_eq!(frames[0].data[15], 0xCC);
    assert_eq!(rx, data);
}

#[test]
fn ff_12bit_classic_can_8b_20b_100b_4095b() {
    for &len in &[8usize, 20, 100, 4095] {
        let (tx_cfg, rx_cfg) = pair_classic();
        let data = pattern_bytes(len);
        let (frames, rx) = roundtrip_isotp(tx_cfg, rx_cfg, &data).unwrap();
        assert_eq!(rx, data);
        // FF PCI type nibble == 1
        assert_eq!(frames[0].data[0] >> 4, 1);
        let encoded_len =
            (((frames[0].data[0] & 0x0F) as usize) << 8) | (frames[0].data[1] as usize);
        assert_eq!(encoded_len, len);
    }
}

#[test]
fn ff_32bit_extended_length_over_4095_classic_and_can_fd() {
    for &len in &[4096usize, 5000, 12_345] {
        // Classic CAN 32-bit FF
        let (tx_cfg, rx_cfg) = pair_classic();
        let data = pattern_bytes(len);
        let (frames, rx) = roundtrip_isotp(tx_cfg, rx_cfg, &data).unwrap();
        assert_eq!(rx, data);
        assert_eq!(frames[0].data[0], 0x10);
        assert_eq!(frames[0].data[1], 0x00);
        let rx_len32 = u32::from_be_bytes([
            frames[0].data[2],
            frames[0].data[3],
            frames[0].data[4],
            frames[0].data[5],
        ]) as usize;
        assert_eq!(rx_len32, len);

        // CAN-FD 64B 32-bit FF
        let (tx_fd, rx_fd) = pair_fd(64);
        let (frames_fd, rx_fd_out) = roundtrip_isotp(tx_fd, rx_fd, &data).unwrap();
        assert_eq!(rx_fd_out, data);
        assert!(frames_fd.len() < frames.len() / 5); // drastically fewer frames on CAN-FD!
    }
}

#[test]
fn cf_sequence_number_rollover_1_to_15_to_0() {
    let (tx_cfg, rx_cfg) = pair_classic();
    // 140 bytes -> FF (6B) + 20 CFs (SN 1..15, 0, 1, 2, 3, 4)
    let data = pattern_bytes(140);
    let (frames, rx) = roundtrip_isotp(tx_cfg, rx_cfg, &data).unwrap();
    assert_eq!(rx, data);
    let cf_sns: Vec<u8> = frames
        .iter()
        .filter(|f| f.id == 0x7E0 && (f.data[0] >> 4) == 2)
        .map(|f| f.data[0] & 0x0F)
        .collect();
    assert_eq!(
        cf_sns,
        vec![
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4
        ]
    );
}

#[test]
fn flow_control_block_size_bs_0_1_3_8() {
    for &bs in &[0u8, 1, 3, 8] {
        let (tx_cfg, mut rx_cfg) = pair_classic();
        rx_cfg.block_size = bs;
        // 76 bytes -> FF(6) + 10 CFs
        let data = pattern_bytes(76);
        let (frames, rx) = roundtrip_isotp(tx_cfg, rx_cfg, &data).unwrap();
        assert_eq!(rx, data);
        let fc_count = frames
            .iter()
            .filter(|f| f.id == 0x7E8 && (f.data[0] >> 4) == 3)
            .count();
        let expected_fcs = if bs == 0 {
            1
        } else {
            10usize.div_ceil(bs as usize)
        };
        assert_eq!(fc_count, expected_fcs, "BS={} fc_count mismatch", bs);
    }
}

#[test]
fn flow_control_st_min_millisecond_and_microsecond_pacing() {
    for &(st_min, expected_gap_ns) in &[(5u8, 5_000_000u64), (0xF5u8, 500_000u64)] {
        let (tx_cfg, mut rx_cfg) = pair_classic();
        rx_cfg.st_min = st_min;
        let data = pattern_bytes(25); // FF(6) + 3 CFs
        let (frames, rx) = roundtrip_isotp(tx_cfg, rx_cfg, &data).unwrap();
        assert_eq!(rx, data);
        let cf_ts: Vec<u64> = frames
            .iter()
            .filter(|f| f.id == 0x7E0 && (f.data[0] >> 4) == 2)
            .map(|f| f.timestamp_ns)
            .collect();
        assert_eq!(cf_ts.len(), 3);
        assert!(cf_ts[1] - cf_ts[0] >= expected_gap_ns);
        assert!(cf_ts[2] - cf_ts[1] >= expected_gap_ns);
    }
}

#[test]
fn flow_control_wait_succeeds_within_limit_and_aborts_above_limit() {
    let (mut tx_cfg, rx_cfg) = pair_classic();
    tx_cfg.max_wft_rx = 3;
    let mut tx = IsoTpEndpoint::new(tx_cfg);
    let rx = IsoTpEndpoint::new(rx_cfg);

    let data = pattern_bytes(20);
    let _ff = tx.send(&data, 0).unwrap();

    // Inject 3 WAIT frames -> still waiting for FC
    for w in 1..=3u64 {
        let wait_fc = rx.build_flow_control(FlowStatus::Wait, 0, 0, w * 100_000_000);
        let evs = tx.on_frame(&wait_fc, w * 100_000_000);
        assert!(evs.is_empty());
        assert!(tx.is_tx_busy());
    }

    // 4th WAIT exceeds max_wft_rx (3) -> aborts with WaitLimitExceeded
    let wait4 = rx.build_flow_control(FlowStatus::Wait, 0, 0, 400_000_000);
    let evs = tx.on_frame(&wait4, 400_000_000);
    assert!(evs.contains(&IsoTpEvent::Error(IsoTpError::WaitLimitExceeded)));
    assert!(!tx.is_tx_busy());
}

#[test]
fn flow_control_wait_then_cts_completes_transfer() {
    let (mut tx_cfg, rx_cfg) = pair_classic();
    tx_cfg.max_wft_rx = 3;
    let mut tx = IsoTpEndpoint::new(tx_cfg);
    let rx = IsoTpEndpoint::new(rx_cfg);

    let _ff = tx.send(&pattern_bytes(20), 0).unwrap();
    let wait1 = rx.build_flow_control(FlowStatus::Wait, 0, 0, 500_000_000);
    assert!(tx.on_frame(&wait1, 500_000_000).is_empty());

    // WAIT refreshed N_Bs timer, so at 1.2s (700ms after WAIT) it must NOT have timed out
    assert!(tx.poll(1_200_000_000).is_empty());

    // Now send CTS -> CFs emit and complete!
    let cts = rx.build_flow_control(FlowStatus::ClearToSend, 0, 0, 1_200_000_000);
    let evs = tx.on_frame(&cts, 1_200_000_000);
    assert!(
        evs.iter()
            .any(|e| matches!(e, IsoTpEvent::TxComplete { bytes_sent: 20, .. }))
    );
}

#[test]
fn flow_control_overflow_aborts_both_rx_and_tx() {
    let (tx_cfg, mut rx_cfg) = pair_classic();
    rx_cfg.max_rx_size = 32;
    let mut tx = IsoTpEndpoint::new(tx_cfg);
    let mut rx = IsoTpEndpoint::new(rx_cfg);

    let ff = tx.send(&pattern_bytes(64), 0).unwrap();
    let rx_evs = rx.on_frame(&ff[0], 1_000);
    assert!(rx_evs.contains(&IsoTpEvent::Error(IsoTpError::BufferOverflow)));
    let fc_ovflw = rx_evs
        .iter()
        .find_map(|e| match e {
            IsoTpEvent::TxFrame(f) => Some(f.clone()),
            _ => None,
        })
        .expect("RX should emit FC(OVFLW)");
    assert_eq!(fc_ovflw.data[0], 0x32);

    let tx_evs = tx.on_frame(&fc_ovflw, 2_000);
    assert!(tx_evs.contains(&IsoTpEvent::Error(IsoTpError::BufferOverflow)));
    assert!(!tx.is_tx_busy());
}

#[test]
fn invalid_flow_status_nibble_aborts_tx() {
    let (tx_cfg, _) = pair_classic();
    let mut tx = IsoTpEndpoint::new(tx_cfg);
    let _ff = tx.send(&pattern_bytes(20), 0).unwrap();
    let bad_fc = BusFrame::can(
        1_000,
        0,
        0x7E8,
        &[0x39, 0x00, 0x00, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC],
    );
    let evs = tx.on_frame(&bad_fc, 1_000);
    assert!(evs.contains(&IsoTpEvent::Error(IsoTpError::InvalidFlowStatus { fs: 9 })));
}

#[test]
fn timer_n_bs_timeout_deterministic() {
    let (mut tx_cfg, _) = pair_classic();
    tx_cfg.n_bs_ns = 100_000_000; // 100 ms
    let mut tx = IsoTpEndpoint::new(tx_cfg);
    let _ff = tx.send(&pattern_bytes(20), 1_000_000).unwrap();

    assert!(tx.poll(100_999_999).is_empty());
    let evs = tx.poll(101_000_000);
    assert_eq!(evs, vec![IsoTpEvent::Error(IsoTpError::TimeoutBs)]);
    assert!(!tx.is_tx_busy());
}

#[test]
fn timer_n_cr_timeout_deterministic() {
    let (tx_cfg, mut rx_cfg) = pair_classic();
    rx_cfg.n_cr_ns = 250_000_000; // 250 ms
    let mut tx = IsoTpEndpoint::new(tx_cfg);
    let mut rx = IsoTpEndpoint::new(rx_cfg);

    let ff = tx.send(&pattern_bytes(20), 0).unwrap();
    let _ = rx.on_frame(&ff[0], 10_000_000);
    assert!(rx.is_rx_busy());

    assert!(rx.poll(259_999_999).is_empty());
    let evs = rx.poll(260_000_000);
    assert_eq!(evs, vec![IsoTpEvent::Error(IsoTpError::TimeoutCr)]);
    assert!(!rx.is_rx_busy());
}

#[test]
fn timer_n_as_timeout_and_confirmation_clear() {
    let (mut tx_cfg, _) = pair_classic();
    tx_cfg.require_tx_confirm = true;
    tx_cfg.n_as_ns = 50_000_000;
    let mut tx = IsoTpEndpoint::new(tx_cfg);

    let _sf = tx.send(&[0x10, 0x03], 0).unwrap();
    // Confirm before deadline clears timer
    tx.on_tx_confirm(10_000_000);
    assert!(tx.poll(100_000_000).is_empty());

    // Without confirm, N_As expires at 150ms
    let _sf2 = tx.send(&[0x3E, 0x00], 100_000_000).unwrap();
    assert!(tx.poll(149_999_999).is_empty());
    let evs = tx.poll(150_000_000);
    assert_eq!(evs, vec![IsoTpEvent::Error(IsoTpError::TimeoutAs)]);
}

#[test]
fn addressing_extended_normal29_and_mixed_modes() {
    // 1. 29-bit Normal addressing
    let tx29 = IsoTpConfig::classic(0x18DA_F110, 0x18DA_10F1);
    let rx29 = IsoTpConfig::classic(0x18DA_10F1, 0x18DA_F110);
    let data = pattern_bytes(45);
    let (f29, out29) = roundtrip_isotp(tx29, rx29, &data).unwrap();
    assert!(f29.iter().all(|f| f.extended));
    assert_eq!(out29, data);

    // 2. Extended addressing (byte 0 = target address)
    let (mut tx_ext, mut rx_ext) = pair_classic();
    tx_ext.addressing = IsoTpAddressing::Extended {
        tx_target_address: 0x55,
        rx_target_address: 0xAA,
    };
    rx_ext.addressing = IsoTpAddressing::Extended {
        tx_target_address: 0xAA,
        rx_target_address: 0x55,
    };
    let (f_ext, out_ext) = roundtrip_isotp(tx_ext.clone(), rx_ext.clone(), &data).unwrap();
    assert_eq!(f_ext[0].data[0], 0x55);
    assert_eq!(out_ext, data);

    // Wrong prefix byte is ignored by Extended RX
    let mut rx_ep = IsoTpEndpoint::new(rx_ext);
    let wrong_addr_sf = BusFrame::can(
        0,
        0,
        0x7E0,
        &[0x99, 0x02, 0x10, 0x01, 0xCC, 0xCC, 0xCC, 0xCC],
    );
    assert!(rx_ep.on_frame(&wrong_addr_sf, 0).is_empty());

    // 3. Mixed addressing (byte 0 = address extension)
    let (mut tx_mix, mut rx_mix) = pair_fd(32);
    tx_mix.addressing = IsoTpAddressing::Mixed {
        address_extension: 0xAE,
    };
    rx_mix.addressing = IsoTpAddressing::Mixed {
        address_extension: 0xAE,
    };
    let (f_mix, out_mix) = roundtrip_isotp(tx_mix, rx_mix, &pattern_bytes(90)).unwrap();
    assert!(f_mix.iter().all(|f| f.data[0] == 0xAE));
    assert_eq!(out_mix, pattern_bytes(90));
}

#[test]
fn corrupted_out_of_order_cf_sequence_aborts_rx() {
    let (tx_cfg, rx_cfg) = pair_classic();
    let mut tx = IsoTpEndpoint::new(tx_cfg);
    let mut rx = IsoTpEndpoint::new(rx_cfg);

    let ff = tx.send(&pattern_bytes(25), 0).unwrap();
    let _ = rx.on_frame(&ff[0], 1_000);
    // Send CF with SN=2 instead of expected SN=1
    let bad_cf = BusFrame::can(2_000, 0, 0x7E0, &[0x22, 1, 2, 3, 4, 5, 6, 7]);
    let evs = rx.on_frame(&bad_cf, 2_000);
    assert_eq!(
        evs,
        vec![IsoTpEvent::Error(IsoTpError::WrongSequenceNumber {
            expected: 1,
            got: 2
        })]
    );
    assert!(!rx.is_rx_busy());
}

#[test]
fn unexpected_cf_unexpected_fc_and_sf_preempts_rx() {
    let (tx_cfg, rx_cfg) = pair_classic();
    let mut ep = IsoTpEndpoint::new(rx_cfg);
    let cf = BusFrame::can(0, 0, 0x7E0, &[0x21, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        ep.on_frame(&cf, 0),
        vec![IsoTpEvent::Error(IsoTpError::UnexpectedPdu)]
    );

    let fc = BusFrame::can(0, 0, 0x7E0, &[0x30, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        ep.on_frame(&fc, 0),
        vec![IsoTpEvent::Error(IsoTpError::UnexpectedPdu)]
    );

    // Start multi-frame RX, then receive a valid SF -> preempts and emits RxComplete cleanly
    let mut tx = IsoTpEndpoint::new(tx_cfg);
    let ff = tx.send(&pattern_bytes(20), 0).unwrap();
    let _ = ep.on_frame(&ff[0], 1_000);
    assert!(ep.is_rx_busy());
    let sf = BusFrame::can(
        2_000,
        0,
        0x7E0,
        &[0x02, 0x3E, 0x00, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC],
    );
    let evs = ep.on_frame(&sf, 2_000);
    assert_eq!(
        evs,
        vec![IsoTpEvent::RxComplete {
            payload: vec![0x3E, 0x00],
            timestamp_ns: 2_000
        }]
    );
    assert!(!ep.is_rx_busy());
}

#[test]
fn invalid_sf_and_ff_lengths_and_busy_tx_rejected() {
    let (tx_cfg, rx_cfg) = pair_classic();
    let mut tx = IsoTpEndpoint::new(tx_cfg);
    assert!(tx.send(&[], 0).is_err());
    let _ = tx.send(&pattern_bytes(20), 0).unwrap();
    assert!(tx.send(&[0x10, 0x01], 1_000).is_err());

    let mut rx = IsoTpEndpoint::new(rx_cfg);
    // SF_DL = 0 on classic CAN -> invalid
    let sf0 = BusFrame::can(
        0,
        0,
        0x7E0,
        &[0x00, 0xAA, 0xBB, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC],
    );
    assert_eq!(
        rx.on_frame(&sf0, 0),
        vec![IsoTpEvent::Error(IsoTpError::InvalidFrameLength)]
    );
    // FF with 32-bit length <= 4095 -> invalid
    let bad_ff32 = BusFrame::can(
        0,
        0,
        0x7E0,
        &[0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0xAA, 0xBB],
    );
    assert_eq!(
        rx.on_frame(&bad_ff32, 0),
        vec![IsoTpEvent::Error(IsoTpError::InvalidFrameLength)]
    );
}

#[test]
fn isotp_router_multichannel_concurrent_links() {
    let mut router = IsoTpRouter::new();
    let mut ch0_rx = IsoTpConfig::classic(0x7E8, 0x7E0);
    ch0_rx.channel = 0;
    let mut ch1_rx = IsoTpConfig::classic(0x7E9, 0x7E1);
    ch1_rx.channel = 1;
    router.add_endpoint("ecu_pcm", ch0_rx);
    router.add_endpoint("ecu_bms", ch1_rx);
    assert_eq!(router.len(), 2);

    let sf_pcm = BusFrame::can(
        1_000,
        0,
        0x7E0,
        &[0x03, 0x22, 0xF1, 0x90, 0xCC, 0xCC, 0xCC, 0xCC],
    );
    let sf_bms = BusFrame::can(
        2_000,
        1,
        0x7E1,
        &[0x02, 0x10, 0x03, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC],
    );

    let ev0 = router.on_frame(&sf_pcm, 1_000);
    let ev1 = router.on_frame(&sf_bms, 2_000);
    assert_eq!(ev0.len(), 1);
    assert_eq!(ev0[0].0, "ecu_pcm");
    assert_eq!(
        ev0[0].1,
        IsoTpEvent::RxComplete {
            payload: vec![0x22, 0xF1, 0x90],
            timestamp_ns: 1_000
        }
    );
    assert_eq!(ev1.len(), 1);
    assert_eq!(ev1[0].0, "ecu_bms");
    assert_eq!(
        ev1[0].1,
        IsoTpEvent::RxComplete {
            payload: vec![0x10, 0x03],
            timestamp_ns: 2_000
        }
    );
    assert!(router.poll_all(5_000).is_empty());
}

#[test]
fn can_fd_sf_exact_7_to_8_byte_pci_transition() {
    let (tx_cfg, rx_cfg) = pair_fd(16);
    let d7 = pattern_bytes(7);
    let (f7, r7) = roundtrip_isotp(tx_cfg.clone(), rx_cfg.clone(), &d7).unwrap();
    assert_eq!(f7[0].len, 8);
    assert_eq!(f7[0].data[0], 7); // 1-byte PCI
    assert_eq!(r7, d7);

    let d8 = pattern_bytes(8);
    let (f8, r8) = roundtrip_isotp(tx_cfg, rx_cfg, &d8).unwrap();
    assert_eq!(f8[0].len, 12);
    assert_eq!(f8[0].data[0], 0x00); // 2-byte escape PCI
    assert_eq!(f8[0].data[1], 8);
    assert_eq!(r8, d8);
}

#[test]
fn can_fd_sf_extended_addressing_6_to_7_byte_transition() {
    let (mut tx_cfg, mut rx_cfg) = pair_fd(16);
    tx_cfg.addressing = IsoTpAddressing::Extended {
        tx_target_address: 0x11,
        rx_target_address: 0x22,
    };
    rx_cfg.addressing = IsoTpAddressing::Extended {
        tx_target_address: 0x22,
        rx_target_address: 0x11,
    };
    let d6 = pattern_bytes(6);
    let (f6, r6) = roundtrip_isotp(tx_cfg.clone(), rx_cfg.clone(), &d6).unwrap();
    assert_eq!(f6[0].data[0], 0x11);
    assert_eq!(f6[0].data[1], 6);
    assert_eq!(r6, d6);

    let d7 = pattern_bytes(7);
    let (f7, r7) = roundtrip_isotp(tx_cfg, rx_cfg, &d7).unwrap();
    assert_eq!(f7[0].data[0], 0x11);
    assert_eq!(f7[0].data[1], 0x00);
    assert_eq!(f7[0].data[2], 7);
    assert_eq!(r7, d7);
}

#[test]
fn can_fd_multiframe_ff_12bit_across_all_tx_dl_sizes() {
    for &tx_dl in &[12u8, 16, 20, 24, 32, 48, 64] {
        let (tx_cfg, rx_cfg) = pair_fd(tx_dl);
        let payload = pattern_bytes(512);
        let (frames, out) = roundtrip_isotp(tx_cfg, rx_cfg, &payload).unwrap();
        assert_eq!(out, payload, "CAN-FD TX_DL={} failed", tx_dl);
        assert_eq!(frames[0].len, tx_dl);
    }
}

#[test]
fn can_fd_64b_block_size_bs_2_multiple_flow_controls() {
    let (tx_cfg, mut rx_cfg) = pair_fd(64);
    rx_cfg.block_size = 2;
    // 500 bytes: FF(62B) + 7 CFs (63B each) -> 4 FC frames with BS=2!
    let data = pattern_bytes(500);
    let (frames, out) = roundtrip_isotp(tx_cfg, rx_cfg, &data).unwrap();
    assert_eq!(out, data);
    let fcs = frames
        .iter()
        .filter(|f| f.id == 0x7E8 && (f.data[0] >> 4) == 3)
        .count();
    assert_eq!(fcs, 4);
}

#[test]
fn st_min_100us_and_900us_microsecond_edges() {
    for &(st, gap_ns) in &[(0xF1u8, 100_000u64), (0xF9u8, 900_000u64)] {
        let (tx_cfg, mut rx_cfg) = pair_classic();
        rx_cfg.st_min = st;
        let (frames, out) = roundtrip_isotp(tx_cfg, rx_cfg, &pattern_bytes(20)).unwrap();
        assert_eq!(out, pattern_bytes(20));
        let cfs: Vec<u64> = frames
            .iter()
            .filter(|f| f.id == 0x7E0 && (f.data[0] >> 4) == 2)
            .map(|f| f.timestamp_ns)
            .collect();
        assert!(cfs[1] - cfs[0] >= gap_ns);
    }
}

#[test]
fn st_min_max_127ms_pacing() {
    let (tx_cfg, mut rx_cfg) = pair_classic();
    rx_cfg.st_min = 127;
    let (frames, out) = roundtrip_isotp(tx_cfg, rx_cfg, &pattern_bytes(15)).unwrap();
    assert_eq!(out, pattern_bytes(15));
    let cfs: Vec<u64> = frames
        .iter()
        .filter(|f| f.id == 0x7E0 && (f.data[0] >> 4) == 2)
        .map(|f| f.timestamp_ns)
        .collect();
    assert_eq!(cfs.len(), 2);
    assert!(cfs[1] - cfs[0] >= 127_000_000);
}

#[test]
fn endpoint_reset_clears_inflight_tx_and_rx() {
    let (tx_cfg, rx_cfg) = pair_classic();
    let mut tx = IsoTpEndpoint::new(tx_cfg);
    let mut rx = IsoTpEndpoint::new(rx_cfg);

    let ff = tx.send(&pattern_bytes(30), 0).unwrap();
    let _ = rx.on_frame(&ff[0], 1_000);
    assert!(tx.is_tx_busy());
    assert!(rx.is_rx_busy());

    tx.reset();
    rx.reset();
    assert!(!tx.is_tx_busy());
    assert!(!rx.is_rx_busy());

    // Immediately usable for a fresh SF
    let sf = tx.send(&[0x3E, 0x00], 2_000).unwrap();
    let evs = rx.on_frame(&sf[0], 3_000);
    assert!(matches!(evs[0], IsoTpEvent::RxComplete { .. }));
}

#[test]
fn endpoint_ignores_unrelated_id_rtr_and_error_frames() {
    let (_, rx_cfg) = pair_classic();
    let mut rx = IsoTpEndpoint::new(rx_cfg);

    let other_id = BusFrame::can(0, 0, 0x123, &[0x02, 0x10, 0x01, 0, 0, 0, 0, 0]);
    assert!(rx.on_frame(&other_id, 0).is_empty());

    let mut rtr = BusFrame::can(0, 0, 0x7E0, &[]);
    rtr.rtr = true;
    assert!(rx.on_frame(&rtr, 0).is_empty());

    let mut err = BusFrame::can(0, 0, 0x7E0, &[]);
    err.error_frame = true;
    assert!(rx.on_frame(&err, 0).is_empty());

    let ext_same_num = BusFrame::can_ext(0, 0, 0x7E0, &[0x02, 0x10, 0x01, 0, 0, 0, 0, 0]);
    assert!(rx.on_frame(&ext_same_num, 0).is_empty());
}

#[test]
fn truncated_non_final_cf_and_truncated_fc_emit_invalid_length() {
    let (tx_cfg, rx_cfg) = pair_classic();
    let mut tx = IsoTpEndpoint::new(tx_cfg);
    let mut rx = IsoTpEndpoint::new(rx_cfg);

    let ff = tx.send(&pattern_bytes(30), 0).unwrap();
    let _ = rx.on_frame(&ff[0], 0);
    // Send truncated 4-byte CF when 24 bytes remain -> InvalidFrameLength
    let short_cf = BusFrame::can(1_000, 0, 0x7E0, &[0x21, 0xAA, 0xBB, 0xCC]);
    assert_eq!(
        rx.on_frame(&short_cf, 1_000),
        vec![IsoTpEvent::Error(IsoTpError::InvalidFrameLength)]
    );

    // Send 2-byte truncated FC to TX -> InvalidFrameLength
    let short_fc = BusFrame::can(1_000, 0, 0x7E8, &[0x30, 0x00]);
    assert_eq!(
        tx.on_frame(&short_fc, 1_000),
        vec![IsoTpEvent::Error(IsoTpError::InvalidFrameLength)]
    );
}

#[test]
fn isotp_router_remove_and_channel_isolation() {
    let mut router = IsoTpRouter::new();
    assert!(router.is_empty());
    let mut c0 = IsoTpConfig::classic(0x7E8, 0x7E0);
    c0.channel = 0;
    router.add_endpoint("ch0", c0);

    // Frame on channel 1 with same ID 0x7E0 MUST NOT route to ch0 endpoint!
    let wrong_ch = BusFrame::can(0, 1, 0x7E0, &[0x02, 0x10, 0x01, 0, 0, 0, 0, 0]);
    assert!(router.on_frame(&wrong_ch, 0).is_empty());
    assert!(router.endpoint("ch0").is_some());
    assert!(router.endpoint_mut("ch0").is_some());
    assert!(router.remove_endpoint("ch0").is_some());
    assert!(router.is_empty());
}

#[test]
fn flow_status_from_nibble_exhaustive() {
    assert_eq!(FlowStatus::from_nibble(0), Some(FlowStatus::ClearToSend));
    assert_eq!(FlowStatus::from_nibble(1), Some(FlowStatus::Wait));
    assert_eq!(FlowStatus::from_nibble(2), Some(FlowStatus::Overflow));
    for n in 3..=15 {
        assert_eq!(FlowStatus::from_nibble(n), None);
    }
}

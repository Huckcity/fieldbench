use fb_core::{BusFrame, SimConfig};
use fb_sim::{
    ArbitrationKey, BusSimulator, ChannelConfig, EcuErrorController, EcuErrorState,
    SLIDING_WINDOW_NS,
};

fn default_cfg() -> SimConfig {
    SimConfig {
        duration_ms: 1_000,
        seed: 42,
        nominal_bitrate: 500_000,
        data_bitrate: Some(2_000_000),
        enable_arbitration: true,
        enable_e2e: true,
        faults: Vec::new(),
    }
}

#[test]
fn iso11898_simultaneous_contention_12_ids_strict_priority_order() {
    let mut bus = BusSimulator::new(&default_cfg());
    let ids = [
        0x555, 0x102, 0x7FF, 0x001, 0x320, 0x100, 0x050, 0x410, 0x200, 0x000, 0x101, 0x600,
    ];
    for (i, &id) in ids.iter().enumerate() {
        let f = BusFrame::can(1_000_000, 0, id, &[i as u8; 8]);
        bus.enqueue(1_000_000, format!("ECU_{i}"), f);
    }
    let tx = bus.run_all();
    assert_eq!(tx.len(), ids.len());

    let observed_ids: Vec<u32> = tx.iter().map(|t| t.frame.id).collect();
    let mut expected = ids.to_vec();
    expected.sort_unstable();
    assert_eq!(observed_ids, expected);

    // Every frame is 8-byte classic CAN at 500 kbps => 135 bits = 270_000 ns
    assert_eq!(tx[0].arbitration_delay_ns, 0);
    for (rank, rec) in tx.iter().enumerate() {
        assert_eq!(rec.air_time_ns, 270_000);
        assert_eq!(rec.arbitration_delay_ns, (rank as u64) * 270_000);
        assert_eq!(rec.tx_start_ns, 1_000_000 + (rank as u64) * 270_000);
        if rank > 0 {
            assert_eq!(rec.tx_start_ns, tx[rank - 1].tx_end_ns);
        }
    }
}

#[test]
fn iso11898_standard_11bit_beats_extended_29bit_same_prefix() {
    let mut bus = BusSimulator::new(&default_cfg());
    let prefix: u32 = 0x123;
    let ext_id: u32 = (prefix << 18) | 0x00001;

    // Enqueue extended first, standard second at identical timestamp
    let f_ext = BusFrame::can_ext(0, 0, ext_id, &[0xEE; 8]);
    let f_std = BusFrame::can(0, 0, prefix, &[0x11; 8]);
    assert!(ArbitrationKey::from_frame(&f_std) < ArbitrationKey::from_frame(&f_ext));

    bus.enqueue(500_000, "ExtECU", f_ext);
    bus.enqueue(500_000, "StdECU", f_std);

    let tx = bus.run_all();
    assert_eq!(tx.len(), 2);
    assert!(
        !tx[0].frame.extended,
        "Standard 11-bit IDE=0 must beat Extended 29-bit IDE=1"
    );
    assert_eq!(tx[0].frame.id, prefix);
    assert_eq!(tx[0].arbitration_delay_ns, 0);
    assert!(tx[1].frame.extended);
    assert_eq!(tx[1].frame.id, ext_id);
    assert_eq!(tx[1].arbitration_delay_ns, tx[0].air_time_ns);
}

#[test]
fn iso11898_standard_rtr_beats_extended_data_same_prefix() {
    let mut bus = BusSimulator::new(&default_cfg());
    let prefix: u32 = 0x210;
    let ext_id: u32 = prefix << 18;

    let mut f_std_rtr = BusFrame::can(0, 0, prefix, &[]);
    f_std_rtr.rtr = true;
    let f_ext_data = BusFrame::can_ext(0, 0, ext_id, &[1, 2, 3, 4]);

    // Bit 12: std RTR=1 == ext SRR=1; Bit 13: std IDE=0 < ext IDE=1 -> std RTR wins!
    assert!(ArbitrationKey::from_frame(&f_std_rtr) < ArbitrationKey::from_frame(&f_ext_data));

    bus.enqueue(0, "ExtECU", f_ext_data);
    bus.enqueue(0, "StdRtrECU", f_std_rtr);
    let tx = bus.run_all();
    assert!(!tx[0].frame.extended);
    assert!(tx[0].frame.rtr);
    assert!(tx[1].frame.extended);
}

#[test]
fn iso11898_data_beats_rtr_standard_and_extended() {
    let mut bus = BusSimulator::new(&default_cfg());

    let mut std_rtr = BusFrame::can(0, 0, 0x100, &[]);
    std_rtr.rtr = true;
    let std_data = BusFrame::can(0, 0, 0x100, &[0xAA]);

    bus.enqueue(0, "RtrStd", std_rtr);
    bus.enqueue(0, "DataStd", std_data);

    let mut ext_rtr = BusFrame::can_ext(0, 0, 0x18FE_F100, &[]);
    ext_rtr.rtr = true;
    let ext_data = BusFrame::can_ext(0, 0, 0x18FE_F100, &[0xBB]);

    bus.enqueue(5_000_000, "RtrExt", ext_rtr);
    bus.enqueue(5_000_000, "DataExt", ext_data);

    let tx = bus.run_all();
    assert_eq!(tx.len(), 4);
    assert!(
        !tx[0].frame.rtr,
        "Standard Data frame must beat Standard RTR"
    );
    assert!(tx[1].frame.rtr);
    assert!(
        !tx[2].frame.rtr,
        "Extended Data frame must beat Extended RTR"
    );
    assert!(tx[3].frame.rtr);
}

#[test]
fn iso11898_extended_with_lower_11bit_prefix_beats_higher_standard_id() {
    let mut bus = BusSimulator::new(&default_cfg());
    // Extended ID with 11-bit base prefix 0x100 vs Standard ID 0x101
    let ext_low = BusFrame::can_ext(0, 0, (0x100 << 18) | 0x3_FFFF, &[1, 2]);
    let std_high = BusFrame::can(0, 0, 0x101, &[3, 4]);

    bus.enqueue(0, "StdHigh", std_high);
    bus.enqueue(0, "ExtLow", ext_low);

    let tx = bus.run_all();
    assert!(
        tx[0].frame.extended,
        "11-bit prefix 0x100 must win before IDE bit is reached"
    );
    assert!(!tx[1].frame.extended);
}

#[test]
fn iso11898_classic_can_beats_can_fd_same_id() {
    let mut bus = BusSimulator::new(&default_cfg());
    let fd_frame = BusFrame::can_fd(0, 0, 0x150, false, true, &[0x55; 16]);
    let classic_frame = BusFrame::can(0, 0, 0x150, &[0x11; 8]);

    bus.enqueue(0, "FdEcu", fd_frame);
    bus.enqueue(0, "ClassicEcu", classic_frame);

    let tx = bus.run_all();
    assert!(
        !tx[0].frame.fd,
        "Classic CAN (r0=0) beats CAN-FD (FDF=1) on identical ID"
    );
    assert!(tx[1].frame.fd);
}

#[test]
fn iso11898_mid_frame_high_priority_arrival_waits_non_preemptively_then_wins_next() {
    let mut bus = BusSimulator::new(&default_cfg());
    // Low-priority frame 0x500 starts on idle bus at t=0 (air time = 270_000 ns)
    bus.enqueue(0, "LowEcu", BusFrame::can(0, 0, 0x500, &[0; 8]));
    // While 0x500 is on the wire, 0x300 arrives at t=50_000 and 0x050 arrives at t=100_000
    bus.enqueue(50_000, "MidEcu", BusFrame::can(50_000, 0, 0x300, &[1; 8]));
    bus.enqueue(100_000, "HiEcu", BusFrame::can(100_000, 0, 0x050, &[2; 8]));

    let tx = bus.run_all();
    assert_eq!(tx.len(), 3);
    assert_eq!(tx[0].frame.id, 0x500);
    assert_eq!(tx[0].tx_start_ns, 0);
    assert_eq!(tx[0].arbitration_delay_ns, 0);

    // 0x050 beats 0x300 at bus_free_ns = 270_000 even though 0x300 arrived earlier!
    assert_eq!(tx[1].frame.id, 0x050);
    assert_eq!(tx[1].tx_start_ns, 270_000);
    assert_eq!(tx[1].arbitration_delay_ns, 170_000);

    assert_eq!(tx[2].frame.id, 0x300);
    assert_eq!(tx[2].tx_start_ns, 540_000);
    assert_eq!(tx[2].arbitration_delay_ns, 490_000);
}

#[test]
fn exact_arbitration_delay_stats_recorded_in_bus_load_stats() {
    let mut bus = BusSimulator::new(&default_cfg());
    for i in 0..5u32 {
        bus.enqueue(
            0,
            format!("E{i}"),
            BusFrame::can(0, 0, 0x100 + i, &[0xAA; 8]),
        );
    }
    let _ = bus.run_all();
    let stats = bus.bus_stats(1_000_000_000);
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].frame_count, 5);
    assert_eq!(stats[0].arbitration_delays, 4);
    // 4th losing frame waited 4 * 270 us = 1080 us
    assert!((stats[0].max_arb_delay_us - 1080.0).abs() < 1e-6);
}

#[test]
fn bus_load_conservation_classic_can_exact_within_0_01_pct() {
    let cfg = default_cfg();
    let mut bus = BusSimulator::new(&cfg);
    let sample = BusFrame::can(0, 0, 0x100, &[0x55; 8]);
    let single_air_ns = sample.air_time_ns(cfg.nominal_bitrate, cfg.data_bitrate);
    let frame_count = 500u64;

    for i in 0..frame_count {
        let t_ns = i * 2_000_000; // every 2ms over 1000ms
        bus.enqueue(t_ns, "VCU", BusFrame::can(t_ns, 0, 0x100, &[0x55; 8]));
    }
    let tx = bus.run_until(1_000_000_000);
    assert_eq!(tx.len() as u64, frame_count);

    let analytical_busy_ns = frame_count * single_air_ns;
    let simulated_busy_ns = bus.total_busy_ns(0);
    let rel_err =
        ((simulated_busy_ns as f64 - analytical_busy_ns as f64).abs()) / analytical_busy_ns as f64;
    assert!(
        rel_err < 1e-4,
        "busy time conservation violated: analytical={analytical_busy_ns}, sim={simulated_busy_ns}"
    );

    let stats = &bus.bus_stats(1_000_000_000)[0];
    let expected_load_pct = (analytical_busy_ns as f64 / 1_000_000_000.0) * 100.0;
    assert!((stats.bus_load_pct - expected_load_pct).abs() < 0.01);
    assert_eq!(
        stats.total_bits,
        frame_count * sample.worst_case_bits() as u64
    );
}

#[test]
fn bus_load_conservation_can_fd_brs_exact_within_0_01_pct() {
    let cfg = default_cfg();
    let mut bus = BusSimulator::new(&cfg);
    let sample = BusFrame::can_fd(0, 0, 0x110, false, true, &[0x33; 16]);
    let single_air_ns = sample.air_time_ns(cfg.nominal_bitrate, cfg.data_bitrate);
    let count = 200u64;

    for i in 0..count {
        let t_ns = i * 5_000_000;
        bus.enqueue(
            t_ns,
            "BMS",
            BusFrame::can_fd(t_ns, 0, 0x110, false, true, &[0x33; 16]),
        );
    }
    let _ = bus.run_until(1_000_000_000);

    let analytical = count * single_air_ns;
    let simulated = bus.total_busy_ns(0);
    assert_eq!(simulated, analytical);

    let stats = &bus.bus_stats(1_000_000_000)[0];
    let expected_pct = (analytical as f64 / 1_000_000_000.0) * 100.0;
    assert!((stats.bus_load_pct - expected_pct).abs() < 0.01);
}

#[test]
fn sliding_100ms_peak_window_burst_vs_overall_load() {
    let cfg = default_cfg();
    let mut bus = BusSimulator::new(&cfg);
    // Single burst of 100 classic 8-byte frames at t = 500ms (total busy = 27.0 ms)
    for i in 0..100u32 {
        bus.enqueue(
            500_000_000,
            "BurstEcu",
            BusFrame::can(500_000_000, 0, 0x100 + i, &[0xAA; 8]),
        );
    }
    let _ = bus.run_until(2_000_000_000);

    let stats = &bus.bus_stats(2_000_000_000)[0];
    // Overall over 2000ms: 27ms / 2000ms = 1.35%
    assert!((stats.bus_load_pct - 1.35).abs() < 0.01);
    // Peak over 100ms window: 27ms / 100ms = 27.0%
    assert!(
        (stats.peak_window_load_pct - 27.0).abs() < 0.05,
        "expected ~27.0% peak window load, got {}",
        stats.peak_window_load_pct
    );
}

#[test]
fn sliding_100ms_peak_window_saturates_at_100_percent() {
    let cfg = default_cfg();
    let mut bus = BusSimulator::new(&cfg);
    // 500 frames queued at t=0 -> 500 * 270us = 135ms of continuous back-to-back wire occupancy
    for i in 0..500u32 {
        bus.enqueue(
            0,
            "Flood",
            BusFrame::can(0, 0, 0x100 + (i % 64), &[0xFF; 8]),
        );
    }
    let _ = bus.run_all();
    let stats = &bus.bus_stats(SLIDING_WINDOW_NS * 2)[0];
    assert!(
        (stats.peak_window_load_pct - 100.0).abs() < 0.01,
        "back-to-back >100ms burst must reach 100% peak window load, got {}",
        stats.peak_window_load_pct
    );
}

#[test]
fn multi_channel_independent_arbitration_and_stats() {
    let cfg = default_cfg();
    let mut bus = BusSimulator::new(&cfg);
    bus.add_channel(ChannelConfig {
        channel: 1,
        nominal_bitrate: 250_000,
        data_bitrate: None,
        enable_arbitration: true,
    });

    // Simultaneous transmission on ch0 (500kbps) and ch1 (250kbps) must NOT contend with each other
    bus.enqueue(0, "PT_ECU", BusFrame::can(0, 0, 0x200, &[1; 8]));
    bus.enqueue(0, "CH_ECU", BusFrame::can(0, 1, 0x200, &[2; 8]));

    let tx = bus.run_all();
    assert_eq!(tx.len(), 2);
    assert_eq!(tx[0].arbitration_delay_ns, 0);
    assert_eq!(tx[1].arbitration_delay_ns, 0);
    // At 250kbps air time is exactly 2x 500kbps (540_000 ns vs 270_000 ns)
    let ch0_rec = tx.iter().find(|r| r.frame.channel == 0).unwrap();
    let ch1_rec = tx.iter().find(|r| r.frame.channel == 1).unwrap();
    assert_eq!(ch0_rec.air_time_ns, 270_000);
    assert_eq!(ch1_rec.air_time_ns, 540_000);

    let stats = bus.bus_stats(1_000_000_000);
    assert_eq!(stats.len(), 2);
    assert_eq!(stats[0].channel, 0);
    assert_eq!(stats[1].channel, 1);
}

#[test]
fn arbitration_disabled_mode_zero_delay() {
    let mut cfg = default_cfg();
    cfg.enable_arbitration = false;
    let mut bus = BusSimulator::new(&cfg);
    for id in [0x300, 0x200, 0x100] {
        bus.enqueue(10_000, "E", BusFrame::can(10_000, 0, id, &[0; 8]));
    }
    let tx = bus.run_all();
    assert_eq!(tx.len(), 3);
    for rec in &tx {
        assert_eq!(rec.tx_start_ns, 10_000);
        assert_eq!(rec.arbitration_delay_ns, 0);
    }
}

#[test]
fn ecu_error_state_machine_active_to_passive_to_bus_off_and_128x11_recovery() {
    let mut ctrl = EcuErrorController::new("Inverter");
    assert_eq!(ctrl.state, EcuErrorState::ErrorActive);
    assert_eq!(ctrl.tec, 0);

    // 15 tx errors => TEC = 120 (< 128 => still ErrorActive)
    for i in 0..15u64 {
        assert_eq!(
            ctrl.on_tx_error(i * 1000, 500_000),
            EcuErrorState::ErrorActive
        );
    }
    assert_eq!(ctrl.tec, 120);

    // 16th tx error => TEC = 128 => ErrorPassive!
    assert_eq!(
        ctrl.on_tx_error(16_000, 500_000),
        EcuErrorState::ErrorPassive
    );
    assert_eq!(ctrl.tec, 128);
    assert!(ctrl.is_error_passive());

    // 15 more tx errors => TEC = 248 (still ErrorPassive)
    for i in 0..15u64 {
        assert_eq!(
            ctrl.on_tx_error(20_000 + i * 1000, 500_000),
            EcuErrorState::ErrorPassive
        );
    }
    assert_eq!(ctrl.tec, 248);

    // 32nd tx error => TEC = 256 => BusOff!
    assert_eq!(ctrl.on_tx_error(50_000, 500_000), EcuErrorState::BusOff);
    assert!(ctrl.is_bus_off());
    assert_eq!(ctrl.bus_off_count, 1);

    // Recover via 128 occurrences of 11 consecutive recessive bits
    for _ in 0..127 {
        assert!(!ctrl.on_recessive_sequence());
        assert!(ctrl.is_bus_off());
    }
    assert!(ctrl.on_recessive_sequence());
    assert_eq!(ctrl.state, EcuErrorState::ErrorActive);
    assert_eq!(ctrl.tec, 0);
    assert_eq!(ctrl.rec, 0);
}

#[test]
fn ecu_error_passive_sets_can_fd_esi_bit() {
    let mut bus = BusSimulator::new(&default_cfg());
    // Push "BMS" to TEC = 128 (ErrorPassive) via 16 TX errors
    for i in 0..16u64 {
        bus.inject_tx_error("BMS", i * 100_000, 0);
    }
    bus.enqueue(
        5_000_000,
        "BMS",
        BusFrame::can_fd(5_000_000, 0, 0x110, false, true, &[0x12; 16]),
    );
    let tx = bus.run_all();
    let fd_tx = tx.iter().find(|r| r.frame.id == 0x110).unwrap();
    assert!(
        fd_tx.frame.esi,
        "ErrorPassive ECU must set ESI=1 on transmitted CAN-FD frames"
    );
}

#[test]
fn ecu_tx_success_decrements_tec_and_returns_to_error_active() {
    let mut ctrl = EcuErrorController::new("VCU");
    for i in 0..16u64 {
        ctrl.on_tx_error(i * 1000, 500_000);
    }
    assert_eq!(ctrl.tec, 128);
    assert_eq!(ctrl.state, EcuErrorState::ErrorPassive);

    ctrl.on_tx_success();
    assert_eq!(ctrl.tec, 127);
    assert_eq!(ctrl.state, EcuErrorState::ErrorActive);
}

#[test]
fn ecu_bus_off_suppresses_tx_and_recovers_deterministically() {
    let mut bus = BusSimulator::new(&default_cfg());
    // Force Inverter Bus-Off during [100ms, 300ms)
    bus.schedule_bus_off("Inverter", 100_000_000, 200, 0);

    // Enqueue Inverter frames every 50ms from 0ms to 450ms
    for step in 0..10u64 {
        let t_ns = step * 50_000_000;
        bus.enqueue(
            t_ns,
            "Inverter",
            BusFrame::can(t_ns, 0, 0x101, &[step as u8; 8]),
        );
    }
    // Also enqueue unaffected VCU frame at 150ms during Inverter Bus-Off
    bus.enqueue(
        150_000_000,
        "VCU",
        BusFrame::can(150_000_000, 0, 0x100, &[0xAA; 8]),
    );

    let tx = bus.run_all();
    let inv_times_ms: Vec<u64> = tx
        .iter()
        .filter(|r| r.frame.id == 0x101 && !r.frame.error_frame)
        .map(|r| r.tx_start_ns / 1_000_000)
        .collect();
    // 100, 150, 200, 250ms suppressed; 0, 50, 300, 350, 400, 450ms transmitted!
    assert_eq!(inv_times_ms, vec![0, 50, 300, 350, 400, 450]);

    // VCU frame at 150ms still transmitted normally
    assert!(
        tx.iter()
            .any(|r| r.frame.id == 0x100 && r.tx_start_ns == 150_000_000)
    );
    // Error frame emitted at Bus-Off entry
    assert_eq!(bus.bus_stats(500_000_000)[0].error_frames, 1);
    assert_eq!(bus.ecu_state("Inverter"), EcuErrorState::ErrorActive);
    assert_eq!(
        bus.ecu_controller("Inverter").unwrap().suppressed_tx_count,
        4
    );
}

#[test]
fn ecu_rx_error_counters_and_rx_success_clamp() {
    let mut ctrl = EcuErrorController::new("ABS");
    for _ in 0..16 {
        ctrl.on_rx_error(true); // +8 REC each -> 128
    }
    assert_eq!(ctrl.rec, 128);
    assert_eq!(ctrl.state, EcuErrorState::ErrorPassive);
    ctrl.on_rx_success(); // ISO 11898-1: REC >= 128 drops to 127 on valid RX
    assert_eq!(ctrl.rec, 127);
    assert_eq!(ctrl.state, EcuErrorState::ErrorActive);
}

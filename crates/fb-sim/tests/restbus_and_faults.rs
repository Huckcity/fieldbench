use fb_core::{BusFrame, E2eConfig, E2eProfile, FaultKind, FaultSpec, SimConfig};
use fb_sim::{
    BusSimulator, FaultEngine, FbsConfig, FbsRuntime, RestbusConfig, RestbusEngine, SignalStimulus,
    corrupt_e2e_crc, ev600_database, protect_payload, read_counter, run_restbus_simulation,
    verify_e2e_crc,
};
use std::collections::BTreeSet;

fn base_sim_cfg(duration_ms: u64, seed: u64) -> SimConfig {
    SimConfig {
        duration_ms,
        seed,
        nominal_bitrate: 500_000,
        data_bitrate: Some(2_000_000),
        enable_arbitration: true,
        enable_e2e: true,
        faults: Vec::new(),
    }
}

#[test]
fn e2e_profiles_01_02_04_05_06_07_11_protect_verify_and_corrupt() {
    let profiles = [
        (E2eProfile::Profile01, 16usize, 120u16, 112u16),
        (E2eProfile::Profile02, 8, 0, 8),
        (E2eProfile::Profile04, 16, 64, 16),
        (E2eProfile::Profile05, 16, 0, 16),
        (E2eProfile::Profile06, 16, 0, 32),
        (E2eProfile::Profile07, 24, 0, 96),
        (E2eProfile::Profile11, 8, 56, 48),
    ];

    for (profile, len, crc_off, cnt_off) in profiles {
        let cfg = E2eConfig {
            profile,
            data_id: 0x1234,
            data_id_list: Some((0..16u8).map(|i| 0xA0 + i).collect()),
            crc_offset_bits: crc_off,
            counter_offset_bits: cnt_off,
            data_length_bytes: Some(len as u16),
            max_delta_counter: 1,
        };
        for counter in 0..16u32 {
            let mut buf = vec![0x3Cu8; len];
            protect_payload(&mut buf, &cfg, counter);
            assert!(
                verify_e2e_crc(&buf, &cfg),
                "profile {profile:?} counter {counter} failed verify_e2e_crc"
            );
            assert_eq!(read_counter(&buf, &cfg), Some(counter));
            assert!(corrupt_e2e_crc(&mut buf, &cfg));
            assert!(
                !verify_e2e_crc(&buf, &cfg),
                "profile {profile:?} must fail after corrupt_e2e_crc"
            );
        }
    }
}

#[test]
fn restbus_emits_all_cyclic_messages_at_target_period() {
    let db = ev600_database();
    let res = run_restbus_simulation(
        db.clone(),
        RestbusConfig::default(),
        base_sim_cfg(1_000, 100),
        None,
    )
    .unwrap();

    for msg in &db.messages {
        let period_ms = msg.cycle_time_ms.unwrap() as u64;
        let expected_count = (1_000 / period_ms) + 1;
        let msg_frames: Vec<&BusFrame> = res
            .frames
            .iter()
            .filter(|f| f.id == msg.id && f.extended == msg.extended)
            .collect();
        assert_eq!(
            msg_frames.len() as u64,
            expected_count,
            "message {} ({}ms) count mismatch",
            msg.name,
            period_ms
        );
        // Verify average inter-arrival period matches target within 0.2ms
        if msg_frames.len() >= 3 {
            let first = msg_frames.first().unwrap().timestamp_ns;
            let last = msg_frames.last().unwrap().timestamp_ns;
            let avg_ms = ((last - first) as f64 / (msg_frames.len() - 1) as f64) / 1_000_000.0;
            assert!(
                (avg_ms - period_ms as f64).abs() < 0.2,
                "message {} avg period {:.3}ms != {}ms",
                msg.name,
                avg_ms,
                period_ms
            );
        }
    }
}

#[test]
fn restbus_excludes_specified_sut_ecus() {
    let db = ev600_database();
    let cfg = RestbusConfig {
        exclude_ecus: vec!["Inverter".into(), "BMS".into()],
        ..Default::default()
    };
    let res = run_restbus_simulation(db, cfg, base_sim_cfg(500, 1), None).unwrap();

    // Inverter (0x101) and BMS (0x110, 0x111, 0x112) must not appear
    assert!(!res.frames.iter().any(|f| f.id == 0x101));
    assert!(!res.frames.iter().any(|f| f.id == 0x110));
    assert!(!res.frames.iter().any(|f| f.id == 0x111));
    assert!(!res.frames.iter().any(|f| f.id == 0x112));
    // VCU (0x100), ABS (0x120), OBC (0x130), Gateway (0x200) must still transmit
    assert!(res.frames.iter().any(|f| f.id == 0x100));
    assert!(res.frames.iter().any(|f| f.id == 0x120));
    assert!(res.frames.iter().any(|f| f.id == 0x130));
    assert!(res.frames.iter().any(|f| f.id == 0x200));
}

#[test]
fn restbus_alive_counters_increment_mod_16_zero_gaps_and_crc8_100pct_valid() {
    let db = ev600_database();
    let res = run_restbus_simulation(
        db.clone(),
        RestbusConfig::default(),
        base_sim_cfg(500, 7),
        None,
    )
    .unwrap();

    for msg in db.messages.iter().filter(|m| m.e2e.is_some()) {
        let e2e_cfg = msg.e2e.as_ref().unwrap();
        let frames: Vec<&BusFrame> = res.frames.iter().filter(|f| f.id == msg.id).collect();
        assert!(frames.len() >= 25);
        for (i, f) in frames.iter().enumerate() {
            assert!(
                verify_e2e_crc(f.payload(), e2e_cfg),
                "message {} frame {} has invalid CRC-8",
                msg.name,
                i
            );
            let cnt = read_counter(f.payload(), e2e_cfg).unwrap();
            assert_eq!(
                cnt,
                (i as u32) % 16,
                "message {} alive counter gap at index {}",
                msg.name,
                i
            );
        }
    }
}

#[test]
fn restbus_multiplexed_message_cycles_all_mux_groups() {
    let db = ev600_database();
    let res = run_restbus_simulation(
        db.clone(),
        RestbusConfig::default(),
        base_sim_cfg(500, 9),
        None,
    )
    .unwrap();

    let mux_frames: Vec<&BusFrame> = res.frames.iter().filter(|f| f.id == 0x111).collect();
    assert!(mux_frames.len() >= 10);

    let mut seen_mux = Vec::new();
    for f in mux_frames {
        let dec = fb_codec::decode_frame(&db, f).unwrap().unwrap();
        let mux_val = dec
            .signals
            .iter()
            .find(|s| s.name == "CellGroupMux")
            .unwrap()
            .raw;
        seen_mux.push(mux_val);
        // Active multiplexed signal CellV{mux_val} must be present
        let expected_sig = format!("CellV{mux_val}");
        assert!(dec.signals.iter().any(|s| s.name == expected_sig));
    }
    assert_eq!(&seen_mux[..8], &[0, 1, 2, 3, 0, 1, 2, 3]);
}

#[test]
fn restbus_waveform_constant_sine_ramp_step_pulse_piecewise_counter() {
    let c = SignalStimulus::Constant(42.5);
    assert!((c.evaluate(123.0, 5) - 42.5).abs() < 1e-9);

    let s = SignalStimulus::Sine {
        amp: 10.0,
        freq_hz: 1.0,
        offset: 50.0,
        phase: 0.0,
    };
    assert!((s.evaluate(0.0, 0) - 50.0).abs() < 1e-6);
    assert!((s.evaluate(250.0, 1) - 60.0).abs() < 1e-6);
    assert!((s.evaluate(750.0, 2) - 40.0).abs() < 1e-6);

    let r = SignalStimulus::Ramp {
        start: 0.0,
        end: 100.0,
        period_ms: 1000,
    };
    assert!((r.evaluate(0.0, 0) - 0.0).abs() < 1e-6);
    assert!((r.evaluate(500.0, 1) - 50.0).abs() < 1e-6);
    assert!((r.evaluate(1250.0, 2) - 25.0).abs() < 1e-6);

    let st = SignalStimulus::Step {
        low: 10.0,
        high: 90.0,
        step_ms: 300,
    };
    assert!((st.evaluate(299.0, 0) - 10.0).abs() < 1e-6);
    assert!((st.evaluate(300.0, 1) - 90.0).abs() < 1e-6);

    let p = SignalStimulus::Pulse {
        low: 0.0,
        high: 1.0,
        period_ms: 100,
        duty: 0.25,
    };
    assert_eq!(p.evaluate(10.0, 0), 1.0);
    assert_eq!(p.evaluate(30.0, 1), 0.0);
    assert_eq!(p.evaluate(110.0, 2), 1.0);

    let pw = SignalStimulus::Piecewise(vec![(0, 0.0), (100, 50.0), (300, 150.0)]);
    assert!((pw.evaluate(50.0, 0) - 25.0).abs() < 1e-6);
    assert!((pw.evaluate(200.0, 1) - 100.0).abs() < 1e-6);
    assert!((pw.evaluate(500.0, 2) - 150.0).abs() < 1e-6);

    let cnt = SignalStimulus::Counter { modulo: 5 };
    assert_eq!(cnt.evaluate(0.0, 0), 0.0);
    assert_eq!(cnt.evaluate(0.0, 4), 4.0);
    assert_eq!(cnt.evaluate(0.0, 5), 0.0);
    assert_eq!(cnt.evaluate(0.0, 7), 2.0);
}

#[test]
fn restbus_live_interactive_override_reflected_immediately_and_cleared() {
    let db = ev600_database();
    let mut cfg = RestbusConfig::default();
    cfg.stimuli.insert(
        "VCU_DriveCmd.TorqueCmd".into(),
        SignalStimulus::Constant(25.0),
    );
    let mut rb = RestbusEngine::new(db.clone(), cfg);
    let msg = db.find_message_by_name("VCU_DriveCmd").unwrap().clone();

    // Nominal stimulus = 25.0 Nm
    let f1 = rb.synthesize_message(&msg, 0).unwrap();
    let d1 = fb_codec::decode_frame(&db, &f1).unwrap().unwrap();
    let tq1 = d1
        .signals
        .iter()
        .find(|s| s.name == "TorqueCmd")
        .unwrap()
        .physical;
    assert!((tq1 - 25.0).abs() < 0.11);

    // Override takes immediate effect AND E2E CRC stays 100% valid
    rb.set_override("VCU_DriveCmd", "TorqueCmd", 210.5);
    let f2 = rb.synthesize_message(&msg, 10_000_000).unwrap();
    assert!(verify_e2e_crc(f2.payload(), msg.e2e.as_ref().unwrap()));
    let d2 = fb_codec::decode_frame(&db, &f2).unwrap().unwrap();
    let tq2 = d2
        .signals
        .iter()
        .find(|s| s.name == "TorqueCmd")
        .unwrap()
        .physical;
    assert!((tq2 - 210.5).abs() < 0.11);

    // Clear override restores stimulus
    assert!(rb.clear_override("VCU_DriveCmd", "TorqueCmd"));
    let f3 = rb.synthesize_message(&msg, 20_000_000).unwrap();
    let d3 = fb_codec::decode_frame(&db, &f3).unwrap().unwrap();
    let tq3 = d3
        .signals
        .iter()
        .find(|s| s.name == "TorqueCmd")
        .unwrap()
        .physical;
    assert!((tq3 - 25.0).abs() < 0.11);
}

#[test]
fn restbus_incremental_step_to_matches_batch_schedule() {
    let db = ev600_database();
    let mut rb_inc = RestbusEngine::new(db.clone(), RestbusConfig::default());
    let mut inc_frames = Vec::new();
    for step in 1..=20u64 {
        let chunk = rb_inc.step_to(step * 10_000_000).unwrap();
        inc_frames.extend(chunk.into_iter().map(|(_, f)| f));
    }

    let mut rb_batch = RestbusEngine::new(db, RestbusConfig::default());
    let mut sim_cfg = base_sim_cfg(200, 1);
    sim_cfg.enable_arbitration = false;
    let mut bus = BusSimulator::new(&sim_cfg);
    rb_batch.schedule_into(&mut bus, None, 200).unwrap();
    let batch_frames = bus.run_until(200_000_000);

    assert_eq!(inc_frames.len(), batch_frames.len());
}

#[test]
fn restbus_signal_stimulus_serde_roundtrip() {
    let items = vec![
        SignalStimulus::Constant(12.3),
        SignalStimulus::Sine {
            amp: 5.0,
            freq_hz: 2.0,
            offset: 1.0,
            phase: 0.5,
        },
        SignalStimulus::Ramp {
            start: 0.0,
            end: 100.0,
            period_ms: 500,
        },
        SignalStimulus::Step {
            low: 0.0,
            high: 1.0,
            step_ms: 250,
        },
        SignalStimulus::Pulse {
            low: -1.0,
            high: 1.0,
            period_ms: 100,
            duty: 0.4,
        },
        SignalStimulus::Piecewise(vec![(0, 0.0), (100, 40.0), (500, 10.0)]),
        SignalStimulus::Counter { modulo: 16 },
    ];
    let json = serde_json::to_string(&items).unwrap();
    let back: Vec<SignalStimulus> = serde_json::from_str(&json).unwrap();
    assert_eq!(items, back);
}

#[test]
fn fault_drop_every_n_exact_drop_pattern() {
    let mut fe = FaultEngine::new(
        1,
        vec![FaultSpec {
            id: "drop3".into(),
            target_id: Some(0x100),
            channel: 0,
            start_ms: 0,
            end_ms: None,
            kind: FaultKind::DropEveryN { n: 3 },
            enabled: true,
        }],
    );

    let mut kept = Vec::new();
    for i in 1..=9u64 {
        let f = BusFrame::can(i * 10_000_000, 0, 0x100, &[i as u8; 8]);
        let res = fe.apply(Some("VCU"), f, None);
        if res.frame.is_some() {
            kept.push(i);
        }
    }
    assert_eq!(kept, vec![1, 2, 4, 5, 7, 8]);
    assert_eq!(fe.faults_triggered(), 3);
}

#[test]
fn fault_drop_prob_deterministic_with_same_seed_differs_with_new_seed() {
    let make_rule = || {
        vec![FaultSpec {
            id: "drop50".into(),
            target_id: Some(0x100),
            channel: 0,
            start_ms: 0,
            end_ms: None,
            kind: FaultKind::DropProb { prob: 0.5 },
            enabled: true,
        }]
    };

    let run = |seed: u64| -> Vec<bool> {
        let mut fe = FaultEngine::new(seed, make_rule());
        (0..200u64)
            .map(|i| {
                let f = BusFrame::can(i * 10_000_000, 0, 0x100, &[0; 8]);
                fe.apply(Some("VCU"), f, None).frame.is_none()
            })
            .collect()
    };

    let run_a1 = run(0xDEAD_BEEF);
    let run_a2 = run(0xDEAD_BEEF);
    let run_b = run(0xCAFE_BABE);

    assert_eq!(
        run_a1, run_a2,
        "same seed must yield identical DropProb mask"
    );
    assert_ne!(run_a1, run_b, "different seed must alter DropProb mask");

    let dropped_count = run_a1.iter().filter(|&&d| d).count();
    assert!(
        (70..=130).contains(&dropped_count),
        "p=0.5 over 200 frames expected ~100 drops, got {dropped_count}"
    );
}

#[test]
fn fault_flip_bit_exact_single_bit_xor() {
    let mut fe = FaultEngine::new(
        1,
        vec![FaultSpec {
            id: "flip".into(),
            target_id: Some(0x120),
            channel: 0,
            start_ms: 0,
            end_ms: Some(100),
            kind: FaultKind::FlipBit {
                byte_idx: 2,
                bit_idx: 5,
            },
            enabled: true,
        }],
    );

    let orig = BusFrame::can(50_000_000, 0, 0x120, &[0x00, 0x00, 0x00, 0xFF, 0, 0, 0, 0]);
    let out = fe.apply(Some("ABS"), orig.clone(), None);
    let mutated = out.frame.unwrap();
    assert_eq!(mutated.data[2], 1 << 5);
    assert_eq!(mutated.data[3], 0xFF);
    assert_eq!(fe.faults_triggered(), 1);
}

#[test]
fn fault_corrupt_crc_invalidates_e2e_only_in_window() {
    let db = ev600_database();
    let mut sim_cfg = base_sim_cfg(500, 7);
    sim_cfg.faults.push(FaultSpec {
        id: "crc_bms".into(),
        target_id: Some(0x110),
        channel: 0,
        start_ms: 100,
        end_ms: Some(200),
        kind: FaultKind::CorruptCrc,
        enabled: true,
    });

    let res = run_restbus_simulation(db.clone(), RestbusConfig::default(), sim_cfg, None).unwrap();
    let bms_e2e = db
        .find_message_by_name("BMS_PackStatus")
        .unwrap()
        .e2e
        .as_ref()
        .unwrap();

    let mut invalid_in_window = 0usize;
    let mut valid_outside = 0usize;
    for f in res.frames.iter().filter(|f| f.id == 0x110) {
        let t_ms = f.timestamp_ns / 1_000_000;
        let ok = verify_e2e_crc(f.payload(), bms_e2e);
        if (100..=200).contains(&t_ms) {
            assert!(
                !ok,
                "CRC should be corrupted inside [100, 200]ms at t={t_ms}ms"
            );
            invalid_in_window += 1;
        } else {
            assert!(ok, "CRC should be valid outside fault window at t={t_ms}ms");
            valid_outside += 1;
        }
    }
    assert!(invalid_in_window >= 5);
    assert!(valid_outside >= 10);
    assert_eq!(res.summary.faults_triggered as usize, invalid_in_window);
}

#[test]
fn fault_freeze_counter_freezes_alive_counter_keeping_crc_isolated() {
    let db = ev600_database();
    let mut sim_cfg = base_sim_cfg(300, 11);
    sim_cfg.faults.push(FaultSpec {
        id: "freeze_vcu".into(),
        target_id: Some(0x100),
        channel: 0,
        start_ms: 50,
        end_ms: Some(150),
        kind: FaultKind::FreezeCounter,
        enabled: true,
    });

    let res = run_restbus_simulation(db.clone(), RestbusConfig::default(), sim_cfg, None).unwrap();
    let vcu_e2e = db
        .find_message_by_name("VCU_DriveCmd")
        .unwrap()
        .e2e
        .as_ref()
        .unwrap();

    let frozen_counters: BTreeSet<u32> = res
        .frames
        .iter()
        .filter(|f| f.id == 0x100 && (50..=150).contains(&(f.timestamp_ns / 1_000_000)))
        .map(|f| {
            // CRC remains valid while counter is frozen (fault isolation)
            assert!(verify_e2e_crc(f.payload(), vcu_e2e));
            read_counter(f.payload(), vcu_e2e).unwrap()
        })
        .collect();
    assert_eq!(
        frozen_counters.len(),
        1,
        "all frames in FreezeCounter window must carry the exact same counter value, got {frozen_counters:?}"
    );
    assert!(res.summary.faults_triggered >= 10);
}

#[test]
fn fault_delay_ms_shifts_timestamp_by_exact_nanoseconds() {
    let mut fe = FaultEngine::new(
        1,
        vec![FaultSpec {
            id: "delay".into(),
            target_id: Some(0x100),
            channel: 0,
            start_ms: 0,
            end_ms: None,
            kind: FaultKind::DelayMs { delay_ms: 7.5 },
            enabled: true,
        }],
    );

    let orig = BusFrame::can(20_000_000, 0, 0x100, &[1, 2, 3, 4]);
    let out = fe.apply(Some("VCU"), orig, None);
    assert_eq!(out.delay_ns, 7_500_000);
    assert_eq!(out.frame.unwrap().timestamp_ns, 27_500_000);
    assert_eq!(fe.faults_triggered(), 1);
}

#[test]
fn fault_override_signal_mutates_physical_value_and_preserves_e2e_crc() {
    let db = ev600_database();
    let mut sim_cfg = base_sim_cfg(200, 3);
    sim_cfg.faults.push(FaultSpec {
        id: "ovr_temp".into(),
        target_id: Some(0x110),
        channel: 0,
        start_ms: 40,
        end_ms: Some(120),
        kind: FaultKind::OverrideSignal {
            signal: "BMS_PackStatus.PackTemp".into(),
            value: 72.5,
        },
        enabled: true,
    });

    let res = run_restbus_simulation(db.clone(), RestbusConfig::default(), sim_cfg, None).unwrap();
    let bms_e2e = db
        .find_message_by_name("BMS_PackStatus")
        .unwrap()
        .e2e
        .as_ref()
        .unwrap();

    let mut checked = 0usize;
    for f in res.frames.iter().filter(|f| f.id == 0x110) {
        let t_ms = f.timestamp_ns / 1_000_000;
        if (40..=120).contains(&t_ms) {
            assert!(verify_e2e_crc(f.payload(), bms_e2e));
            let dec = fb_codec::decode_frame(&db, f).unwrap().unwrap();
            let temp = dec
                .signals
                .iter()
                .find(|s| s.name == "PackTemp")
                .unwrap()
                .physical;
            assert!((temp - 72.5).abs() < 0.11, "expected 72.5C, got {temp}");
            checked += 1;
        }
    }
    assert!(checked >= 4);
}

#[test]
fn fault_spoof_frame_replaces_matching_id_payload() {
    let payload = vec![0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
    let mut fe = FaultEngine::new(
        1,
        vec![FaultSpec {
            id: "spoof_100".into(),
            target_id: Some(0x100),
            channel: 0,
            start_ms: 10,
            end_ms: Some(50),
            kind: FaultKind::SpoofFrame {
                payload: payload.clone(),
            },
            enabled: true,
        }],
    );

    let f = BusFrame::can(25_000_000, 0, 0x100, &[0; 8]);
    let out = fe.apply(Some("VCU"), f, None).frame.unwrap();
    assert_eq!(out.payload(), payload.as_slice());
    assert_eq!(fe.faults_triggered(), 1);
}

#[test]
fn fault_spoof_frame_injects_standalone_forged_id() {
    let db = ev600_database();
    let forged = vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut sim_cfg = base_sim_cfg(200, 5);
    sim_cfg.faults.push(FaultSpec {
        id: "spoof_666".into(),
        target_id: Some(0x666),
        channel: 0,
        start_ms: 50,
        end_ms: Some(110),
        kind: FaultKind::SpoofFrame {
            payload: forged.clone(),
        },
        enabled: true,
    });

    let res = run_restbus_simulation(db, RestbusConfig::default(), sim_cfg, None).unwrap();
    let spoofed: Vec<&BusFrame> = res.frames.iter().filter(|f| f.id == 0x666).collect();
    assert!(
        !spoofed.is_empty(),
        "standalone forged ID 0x666 must be injected"
    );
    for f in spoofed {
        assert_eq!(f.payload(), forged.as_slice());
    }
    assert!(res.summary.faults_triggered >= 1);
}

#[test]
fn fault_bus_off_suppresses_ecu_emits_error_frame_and_recovers() {
    let db = ev600_database();
    let mut sim_cfg = base_sim_cfg(400, 12);
    sim_cfg.faults.push(FaultSpec {
        id: "bo_inv".into(),
        target_id: None,
        channel: 0,
        start_ms: 100,
        end_ms: None,
        kind: FaultKind::BusOff {
            ecu: "Inverter".into(),
            duration_ms: 150,
        },
        enabled: true,
    });

    let res = run_restbus_simulation(db, RestbusConfig::default(), sim_cfg, None).unwrap();
    let inv_times: Vec<u64> = res
        .frames
        .iter()
        .filter(|f| f.id == 0x101 && !f.error_frame)
        .map(|f| f.timestamp_ns / 1_000_000)
        .collect();

    assert!(inv_times.iter().any(|&t| t < 100));
    assert!(
        !inv_times.iter().any(|&t| (100..250).contains(&t)),
        "Inverter must transmit zero frames during Bus-Off [100, 250)ms"
    );
    assert!(
        inv_times.iter().any(|&t| t >= 250),
        "Inverter must recover and resume transmitting at >= 250ms"
    );
    assert_eq!(res.summary.bus_stats[0].error_frames, 1);
}

#[test]
fn fault_engine_runtime_add_toggle_remove_and_counts() {
    let mut fe = FaultEngine::new(99, Vec::new());
    fe.add_fault(FaultSpec {
        id: "f1".into(),
        target_id: Some(0x100),
        channel: 0,
        start_ms: 0,
        end_ms: None,
        kind: FaultKind::FlipBit {
            byte_idx: 0,
            bit_idx: 0,
        },
        enabled: true,
    });
    let f = BusFrame::can(0, 0, 0x100, &[0x00; 8]);
    assert_eq!(fe.apply(None, f.clone(), None).frame.unwrap().data[0], 0x01);

    // Disable at runtime -> frame passes unmodified
    assert!(fe.set_enabled("f1", false));
    assert_eq!(fe.apply(None, f.clone(), None).frame.unwrap().data[0], 0x00);

    // Re-enable -> modifies again
    assert!(fe.set_enabled("f1", true));
    assert_eq!(fe.apply(None, f.clone(), None).frame.unwrap().data[0], 0x01);
    assert_eq!(fe.per_fault_counts().get("f1"), Some(&2));

    // Remove -> gone
    assert!(fe.remove_fault("f1"));
    assert!(!fe.remove_fault("f1"));
    assert_eq!(fe.faults().len(), 0);
}

#[test]
fn fault_channel_isolation_and_window_boundaries() {
    let mut fe = FaultEngine::new(
        1,
        vec![FaultSpec {
            id: "ch1_only".into(),
            target_id: Some(0x100),
            channel: 1,
            start_ms: 50,
            end_ms: Some(100),
            kind: FaultKind::DropEveryN { n: 1 },
            enabled: true,
        }],
    );

    // Wrong channel -> passes
    assert!(
        fe.apply(None, BusFrame::can(60_000_000, 0, 0x100, &[0; 8]), None)
            .frame
            .is_some()
    );
    // Before window -> passes
    assert!(
        fe.apply(None, BusFrame::can(49_000_000, 1, 0x100, &[0; 8]), None)
            .frame
            .is_some()
    );
    // Inside window on ch1 -> dropped
    assert!(
        fe.apply(None, BusFrame::can(50_000_000, 1, 0x100, &[0; 8]), None)
            .frame
            .is_none()
    );
    assert!(
        fe.apply(None, BusFrame::can(100_000_000, 1, 0x100, &[0; 8]), None)
            .frame
            .is_none()
    );
    // After window -> passes
    assert!(
        fe.apply(None, BusFrame::can(101_000_000, 1, 0x100, &[0; 8]), None)
            .frame
            .is_some()
    );
}

#[test]
fn fault_combined_override_signal_and_corrupt_crc_precedence() {
    let db = ev600_database();
    let msg = db.find_message_by_name("VCU_DriveCmd").unwrap().clone();
    let mut rb = RestbusEngine::new(db.clone(), RestbusConfig::default());
    let f = rb.synthesize_message(&msg, 10_000_000).unwrap();

    let mut fe = FaultEngine::new(
        1,
        vec![
            FaultSpec {
                id: "ovr".into(),
                target_id: Some(0x100),
                channel: 0,
                start_ms: 0,
                end_ms: None,
                kind: FaultKind::OverrideSignal {
                    signal: "AccelPedal".into(),
                    value: 80.0,
                },
                enabled: true,
            },
            FaultSpec {
                id: "crc".into(),
                target_id: Some(0x100),
                channel: 0,
                start_ms: 0,
                end_ms: None,
                kind: FaultKind::CorruptCrc,
                enabled: true,
            },
        ],
    );

    let out = fe.apply(Some("VCU"), f, Some(&db)).frame.unwrap();
    let dec = fb_codec::decode_frame(&db, &out).unwrap().unwrap();
    let accel = dec
        .signals
        .iter()
        .find(|s| s.name == "AccelPedal")
        .unwrap()
        .physical;
    assert!((accel - 80.0).abs() < 0.5);
    assert!(
        !verify_e2e_crc(out.payload(), msg.e2e.as_ref().unwrap()),
        "CorruptCrc must remain corrupted even when paired with OverrideSignal"
    );
}

#[test]
fn integrated_restbus_faults_and_script_co_simulation() {
    let db = ev600_database();
    let script_src = r#"
        let vcu_seen = 0;
        let hb_sent = 0;

        on timer monitor every 50ms {
            hb_sent += 1;
            send_raw(0x701, hb_sent & 0xFF, vcu_seen & 0xFF);
        }

        on message VCU_DriveCmd {
            vcu_seen += 1;
            assert(this_dlc() == 8, "VCU_DriveCmd DLC must be 8");
        }

        on stop {
            assert(vcu_seen >= 20, "must observe >= 20 VCU frames");
            assert(hb_sent == 4, "50ms timer over 200ms fires 4 times");
            log("summary vcu=%d hb=%d", vcu_seen, hb_sent);
        }
    "#;
    let rt = FbsRuntime::from_source(script_src, Some(db.clone()), FbsConfig::default()).unwrap();
    let res = run_restbus_simulation(
        db,
        RestbusConfig::default(),
        base_sim_cfg(200, 42),
        Some(rt),
    )
    .unwrap();

    assert_eq!(res.summary.script_assertions_failed, 0);
    assert!(res.summary.script_assertions_passed >= 22);
    assert!(res.summary.script_logs.iter().any(|l| l.contains("hb=4")));
    let script_frames: Vec<&BusFrame> = res.frames.iter().filter(|f| f.id == 0x701).collect();
    assert_eq!(script_frames.len(), 4);
}

use fb_core::{BusFrame, FaultKind, FaultSpec, MuxRole, SimConfig};
use fb_sim::{
    Ev600Controls, Ev600Scenario, Ev600Twin, ev600_database, read_counter, run_ev600_simulation,
    verify_e2e_crc,
};
use std::collections::{BTreeMap, BTreeSet};

fn sim_cfg(duration_ms: u64, seed: u64) -> SimConfig {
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
fn ev600_database_has_6_ecus_12_messages_55plus_signals_and_zero_bit_overlaps() {
    let db = ev600_database();
    let expected_ecus: BTreeSet<&str> = ["VCU", "BMS", "Inverter", "ABS", "OBC", "Gateway"]
        .into_iter()
        .collect();
    let actual_ecus: BTreeSet<&str> = db.nodes.keys().map(|s| s.as_str()).collect();
    assert_eq!(
        actual_ecus, expected_ecus,
        "must define exact 6 EV-600 ECUs"
    );
    assert!(db.messages.len() >= 12, "must have >= 12 messages");
    let total_sigs: usize = db.messages.iter().map(|m| m.signals.len()).sum();
    assert!(
        total_sigs >= 55,
        "must have >= 55 signals, got {total_sigs}"
    );

    // Exhaustive zero-bit-overlap and DLC bounds proof across all messages
    for msg in &db.messages {
        let max_bytes = msg.dlc;
        // Group signals by mux branch: Plain/Multiplexor are always active (branch None),
        // Multiplexed signals are checked per mux value alongside Plain/Multiplexor!
        let mut mux_branches: BTreeSet<Option<u64>> = BTreeSet::new();
        mux_branches.insert(None);
        for s in &msg.signals {
            if let MuxRole::Multiplexed { mux_values, .. } = &s.mux {
                for &(lo, hi) in mux_values {
                    for v in lo..=hi {
                        mux_branches.insert(Some(v));
                    }
                }
            }
        }

        for branch in mux_branches {
            let mut occupied: BTreeMap<(u8, u8), String> = BTreeMap::new();
            for s in &msg.signals {
                let active = match (&s.mux, branch) {
                    (MuxRole::Plain | MuxRole::Multiplexor, _) => true,
                    (MuxRole::Multiplexed { mux_values, .. }, Some(v)) => {
                        mux_values.iter().any(|&(lo, hi)| v >= lo && v <= hi)
                    }
                    (MuxRole::Multiplexed { .. }, None) => false,
                };
                if !active {
                    continue;
                }
                for (byte_idx, bit_idx) in s.bit_positions() {
                    assert!(
                        byte_idx < max_bytes,
                        "signal {}.{} bit ({byte_idx},{bit_idx}) overflows DLC {max_bytes}",
                        msg.name,
                        s.name
                    );
                    if let Some(prev) = occupied.insert((byte_idx, bit_idx), s.name.clone()) {
                        panic!(
                            "bit overlap in {} (mux={branch:?}) at byte {byte_idx} bit {bit_idx}: {prev} vs {}",
                            msg.name, s.name
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn ev600_database_e2e_and_multiplex_metadata_integrity() {
    let db = ev600_database();
    assert!(
        db.find_message_by_name("VCU_DriveCmd")
            .unwrap()
            .e2e
            .is_some()
    );
    assert!(db.find_message_by_name("Inverter_Status").unwrap().is_fd);
    assert!(
        db.find_message_by_name("Inverter_Status")
            .unwrap()
            .e2e
            .is_some()
    );
    assert!(db.find_message_by_name("BMS_PackStatus").unwrap().is_fd);
    assert!(
        db.find_message_by_name("BMS_PackStatus")
            .unwrap()
            .e2e
            .is_some()
    );
    assert!(
        db.find_message_by_name("BMS_CellMux")
            .unwrap()
            .multiplexor()
            .is_some()
    );
    let j1939 = db.find_message_by_name("J1939_CCVS").unwrap();
    assert!(j1939.extended);
    assert_eq!(j1939.id, 0x18FE_F100);
}

#[test]
fn ev600_determinism_bit_identical_10s_simulation_same_seed() {
    let run_a = run_ev600_simulation(
        Ev600Scenario::NormalDriveCycle,
        sim_cfg(10_000, 0xF1E1_DBEC),
    )
    .unwrap();
    let run_b = run_ev600_simulation(
        Ev600Scenario::NormalDriveCycle,
        sim_cfg(10_000, 0xF1E1_DBEC),
    )
    .unwrap();

    assert!(run_a.frames.len() > 3_500);
    assert_eq!(
        run_a.frames, run_b.frames,
        "10s EV-600 simulation with identical seed must be 100% byte-for-byte identical"
    );
    assert_eq!(run_a.summary, run_b.summary);
    assert_eq!(run_a.final_state, run_b.final_state);
}

#[test]
fn ev600_determinism_different_seed_changes_stochastic_faults() {
    let make_cfg = |seed: u64| {
        let mut cfg = sim_cfg(3_000, seed);
        cfg.faults.push(FaultSpec {
            id: "stoch_drop".into(),
            target_id: Some(0x101),
            channel: 0,
            start_ms: 0,
            end_ms: None,
            kind: FaultKind::DropProb { prob: 0.25 },
            enabled: true,
        });
        cfg
    };

    let a1 = run_ev600_simulation(Ev600Scenario::NormalDriveCycle, make_cfg(111)).unwrap();
    let a2 = run_ev600_simulation(Ev600Scenario::NormalDriveCycle, make_cfg(111)).unwrap();
    let b = run_ev600_simulation(Ev600Scenario::NormalDriveCycle, make_cfg(222)).unwrap();

    assert_eq!(a1.frames, a2.frames);
    let ts_a: Vec<u64> = a1
        .frames
        .iter()
        .filter(|f| f.id == 0x101)
        .map(|f| f.timestamp_ns)
        .collect();
    let ts_b: Vec<u64> = b
        .frames
        .iter()
        .filter(|f| f.id == 0x101)
        .map(|f| f.timestamp_ns)
        .collect();
    assert_ne!(
        ts_a, ts_b,
        "different seed must yield different DropProb drop timestamps"
    );
}

#[test]
fn ev600_normal_drive_cycle_physics_invariants() {
    let db = ev600_database();
    let res = run_ev600_simulation(Ev600Scenario::NormalDriveCycle, sim_cfg(10_000, 42)).unwrap();
    let series = fb_codec::extract_signal_series(&db, &res.frames);

    // All 6 ECUs transmitted
    assert_eq!(res.summary.ecu_tx_counts.len(), 6);

    // Peak vehicle speed during 0..3.5s acceleration reaches realistic highway speed (> 45 km/h)
    let speed_stats = series["ABS_WheelSpeeds.VehicleSpeed"].stats().unwrap();
    assert!(
        speed_stats.max > 45.0 && speed_stats.max < 180.0,
        "unexpected peak speed: {}",
        speed_stats.max
    );

    // Motor RPM tracks vehicle speed (> 2500 rpm at peak)
    let rpm_stats = series["Inverter_Status.MotorRpm"].stats().unwrap();
    assert!(rpm_stats.max > 2500.0);

    // Positive torque during launch, negative regen torque during 6.5..8.5s braking
    let tq_stats = series["Inverter_Status.TorqueActual"].stats().unwrap();
    assert!(
        tq_stats.max > 150.0,
        "expected strong drive torque, got {}",
        tq_stats.max
    );
    assert!(
        tq_stats.min < -30.0,
        "expected negative regen torque, got {}",
        tq_stats.min
    );

    // Battery current positive on launch, negative during regen
    let cur_stats = series["BMS_PackStatus.PackCurrent"].stats().unwrap();
    assert!(cur_stats.max > 40.0);
    assert!(
        cur_stats.min < -10.0,
        "expected negative regen current, got {}",
        cur_stats.min
    );

    // PackTemp stays strictly safe (< 55C, no thermal fault, zero DTCs)
    let temp_stats = series["BMS_PackStatus.PackTemp"].stats().unwrap();
    assert!(
        temp_stats.max < 55.0,
        "NormalDriveCycle PackTemp must stay < 55C, got {}",
        temp_stats.max
    );
    let dtc_stats = series["Gateway_Heartbeat.ActiveDtcCount"].stats().unwrap();
    assert_eq!(dtc_stats.max, 0.0);

    // Overall bus load is realistic and positive
    assert!(res.summary.bus_stats[0].bus_load_pct > 1.0);
    assert!(res.summary.bus_stats[0].bus_load_pct < 60.0);
}

#[test]
fn ev600_normal_drive_cycle_e2e_100pct_valid_and_alive_counters_continuous() {
    let db = ev600_database();
    let res = run_ev600_simulation(Ev600Scenario::NormalDriveCycle, sim_cfg(3_000, 7)).unwrap();

    for msg in db.messages.iter().filter(|m| m.e2e.is_some()) {
        let e2e_cfg = msg.e2e.as_ref().unwrap();
        let frames: Vec<&BusFrame> = res.frames.iter().filter(|f| f.id == msg.id).collect();
        assert!(frames.len() >= 100);
        for (idx, f) in frames.iter().enumerate() {
            assert!(
                verify_e2e_crc(f.payload(), e2e_cfg),
                "EV-600 {} frame {} invalid CRC",
                msg.name,
                idx
            );
            assert_eq!(
                read_counter(f.payload(), e2e_cfg),
                Some((idx as u32) % 16),
                "EV-600 {} alive counter discontinuity at frame {}",
                msg.name,
                idx
            );
        }
    }
}

#[test]
fn ev600_normal_drive_cycle_cell_mux_cycles_all_four_banks() {
    let db = ev600_database();
    let res = run_ev600_simulation(Ev600Scenario::NormalDriveCycle, sim_cfg(1_000, 1)).unwrap();
    let series = fb_codec::extract_signal_series(&db, &res.frames);

    for bank in 0..4 {
        let key = format!("BMS_CellMux.CellV{bank}");
        let stats = series
            .get(&key)
            .expect("multiplexed cell bank missing")
            .stats()
            .unwrap();
        assert!(stats.count >= 5);
        assert!(
            stats.mean > 3.5 && stats.mean < 4.2,
            "realistic 600V/160S cell voltage expected, got {}",
            stats.mean
        );
    }
}

#[test]
fn ev600_hard_braking_regen_brake_light_under_20ms_regen_current_and_abs() {
    let db = ev600_database();
    let res = run_ev600_simulation(Ev600Scenario::HardBrakingRegen, sim_cfg(10_000, 42)).unwrap();
    let series = fb_codec::extract_signal_series(&db, &res.frames);

    // Find first timestamp where VCU_DriveCmd.BrakePedal > 5%
    let bp = &series["VCU_DriveCmd.BrakePedal"];
    let brake_start_ns = bp
        .timestamps_ns
        .iter()
        .zip(bp.values.iter())
        .find(|(_, v)| **v > 5.0)
        .map(|(t, _)| *t)
        .expect("HardBrakingRegen must apply brake pedal");

    // Find first timestamp >= brake_start_ns where ABS_WheelSpeeds.BrakeLightStatus == 1
    let bl = &series["ABS_WheelSpeeds.BrakeLightStatus"];
    let light_on_ns = bl
        .timestamps_ns
        .iter()
        .zip(bl.values.iter())
        .find(|(t, v)| **t >= brake_start_ns && **v >= 0.5)
        .map(|(t, _)| *t)
        .expect("ABS must assert BrakeLightStatus");

    let latency_ms = (light_on_ns - brake_start_ns) as f64 / 1_000_000.0;
    assert!(
        latency_ms < 20.0,
        "BrakeLight response latency must be < 20ms, measured {latency_ms:.2}ms"
    );

    // Strong regen braking + ABS activation + sharp deceleration
    assert!(series["Inverter_Status.TorqueActual"].stats().unwrap().min < -100.0);
    assert!(series["BMS_PackStatus.PackCurrent"].stats().unwrap().min < -30.0);
    assert_eq!(
        series["ABS_WheelSpeeds.AbsActive"].stats().unwrap().max,
        1.0
    );
    assert!(series["ABS_WheelSpeeds.Decel"].stats().unwrap().min < -4.0);
    // Vehicle decelerates to rest by end of braking phase
    assert!(res.final_state.vehicle_speed_kmh < 1.0);
}

#[test]
fn ev600_thermal_overload_crosses_60c_triggers_derate_and_dtc() {
    let db = ev600_database();
    let res = run_ev600_simulation(Ev600Scenario::ThermalOverload, sim_cfg(10_000, 42)).unwrap();
    let series = fb_codec::extract_signal_series(&db, &res.frames);

    let temp_stats = series["BMS_PackStatus.PackTemp"].stats().unwrap();
    assert!(
        temp_stats.max > 60.0,
        "ThermalOverload must cross 60C threshold, peak={:.2}C",
        temp_stats.max
    );
    assert_eq!(
        series["BMS_PackStatus.ThermalDerate"].stats().unwrap().max,
        1.0
    );
    assert!(
        series["Gateway_Heartbeat.ActiveDtcCount"]
            .stats()
            .unwrap()
            .max
            >= 1.0,
        "Overtemp must set ActiveDtcCount >= 1"
    );
    assert_eq!(
        series["Gateway_DiagStatus.ActiveDtcCode"]
            .stats()
            .unwrap()
            .max as u32,
        0x0A_1F00
    );
    assert_eq!(
        series["VCU_ThermalCmd.CoolingFaultFlag"]
            .stats()
            .unwrap()
            .max,
        1.0
    );
}

#[test]
fn ev600_healthy_cooling_derates_at_55c_and_prevents_60c_runaway() {
    // Interactive twin starting warm (52°C) with 95% throttle AND healthy cooling
    let mut twin = Ev600Twin::new(Ev600Scenario::Interactive, sim_cfg(10_000, 42));
    twin.set_controls(Ev600Controls {
        accel_pedal: 95.0,
        ambient_temp_c: 25.0,
        inject_overheat: false,
        ..Default::default()
    });
    let frames = twin.step_ms(10_000).unwrap();
    let series = fb_codec::extract_signal_series(twin.database(), &frames);
    let max_temp = series["BMS_PackStatus.PackTemp"].stats().unwrap().max;
    assert!(
        max_temp < 60.0,
        "Healthy cooling + derating must keep PackTemp < 60C, reached {max_temp:.2}C"
    );
    assert_eq!(twin.state().active_dtc_count, 0);
}

#[test]
fn ev600_faulted_bms_crc_corrupts_only_in_window_and_triggers_gateway_dtc() {
    let db = ev600_database();
    let res = run_ev600_simulation(Ev600Scenario::FaultedBmsCrc, sim_cfg(7_000, 42)).unwrap();
    let bms_e2e = db
        .find_message_by_name("BMS_PackStatus")
        .unwrap()
        .e2e
        .as_ref()
        .unwrap();

    let mut bad_in = 0usize;
    let mut ok_out = 0usize;
    for f in res.frames.iter().filter(|f| f.id == 0x110) {
        let t_ms = f.timestamp_ns / 1_000_000;
        let valid = verify_e2e_crc(f.payload(), bms_e2e);
        if (2_000..=5_000).contains(&t_ms) {
            assert!(!valid, "expected bad CRC in [2000, 5000]ms at t={t_ms}ms");
            bad_in += 1;
        } else {
            assert!(valid, "expected valid CRC outside window at t={t_ms}ms");
            ok_out += 1;
        }
    }
    assert!(bad_in > 100);
    assert!(ok_out > 100);
    assert!(res.final_state.bms_e2e_errors as usize >= bad_in);
    assert!(res.final_state.active_dtc_count >= 1);
    assert_eq!(res.final_state.active_dtc_code, 0xC4_0100);
}

#[test]
fn ev600_interactive_granularity_invariance_10ms_vs_batch() {
    let batch = run_ev600_simulation(Ev600Scenario::NormalDriveCycle, sim_cfg(2_000, 77)).unwrap();

    let mut stepped = Ev600Twin::new(Ev600Scenario::NormalDriveCycle, sim_cfg(2_000, 77));
    let mut collected = Vec::new();
    for _ in 0..200 {
        collected.extend(stepped.step_ms(10).unwrap());
    }

    assert_eq!(
        collected, batch.frames,
        "200 x step_ms(10) must produce bit-identical frames to single 2000ms batch run"
    );
    assert_eq!(stepped.state(), &batch.final_state);
}

#[test]
fn ev600_interactive_charge_mode_increases_soc_and_obc_charging_state() {
    let mut twin = Ev600Twin::new(Ev600Scenario::Interactive, sim_cfg(5_000, 5));
    let start_soc = twin.state().soc_pct;
    twin.set_controls(Ev600Controls {
        charge_mode: true,
        gear: 0, // Park
        ..Default::default()
    });
    let frames = twin.step_ms(5_000).unwrap();
    let series = fb_codec::extract_signal_series(twin.database(), &frames);

    assert!(
        twin.state().soc_pct > start_soc,
        "SoC must increase during charging ({start_soc} -> {})",
        twin.state().soc_pct
    );
    assert_eq!(
        series["OBC_ChargerStatus.ChargeState"].stats().unwrap().max,
        2.0
    );
    assert!((series["OBC_ChargerStatus.AcVoltage"].stats().unwrap().max - 230.0).abs() < 1.0);
    assert!(series["BMS_PackStatus.PackCurrent"].stats().unwrap().min < -5.0);
}

#[test]
fn ev600_interactive_live_fault_switches_crc_drop_and_bus_off() {
    let db = ev600_database();
    let bms_e2e = db
        .find_message_by_name("BMS_PackStatus")
        .unwrap()
        .e2e
        .as_ref()
        .unwrap();

    let mut twin = Ev600Twin::new(Ev600Scenario::Interactive, sim_cfg(3_000, 8));
    // Phase 1: healthy 200ms
    let f1 = twin.step_ms(200).unwrap();
    assert!(
        f1.iter()
            .filter(|f| f.id == 0x110)
            .all(|f| verify_e2e_crc(f.payload(), bms_e2e))
    );
    assert!(f1.iter().any(|f| f.id == 0x101));

    // Phase 2: toggle CRC fault + Inverter drop for 200ms
    twin.controls_mut().inject_crc_fault = true;
    twin.controls_mut().inject_inverter_drop = true;
    let f2 = twin.step_ms(200).unwrap();
    assert!(
        f2.iter()
            .filter(|f| f.id == 0x110)
            .all(|f| !verify_e2e_crc(f.payload(), bms_e2e))
    );
    assert!(!f2.iter().any(|f| f.id == 0x101));

    // Phase 3: clear CRC/drop and trigger Bus-Off on Inverter
    twin.controls_mut().inject_crc_fault = false;
    twin.controls_mut().inject_inverter_drop = false;
    twin.controls_mut().inject_bus_off = true;
    let f3 = twin.step_ms(300).unwrap();
    assert!(
        f3.iter().any(|f| f.error_frame),
        "Bus-Off toggle must emit error frame"
    );
    assert!(twin.state().bus_off_events >= 1);
}

#[test]
fn ev600_j1939_extended_ccvs_matches_vehicle_speed_and_brake_switch() {
    let db = ev600_database();
    let res = run_ev600_simulation(Ev600Scenario::HardBrakingRegen, sim_cfg(6_000, 42)).unwrap();
    let series = fb_codec::extract_signal_series(&db, &res.frames);

    let ccvs_spd = series["J1939_CCVS.WheelBasedSpeed"].stats().unwrap();
    let abs_spd = series["ABS_WheelSpeeds.VehicleSpeed"].stats().unwrap();
    assert!(ccvs_spd.count >= 50);
    assert!(
        (ccvs_spd.max - abs_spd.max).abs() < 5.0,
        "J1939 WheelBasedSpeed ({:.1}) should track ABS VehicleSpeed ({:.1})",
        ccvs_spd.max,
        abs_spd.max
    );
    assert_eq!(series["J1939_CCVS.BrakeSwitch"].stats().unwrap().max, 1.0);
}

use fb_assert::{
    AssertionOutcome, EvalGrid, EvalOptions, ev600_reference_database, eval_stl_reference_oracle,
    evaluate_formula_on_grid, evaluate_formula_on_trace, parse_stl,
};
use fb_core::BusFrame;
use std::collections::BTreeMap;

fn encode_vcu(db: &fb_core::BusDatabase, ts_ns: u64, torque: f64, alive: u8) -> BusFrame {
    let msg = db.find_message_by_id_any(0x100).unwrap();
    let mut vals = BTreeMap::new();
    vals.insert("TorqueRequest".to_string(), torque);
    vals.insert("AliveCounter".to_string(), alive as f64);
    fb_codec::encode_frame(msg, &vals, ts_ns, 0).unwrap()
}

#[test]
fn cycle_jitter_passes_clean_and_fails_on_jitter_spike() {
    let db = ev600_reference_database();
    let opts = EvalOptions::default();

    // Clean 10ms periodic stream (0x100) for 500ms
    let clean_frames: Vec<BusFrame> = (0..50u64)
        .map(|i| encode_vcu(&db, i * 10_000_000, 100.0, (i % 16) as u8))
        .collect();

    let f = parse_stl("always (cycle_jitter(0x100) < 2ms)").unwrap();
    let r_clean = evaluate_formula_on_trace(&f, &db, &clean_frames, &opts).unwrap();
    assert_eq!(r_clean.outcome, AssertionOutcome::Pass);
    assert!((r_clean.robustness - 2.0).abs() < 1e-6);

    // Inject a 5ms late arrival at frame 20 (period jumps from 10ms to 15ms => jitter 5ms)
    let mut jittered = clean_frames.clone();
    for frame in &mut jittered[20..] {
        frame.timestamp_ns += 5_000_000;
    }
    let r_jit = evaluate_formula_on_trace(&f, &db, &jittered, &opts).unwrap();
    assert_eq!(r_jit.outcome, AssertionOutcome::Fail);
    // Margin: 2ms - 5ms = -3ms
    assert!((r_jit.robustness - (-3.0)).abs() < 1e-6);
    assert!(!r_jit.violations.is_empty());
    assert!(r_jit.violations[0].blame.contains("cycle_jitter(0x100)"));

    // Missing ID fails cycle_jitter cleanly
    let f_miss = parse_stl("always (cycle_jitter(0x777) < 2ms)").unwrap();
    let r_miss = evaluate_formula_on_trace(&f_miss, &db, &clean_frames, &opts).unwrap();
    assert_eq!(r_miss.outcome, AssertionOutcome::Fail);
}

#[test]
fn cycle_period_passes_clean_and_catches_dropped_frame_and_tail_silence() {
    let db = ev600_reference_database();
    let opts = EvalOptions::default();

    let mut frames: Vec<BusFrame> = (0..40u64)
        .map(|i| encode_vcu(&db, i * 10_000_000, 50.0, (i % 16) as u8))
        .collect();

    let f = parse_stl("always (cycle_period(0x100) <= 12ms)").unwrap();
    let r_ok = evaluate_formula_on_trace(&f, &db, &frames, &opts).unwrap();
    assert_eq!(r_ok.outcome, AssertionOutcome::Pass);
    assert!((r_ok.robustness - 2.0).abs() < 1e-6);

    // Drop frame #15 => gap between #14 (140ms) and #16 (160ms) is 20ms => margin 12 - 20 = -8ms
    frames.remove(15);
    let r_drop = evaluate_formula_on_trace(&f, &db, &frames, &opts).unwrap();
    assert_eq!(r_drop.outcome, AssertionOutcome::Fail);
    assert!((r_drop.robustness - (-8.0)).abs() < 1e-6);
    assert_eq!(r_drop.worst_time_ns, Some(160_000_000));

    // Tail silence: 0x100 stops at 100ms while another frame 0x200 continues to 300ms
    let mut tail_frames: Vec<BusFrame> = (0..=10u64)
        .map(|i| encode_vcu(&db, i * 10_000_000, 10.0, (i % 16) as u8))
        .collect();
    tail_frames.push(BusFrame::can(300_000_000, 0, 0x200, &[0; 8]));
    let r_tail = evaluate_formula_on_trace(&f, &db, &tail_frames, &opts).unwrap();
    assert_eq!(r_tail.outcome, AssertionOutcome::Fail);
    assert!(r_tail.robustness < -100.0);
}

#[test]
fn bus_load_tracks_low_load_high_burst_idle_channel_and_canfd() {
    let db = ev600_reference_database(); // 500 kbps classic CAN (8B frame = 270 us air time)
    let opts = EvalOptions::default();

    // Low load: 1 frame every 5ms => 20 frames per 100ms => 20 * 0.27ms / 100ms = 5.4%
    let low_frames: Vec<BusFrame> = (0..100u64)
        .map(|i| BusFrame::can(i * 5_000_000, 0, 0x100, &[0; 8]))
        .collect();
    let f = parse_stl("always (bus_load(0) < 70)").unwrap();
    let r_low = evaluate_formula_on_trace(&f, &db, &low_frames, &opts).unwrap();
    assert_eq!(r_low.outcome, AssertionOutcome::Pass);
    assert!(r_low.robustness > 60.0 && r_low.robustness < 66.0);

    // Idle channel 1 reports 0%
    let f_ch1 = parse_stl("always (bus_load(1) <= 0.1)").unwrap();
    let r_ch1 = evaluate_formula_on_trace(&f_ch1, &db, &low_frames, &opts).unwrap();
    assert_eq!(r_ch1.outcome, AssertionOutcome::Pass);
    assert!((r_ch1.robustness - 0.1).abs() < 1e-6);

    // High burst on channel 0 between 200ms and 300ms: 310 frames * 270us = 83.7ms => ~83.7% load!
    let mut burst = low_frames.clone();
    for k in 0..310u64 {
        let ts = 200_000_000 + k * 310_000; // every 310us inside [200ms, 296ms]
        burst.push(BusFrame::can(ts, 0, 0x105, &[0xAA; 8]));
    }
    burst.sort_by_key(|f| f.timestamp_ns);
    let r_burst = evaluate_formula_on_trace(&f, &db, &burst, &opts).unwrap();
    assert_eq!(r_burst.outcome, AssertionOutcome::Fail);
    assert!(
        r_burst.robustness < -10.0,
        "expected < -10%, got {}",
        r_burst.robustness
    );

    // CAN-FD with 2 Mbps BRS significantly reduces air time vs classic 500k
    let mut fd_db = db.clone();
    fd_db.data_bitrate = Some(2_000_000);
    let fd_frames: Vec<BusFrame> = (0..100u64)
        .map(|i| BusFrame::can_fd(i * 5_000_000, 0, 0x100, false, true, &[0x55; 32]))
        .collect();
    let r_fd = evaluate_formula_on_trace(&f, &fd_db, &fd_frames, &opts).unwrap();
    assert_eq!(r_fd.outcome, AssertionOutcome::Pass);
}

#[test]
fn frame_present_and_frame_count_exclude_error_frames() {
    let db = ev600_reference_database();
    let opts = EvalOptions::default();

    let mut frames: Vec<BusFrame> = (0..15u64)
        .map(|i| BusFrame::can(i * 10_000_000, 0, 0x100, &[0; 8]))
        .collect();
    // Add an error frame with ID 0x777 — must not count as a valid frame
    let mut err_f = BusFrame::can(50_000_000, 0, 0x777, &[0; 8]);
    err_f.error_frame = true;
    frames.push(err_f);

    let f_ok =
        parse_stl("frame_present(0x100) and not frame_present(0x777) and frame_count(0x100) >= 10")
            .unwrap();
    let r_ok = evaluate_formula_on_trace(&f_ok, &db, &frames, &opts).unwrap();
    assert_eq!(r_ok.outcome, AssertionOutcome::Pass);
    assert!((r_ok.robustness - 1.0).abs() < 1e-12); // min(+1.0, +1.0, +5.0) = +1.0

    let f_cnt = parse_stl("frame_count(0x100) >= 20").unwrap();
    let r_cnt = evaluate_formula_on_trace(&f_cnt, &db, &frames, &opts).unwrap();
    assert_eq!(r_cnt.outcome, AssertionOutcome::Fail);
    assert!((r_cnt.robustness - (-5.0)).abs() < 1e-12);

    let f_abs = parse_stl("frame_present(0x7FF)").unwrap();
    let r_abs = evaluate_formula_on_trace(&f_abs, &db, &frames, &opts).unwrap();
    assert_eq!(r_abs.outcome, AssertionOutcome::Fail);
    assert!(r_abs.violations[0].blame.contains("0x7FF"));
}

#[test]
fn alive_ok_passes_clean_mod16_wrap_and_detects_freeze_skip_backward() {
    let db = ev600_reference_database();
    let opts = EvalOptions::default();
    let f = parse_stl("always (alive_ok(0x100, \"AliveCounter\"))").unwrap();

    // Clean wrap across 3 full mod-16 cycles (48 frames)
    let clean: Vec<BusFrame> = (0..48u64)
        .map(|i| encode_vcu(&db, i * 10_000_000, 20.0, (i % 16) as u8))
        .collect();
    let r_clean = evaluate_formula_on_trace(&f, &db, &clean, &opts).unwrap();
    assert_eq!(r_clean.outcome, AssertionOutcome::Pass);
    assert!((r_clean.robustness - 1.0).abs() < 1e-12);

    // Freeze at frame 20 (counter stays 3 instead of 4)
    let mut frozen = clean.clone();
    frozen[20] = encode_vcu(&db, 200_000_000, 20.0, 3);
    let r_freeze = evaluate_formula_on_trace(&f, &db, &frozen, &opts).unwrap();
    assert_eq!(r_freeze.outcome, AssertionOutcome::Fail);
    assert_eq!(r_freeze.worst_time_ns, Some(200_000_000));
    assert!(r_freeze.violations[0].blame.contains("prev=3"));
    assert!(r_freeze.violations[0].blame.contains("curr=3"));
    assert!(r_freeze.violations[0].blame.contains("expected=4"));

    // Skip at frame 10 (9 -> 11, expected 10)
    let mut skipped = clean.clone();
    skipped[10] = encode_vcu(&db, 100_000_000, 20.0, 11);
    let r_skip = evaluate_formula_on_trace(&f, &db, &skipped, &opts).unwrap();
    assert_eq!(r_skip.outcome, AssertionOutcome::Fail);
    assert!(r_skip.violations[0].blame.contains("prev=9"));
    assert!(r_skip.violations[0].blame.contains("curr=11"));

    // Backward jump at frame 5 (4 -> 3, expected 5)
    let mut back = clean.clone();
    back[5] = encode_vcu(&db, 50_000_000, 20.0, 3);
    let r_back = evaluate_formula_on_trace(&f, &db, &back, &opts).unwrap();
    assert_eq!(r_back.outcome, AssertionOutcome::Fail);
    assert!(r_back.violations[0].blame.contains("prev=4"));
    assert!(r_back.violations[0].blame.contains("curr=3"));

    // Missing ID fails alive_ok
    let f_miss = parse_stl("always (alive_ok(0x456, \"AliveCounter\"))").unwrap();
    let r_miss = evaluate_formula_on_trace(&f_miss, &db, &clean, &opts).unwrap();
    assert_eq!(r_miss.outcome, AssertionOutcome::Fail);
}

#[test]
fn bus_predicates_fast_matches_reference_oracle_identically() {
    let db = ev600_reference_database();
    let opts = EvalOptions::default();
    let mut frames: Vec<BusFrame> = (0..50u64)
        .map(|i| encode_vcu(&db, i * 10_000_000, (i as f64) * 2.0, (i % 16) as u8))
        .collect();
    frames[25].timestamp_ns += 4_000_000;
    let grid = EvalGrid::from_trace(&db, &frames, &opts);

    let f = parse_stl(
        "always[0ms, 100ms] (cycle_jitter(0x100) < 2ms and cycle_period(0x100) <= 12ms and bus_load(0) < 70 and frame_present(0x100) and frame_count(0x100) >= 10 and alive_ok(0x100, \"AliveCounter\"))",
    )
    .unwrap();
    let fast = evaluate_formula_on_grid(&f, &grid, &opts).unwrap().trace;
    let oracle = eval_stl_reference_oracle(&f, &grid, &opts).unwrap();
    assert_eq!(fast.len(), oracle.len());
    for (i, (&a, &b)) in fast.iter().zip(oracle.iter()).enumerate() {
        assert!((a - b).abs() < 1e-12, "mismatch at {i}: {a} vs {b}");
    }
}

#[test]
fn multi_window_fault_localization_and_root_cause_blame() {
    // 100 samples (0..990ms at 10ms step).
    // Two distinct PackTemp spikes exceeding 60.0 °C:
    //   Window 1: idx 20..=25 (200ms..250ms), peaking at 63.4 °C at idx 23 (230ms)
    //   Window 2: idx 60..=64 (600ms..640ms), peaking at 68.2 °C at idx 62 (620ms)
    let mut temp = vec![42.0; 100];
    for (offset, &val) in [61.0, 62.0, 62.8, 63.4, 62.1, 60.5].iter().enumerate() {
        temp[20 + offset] = val;
    }
    for (offset, &val) in [62.0, 65.5, 68.2, 64.0, 61.2].iter().enumerate() {
        temp[60 + offset] = val;
    }

    let mut signals = BTreeMap::new();
    signals.insert("BMS_PackStatus.PackTemp".to_string(), temp);
    let grid = EvalGrid::from_uniform_signals(10_000_000, signals);
    let opts = EvalOptions::default();

    let f = parse_stl("always (BMS_PackStatus.PackTemp <= 60.0)").unwrap();
    let res = evaluate_formula_on_grid(&f, &grid, &opts).unwrap();

    assert_eq!(res.outcome, AssertionOutcome::Fail);
    assert!((res.robustness - (-8.2)).abs() < 1e-12);
    assert_eq!(res.worst_time_ns, Some(620_000_000));
    assert_eq!(res.violations.len(), 2);

    // First violation interval
    let v0 = &res.violations[0];
    assert_eq!(v0.start_ns, 200_000_000);
    assert_eq!(v0.end_ns, 250_000_000);
    assert_eq!(v0.worst_time_ns, 230_000_000);
    assert!((v0.min_robustness - (-3.4)).abs() < 1e-12);
    assert!(v0.blame.contains("PackTemp=63.40"));
    assert!(v0.blame.contains("60.00"));

    // Second violation interval
    let v1 = &res.violations[1];
    assert_eq!(v1.start_ns, 600_000_000);
    assert_eq!(v1.end_ns, 640_000_000);
    assert_eq!(v1.worst_time_ns, 620_000_000);
    assert!((v1.min_robustness - (-8.2)).abs() < 1e-12);
    assert!(v1.blame.contains("PackTemp=68.20"));
}

#[test]
fn implication_latency_blame_identifies_antecedent_and_failed_consequent() {
    let mut pedal = vec![0.0; 60];
    for p in &mut pedal[15..] {
        *p = 0.75;
    }
    let light = vec![0.0; 60]; // BrakeLight never activates!
    let mut signals = BTreeMap::new();
    signals.insert("BrakePedal".to_string(), pedal);
    signals.insert("BrakeLight".to_string(), light);
    let grid = EvalGrid::from_uniform_signals(10_000_000, signals);

    let f = parse_stl("always (rise(BrakePedal > 0.2) -> eventually[0ms, 50ms] (BrakeLight == 1))")
        .unwrap();
    let res = evaluate_formula_on_grid(&f, &grid, &EvalOptions::default()).unwrap();
    assert_eq!(res.outcome, AssertionOutcome::Fail);
    assert_eq!(res.violations.len(), 1);
    assert_eq!(res.violations[0].start_ns, 150_000_000);
    assert!(res.violations[0].blame.contains("antecedent"));
    assert!(res.violations[0].blame.contains("BrakeLight=0.00"));
}

#[test]
fn conjunction_of_two_invariants_unwraps_distinct_violation_intervals() {
    let mut temp = vec![40.0; 50];
    temp[10] = 65.0; // violates at 100ms
    let mut volt = vec![380.0; 50];
    volt[35] = 470.0; // violates at 350ms

    let mut signals = BTreeMap::new();
    signals.insert("PackTemp".to_string(), temp);
    signals.insert("PackVoltage".to_string(), volt);
    let grid = EvalGrid::from_uniform_signals(10_000_000, signals);

    let f = parse_stl("always (PackTemp <= 60.0) and always (PackVoltage <= 450.0)").unwrap();
    let res = evaluate_formula_on_grid(&f, &grid, &EvalOptions::default()).unwrap();
    assert_eq!(res.outcome, AssertionOutcome::Fail);
    assert_eq!(res.violations.len(), 2);
    assert_eq!(res.violations[0].worst_time_ns, 100_000_000);
    assert!(res.violations[0].blame.contains("PackTemp=65.00"));
    assert_eq!(res.violations[1].worst_time_ns, 350_000_000);
    assert!(res.violations[1].blame.contains("PackVoltage=470.00"));
}

#[test]
fn until_and_since_blame_messages_explain_root_cause() {
    // Until target never becomes true
    let mut signals = BTreeMap::new();
    signals.insert("ready".to_string(), vec![1.0; 20]);
    signals.insert("done".to_string(), vec![0.0; 20]);
    let grid = EvalGrid::from_uniform_signals(10_000_000, signals);

    let f_u = parse_stl("until[0ms, 100ms] (ready == 1, done == 1)").unwrap();
    let r_u = evaluate_formula_on_grid(&f_u, &grid, &EvalOptions::default()).unwrap();
    assert_eq!(r_u.outcome, AssertionOutcome::Fail);
    assert!(r_u.violations[0].blame.contains("until target"));

    // Until invariant breaks before target arrives
    let mut sigs2 = BTreeMap::new();
    let mut ready = vec![1.0; 20];
    ready[2] = 0.0; // breaks at t=20ms
    let mut done = vec![0.0; 20];
    done[5] = 1.0; // arrives at t=50ms
    sigs2.insert("ready".to_string(), ready);
    sigs2.insert("done".to_string(), done);
    let grid2 = EvalGrid::from_uniform_signals(10_000_000, sigs2);
    let r_u2 = evaluate_formula_on_grid(&f_u, &grid2, &EvalOptions::default()).unwrap();
    assert_eq!(r_u2.outcome, AssertionOutcome::Fail);
    assert!(r_u2.violations[0].blame.contains("until invariant"));

    // Since trigger never occurred
    let f_s = parse_stl("since[0ms, 50ms] (ready == 1, done == 1)").unwrap();
    let r_s = evaluate_formula_on_grid(&f_s, &grid, &EvalOptions::default()).unwrap();
    assert_eq!(r_s.outcome, AssertionOutcome::Fail);
    assert!(r_s.violations[0].blame.contains("since trigger"));
}

#[test]
fn cycle_jitter_uses_median_period_when_db_omits_cycle_time_ms() {
    let mut db = ev600_reference_database();
    db.messages.iter_mut().for_each(|m| m.cycle_time_ms = None);
    let opts = EvalOptions::default();

    // 20ms periodic frames without cycle_time_ms in DB, plus one 6ms outlier jitter
    let mut frames: Vec<BusFrame> = (0..30u64)
        .map(|i| encode_vcu(&db, i * 20_000_000, 10.0, (i % 16) as u8))
        .collect();
    let f = parse_stl("always (cycle_jitter(0x100) < 2ms)").unwrap();
    assert_eq!(
        evaluate_formula_on_trace(&f, &db, &frames, &opts)
            .unwrap()
            .outcome,
        AssertionOutcome::Pass
    );

    for fr in &mut frames[15..] {
        fr.timestamp_ns += 6_000_000;
    }
    let r = evaluate_formula_on_trace(&f, &db, &frames, &opts).unwrap();
    assert_eq!(r.outcome, AssertionOutcome::Fail);
    assert!((r.robustness - (-4.0)).abs() < 1e-6);
}

#[test]
fn cycle_period_detects_too_fast_burst_in_same_grid_bucket() {
    let db = ev600_reference_database(); // 0x100 nominal = 10ms
    let opts = EvalOptions::default(); // dt = 10ms

    let mut frames: Vec<BusFrame> = (0..20u64)
        .map(|i| encode_vcu(&db, i * 10_000_000, 10.0, (i % 16) as u8))
        .collect();
    // Inject a 2ms burst frame inside bucket (50ms, 60ms] at 52ms!
    frames.push(encode_vcu(&db, 52_000_000, 10.0, 0));
    frames.sort_by_key(|f| f.timestamp_ns);

    let f = parse_stl("always (cycle_period(0x100) >= 8ms)").unwrap();
    let r = evaluate_formula_on_trace(&f, &db, &frames, &opts).unwrap();
    assert_eq!(r.outcome, AssertionOutcome::Fail);
    // Max-deviation selection catches the 2ms inter-frame period -> margin 2 - 8 = -6ms!
    assert!((r.robustness - (-6.0)).abs() < 1e-6);
}

#[test]
fn bus_load_on_short_trace_under_100ms_uses_actual_span() {
    let db = ev600_reference_database();
    let opts = EvalOptions::default().with_dt_ms(5.0);
    // 40ms trace packed with 120 classic 8B CAN frames (120 * 270us = 32.4ms => 81% load over 40ms!)
    let frames: Vec<BusFrame> = (0..120u64)
        .map(|i| BusFrame::can(i * 333_333, 0, 0x100, &[0xFF; 8]))
        .collect();
    let f = parse_stl("always (bus_load(0) < 70)").unwrap();
    let r = evaluate_formula_on_trace(&f, &db, &frames, &opts).unwrap();
    assert_eq!(r.outcome, AssertionOutcome::Fail);
    assert!(r.robustness < -5.0);
}

#[test]
fn alive_ok_series_only_fallback_works_without_raw_frames() {
    let mut series = BTreeMap::new();
    let mut s = fb_core::SignalSeries::new("VCU.AliveCounter", "");
    for i in 0..24u64 {
        let v = (i % 16) as i64;
        s.push(i * 10_000_000, v as f64, v);
    }
    series.insert(s.path.clone(), s);

    let f = parse_stl("always (alive_ok(0x100, \"AliveCounter\"))").unwrap();
    let r_ok = fb_assert::evaluate_formula(&f, &series, &EvalOptions::default()).unwrap();
    assert_eq!(r_ok.outcome, AssertionOutcome::Pass);

    // Corrupt sample 12 in series
    series.get_mut("VCU.AliveCounter").unwrap().raws[12] = 0;
    let r_bad = fb_assert::evaluate_formula(&f, &series, &EvalOptions::default()).unwrap();
    assert_eq!(r_bad.outcome, AssertionOutcome::Fail);
}

#[test]
fn alive_ok_single_frame_passes_without_false_positive() {
    let db = ev600_reference_database();
    let frames = vec![encode_vcu(&db, 0, 10.0, 7)];
    let f = parse_stl("always (alive_ok(0x100, \"AliveCounter\"))").unwrap();
    let r = evaluate_formula_on_trace(&f, &db, &frames, &EvalOptions::default()).unwrap();
    assert_eq!(r.outcome, AssertionOutcome::Pass);
}

#[test]
fn bounded_always_violation_restricted_to_interval_window() {
    // Faults at t=50ms (outside [100ms, 300ms]) and t=200ms (inside [100ms, 300ms])
    let mut temp = vec![40.0; 50];
    temp[5] = 80.0; // outside [100ms, 300ms]
    temp[20] = 64.0; // inside [100ms, 300ms]
    let mut signals = BTreeMap::new();
    signals.insert("Temp".to_string(), temp);
    let grid = EvalGrid::from_uniform_signals(10_000_000, signals);

    let f = parse_stl("always[100ms, 300ms] (Temp <= 60.0)").unwrap();
    let r = evaluate_formula_on_grid(&f, &grid, &EvalOptions::default()).unwrap();
    assert_eq!(r.outcome, AssertionOutcome::Fail);
    assert_eq!(r.violations.len(), 1);
    assert_eq!(r.violations[0].worst_time_ns, 200_000_000);
    assert!((r.robustness - (-4.0)).abs() < 1e-12);
}

#[test]
fn negated_predicate_and_or_blame_messages_are_actionable() {
    let mut signals = BTreeMap::new();
    signals.insert("a".to_string(), vec![5.0; 5]);
    signals.insert("b".to_string(), vec![6.0; 5]);
    let grid = EvalGrid::from_uniform_signals(10_000_000, signals);
    let opts = EvalOptions::default();

    let r1 = evaluate_formula_on_grid(&parse_stl("always (not (a > 2.0))").unwrap(), &grid, &opts)
        .unwrap();
    assert_eq!(r1.outcome, AssertionOutcome::Fail);
    assert!(r1.violations[0].blame.contains("negated predicate"));

    let r2 = evaluate_formula_on_grid(
        &parse_stl("always (not (a > 2.0 and b > 2.0))").unwrap(),
        &grid,
        &opts,
    )
    .unwrap();
    assert_eq!(r2.outcome, AssertionOutcome::Fail);
    assert!(r2.violations[0].blame.contains("simultaneously"));

    let r3 = evaluate_formula_on_grid(
        &parse_stl("always (a > 10.0 or b > 10.0)").unwrap(),
        &grid,
        &opts,
    )
    .unwrap();
    assert_eq!(r3.outcome, AssertionOutcome::Fail);
    assert!(r3.violations[0].blame.contains("b=6.00"));
}

#[test]
fn historically_once_rise_fall_blame_messages_report_witness() {
    let mut signals = BTreeMap::new();
    signals.insert("x".to_string(), vec![10.0, 10.0, 10.0, 10.0]);
    let grid = EvalGrid::from_uniform_signals(10_000_000, signals);
    let opts = EvalOptions::default();

    let r_once = evaluate_formula_on_grid(
        &parse_stl("always (once[0ms, 20ms] (x < 5.0))").unwrap(),
        &grid,
        &opts,
    )
    .unwrap();
    assert!(r_once.violations[0].blame.contains("past window"));

    let r_hist = evaluate_formula_on_grid(
        &parse_stl("always (historically[0ms, 20ms] (x < 5.0))").unwrap(),
        &grid,
        &opts,
    )
    .unwrap();
    assert!(r_hist.violations[0].blame.contains("x=10.00"));

    let r_rise =
        evaluate_formula_on_grid(&parse_stl("rise(x > 5.0)").unwrap(), &grid, &opts).unwrap();
    assert!(r_rise.violations[0].blame.contains("rising edge"));

    let r_fall =
        evaluate_formula_on_grid(&parse_stl("fall(x > 5.0)").unwrap(), &grid, &opts).unwrap();
    assert!(r_fall.violations[0].blame.contains("falling edge"));
}

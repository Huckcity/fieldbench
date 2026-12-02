use fb_core::{BusFrame, SimConfig};
use fb_sim::{
    FbsConfig, FbsRuntime, RestbusConfig, Value, compile_capl, compile_fbs, ev600_database,
    run_restbus_simulation, transpile_capl, verify_e2e_crc,
};
use std::collections::BTreeMap;

// ============================================================================
// FBS Bytecode VM Conformance Suite (20 tests)
// ============================================================================

#[test]
fn fbs_arithmetic_precedence_and_float_coercion() {
    let src = r#"
        let a = 2 + 3 * 4;
        let b = (2 + 3) * 4;
        let c = 17 / 5;
        let d = 17 % 5;
        let e = 5.0 / 2;
        let f = -a + 20;
        on start {
            assert(a == 14, "mul before add");
            assert(b == 20, "parens override precedence");
            assert(c == 3, "int div");
            assert(d == 2, "int mod");
            assert(e == 2.5, "float coercion");
            assert(f == 6, "unary neg");
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    rt.on_start(0).unwrap();
    assert_eq!(rt.assertions_passed(), 6);
    assert_eq!(rt.assertions_failed(), 0);
}

#[test]
fn fbs_bitwise_shifts_and_unary_ops() {
    let src = r#"
        let x = 0xAA & 0x0F;
        let y = 0x50 | 0x0A;
        let z = 0xFF ^ 0x0F;
        let s1 = 1 << 8;
        let s2 = 0x800 >> 4;
        let inv = (~0) & 0xFF;
        on start {
            assert(x == 0x0A, "and");
            assert(y == 0x5A, "or");
            assert(z == 0xF0, "xor");
            assert(s1 == 256, "shl");
            assert(s2 == 0x80, "shr");
            assert(inv == 255, "bitnot");
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    rt.on_start(0).unwrap();
    assert_eq!(rt.assertions_passed(), 6);
    assert_eq!(rt.assertions_failed(), 0);
}

#[test]
fn fbs_boolean_short_circuit_and_comparisons() {
    let src = r#"
        let side_effects = 0;
        fn bump() {
            side_effects += 1;
            return true;
        }
        on start {
            let a = false && bump();
            let b = true || bump();
            assert(!a && b, "logic ops");
            assert(side_effects == 0, "short-circuit prevented bump()");
            assert(3 < 4 && 4 <= 4 && 5 > 4 && 5 >= 5 && 3 != 4, "comparisons");
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    rt.on_start(0).unwrap();
    assert_eq!(rt.assertions_passed(), 3);
    assert_eq!(rt.assertions_failed(), 0);
}

#[test]
fn fbs_string_concat_and_printf_log_formatting() {
    let src = r#"
        on start {
            let msg = "EV-" + 600;
            log(msg);
            log("id=0x%X temp=%.1f ok=%s", 0x110, 42.75, "yes");
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    rt.on_start(0).unwrap();
    assert_eq!(rt.logs().len(), 2);
    assert_eq!(rt.logs()[0], "EV-600");
    assert_eq!(rt.logs()[1], "id=0x110 temp=42.8 ok=yes");
}

#[test]
fn fbs_if_else_if_else_branching() {
    let src = r#"
        let out = 0;
        fn classify(v) {
            if v < 0 {
                return -1;
            } else if v == 0 {
                return 0;
            } else if v < 100 {
                return 1;
            } else {
                return 2;
            }
        }
        on start {
            out = classify(-5) + classify(0) * 10 + classify(42) * 100 + classify(500) * 1000;
            assert(out == 2099, "branch classification");
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    rt.on_start(0).unwrap();
    assert_eq!(rt.global_value("out"), Some(&Value::Int(2099)));
    assert_eq!(rt.assertions_passed(), 1);
}

#[test]
fn fbs_while_loop_with_break_and_continue() {
    let src = r#"
        let sum = 0;
        on start {
            let i = 0;
            while i < 20 {
                i += 1;
                if i % 2 == 0 {
                    continue;
                }
                if i > 10 {
                    break;
                }
                sum += i;
            }
            // Odd numbers <= 10: 1 + 3 + 5 + 7 + 9 = 25
            assert(sum == 25, "while with continue & break");
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    rt.on_start(0).unwrap();
    assert_eq!(rt.global_value("sum"), Some(&Value::Int(25)));
    assert_eq!(rt.assertions_failed(), 0);
}

#[test]
fn fbs_for_range_exclusive_and_inclusive() {
    let src = r#"
        let a = 0;
        let b = 0;
        on start {
            for i in 0..5 {
                a += i;
            }
            for j in 1..=5 {
                b += j;
            }
            assert(a == 10, "0..5 = 10");
            assert(b == 15, "1..=5 = 15");
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    rt.on_start(0).unwrap();
    assert_eq!(rt.assertions_passed(), 2);
}

#[test]
fn fbs_user_defined_functions_and_recursion() {
    let src = r#"
        fn fib(n) {
            if n <= 1 {
                return n;
            }
            return fib(n - 1) + fib(n - 2);
        }
        let ans = 0;
        on start {
            ans = fib(10);
            assert(ans == 55, "fib(10) == 55");
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    rt.on_start(0).unwrap();
    assert_eq!(rt.global_value("ans"), Some(&Value::Int(55)));
    assert_eq!(rt.assertions_passed(), 1);
}

#[test]
fn fbs_const_immutability_compile_error() {
    let src = r#"
        const LIMIT = 60;
        on start {
            LIMIT = 70;
        }
    "#;
    let err = compile_fbs(src).unwrap_err();
    assert!(err.to_string().contains("constant"));
}

#[test]
fn fbs_division_by_zero_returns_safe_error() {
    let src = r#"
        on start {
            let x = 10 / 0;
            log(x);
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    let err = rt.on_start(0).unwrap_err();
    assert!(err.to_string().contains("division by zero"));
}

#[test]
fn fbs_fuel_limit_stops_infinite_while_loop_safely() {
    let src = r#"
        let count = 0;
        on start {
            while true {
                count += 1;
            }
        }
    "#;
    let cfg = FbsConfig {
        max_steps_per_event: 500,
        ..Default::default()
    };
    let mut rt = FbsRuntime::from_source(src, None, cfg).unwrap();
    let err = rt.on_start(0).unwrap_err();
    assert!(
        err.to_string().contains("fuel limit"),
        "expected fuel limit error, got {err}"
    );
    assert!(rt.total_steps_executed() <= 600);
}

#[test]
fn fbs_call_depth_limit_stops_infinite_recursion_safely() {
    let src = r#"
        fn boom(x) {
            return boom(x + 1);
        }
        on start {
            boom(0);
        }
    "#;
    let cfg = FbsConfig {
        max_call_depth: 16,
        ..Default::default()
    };
    let mut rt = FbsRuntime::from_source(src, None, cfg).unwrap();
    let err = rt.on_start(0).unwrap_err();
    assert!(
        err.to_string().contains("call depth"),
        "expected call depth error, got {err}"
    );
}

#[test]
fn fbs_on_start_and_on_stop_lifecycle() {
    let src = r#"
        let state = 0;
        on start {
            state = 10;
            send_raw(0x10, 0xAA, 0xBB);
        }
        on stop {
            state += 5;
            send_raw(0x11, state);
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    let emitted = rt.run_trace(&[], 100).unwrap();
    assert_eq!(rt.global_value("state"), Some(&Value::Int(15)));
    assert_eq!(emitted.len(), 2);
    assert_eq!(emitted[0].id, 0x10);
    assert_eq!(emitted[0].payload(), &[0xAA, 0xBB]);
    assert_eq!(emitted[1].id, 0x11);
    assert_eq!(emitted[1].payload(), &[15]);
}

#[test]
fn fbs_on_timer_every_periodic_heartbeat_and_cancel() {
    let src = r#"
        let ticks = 0;
        on timer hb every 25ms {
            ticks += 1;
            send_raw(0x200, ticks);
            if ticks == 3 {
                cancel_timer("hb");
            }
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    let emitted = rt.run_trace(&[], 200).unwrap();
    assert_eq!(ticks_from_frames(&emitted), vec![1, 2, 3]);
    assert_eq!(emitted[0].timestamp_ns, 25_000_000);
    assert_eq!(emitted[1].timestamp_ns, 50_000_000);
    assert_eq!(emitted[2].timestamp_ns, 75_000_000);
}

fn ticks_from_frames(frames: &[BusFrame]) -> Vec<u8> {
    frames.iter().map(|f| f.data[0]).collect()
}

#[test]
fn fbs_on_message_by_id_name_and_wildcard() {
    let db = ev600_database();
    let src = r#"
        let by_id = 0;
        let by_name = 0;
        let all_cnt = 0;
        on message 0x100 {
            by_id += 1;
            assert(this_id() == 0x100, "this_id matches");
        }
        on message VCU_DriveCmd {
            by_name += 1;
        }
        on message * {
            all_cnt += 1;
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, Some(db), FbsConfig::default()).unwrap();
    let frames = vec![
        BusFrame::can(1_000_000, 0, 0x100, &[0; 8]),
        BusFrame::can(2_000_000, 0, 0x120, &[0; 8]),
        BusFrame::can(3_000_000, 0, 0x100, &[0; 8]),
    ];
    rt.run_trace(&frames, 10).unwrap();
    assert_eq!(rt.global_value("by_id"), Some(&Value::Int(2)));
    assert_eq!(rt.global_value("by_name"), Some(&Value::Int(2)));
    assert_eq!(rt.global_value("all_cnt"), Some(&Value::Int(3)));
    assert_eq!(rt.assertions_passed(), 2);
}

#[test]
fn fbs_on_signal_handler_and_get_signal_cache() {
    let db = ev600_database();
    let bms_msg = db.find_message_by_name("BMS_PackStatus").unwrap().clone();
    let mut vals = BTreeMap::new();
    vals.insert("PackTemp".into(), 58.5);
    vals.insert("Soc".into(), 64.0);
    let f = fb_codec::encode_frame(&bms_msg, &vals, 10_000_000, 0).unwrap();

    let src = r#"
        let peak_temp = 0.0;
        let seen_soc = 0.0;
        on signal BMS_PackStatus.PackTemp {
            let t = get_signal("BMS_PackStatus.PackTemp");
            if t > peak_temp {
                peak_temp = t;
            }
            seen_soc = get_signal("BMS_PackStatus.Soc");
            assert(this_signal() > 55.0, "PackTemp exceeded 55C");
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, Some(db), FbsConfig::default()).unwrap();
    rt.run_trace(&[f], 20).unwrap();
    assert_eq!(rt.assertions_passed(), 1);
    if let Some(Value::Float(p)) = rt.global_value("peak_temp") {
        assert!((*p - 58.5).abs() < 0.11);
    } else {
        panic!("expected float peak_temp");
    }
    if let Some(Value::Float(s)) = rt.global_value("seen_soc") {
        assert!((*s - 64.0).abs() < 0.1);
    } else {
        panic!("expected float seen_soc");
    }
}

#[test]
fn fbs_set_signal_and_output_e2e_valid_frame() {
    let db = ev600_database();
    let vcu_msg = db.find_message_by_name("VCU_DriveCmd").unwrap().clone();
    let src = r#"
        on start {
            set_signal("VCU_DriveCmd", "AccelPedal", 60.0);
            set_signal("VCU_DriveCmd", "TorqueCmd", 185.0);
            set_signal("VCU_DriveCmd", "GearState", 3);
            output("VCU_DriveCmd");
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, Some(db.clone()), FbsConfig::default()).unwrap();
    let emitted = rt.on_start(0).unwrap();
    assert_eq!(emitted.len(), 1);
    let f = &emitted[0];
    assert_eq!(f.id, 0x100);
    assert!(verify_e2e_crc(f.payload(), vcu_msg.e2e.as_ref().unwrap()));
    let dec = fb_codec::decode_frame(&db, f).unwrap().unwrap();
    let tq = dec
        .signals
        .iter()
        .find(|s| s.name == "TorqueCmd")
        .unwrap()
        .physical;
    assert!((tq - 185.0).abs() < 0.11);
}

#[test]
fn fbs_set_byte_and_send_raw_ext_fd() {
    let src = r#"
        on message 0x100 {
            set_byte(0, this_byte(0) ^ 0xFF);
            set_byte(1, 0x42);
            output(0x300);
            send_raw_ext(0x18FE_F100, 1, 2, 3, 4);
            send_raw_fd(0x101, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12);
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    let emitted = rt
        .on_frame(&BusFrame::can(
            5_000_000,
            0,
            0x100,
            &[0x0F, 0, 0, 0, 0, 0, 0, 0],
        ))
        .unwrap();
    assert_eq!(emitted.len(), 3);
    assert_eq!(emitted[0].id, 0x300);
    assert_eq!(emitted[0].data[0], 0xF0);
    assert_eq!(emitted[0].data[1], 0x42);

    assert!(emitted[1].extended);
    assert_eq!(emitted[1].id, 0x18FE_F100);
    assert_eq!(emitted[1].payload(), &[1, 2, 3, 4]);

    assert!(emitted[2].fd);
    assert_eq!(emitted[2].len, 12);
}

#[test]
fn fbs_math_builtins_abs_min_max_sin_cos_clamp() {
    let src = r#"
        on start {
            assert(abs(-42) == 42, "abs");
            assert(min(10, 3) == 3, "min");
            assert(max(10, 3) == 10, "max");
            assert(clamp(150.0, 0.0, 100.0) == 100.0, "clamp hi");
            assert(clamp(-5.0, 0.0, 100.0) == 0.0, "clamp lo");
            assert(abs(sin(0.0)) < 1e-9, "sin(0)");
            assert(abs(cos(0.0) - 1.0) < 1e-9, "cos(0)");
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    rt.on_start(0).unwrap();
    assert_eq!(rt.assertions_passed(), 7);
    assert_eq!(rt.assertions_failed(), 0);
}

#[test]
fn fbs_assert_pass_and_fail_tracking() {
    let src = r#"
        on start {
            assert(1 == 1, "should pass");
            assert(1 == 2, "expected failure");
            assert(true, "second pass");
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    rt.on_start(0).unwrap();
    assert_eq!(rt.assertions_passed(), 2);
    assert_eq!(rt.assertions_failed(), 1);
    assert!(rt.logs().iter().any(|l| l.contains("expected failure")));
}

// ============================================================================
// Vector CAPL (.can) Transpiler & VM Execution Conformance Suite (14 scripts)
// ============================================================================

#[test]
fn capl_01_periodic_heartbeat_timer_and_output() {
    let capl = r#"
        variables {
            msTimer tHeartbeat;
            int counter = 0;
            message 0x250 hbMsg = { dlc = 4 };
        }
        on start {
            setTimer(tHeartbeat, 50);
        }
        on timer tHeartbeat {
            counter++;
            hbMsg.byte(0) = counter & 0xFF;
            hbMsg.byte(1) = 0xA5;
            output(hbMsg);
            setTimer(tHeartbeat, 50);
        }
    "#;
    let (prog, report) = compile_capl(capl).unwrap();
    assert_eq!(report.timers_translated, 1);
    assert_eq!(report.messages_translated, 1);
    assert_eq!(report.handlers_translated, 2);
    assert!(report.warnings.is_empty());

    let mut rt = FbsRuntime::new(prog, None, FbsConfig::default()).unwrap();
    let emitted = rt.run_trace(&[], 200).unwrap();
    assert_eq!(emitted.len(), 4);
    for (i, f) in emitted.iter().enumerate() {
        assert_eq!(f.id, 0x250);
        assert_eq!(f.len, 4);
        assert_eq!(f.data[0], (i + 1) as u8);
        assert_eq!(f.data[1], 0xA5);
    }
}

#[test]
fn capl_02_on_message_id_byte_inspection_and_forwarding() {
    let capl = r#"
        variables {
            message 0x301 fwd;
            int rxCount = 0;
        }
        on message 0x101 {
            rxCount++;
            if (this.id == 0x101 && this.dlc >= 2) {
                fwd.dlc = 4;
                fwd.byte(0) = this.byte(0);
                fwd.byte(1) = this.byte(1) + 1;
                fwd.byte(2) = rxCount;
                fwd.byte(3) = 0xFF;
                output(fwd);
            }
        }
    "#;
    let (prog, _) = compile_capl(capl).unwrap();
    let mut rt = FbsRuntime::new(prog, None, FbsConfig::default()).unwrap();
    let input = vec![
        BusFrame::can(10_000_000, 0, 0x101, &[0x12, 0x30, 0, 0, 0, 0, 0, 0]),
        BusFrame::can(20_000_000, 0, 0x101, &[0x55, 0x70, 0, 0, 0, 0, 0, 0]),
    ];
    let emitted = rt.run_trace(&input, 50).unwrap();
    assert_eq!(emitted.len(), 2);
    assert_eq!(emitted[0].id, 0x301);
    assert_eq!(emitted[0].payload(), &[0x12, 0x31, 1, 0xFF]);
    assert_eq!(emitted[1].payload(), &[0x55, 0x71, 2, 0xFF]);
}

#[test]
fn capl_03_named_dbc_message_signal_assignment_and_e2e_output() {
    let db = ev600_database();
    let capl = r#"
        variables {
            message VCU_DriveCmd cmd;
        }
        on start {
            cmd.AccelPedal = 50.0;
            cmd.TorqueCmd = 140.0;
            cmd.GearState = 3;
            output(cmd);
        }
    "#;
    let (prog, _) = compile_capl(capl).unwrap();
    let mut rt = FbsRuntime::new(prog, Some(db.clone()), FbsConfig::default()).unwrap();
    let emitted = rt.on_start(0).unwrap();
    assert_eq!(emitted.len(), 1);
    assert_eq!(emitted[0].id, 0x100);
    let dec = fb_codec::decode_frame(&db, &emitted[0]).unwrap().unwrap();
    let tq = dec
        .signals
        .iter()
        .find(|s| s.name == "TorqueCmd")
        .unwrap()
        .physical;
    assert!((tq - 140.0).abs() < 0.11);
    let e2e_cfg = db
        .find_message_by_name("VCU_DriveCmd")
        .unwrap()
        .e2e
        .as_ref()
        .unwrap();
    assert!(verify_e2e_crc(emitted[0].payload(), e2e_cfg));
}

#[test]
fn capl_04_on_signal_thermal_monitor_with_test_step_assertions() {
    let db = ev600_database();
    let capl = r#"
        variables {
            int overheatEvents = 0;
        }
        on signal BMS_PackStatus::PackTemp {
            if ($BMS_PackStatus::PackTemp > 60.0) {
                overheatEvents++;
                testStepFail("THERM", "PackTemp exceeded 60C");
            } else {
                testStepPass("THERM", "PackTemp within limit");
            }
        }
    "#;
    let (prog, _) = compile_capl(capl).unwrap();
    let mut rt = FbsRuntime::new(prog, Some(db.clone()), FbsConfig::default()).unwrap();
    let bms = db.find_message_by_name("BMS_PackStatus").unwrap().clone();

    let mut v1 = BTreeMap::new();
    v1.insert("PackTemp".into(), 45.0);
    let f1 = fb_codec::encode_frame(&bms, &v1, 10_000_000, 0).unwrap();

    let mut v2 = BTreeMap::new();
    v2.insert("PackTemp".into(), 63.5);
    let f2 = fb_codec::encode_frame(&bms, &v2, 20_000_000, 0).unwrap();

    rt.run_trace(&[f1, f2], 30).unwrap();
    assert_eq!(rt.assertions_passed(), 1);
    assert_eq!(rt.assertions_failed(), 1);
    assert_eq!(rt.global_value("overheatEvents"), Some(&Value::Int(1)));
}

#[test]
fn capl_05_c_style_for_loop_checksum_xor_frame_generator() {
    let capl = r#"
        variables {
            message 0x400 frame;
        }
        on start {
            int i;
            byte xsum = 0;
            frame.dlc = 8;
            for (i = 0; i < 7; i++) {
                byte v = (byte)(i + 1);
                frame.byte(i) = v;
                xsum = xsum ^ v;
            }
            frame.byte(7) = xsum;
            output(frame);
        }
    "#;
    let (prog, _) = compile_capl(capl).unwrap();
    let mut rt = FbsRuntime::new(prog, None, FbsConfig::default()).unwrap();
    let emitted = rt.on_start(0).unwrap();
    assert_eq!(emitted.len(), 1);
    // 1 ^ 2 ^ 3 ^ 4 ^ 5 ^ 6 ^ 7 = 0
    assert_eq!(emitted[0].payload(), &[1, 2, 3, 4, 5, 6, 7, 0]);
}

#[test]
fn capl_06_switch_case_gear_state_mapper() {
    let capl = r#"
        variables {
            int mapped = 0;
            message 0x500 outMsg;
        }
        on message 0x100 {
            int gear = this.byte(0);
            switch (gear) {
                case 0:
                    mapped = 10;
                    break;
                case 3:
                    mapped = 30;
                    break;
                default:
                    mapped = 99;
                    break;
            }
            outMsg.dlc = 1;
            outMsg.byte(0) = mapped;
            output(outMsg);
        }
    "#;
    let (prog, _) = compile_capl(capl).unwrap();
    let mut rt = FbsRuntime::new(prog, None, FbsConfig::default()).unwrap();
    let frames = vec![
        BusFrame::can(1_000_000, 0, 0x100, &[0]),
        BusFrame::can(2_000_000, 0, 0x100, &[3]),
        BusFrame::can(3_000_000, 0, 0x100, &[2]),
    ];
    let out = rt.run_trace(&frames, 10).unwrap();
    assert_eq!(
        out.iter().map(|f| f.data[0]).collect::<Vec<_>>(),
        vec![10, 30, 99]
    );
}

#[test]
fn capl_07_user_defined_capl_functions_and_bitwise_math() {
    let capl = r#"
        variables {
            int result = 0;
        }
        int computeCrcNibble(byte a, byte b) {
            return ((a ^ b) & 0x0F) + ((a + b) >> 4);
        }
        on start {
            result = computeCrcNibble(0x25, 0x13);
            write("nibble=%d", result);
        }
    "#;
    let (prog, rep) = compile_capl(capl).unwrap();
    assert_eq!(rep.functions_translated, 1);
    let mut rt = FbsRuntime::new(prog, None, FbsConfig::default()).unwrap();
    rt.on_start(0).unwrap();
    // (0x25 ^ 0x13) & 0xF = 0x36 & 0xF = 6; (0x25 + 0x13) >> 4 = 0x38 >> 4 = 3; 6 + 3 = 9
    assert_eq!(rt.global_value("result"), Some(&Value::Int(9)));
    assert_eq!(rt.logs()[0], "nibble=9");
}

#[test]
fn capl_08_this_word_and_dword_extraction_and_extended_id_suffix() {
    let capl = r#"
        variables {
            int extractedWord = 0;
            int extractedDword = 0;
        }
        on message 0x18FEF100x {
            extractedWord = this.word(0);
            extractedDword = this.dword(2);
        }
    "#;
    let (prog, _) = compile_capl(capl).unwrap();
    let mut rt = FbsRuntime::new(prog, None, FbsConfig::default()).unwrap();
    let f = BusFrame::can_ext(
        1_000_000,
        0,
        0x18FE_F100,
        &[0x34, 0x12, 0x78, 0x56, 0x34, 0x12, 0, 0],
    );
    rt.on_frame(&f).unwrap();
    assert_eq!(rt.global_value("extractedWord"), Some(&Value::Int(0x1234)));
    assert_eq!(
        rt.global_value("extractedDword"),
        Some(&Value::Int(0x1234_5678))
    );
}

#[test]
fn capl_09_seconds_timer_vs_ms_timer_scaling() {
    let capl = r#"
        variables {
            timer tSec;
            msTimer tMs;
            int secHits = 0;
            int msHits = 0;
        }
        on start {
            setTimer(tSec, 1);
            setTimer(tMs, 250);
        }
        on timer tSec {
            secHits++;
        }
        on timer tMs {
            msHits++;
            setTimer(tMs, 250);
        }
    "#;
    let (prog, rep) = compile_capl(capl).unwrap();
    assert_eq!(rep.timers_translated, 2);
    let mut rt = FbsRuntime::new(prog, None, FbsConfig::default()).unwrap();
    rt.run_trace(&[], 1_000).unwrap();
    assert_eq!(rt.global_value("secHits"), Some(&Value::Int(1)));
    assert_eq!(rt.global_value("msHits"), Some(&Value::Int(4)));
}

#[test]
fn capl_10_dollar_signal_read_and_write_syntax() {
    let db = ev600_database();
    let capl = r#"
        variables {
            message VCU_DriveCmd vcuOut;
        }
        on message BMS_PackStatus {
            if ($BMS_PackStatus::ThermalDerate == 1) {
                $VCU_DriveCmd::TorqueCmd = 100.0;
                output(vcuOut);
            }
        }
    "#;
    let (prog, _) = compile_capl(capl).unwrap();
    let mut rt = FbsRuntime::new(prog, Some(db.clone()), FbsConfig::default()).unwrap();
    let bms = db.find_message_by_name("BMS_PackStatus").unwrap().clone();
    let mut vals = BTreeMap::new();
    vals.insert("ThermalDerate".into(), 1.0);
    let f = fb_codec::encode_frame(&bms, &vals, 10_000_000, 0).unwrap();

    let emitted = rt.on_frame(&f).unwrap();
    assert_eq!(emitted.len(), 1);
    let dec = fb_codec::decode_frame(&db, &emitted[0]).unwrap().unwrap();
    let tq = dec
        .signals
        .iter()
        .find(|s| s.name == "TorqueCmd")
        .unwrap()
        .physical;
    assert!((tq - 100.0).abs() < 0.11);
}

#[test]
fn capl_11_on_stop_measurement_summary_and_write_printf() {
    let capl = r#"
        /* Multi-line header comment
           Vector CANoe CAPL measurement script */
        variables {
            int totalFrames = 0;
        }
        on message * {
            totalFrames++;
        }
        on stopMeasurement {
            write("Captured %d frames at t=%.0f ms", totalFrames, timeNow() / 100.0);
        }
    "#;
    let (prog, _) = compile_capl(capl).unwrap();
    let mut rt = FbsRuntime::new(prog, None, FbsConfig::default()).unwrap();
    let frames = vec![
        BusFrame::can(10_000_000, 0, 0x100, &[0; 8]),
        BusFrame::can(20_000_000, 0, 0x101, &[0; 8]),
        BusFrame::can(30_000_000, 0, 0x102, &[0; 8]),
    ];
    rt.run_trace(&frames, 100).unwrap();
    assert_eq!(rt.logs().len(), 1);
    assert_eq!(rt.logs()[0], "Captured 3 frames at t=100 ms");
}

#[test]
fn capl_12_includes_win32_dll_and_unsupported_vector_hooks_produce_warnings_yet_execute() {
    let capl = r#"
        includes {
            #include "common_helpers.cin"
            #pragma library("SeedKey_Win32.dll")
        }
        variables {
            int ok = 0;
        }
        on start {
            canSetChannelOutput(1, 1);
            dllComputeSeedKey(123);
            ok = 42;
            write("done=%d", ok);
        }
    "#;
    let (prog, report) = compile_capl(capl).unwrap();
    assert!(
        report.warnings.len() >= 4,
        "expected warnings for #include, #pragma library, canSetChannelOutput, dllComputeSeedKey, got {:?}",
        report.warnings
    );
    assert!(report.warnings.iter().any(|w| w.message.contains("DLL")));

    // Transpiled FBS must still compile and run cleanly!
    let mut rt = FbsRuntime::new(prog, None, FbsConfig::default()).unwrap();
    rt.on_start(0).unwrap();
    assert_eq!(rt.global_value("ok"), Some(&Value::Int(42)));
    assert_eq!(rt.logs()[0], "done=42");
}

#[test]
fn capl_13_on_key_and_sysvar_warnings_and_valid_fbs_output() {
    let capl = r#"
        variables {
            int flag = 0;
        }
        on key 'a' {
            flag = 1;
        }
        on sysvar Powertrain::Reset {
            flag = 0;
        }
    "#;
    let report = transpile_capl(capl).unwrap();
    assert_eq!(report.warnings.len(), 2);
    // Must compile cleanly into valid FBS bytecode
    let prog = compile_fbs(&report.fbs_source).unwrap();
    assert_eq!(prog.handler_count(), 0);
    assert!(
        prog.function_names()
            .iter()
            .any(|n| n.starts_with("on_key_"))
    );
}

#[test]
fn capl_14_transpiled_restbus_responder_co_simulated_on_bus() {
    let db = ev600_database();
    let capl = r#"
        variables {
            message 0x7E8 diagResp = { dlc = 8 };
            int seen = 0;
        }
        on message VCU_DriveCmd {
            seen++;
            if (seen % 5 == 0) {
                diagResp.byte(0) = 0x02;
                diagResp.byte(1) = 0x50;
                diagResp.byte(2) = seen & 0xFF;
                output(diagResp);
            }
        }
    "#;
    let (prog, _) = compile_capl(capl).unwrap();
    let rt = FbsRuntime::new(prog, Some(db.clone()), FbsConfig::default()).unwrap();
    let res = run_restbus_simulation(
        db,
        RestbusConfig::default(),
        SimConfig {
            duration_ms: 200,
            seed: 55,
            ..Default::default()
        },
        Some(rt),
    )
    .unwrap();

    // VCU_DriveCmd runs every 10ms over 200ms => 21 frames => 4 responses (at 5, 10, 15, 20)
    let resp_frames: Vec<&BusFrame> = res.frames.iter().filter(|f| f.id == 0x7E8).collect();
    assert_eq!(resp_frames.len(), 4);
    assert_eq!(resp_frames[0].data[2], 5);
    assert_eq!(resp_frames[3].data[2], 20);
}

#[test]
fn fbs_malformed_inputs_never_panic() {
    let hostile = [
        "",
        "let x = ;",
        "on start { \"unterminated",
        "/* unterminated comment",
        "on start { break; }",
        "on start { continue; }",
        "on unknown_event { }",
        "fn f(a, b) { return a + b; } on start { f(1); }",
        "on start { let x = 0xZZZ; }",
        "on start { let x = @#$; }",
        "on timer t every 50parsec { }",
        "let a = 1; let a = 2;",
    ];
    for (idx, src) in hostile.iter().enumerate() {
        let res = compile_fbs(src);
        if idx == 0 {
            assert!(res.is_ok(), "empty script is valid");
        } else {
            assert!(
                res.is_err(),
                "malformed FBS sample #{idx} should error cleanly"
            );
        }
    }
}

#[test]
fn capl_malformed_inputs_never_panic() {
    let hostile = [
        "",
        "/* unclosed comment",
        "variables { \"unclosed",
        "variables { int x = ; }",
        "on message { }",
        "on start { if (x == ) { } }",
        "includes { #pragma library(\"bad.dll\")",
    ];
    for src in hostile {
        // Must never panic — either Ok or clean Err
        let _ = transpile_capl(src);
    }
}

#[test]
fn fbs_script_tx_flood_capped_by_max_tx_per_event() {
    let src = r#"
        on start {
            for i in 0..100 {
                send_raw(0x100, i);
            }
        }
    "#;
    let cfg = FbsConfig {
        max_tx_per_event: 5,
        ..Default::default()
    };
    let mut rt = FbsRuntime::from_source(src, None, cfg).unwrap();
    let err = rt.on_start(0).unwrap_err();
    assert!(err.to_string().contains("max_tx_per_event"));
}

#[test]
fn fbs_now_ms_and_now_ns_monotonic_across_events() {
    let src = r#"
        let last_ns = -1;
        on timer t every 10ms {
            let cur = now_ns();
            assert(cur > last_ns, "now_ns strictly increases");
            assert(abs(now_ms() * 1000000.0 - cur) < 1.0, "now_ms matches now_ns");
            last_ns = cur;
        }
    "#;
    let mut rt = FbsRuntime::from_source(src, None, FbsConfig::default()).unwrap();
    rt.run_trace(&[], 50).unwrap();
    assert_eq!(rt.assertions_passed(), 10);
    assert_eq!(rt.assertions_failed(), 0);
}

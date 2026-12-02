use fb_assert::{
    ArithOp, CmpOp, Expr, Formula, SignalRef, TimeInterval, parse_fbt_suite, parse_stl,
    parse_stl_detailed,
};
use fb_core::SplitMix64;

#[test]
fn parse_numeric_and_duration_literals() {
    let f = parse_stl("x <= 60.5 and y >= 1e-3 and cycle_jitter(0x100) < 2ms").unwrap();
    let rendered = f.to_string();
    assert_eq!(parse_stl(&rendered).unwrap(), f);

    let f2 = parse_stl("always[100us, 2.5s] (cycle_period(0x200) <= 500ns + 12ms)").unwrap();
    assert_eq!(
        f2,
        Formula::Always {
            interval: Some(TimeInterval::from_ns(100_000, 2_500_000_000)),
            body: Box::new(Formula::Cmp {
                lhs: Expr::CyclePeriod(0x200),
                op: CmpOp::Le,
                rhs: Expr::Binary {
                    op: ArithOp::Add,
                    lhs: Box::new(Expr::DurationNs(500)),
                    rhs: Box::new(Expr::DurationNs(12_000_000)),
                },
            }),
        }
    );
}

#[test]
fn parse_zero_and_fractional_durations_in_intervals() {
    let f = parse_stl("eventually[0, 50ms] (A == 1)").unwrap();
    if let Formula::Eventually {
        interval: Some(iv), ..
    } = f
    {
        assert_eq!(iv.start_ns, 0);
        assert_eq!(iv.end_ns, 50_000_000);
    } else {
        panic!("expected bounded eventually");
    }

    let f2 = parse_stl("always[0.5ms, 1.25s] (A > 0)").unwrap();
    if let Formula::Always {
        interval: Some(iv), ..
    } = f2
    {
        assert_eq!(iv.start_ns, 500_000);
        assert_eq!(iv.end_ns, 1_250_000_000);
    } else {
        panic!("expected bounded always");
    }
}

#[test]
fn parse_qualified_short_and_keyword_field_signals() {
    let f = parse_stl("BMS_PackStatus.PackTemp <= 60 and PackTemp > -20 and BMS.min <= BMS.max")
        .unwrap();
    let sigs = f.referenced_signals();
    assert_eq!(
        sigs,
        vec!["BMS.max", "BMS.min", "BMS_PackStatus.PackTemp", "PackTemp"]
    );
    assert_eq!(parse_stl(&f.to_string()).unwrap(), f);
}

#[test]
fn parse_arithmetic_precedence_and_parenthesized_expr_comparisons() {
    let f = parse_stl("(A + B) * 2 - C / 4 <= -D + abs(E - F)").unwrap();
    assert_eq!(parse_stl(&f.to_string()).unwrap(), f);

    // Nested parenthesized arithmetic expressions directly before comparisons
    let f2 = parse_stl("((A + B) * 2) <= C and (-A) < 5 and (A) == 1").unwrap();
    assert_eq!(parse_stl(&f2.to_string()).unwrap(), f2);

    // Parenthesized formulas mixed with parenthesized arithmetic
    let f3 = parse_stl("((A + B) < 10) and ((C < 5) or ((D * 2) >= 1))").unwrap();
    assert_eq!(parse_stl(&f3.to_string()).unwrap(), f3);
}

#[test]
fn parse_builtin_math_and_deriv_functions() {
    let f = parse_stl("min(A, max(B, abs(deriv(BMS.PackTemp)))) <= 5.0").unwrap();
    assert_eq!(
        f,
        Formula::Cmp {
            lhs: Expr::Min(
                Box::new(Expr::Signal(SignalRef::short("A"))),
                Box::new(Expr::Max(
                    Box::new(Expr::Signal(SignalRef::short("B"))),
                    Box::new(Expr::Abs(Box::new(Expr::Deriv(Box::new(Expr::Signal(
                        SignalRef::qualified("BMS", "PackTemp")
                    ))))))
                ))
            ),
            op: CmpOp::Le,
            rhs: Expr::Number(5.0),
        }
    );
    assert_eq!(parse_stl(&f.to_string()).unwrap(), f);
}

#[test]
fn parse_all_comparison_operators() {
    for (op_str, expected) in [
        ("<", CmpOp::Lt),
        ("<=", CmpOp::Le),
        (">", CmpOp::Gt),
        (">=", CmpOp::Ge),
        ("==", CmpOp::Eq),
        ("!=", CmpOp::Ne),
    ] {
        let src = format!("x {op_str} 10");
        let f = parse_stl(&src).unwrap();
        assert_eq!(
            f,
            Formula::Cmp {
                lhs: Expr::Signal(SignalRef::short("x")),
                op: expected,
                rhs: Expr::Number(10.0),
            }
        );
        assert_eq!(parse_stl(&f.to_string()).unwrap(), f);
    }
}

#[test]
fn parse_edge_predicates_rise_and_fall() {
    let f =
        parse_stl("always (rise(BrakePedal > 0.2) -> eventually[0ms, 50ms] (fall(Torque > 5)))")
            .unwrap();
    assert_eq!(parse_stl(&f.to_string()).unwrap(), f);
}

#[test]
fn parse_all_bus_and_protocol_builtins() {
    let src = "always (cycle_jitter(0x100) < 2ms and cycle_period(256) <= 12ms and bus_load(0) < 70 and frame_present(0x18FEF100) and frame_count(0x100) >= 10 and alive_ok(0x100, \"AliveCounter\"))";
    let f = parse_stl(src).unwrap();
    assert_eq!(parse_stl(&f.to_string()).unwrap(), f);
}

#[test]
fn parse_boolean_connectives_and_precedence() {
    // not > and > or > implies (right-associative)
    let f1 = parse_stl("!a < 1 && b < 2 || c < 3 -> d < 4 implies e < 5").unwrap();
    let f2 = parse_stl("(((not (a < 1)) and (b < 2)) or (c < 3)) -> ((d < 4) -> (e < 5))").unwrap();
    assert_eq!(f1, f2);
    assert_eq!(parse_stl(&f1.to_string()).unwrap(), f1);
}

#[test]
fn parse_all_temporal_operators_bounded_and_unbounded() {
    let cases = [
        "always (x < 10)",
        "always[0ms, 50ms] (x < 10)",
        "always x < 10",
        "always[10ms, 20ms] (x + 1) <= 10",
        "eventually (x >= 5)",
        "eventually[100us, 2s] (x >= 5)",
        "until (x > 0, y == 1)",
        "until[0ms, 100ms] (x > 0, y == 1)",
        "since (x > 0, y == 1)",
        "since[10ms, 50ms] (x > 0, y == 1)",
        "historically (x < 100)",
        "historically[0ms, 200ms] (x < 100)",
        "once (x > 50)",
        "once[5ms, 50ms] (x > 50)",
    ];
    for c in cases {
        let ast = parse_stl(c).unwrap_or_else(|e| panic!("failed to parse '{c}': {e}"));
        let printed = ast.to_string();
        let reparsed = parse_stl(&printed)
            .unwrap_or_else(|e| panic!("round-trip parse failed for '{printed}': {e}"));
        assert_eq!(
            reparsed, ast,
            "round-trip mismatch for '{c}' -> '{printed}'"
        );
    }
}

#[test]
fn parse_multiline_comments_and_whitespace() {
    let src = r#"
        // Header comment
        always (
            # Hash comment
            rise(Pedal > 0.2) /* inline block comment */
            -> eventually[0ms, 50ms] (BrakeLight == 1)
        )
    "#;
    let ast = parse_stl(src).unwrap();
    assert_eq!(parse_stl(&ast.to_string()).unwrap(), ast);
}

#[test]
fn parse_error_reports_exact_line_and_column() {
    let err = parse_stl_detailed("").unwrap_err();
    assert_eq!(err.line, 1);
    assert_eq!(err.col, 1);

    let err2 = parse_stl_detailed("always (\n  x <= 10\n  and y @@ 5\n)").unwrap_err();
    assert_eq!(err2.line, 3);
    assert_eq!(err2.col, 9);

    let err3 = parse_stl_detailed("always[50ms, 10ms] (x < 5)").unwrap_err();
    assert_eq!(err3.line, 1);
    assert!(err3.message.contains("start"));

    let err4 = parse_stl_detailed("x <= 50km").unwrap_err();
    assert_eq!(err4.line, 1);
    assert!(err4.message.contains("duration suffix"));

    let err5 = parse_stl_detailed("alive_ok(0x100, \"unterminated").unwrap_err();
    assert!(err5.message.contains("unterminated"));

    let err6 = parse_stl_detailed("/* unclosed comment").unwrap_err();
    assert!(err6.message.contains("unterminated"));
}

#[test]
fn parse_error_on_missing_comparison_and_bad_args() {
    assert!(parse_stl_detailed("x + y").is_err());
    assert!(parse_stl_detailed("(x + y)").is_err());
    assert!(parse_stl_detailed("until(x < 1)").is_err());
    assert!(parse_stl_detailed("since[0ms, 10ms](x < 1)").is_err());
    assert!(parse_stl_detailed("alive_ok(0x100, \"\")").is_err());
    assert!(parse_stl_detailed("bus_load(999)").is_err());
    assert!(parse_stl_detailed("cycle_jitter(0x1_0000_0000)").is_err());
    assert!(parse_stl_detailed("always[0ms, 1e30s] (x < 1)").is_err());
    assert!(parse_stl_detailed("x < 1 extra_token").is_err());
}

#[test]
fn parse_depth_guard_rejects_deeply_nested_inputs_without_stack_overflow() {
    let deep_parens = format!("{}x < 1{}", "(".repeat(200), ")".repeat(200));
    let err = parse_stl_detailed(&deep_parens).unwrap_err();
    assert!(err.message.contains("depth"));

    let deep_not = format!("{}x < 1", "not ".repeat(200));
    let err2 = parse_stl_detailed(&deep_not).unwrap_err();
    assert!(err2.message.contains("depth"));

    let deep_neg = format!("{}1 < 2", "-".repeat(200));
    let err3 = parse_stl_detailed(&deep_neg).unwrap_err();
    assert!(err3.message.contains("depth"));
}

fn gen_random_expr(rng: &mut SplitMix64, depth: usize) -> Expr {
    if depth == 0 {
        match rng.next_range(7) {
            0 => Expr::Number((rng.next_range(200) as f64) * 0.5),
            1 => Expr::DurationNs(rng.next_range(500) * 1_000_000),
            2 => Expr::Signal(SignalRef::short(format!("s{}", rng.next_range(4)))),
            3 => Expr::Signal(SignalRef::qualified(
                "Msg",
                format!("Sig{}", rng.next_range(3)),
            )),
            4 => Expr::CycleJitter(0x100),
            5 => Expr::BusLoad(0),
            _ => Expr::FrameCount(0x200),
        }
    } else {
        match rng.next_range(7) {
            0 => Expr::Neg(Box::new(gen_random_expr(rng, depth - 1))),
            1 => Expr::Abs(Box::new(gen_random_expr(rng, depth - 1))),
            2 => Expr::Deriv(Box::new(gen_random_expr(rng, depth - 1))),
            3 => Expr::Min(
                Box::new(gen_random_expr(rng, depth - 1)),
                Box::new(gen_random_expr(rng, depth - 1)),
            ),
            4 => Expr::Max(
                Box::new(gen_random_expr(rng, depth - 1)),
                Box::new(gen_random_expr(rng, depth - 1)),
            ),
            5 => {
                let op = match rng.next_range(4) {
                    0 => ArithOp::Add,
                    1 => ArithOp::Sub,
                    2 => ArithOp::Mul,
                    _ => ArithOp::Div,
                };
                Expr::Binary {
                    op,
                    lhs: Box::new(gen_random_expr(rng, depth - 1)),
                    rhs: Box::new(gen_random_expr(rng, depth - 1)),
                }
            }
            _ => gen_random_expr(rng, 0),
        }
    }
}

fn gen_random_formula(rng: &mut SplitMix64, depth: usize) -> Formula {
    if depth == 0 {
        match rng.next_range(4) {
            0 => Formula::BoolLit(rng.next_bool(0.5)),
            1 => Formula::FramePresent(0x100 + (rng.next_range(4) as u32)),
            2 => Formula::AliveOk {
                id: 0x100,
                signal: "AliveCounter".to_string(),
            },
            _ => {
                let op = match rng.next_range(6) {
                    0 => CmpOp::Lt,
                    1 => CmpOp::Le,
                    2 => CmpOp::Gt,
                    3 => CmpOp::Ge,
                    4 => CmpOp::Eq,
                    _ => CmpOp::Ne,
                };
                Formula::Cmp {
                    lhs: gen_random_expr(rng, 2),
                    op,
                    rhs: gen_random_expr(rng, 1),
                }
            }
        }
    } else {
        let opt_iv = if rng.next_bool(0.6) {
            let a = rng.next_range(5) * 10_000_000;
            let b = a + rng.next_range(8) * 10_000_000;
            Some(TimeInterval::from_ns(a, b))
        } else {
            None
        };
        match rng.next_range(12) {
            0 => Formula::Not(Box::new(gen_random_formula(rng, depth - 1))),
            1 => Formula::Rise(Box::new(gen_random_formula(rng, depth - 1))),
            2 => Formula::Fall(Box::new(gen_random_formula(rng, depth - 1))),
            3 => Formula::And(
                Box::new(gen_random_formula(rng, depth - 1)),
                Box::new(gen_random_formula(rng, depth - 1)),
            ),
            4 => Formula::Or(
                Box::new(gen_random_formula(rng, depth - 1)),
                Box::new(gen_random_formula(rng, depth - 1)),
            ),
            5 => Formula::Implies(
                Box::new(gen_random_formula(rng, depth - 1)),
                Box::new(gen_random_formula(rng, depth - 1)),
            ),
            6 => Formula::Always {
                interval: opt_iv,
                body: Box::new(gen_random_formula(rng, depth - 1)),
            },
            7 => Formula::Eventually {
                interval: opt_iv,
                body: Box::new(gen_random_formula(rng, depth - 1)),
            },
            8 => Formula::Historically {
                interval: opt_iv,
                body: Box::new(gen_random_formula(rng, depth - 1)),
            },
            9 => Formula::Once {
                interval: opt_iv,
                body: Box::new(gen_random_formula(rng, depth - 1)),
            },
            10 => Formula::Until {
                interval: opt_iv,
                lhs: Box::new(gen_random_formula(rng, depth - 1)),
                rhs: Box::new(gen_random_formula(rng, depth - 1)),
            },
            _ => Formula::Since {
                interval: opt_iv,
                lhs: Box::new(gen_random_formula(rng, depth - 1)),
                rhs: Box::new(gen_random_formula(rng, depth - 1)),
            },
        }
    }
}

#[test]
fn pretty_printer_roundtrips_200_random_asts_structurally() {
    let mut rng = SplitMix64::new(0xA55E_2701);
    for case in 0..200 {
        let ast = gen_random_formula(&mut rng, 3);
        let printed = ast.to_string();
        let reparsed = parse_stl(&printed)
            .unwrap_or_else(|e| panic!("case {case}: failed to reparse '{printed}': {e}"));
        assert_eq!(reparsed, ast, "case {case}: AST mismatch for '{printed}'");
    }
}

#[test]
fn fuzz_stl_parser_1000_mutated_inputs_zero_panics() {
    let seeds = [
        "always (BMS.PackTemp <= 60.0)",
        "always (rise(Pedal > 0.2) -> eventually[0ms, 50ms] (BrakeLight == 1))",
        "until[10ms, 100ms] (A + B * C > -5, since[0, 20ms] (D != 0, E == 1))",
        "historically[0ms, 1s] (once[5ms, 20ms] (deriv(Speed) < 9.81))",
        "alive_ok(0x100, \"AliveCounter\") and bus_load(0) < 70 and cycle_jitter(0x100) < 2ms",
        "(((((((((a + b) * c) - d) / e) <= 10)))))))))",
    ];
    let alphabet: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789._+-*/<>!=&|()[],:\" \t\n#/$@~`\\";
    let mut rng = SplitMix64::new(0xF022_5711);

    let start = std::time::Instant::now();
    for i in 0..1000 {
        let mut buf: Vec<u8> = seeds[i % seeds.len()].as_bytes().to_vec();
        let mutations = 1 + (rng.next_range(12) as usize);
        for _ in 0..mutations {
            match rng.next_range(5) {
                0 if !buf.is_empty() => {
                    let pos = rng.next_range(buf.len() as u64) as usize;
                    buf.remove(pos);
                }
                1 => {
                    let pos = if buf.is_empty() {
                        0
                    } else {
                        rng.next_range(buf.len() as u64) as usize
                    };
                    let ch = alphabet[rng.next_range(alphabet.len() as u64) as usize];
                    buf.insert(pos, ch);
                }
                2 if !buf.is_empty() => {
                    let pos = rng.next_range(buf.len() as u64) as usize;
                    buf[pos] = alphabet[rng.next_range(alphabet.len() as u64) as usize];
                }
                3 if buf.len() > 2 => {
                    let a = rng.next_range(buf.len() as u64) as usize;
                    let b = rng.next_range(buf.len() as u64) as usize;
                    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
                    buf.truncate(hi);
                    buf.drain(..lo);
                }
                _ => {
                    // Occasionally inject non-ASCII UTF-8 bytes or deeply nested parens
                    if rng.next_bool(0.3) {
                        buf.extend_from_slice("°Cµs".as_bytes());
                    } else {
                        buf.extend_from_slice(b"(((((");
                    }
                }
            }
        }
        let s = String::from_utf8_lossy(&buf);
        let _ = parse_stl_detailed(&s);
    }
    assert!(
        start.elapsed().as_secs_f64() < 5.0,
        "1000 STL fuzz parses took too long: {:?}",
        start.elapsed()
    );
}

#[test]
fn fuzz_fbt_suite_parser_500_mutated_inputs_zero_panics() {
    let seed = r#"
# Comment
suite "EV-600 Safety"
description "Test suite"

assert "Thermal" [unit="°C", severity="critical"]:
  description "Max 60 C"
  always (BMS.PackTemp <= 60.0)

assert "Brake" [unit="ms"]: always (rise(Pedal > 0.2) -> eventually[0ms, 50ms] (Light == 1))
"#;
    let alphabet: &[u8] = b"suiteassertdescription:\"=,[]()#/\n \t0123456789xyz<>+-\\";
    let mut rng = SplitMix64::new(0xFB7F_0222);

    let start = std::time::Instant::now();
    for _ in 0..500 {
        let mut buf = seed.as_bytes().to_vec();
        let mutations = 1 + (rng.next_range(16) as usize);
        for _ in 0..mutations {
            match rng.next_range(4) {
                0 if !buf.is_empty() => {
                    let pos = rng.next_range(buf.len() as u64) as usize;
                    buf.remove(pos);
                }
                1 => {
                    let pos = if buf.is_empty() {
                        0
                    } else {
                        rng.next_range(buf.len() as u64) as usize
                    };
                    buf.insert(
                        pos,
                        alphabet[rng.next_range(alphabet.len() as u64) as usize],
                    );
                }
                2 if !buf.is_empty() => {
                    let pos = rng.next_range(buf.len() as u64) as usize;
                    buf[pos] = alphabet[rng.next_range(alphabet.len() as u64) as usize];
                }
                _ => {
                    let pos = rng.next_range((buf.len() + 1) as u64) as usize;
                    buf.truncate(pos);
                }
            }
        }
        let s = String::from_utf8_lossy(&buf);
        let _ = parse_fbt_suite(&s);
    }
    assert!(
        start.elapsed().as_secs_f64() < 5.0,
        "500 FBT fuzz parses took too long: {:?}",
        start.elapsed()
    );
}

#[test]
fn parse_scientific_notation_positive_and_negative_exponents() {
    let f = parse_stl("x >= 1.5e-4 and y <= 2.5E+3 and z == 1e2").unwrap();
    assert_eq!(parse_stl(&f.to_string()).unwrap(), f);
}

#[test]
fn parse_unary_plus_and_double_negation_arithmetic() {
    let f = parse_stl("+x + --y == -(-z)").unwrap();
    let printed = f.to_string();
    assert_eq!(parse_stl(&printed).unwrap(), f);
}

#[test]
fn parse_escaped_strings_in_alive_ok_roundtrip() {
    let f = parse_stl("alive_ok(0x123, \"Alive\\\"Counter\\\\0\")").unwrap();
    if let Formula::AliveOk { id, ref signal } = f {
        assert_eq!(id, 0x123);
        assert_eq!(signal, "Alive\"Counter\\0");
    } else {
        panic!("expected AliveOk");
    }
    assert_eq!(parse_stl(&f.to_string()).unwrap(), f);
}

#[test]
fn parse_hex_and_decimal_frame_ids_and_extended_29bit_ids() {
    let f = parse_stl(
        "frame_present(0x18FEF100) and frame_count(256) >= 1 and cycle_period(0x1FFFFFFF) <= 100ms",
    )
    .unwrap();
    assert_eq!(parse_stl(&f.to_string()).unwrap(), f);
}

#[test]
fn parse_nested_temporal_without_redundant_parens() {
    let f = parse_stl("always eventually[0ms, 50ms] x > 0").unwrap();
    assert_eq!(
        f,
        parse_stl("always (eventually[0ms, 50ms] (x > 0))").unwrap()
    );
}

#[test]
fn parse_boolean_literals_true_and_false_in_compound_formulas() {
    let f = parse_stl("always (true and not false -> eventually (x >= 0))").unwrap();
    assert_eq!(parse_stl(&f.to_string()).unwrap(), f);
}

#[test]
fn parse_error_on_empty_hex_and_overflow_hex_and_bad_escape() {
    assert!(parse_stl_detailed("frame_present(0x)").is_err());
    assert!(parse_stl_detailed("frame_present(0xFFFFFFFFFFFFFFFFFF)").is_err());
    assert!(parse_stl_detailed("alive_ok(0x100, \"bad\\qescape\")").is_err());
    assert!(parse_stl_detailed("alive_ok(0x100, \"line\nbreak\")").is_err());
}

#[test]
fn format_duration_ns_exact_unit_selection() {
    assert_eq!(fb_assert::format_duration_ns(0), "0ms");
    assert_eq!(fb_assert::format_duration_ns(2_000_000_000), "2s");
    assert_eq!(fb_assert::format_duration_ns(2_500_000_000), "2500ms");
    assert_eq!(fb_assert::format_duration_ns(100_000), "100us");
    assert_eq!(fb_assert::format_duration_ns(750), "750ns");
}

#[test]
fn time_interval_constructors_ms_and_secs() {
    let a = TimeInterval::from_ms(10.0, 50.0);
    assert_eq!(a, TimeInterval::from_ns(10_000_000, 50_000_000));
    let b = TimeInterval::from_secs(0.5, 2.5);
    assert_eq!(b, TimeInterval::from_ns(500_000_000, 2_500_000_000));
    // Reversed args clamp end >= start safely
    let c = TimeInterval::from_ms(50.0, 10.0);
    assert_eq!(c.start_ns, c.end_ns);
}

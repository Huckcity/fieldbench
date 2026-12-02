use fb_assert::{
    ArithOp, AssertionOutcome, CmpOp, EvalGrid, EvalOptions, Expr, Formula, SignalRef,
    TimeInterval, eval_stl_reference_oracle, evaluate_formula, evaluate_formula_on_grid, parse_stl,
};
use fb_core::{SignalSeries, SplitMix64};
use std::collections::BTreeMap;

fn make_uniform_grid(dt_ms: u64, map: Vec<(&str, Vec<f64>)>) -> EvalGrid {
    let mut signals = BTreeMap::new();
    for (k, v) in map {
        signals.insert(k.to_string(), v);
    }
    EvalGrid::from_uniform_signals(dt_ms * 1_000_000, signals)
}

fn assert_vec_close(a: &[f64], b: &[f64], tol: f64, ctx: &str) {
    assert_eq!(a.len(), b.len(), "{ctx}: length mismatch");
    for (i, (&x, &y)) in a.iter().zip(b.iter()).enumerate() {
        let diff = (x - y).abs();
        assert!(
            diff <= tol,
            "{ctx}: mismatch at idx {i}: left={x:.12} right={y:.12} diff={diff:.3e} > tol={tol:.1e}"
        );
    }
}

#[test]
fn soundness_on_analytical_sine_waveform() {
    // y(t) = 10 * sin(2 * pi * t) over [0, 1s] at dt = 10ms (101 samples).
    // Exact peak is +10.0 at t=0.25s (idx 25), trough is -10.0 at t=0.75s (idx 75).
    let y: Vec<f64> = (0..=100)
        .map(|i| 10.0 * (2.0 * std::f64::consts::PI * (i as f64) / 100.0).sin())
        .collect();
    let grid = make_uniform_grid(10, vec![("y", y)]);
    let opts = EvalOptions::default();

    // Limit 12.5 => exact margin = +2.5
    let f_pass = parse_stl("always (y <= 12.5)").unwrap();
    let r_pass = evaluate_formula_on_grid(&f_pass, &grid, &opts).unwrap();
    assert_eq!(r_pass.outcome, AssertionOutcome::Pass);
    assert!((r_pass.robustness - 2.5).abs() < 1e-12);
    assert!(r_pass.violations.is_empty());

    // Limit 8.0 => exact margin = -2.0 (peaking at t=250ms)
    let f_fail = parse_stl("always (y <= 8.0)").unwrap();
    let r_fail = evaluate_formula_on_grid(&f_fail, &grid, &opts).unwrap();
    assert_eq!(r_fail.outcome, AssertionOutcome::Fail);
    assert!((r_fail.robustness - (-2.0)).abs() < 1e-12);
    assert_eq!(r_fail.worst_time_ns, Some(250_000_000));
    assert_eq!(r_fail.violations.len(), 1);

    // Lower bound -10.5 => margin +0.5
    let f_lo = parse_stl("always (y >= -10.5)").unwrap();
    let r_lo = evaluate_formula_on_grid(&f_lo, &grid, &opts).unwrap();
    assert_eq!(r_lo.outcome, AssertionOutcome::Pass);
    assert!((r_lo.robustness - 0.5).abs() < 1e-12);

    // Eventually reaches 9.5 => margin +0.5
    let f_ev = parse_stl("eventually (y >= 9.5)").unwrap();
    let r_ev = evaluate_formula_on_grid(&f_ev, &grid, &opts).unwrap();
    assert_eq!(r_ev.outcome, AssertionOutcome::Pass);
    assert!((r_ev.robustness - 0.5).abs() < 1e-12);
}

#[test]
fn soundness_on_analytical_step_and_latency_response() {
    // BrakePedal steps from 0.0 -> 0.8 at t=200ms (idx 20).
    // BrakeLight turns on (0 -> 1) at t=240ms (idx 24) => 40ms latency (passes 50ms, fails 30ms).
    let pedal: Vec<f64> = (0..=50).map(|i| if i >= 20 { 0.8 } else { 0.0 }).collect();
    let light: Vec<f64> = (0..=50).map(|i| if i >= 24 { 1.0 } else { 0.0 }).collect();
    let grid = make_uniform_grid(10, vec![("BrakePedal", pedal), ("BrakeLight", light)]);
    let opts = EvalOptions::default();

    let f_50 =
        parse_stl("always (rise(BrakePedal > 0.2) -> eventually[0ms, 50ms] (BrakeLight == 1))")
            .unwrap();
    let r_50 = evaluate_formula_on_grid(&f_50, &grid, &opts).unwrap();
    assert_eq!(r_50.outcome, AssertionOutcome::Pass);
    assert!(r_50.robustness > 0.0);

    let f_30 =
        parse_stl("always (rise(BrakePedal > 0.2) -> eventually[0ms, 30ms] (BrakeLight == 1))")
            .unwrap();
    let r_30 = evaluate_formula_on_grid(&f_30, &grid, &opts).unwrap();
    assert_eq!(r_30.outcome, AssertionOutcome::Fail);
    assert!(r_30.robustness < 0.0);
    assert_eq!(r_30.worst_time_ns, Some(200_000_000));
}

#[test]
fn soundness_on_analytical_linear_ramp_and_deriv() {
    // Linear ramp y(t) = 25.0 + 4.5 * t_sec (slope = +4.5 units/sec exactly everywhere)
    let y: Vec<f64> = (0..=100).map(|i| 25.0 + 4.5 * (i as f64) * 0.01).collect();
    let grid = make_uniform_grid(10, vec![("Temp", y)]);
    let opts = EvalOptions::default();

    let f_ok = parse_stl("always (deriv(Temp) <= 5.0)").unwrap();
    let r_ok = evaluate_formula_on_grid(&f_ok, &grid, &opts).unwrap();
    assert_eq!(r_ok.outcome, AssertionOutcome::Pass);
    assert!((r_ok.robustness - 0.5).abs() < 1e-9);

    let f_tight = parse_stl("always (deriv(Temp) <= 4.0)").unwrap();
    let r_tight = evaluate_formula_on_grid(&f_tight, &grid, &opts).unwrap();
    assert_eq!(r_tight.outcome, AssertionOutcome::Fail);
    assert!((r_tight.robustness - (-0.5)).abs() < 1e-9);
}

#[test]
fn soundness_on_analytical_impulse_and_shifted_window() {
    // Flat 0.0 except single impulse 15.0 at idx 30 (t = 300ms)
    let mut y = vec![0.0; 60];
    y[30] = 15.0;
    let grid = make_uniform_grid(10, vec![("Spike", y)]);
    let opts = EvalOptions::default();

    // Global always(Spike < 10) catches impulse with margin -5.0 at t=300ms
    let f_all = parse_stl("always (Spike < 10.0)").unwrap();
    let r_all = evaluate_formula_on_grid(&f_all, &grid, &opts).unwrap();
    assert_eq!(r_all.outcome, AssertionOutcome::Fail);
    assert!((r_all.robustness - (-5.0)).abs() < 1e-12);
    assert_eq!(r_all.worst_time_ns, Some(300_000_000));

    // Shifted window always[100ms, 200ms] (Spike < 10.0):
    // From t=0, window is [100ms, 200ms] => misses impulse at 300ms => PASS (+10.0)
    // At t=150ms (idx 15), window is [250ms, 350ms] => hits impulse => -5.0!
    let f_win = parse_stl("always[100ms, 200ms] (Spike < 10.0)").unwrap();
    let r_win = evaluate_formula_on_grid(&f_win, &grid, &opts).unwrap();
    assert_eq!(r_win.outcome, AssertionOutcome::Pass);
    assert!((r_win.robustness - 10.0).abs() < 1e-12);
    assert!((r_win.trace[15] - (-5.0)).abs() < 1e-12);
    assert!((r_win.trace[10] - (-5.0)).abs() < 1e-12);
    assert!((r_win.trace[20] - (-5.0)).abs() < 1e-12);
    assert!((r_win.trace[9] - 10.0).abs() < 1e-12);
    assert!((r_win.trace[21] - 10.0).abs() < 1e-12);
}

#[test]
fn equality_and_inequality_epsilon_and_arithmetic_safety() {
    let grid = make_uniform_grid(
        10,
        vec![
            ("a", vec![1.0, 1.000_000_5, 2.0]),
            ("b", vec![1.0, 1.0, 1.0]),
            ("z", vec![0.0, 0.0, 0.0]),
        ],
    );
    let opts = EvalOptions::default().with_eq_epsilon(1e-6);

    let eq = parse_stl("a == b").unwrap();
    let r_eq = evaluate_formula_on_grid(&eq, &grid, &opts).unwrap();
    assert!((r_eq.trace[0] - 1e-6).abs() < 1e-15);
    assert!((r_eq.trace[1] - 0.5e-6).abs() < 1e-15);
    assert!((r_eq.trace[2] - (1e-6 - 1.0)).abs() < 1e-15);

    let ne = parse_stl("a != b").unwrap();
    let r_ne = evaluate_formula_on_grid(&ne, &grid, &opts).unwrap();
    for i in 0..3 {
        assert!((r_ne.trace[i] + r_eq.trace[i]).abs() < 1e-15);
    }

    // Division by zero never produces NaN
    let div0 = parse_stl("always (a / z <= 1e13 and z / z == 0)").unwrap();
    let r_div = evaluate_formula_on_grid(&div0, &grid, &opts).unwrap();
    assert!(r_div.robustness.is_finite());
    assert_eq!(r_div.outcome, AssertionOutcome::Pass);
}

#[test]
fn arithmetic_abs_min_max_and_unary_negation() {
    let grid = make_uniform_grid(
        10,
        vec![("x", vec![-5.0, 3.0, -10.0]), ("y", vec![2.0, -4.0, 8.0])],
    );
    let opts = EvalOptions::default();
    let f = parse_stl("abs(x) + min(x, y) - max(-x, y) <= 10.0").unwrap();
    let r = evaluate_formula_on_grid(&f, &grid, &opts).unwrap();
    // idx 0: 5 + (-5) - max(5, 2) = -5 => margin 15
    // idx 1: 3 + (-4) - max(-3, -4) = -1 - (-3) = 2 => margin 8
    // idx 2: 10 + (-10) - max(10, 8) = -10 => margin 20
    assert!((r.trace[0] - 15.0).abs() < 1e-12);
    assert!((r.trace[1] - 8.0).abs() < 1e-12);
    assert!((r.trace[2] - 20.0).abs() < 1e-12);
}

#[test]
fn signal_resolution_short_qualified_ambiguous_missing_and_empty_grid() {
    let mut series = BTreeMap::new();
    let mut s1 = SignalSeries::new("MsgA.Temp", "C");
    s1.push(0, 40.0, 40);
    s1.push(10_000_000, 45.0, 45);
    let mut s2 = SignalSeries::new("MsgB.Temp", "C");
    s2.push(0, 30.0, 30);
    let mut s3 = SignalSeries::new("MsgA.Voltage", "V");
    s3.push(0, 400.0, 400);
    series.insert(s1.path.clone(), s1);
    series.insert(s2.path.clone(), s2);
    series.insert(s3.path.clone(), s3);

    let opts = EvalOptions::default();
    // Unique short name resolves cleanly
    let r = evaluate_formula(
        &parse_stl("always (Voltage >= 350)").unwrap(),
        &series,
        &opts,
    )
    .unwrap();
    assert_eq!(r.outcome, AssertionOutcome::Pass);
    assert!((r.robustness - 50.0).abs() < 1e-12);

    // Qualified resolves disambiguated signal
    let r2 = evaluate_formula(
        &parse_stl("always (MsgA.Temp <= 50)").unwrap(),
        &series,
        &opts,
    )
    .unwrap();
    assert!((r2.robustness - 5.0).abs() < 1e-12);

    // Ambiguous short name errors cleanly
    let amb = evaluate_formula(&parse_stl("Temp <= 50").unwrap(), &series, &opts).unwrap_err();
    assert!(amb.to_string().contains("ambiguous"));

    // Missing signal errors cleanly
    let miss = evaluate_formula(&parse_stl("Unknown <= 50").unwrap(), &series, &opts).unwrap_err();
    assert!(miss.to_string().contains("not found"));

    // Empty series produces Inconclusive
    let empty: BTreeMap<String, SignalSeries> = BTreeMap::new();
    let inc = evaluate_formula(&parse_stl("always (true)").unwrap(), &empty, &opts).unwrap();
    assert_eq!(inc.outcome, AssertionOutcome::Inconclusive);
}

#[test]
fn demorgan_duality_exact_across_100_randomized_signals() {
    let mut rng = SplitMix64::new(0xDE10_96A1);
    let opts = EvalOptions::default();

    let f_and_lhs = parse_stl("not (a < 0 and b > 0)").unwrap();
    let f_and_rhs = parse_stl("(not (a < 0)) or (not (b > 0))").unwrap();
    let f_or_lhs = parse_stl("not (a <= 1.5 or b >= -2.5)").unwrap();
    let f_or_rhs = parse_stl("(not (a <= 1.5)) and (not (b >= -2.5))").unwrap();

    for trial in 0..100 {
        let n = 10 + (rng.next_range(90) as usize);
        let a: Vec<f64> = (0..n).map(|_| rng.next_f64() * 20.0 - 10.0).collect();
        let b: Vec<f64> = (0..n).map(|_| rng.next_f64() * 20.0 - 10.0).collect();
        let grid = make_uniform_grid(10, vec![("a", a), ("b", b)]);

        let r1 = evaluate_formula_on_grid(&f_and_lhs, &grid, &opts).unwrap();
        let r2 = evaluate_formula_on_grid(&f_and_rhs, &grid, &opts).unwrap();
        assert_vec_close(
            &r1.trace,
            &r2.trace,
            1e-12,
            &format!("DeMorgan-AND #{trial}"),
        );

        let r3 = evaluate_formula_on_grid(&f_or_lhs, &grid, &opts).unwrap();
        let r4 = evaluate_formula_on_grid(&f_or_rhs, &grid, &opts).unwrap();
        assert_vec_close(
            &r3.trace,
            &r4.trace,
            1e-12,
            &format!("DeMorgan-OR #{trial}"),
        );
    }
}

#[test]
fn double_negation_implies_cmp_and_edge_dualities() {
    let mut rng = SplitMix64::new(0x416E_B2A0);
    let opts = EvalOptions::default();

    let pairs = [
        ("not (not (a < b))", "a < b"),
        ("a < 0 -> b > 0", "(not (a < 0)) or (b > 0)"),
        ("not (a < b)", "a >= b"),
        ("not (a <= b)", "a > b"),
        ("not (a > b)", "a <= b"),
        ("not (a >= b)", "a < b"),
        ("not (a == b)", "a != b"),
        ("fall(a > 0)", "rise(not (a > 0))"),
    ];

    for (lhs_s, rhs_s) in pairs {
        let lhs = parse_stl(lhs_s).unwrap();
        let rhs = parse_stl(rhs_s).unwrap();
        for trial in 0..50 {
            let n = 15 + (rng.next_range(60) as usize);
            let a: Vec<f64> = (0..n).map(|_| rng.next_f64() * 10.0 - 5.0).collect();
            let b: Vec<f64> = (0..n).map(|_| rng.next_f64() * 10.0 - 5.0).collect();
            let grid = make_uniform_grid(10, vec![("a", a), ("b", b)]);
            let r1 = evaluate_formula_on_grid(&lhs, &grid, &opts).unwrap();
            let r2 = evaluate_formula_on_grid(&rhs, &grid, &opts).unwrap();
            assert_vec_close(
                &r1.trace,
                &r2.trace,
                1e-12,
                &format!("duality '{lhs_s}' == '{rhs_s}' #{trial}"),
            );
        }
    }
}

#[test]
fn future_temporal_duality_across_200_randomized_signals() {
    // rho(always[a,b](phi)) == rho(not(eventually[a,b](not(phi)))) within 1e-12
    let mut rng = SplitMix64::new(0xF070_2E00);
    let opts = EvalOptions::default();

    for trial in 0..200 {
        let n = 5 + (rng.next_range(120) as usize);
        let x: Vec<f64> = (0..n).map(|_| rng.next_f64() * 100.0 - 50.0).collect();
        let grid = make_uniform_grid(10, vec![("x", x)]);

        let a_ms = rng.next_range(40) * 10;
        let b_ms = a_ms + rng.next_range(60) * 10;
        let f_alw = if trial % 5 == 0 {
            parse_stl("always (x <= 12.5)").unwrap()
        } else {
            parse_stl(&format!("always[{a_ms}ms, {b_ms}ms] (x <= 12.5)")).unwrap()
        };
        let f_dual = if trial % 5 == 0 {
            parse_stl("not (eventually (not (x <= 12.5)))").unwrap()
        } else {
            parse_stl(&format!(
                "not (eventually[{a_ms}ms, {b_ms}ms] (not (x <= 12.5)))"
            ))
            .unwrap()
        };

        let r1 = evaluate_formula_on_grid(&f_alw, &grid, &opts).unwrap();
        let r2 = evaluate_formula_on_grid(&f_dual, &grid, &opts).unwrap();
        assert_vec_close(
            &r1.trace,
            &r2.trace,
            1e-12,
            &format!("FutureDuality #{trial}"),
        );
    }
}

#[test]
fn past_temporal_duality_across_200_randomized_signals() {
    // rho(historically[a,b](phi)) == rho(not(once[a,b](not(phi)))) within 1e-12
    let mut rng = SplitMix64::new(0xBA57_2E00);
    let opts = EvalOptions::default();

    for trial in 0..200 {
        let n = 5 + (rng.next_range(120) as usize);
        let x: Vec<f64> = (0..n).map(|_| rng.next_f64() * 100.0 - 50.0).collect();
        let grid = make_uniform_grid(10, vec![("x", x)]);

        let a_ms = rng.next_range(40) * 10;
        let b_ms = a_ms + rng.next_range(60) * 10;
        let f_hist = if trial % 5 == 0 {
            parse_stl("historically (x >= -7.25)").unwrap()
        } else {
            parse_stl(&format!("historically[{a_ms}ms, {b_ms}ms] (x >= -7.25)")).unwrap()
        };
        let f_dual = if trial % 5 == 0 {
            parse_stl("not (once (not (x >= -7.25)))").unwrap()
        } else {
            parse_stl(&format!(
                "not (once[{a_ms}ms, {b_ms}ms] (not (x >= -7.25)))"
            ))
            .unwrap()
        };

        let r1 = evaluate_formula_on_grid(&f_hist, &grid, &opts).unwrap();
        let r2 = evaluate_formula_on_grid(&f_dual, &grid, &opts).unwrap();
        assert_vec_close(
            &r1.trace,
            &r2.trace,
            1e-12,
            &format!("PastDuality #{trial}"),
        );
    }
}

#[test]
fn until_eventually_and_since_once_identities() {
    // true U[a,b] psi == eventually[a,b] psi  AND  true S[a,b] psi == once[a,b] psi
    let mut rng = SplitMix64::new(0x0171_151C);
    let opts = EvalOptions::default();

    for trial in 0..100 {
        let n = 3 + (rng.next_range(80) as usize);
        let y: Vec<f64> = (0..n).map(|_| rng.next_f64() * 40.0 - 20.0).collect();
        let grid = make_uniform_grid(10, vec![("y", y)]);

        let a_ms = rng.next_range(25) * 10;
        let b_ms = a_ms + rng.next_range(40) * 10;

        let u_unb =
            evaluate_formula_on_grid(&parse_stl("until (true, y > 3.0)").unwrap(), &grid, &opts)
                .unwrap();
        let ev_unb =
            evaluate_formula_on_grid(&parse_stl("eventually (y > 3.0)").unwrap(), &grid, &opts)
                .unwrap();
        assert_vec_close(
            &u_unb.trace,
            &ev_unb.trace,
            1e-12,
            &format!("Until-Ev-Unb #{trial}"),
        );

        let u_bnd = evaluate_formula_on_grid(
            &parse_stl(&format!("until[{a_ms}ms, {b_ms}ms] (true, y > 3.0)")).unwrap(),
            &grid,
            &opts,
        )
        .unwrap();
        let ev_bnd = evaluate_formula_on_grid(
            &parse_stl(&format!("eventually[{a_ms}ms, {b_ms}ms] (y > 3.0)")).unwrap(),
            &grid,
            &opts,
        )
        .unwrap();
        assert_vec_close(
            &u_bnd.trace,
            &ev_bnd.trace,
            1e-12,
            &format!("Until-Ev-Bnd #{trial}"),
        );

        let s_unb =
            evaluate_formula_on_grid(&parse_stl("since (true, y > 3.0)").unwrap(), &grid, &opts)
                .unwrap();
        let once_unb =
            evaluate_formula_on_grid(&parse_stl("once (y > 3.0)").unwrap(), &grid, &opts).unwrap();
        assert_vec_close(
            &s_unb.trace,
            &once_unb.trace,
            1e-12,
            &format!("Since-Once-Unb #{trial}"),
        );

        let s_bnd = evaluate_formula_on_grid(
            &parse_stl(&format!("since[{a_ms}ms, {b_ms}ms] (true, y > 3.0)")).unwrap(),
            &grid,
            &opts,
        )
        .unwrap();
        let once_bnd = evaluate_formula_on_grid(
            &parse_stl(&format!("once[{a_ms}ms, {b_ms}ms] (y > 3.0)")).unwrap(),
            &grid,
            &opts,
        )
        .unwrap();
        assert_vec_close(
            &s_bnd.trace,
            &once_bnd.trace,
            1e-12,
            &format!("Since-Once-Bnd #{trial}"),
        );
    }
}

#[test]
fn bounded_until_and_since_exhaustive_block_boundary_sweep() {
    // Exhaustively test every (n, a, b) combination for n in 1..=19 to verify zero off-by-one
    // errors in Donzé-Ferrère-Maler block decomposition and time-reversed `since`.
    let mut rng = SplitMix64::new(0xB10C_EB00);
    let opts = EvalOptions::default();

    for n in 1..=19usize {
        let s0: Vec<f64> = (0..n).map(|_| rng.next_f64() * 20.0 - 10.0).collect();
        let s1: Vec<f64> = (0..n).map(|_| rng.next_f64() * 20.0 - 10.0).collect();
        let grid = make_uniform_grid(10, vec![("s0", s0), ("s1", s1)]);

        for a in 0..=(n + 2) {
            for b in a..=(n + 3) {
                let iv = TimeInterval::from_ns((a as u64) * 10_000_000, (b as u64) * 10_000_000);
                let f_u = Formula::Until {
                    interval: Some(iv),
                    lhs: Box::new(parse_stl("s0 >= 0").unwrap()),
                    rhs: Box::new(parse_stl("s1 >= 0").unwrap()),
                };
                let fast_u = evaluate_formula_on_grid(&f_u, &grid, &opts).unwrap().trace;
                let oracle_u = eval_stl_reference_oracle(&f_u, &grid, &opts).unwrap();
                assert_vec_close(&fast_u, &oracle_u, 1e-12, &format!("Until n={n} [{a},{b}]"));

                let f_s = Formula::Since {
                    interval: Some(iv),
                    lhs: Box::new(parse_stl("s0 >= 0").unwrap()),
                    rhs: Box::new(parse_stl("s1 >= 0").unwrap()),
                };
                let fast_s = evaluate_formula_on_grid(&f_s, &grid, &opts).unwrap().trace;
                let oracle_s = eval_stl_reference_oracle(&f_s, &grid, &opts).unwrap();
                assert_vec_close(&fast_s, &oracle_s, 1e-12, &format!("Since n={n} [{a},{b}]"));
            }
        }
    }
}

fn rand_expr_for_oracle(rng: &mut SplitMix64, depth: usize) -> Expr {
    if depth == 0 {
        match rng.next_range(5) {
            0 => Expr::Signal(SignalRef::short("s0")),
            1 => Expr::Signal(SignalRef::short("s1")),
            2 => Expr::Signal(SignalRef::short("s2")),
            3 => Expr::Signal(SignalRef::short("s3")),
            _ => Expr::Number((rng.next_f64() * 20.0 - 10.0).round() * 0.5),
        }
    } else {
        match rng.next_range(7) {
            0 => Expr::Abs(Box::new(rand_expr_for_oracle(rng, depth - 1))),
            1 => Expr::Neg(Box::new(rand_expr_for_oracle(rng, depth - 1))),
            2 => Expr::Deriv(Box::new(rand_expr_for_oracle(rng, 0))),
            3 => Expr::Min(
                Box::new(rand_expr_for_oracle(rng, depth - 1)),
                Box::new(rand_expr_for_oracle(rng, depth - 1)),
            ),
            4 => Expr::Max(
                Box::new(rand_expr_for_oracle(rng, depth - 1)),
                Box::new(rand_expr_for_oracle(rng, depth - 1)),
            ),
            5 => {
                let op = match rng.next_range(3) {
                    0 => ArithOp::Add,
                    1 => ArithOp::Sub,
                    _ => ArithOp::Mul,
                };
                Expr::Binary {
                    op,
                    lhs: Box::new(rand_expr_for_oracle(rng, depth - 1)),
                    rhs: Box::new(rand_expr_for_oracle(rng, depth - 1)),
                }
            }
            _ => rand_expr_for_oracle(rng, 0),
        }
    }
}

fn rand_formula_for_oracle(rng: &mut SplitMix64, depth: usize, dt_ns: u64, n: usize) -> Formula {
    if depth == 0 {
        let op = match rng.next_range(6) {
            0 => CmpOp::Lt,
            1 => CmpOp::Le,
            2 => CmpOp::Gt,
            3 => CmpOp::Ge,
            4 => CmpOp::Eq,
            _ => CmpOp::Ne,
        };
        Formula::Cmp {
            lhs: rand_expr_for_oracle(rng, 1),
            op,
            rhs: rand_expr_for_oracle(rng, 1),
        }
    } else {
        let max_step = (n as u64).min(45) + 4;
        let mk_interval = |r: &mut SplitMix64| -> Option<TimeInterval> {
            if r.next_bool(0.75) {
                let a = r.next_range(max_step / 2 + 1);
                let b = a + r.next_range(max_step / 2 + 2);
                Some(TimeInterval::from_ns(a * dt_ns, b * dt_ns))
            } else {
                None
            }
        };
        match rng.next_range(12) {
            0 => Formula::Not(Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n))),
            1 => Formula::Rise(Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n))),
            2 => Formula::Fall(Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n))),
            3 => Formula::And(
                Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
                Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
            ),
            4 => Formula::Or(
                Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
                Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
            ),
            5 => Formula::Implies(
                Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
                Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
            ),
            6 => Formula::Always {
                interval: mk_interval(rng),
                body: Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
            },
            7 => Formula::Eventually {
                interval: mk_interval(rng),
                body: Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
            },
            8 => Formula::Historically {
                interval: mk_interval(rng),
                body: Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
            },
            9 => Formula::Once {
                interval: mk_interval(rng),
                body: Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
            },
            10 => Formula::Until {
                interval: mk_interval(rng),
                lhs: Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
                rhs: Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
            },
            _ => Formula::Since {
                interval: mk_interval(rng),
                lhs: Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
                rhs: Box::new(rand_formula_for_oracle(rng, depth - 1, dt_ns, n)),
            },
        }
    }
}

fn synth_random_signal(rng: &mut SplitMix64, n: usize, mode: u64) -> Vec<f64> {
    match mode % 4 {
        0 => (0..n).map(|_| rng.next_f64() * 20.0 - 10.0).collect(),
        1 => {
            let amp = 2.0 + rng.next_f64() * 8.0;
            let freq = 0.05 + rng.next_f64() * 0.4;
            let phase = rng.next_f64() * std::f64::consts::TAU;
            (0..n)
                .map(|i| amp * ((i as f64) * freq + phase).sin() + (rng.next_f64() - 0.5))
                .collect()
        }
        2 => {
            // Piecewise-constant steps with occasional exact ties (stresses Lemire tie-breaking!)
            let mut v = Vec::with_capacity(n);
            let mut cur = (rng.next_range(11) as f64) - 5.0;
            for _ in 0..n {
                if rng.next_bool(0.18) {
                    cur = (rng.next_range(11) as f64) - 5.0;
                }
                v.push(cur);
            }
            v
        }
        _ => {
            // Linear ramp + impulse spikes
            let slope = rng.next_f64() * 0.4 - 0.2;
            let base = rng.next_f64() * 10.0 - 5.0;
            (0..n)
                .map(|i| {
                    let spike = if rng.next_bool(0.08) {
                        rng.next_f64() * 20.0 - 10.0
                    } else {
                        0.0
                    };
                    base + slope * (i as f64) + spike
                })
                .collect()
        }
    }
}

#[test]
fn fast_lemire_vs_naive_oracle_exact_equivalence_550_random_formulas() {
    let mut rng = SplitMix64::new(0x02AC_1E55);
    let mut total_points_checked: usize = 0;
    let formula_count = 550usize;

    for case in 0..formula_count {
        let n = 1 + (rng.next_range(140) as usize);
        let dt_ms = [5u64, 10, 20][(rng.next_range(3)) as usize];
        let dt_ns = dt_ms * 1_000_000;
        let opts = EvalOptions {
            dt_ns,
            ..Default::default()
        };

        let grid = make_uniform_grid(
            dt_ms,
            vec![
                ("s0", synth_random_signal(&mut rng, n, case as u64)),
                ("s1", synth_random_signal(&mut rng, n, case as u64 + 1)),
                ("s2", synth_random_signal(&mut rng, n, case as u64 + 2)),
                ("s3", synth_random_signal(&mut rng, n, case as u64 + 3)),
            ],
        );

        let depth = 1 + (rng.next_range(3) as usize);
        let formula = rand_formula_for_oracle(&mut rng, depth, dt_ns, n);

        // Also assert Display -> parse_stl roundtrip on every single generated oracle formula!
        let printed = formula.to_string();
        let reparsed = parse_stl(&printed)
            .unwrap_or_else(|e| panic!("oracle case {case}: failed to reparse '{printed}': {e}"));

        let fast = evaluate_formula_on_grid(&reparsed, &grid, &opts).unwrap();
        let oracle = eval_stl_reference_oracle(&reparsed, &grid, &opts).unwrap();

        assert_vec_close(
            &fast.trace,
            &oracle,
            1e-10,
            &format!("OracleEquiv case={case} n={n} formula='{printed}'"),
        );
        total_points_checked += n;
    }

    assert!(total_points_checked > 30_000);
    println!(
        "ORACLE_PROOF: {formula_count} randomized formulas, {total_points_checked} points checked, 0 mismatches (tol < 1e-10)"
    );
}

#[test]
fn fast_evaluator_scales_linearly_on_50k_samples() {
    let n = 50_000usize;
    let mut rng = SplitMix64::new(0x5000_0001);
    let x: Vec<f64> = (0..n).map(|_| rng.next_f64() * 50.0).collect();
    let y: Vec<f64> = (0..n).map(|_| rng.next_f64() * 50.0).collect();
    let grid = make_uniform_grid(10, vec![("x", x), ("y", y)]);
    let opts = EvalOptions::default();

    let f = parse_stl(
        "always (always[0ms, 500ms] (x <= 55.0) and eventually[0ms, 200ms] (y >= 0.0) and until[10ms, 300ms] (x >= -1.0, y >= -1.0) and since[0ms, 400ms] (x <= 60.0, y <= 60.0))",
    )
    .unwrap();

    let start = std::time::Instant::now();
    let res = evaluate_formula_on_grid(&f, &grid, &opts).unwrap();
    let elapsed = start.elapsed();

    assert_eq!(res.outcome, AssertionOutcome::Pass);
    assert_eq!(res.trace.len(), n);
    assert!(
        elapsed.as_secs_f64() < 2.0,
        "O(N) evaluation over 50k samples took too long: {elapsed:?}"
    );
}

#[test]
fn interval_to_steps_handles_exact_multiples_and_sub_grid_windows() {
    let dt = 10_000_000; // 10ms
    assert_eq!(
        fb_assert::interval_to_steps(TimeInterval::from_ms(0.0, 50.0), dt),
        (0, 5)
    );
    assert_eq!(
        fb_assert::interval_to_steps(TimeInterval::from_ms(10.0, 40.0), dt),
        (1, 4)
    );
    // Non-multiple containing grid points [10ms, 20ms]
    assert_eq!(
        fb_assert::interval_to_steps(TimeInterval::from_ms(5.0, 25.0), dt),
        (1, 2)
    );
    // Narrow sub-grid interval [2ms, 4ms] collapses to single nearest step without empty window
    let (a, b) = fb_assert::interval_to_steps(TimeInterval::from_ms(2.0, 4.0), dt);
    assert_eq!(a, b);
}

#[test]
fn single_sample_trace_n1_matches_oracle_across_all_operators() {
    let grid = make_uniform_grid(10, vec![("a", vec![3.5]), ("b", vec![-1.25])]);
    let opts = EvalOptions::default();
    let formulas = [
        "always (a > 0)",
        "always[0ms, 50ms] (a > 0)",
        "always[20ms, 50ms] (a > 0)",
        "eventually (b > 0)",
        "eventually[10ms, 30ms] (b > 0)",
        "historically (a > 0)",
        "historically[10ms, 40ms] (a > 0)",
        "once[0ms, 20ms] (b < 0)",
        "until (a > 0, b < 0)",
        "until[10ms, 50ms] (a > 0, b < 0)",
        "since (a > 0, b < 0)",
        "since[10ms, 50ms] (a > 0, b < 0)",
        "rise(a > 0)",
        "fall(a > 0)",
        "deriv(a) == 0",
    ];
    for src in formulas {
        let f = parse_stl(src).unwrap();
        let fast = evaluate_formula_on_grid(&f, &grid, &opts).unwrap().trace;
        let oracle = eval_stl_reference_oracle(&f, &grid, &opts).unwrap();
        assert_vec_close(&fast, &oracle, 1e-12, src);
    }
}

#[test]
fn point_interval_a_equals_b_matches_oracle_for_all_temporals() {
    let grid = make_uniform_grid(
        10,
        vec![
            ("a", vec![1.0, -2.0, 3.0, -4.0, 5.0, -6.0, 7.0]),
            ("b", vec![-1.0, 2.0, -3.0, 4.0, -5.0, 6.0, -7.0]),
        ],
    );
    let opts = EvalOptions::default();
    for step_ms in [0, 20, 60, 120] {
        for tmpl in [
            format!("always[{step_ms}ms, {step_ms}ms] (a > 0)"),
            format!("eventually[{step_ms}ms, {step_ms}ms] (a > 0)"),
            format!("historically[{step_ms}ms, {step_ms}ms] (a > 0)"),
            format!("once[{step_ms}ms, {step_ms}ms] (a > 0)"),
            format!("until[{step_ms}ms, {step_ms}ms] (a > 0, b > 0)"),
            format!("since[{step_ms}ms, {step_ms}ms] (a > 0, b > 0)"),
        ] {
            let f = parse_stl(&tmpl).unwrap();
            let fast = evaluate_formula_on_grid(&f, &grid, &opts).unwrap().trace;
            let oracle = eval_stl_reference_oracle(&f, &grid, &opts).unwrap();
            assert_vec_close(&fast, &oracle, 1e-12, &tmpl);
        }
    }
}

#[test]
fn interval_exceeding_trace_length_clamps_cleanly_without_inf_or_nan() {
    let grid = make_uniform_grid(10, vec![("x", vec![10.0, 20.0, 30.0, 40.0])]);
    let opts = EvalOptions::default();
    let f = parse_stl("always[5s, 10s] (x <= 35.0)").unwrap();
    let fast = evaluate_formula_on_grid(&f, &grid, &opts).unwrap();
    let oracle = eval_stl_reference_oracle(&f, &grid, &opts).unwrap();
    assert_vec_close(&fast.trace, &oracle, 1e-12, "beyond-trace-always");
    // Clamped to last sample x=40.0 => margin -5.0 everywhere (no vacuous +INF false pass!)
    assert!(fast.trace.iter().all(|v| (*v - (-5.0)).abs() < 1e-12));
    assert_eq!(fast.outcome, AssertionOutcome::Fail);
}

#[test]
fn boolean_literal_identities_true_and_false_with_physical_signals() {
    let grid = make_uniform_grid(10, vec![("v", vec![-120.0, 0.0, 450.0, 800.0])]);
    let opts = EvalOptions::default();

    let base = evaluate_formula_on_grid(&parse_stl("v <= 500").unwrap(), &grid, &opts).unwrap();
    let t_and =
        evaluate_formula_on_grid(&parse_stl("true and v <= 500").unwrap(), &grid, &opts).unwrap();
    let f_or =
        evaluate_formula_on_grid(&parse_stl("false or v <= 500").unwrap(), &grid, &opts).unwrap();
    let t_imp =
        evaluate_formula_on_grid(&parse_stl("true -> v <= 500").unwrap(), &grid, &opts).unwrap();

    assert_vec_close(&t_and.trace, &base.trace, 1e-12, "true and phi");
    assert_vec_close(&f_or.trace, &base.trace, 1e-12, "false or phi");
    assert_vec_close(&t_imp.trace, &base.trace, 1e-12, "true -> phi");
}

#[test]
fn rise_and_fall_exact_robustness_on_oscillating_square_wave() {
    // Low (-2), High (+3), High (+3), Low (-4), High (+5)
    let grid = make_uniform_grid(10, vec![("w", vec![-2.0, 3.0, 3.0, -4.0, 5.0])]);
    let opts = EvalOptions::default();

    let r_rise =
        evaluate_formula_on_grid(&parse_stl("rise(w > 0)").unwrap(), &grid, &opts).unwrap();
    // idx 0: no prior -> negative
    // idx 1: min(-(-2), 3) = +2.0 (rising edge!)
    // idx 2: min(-3, 3) = -3.0 (stayed high)
    // idx 3: min(-3, -4) = -4.0 (falling edge)
    // idx 4: min(-(-4), 5) = +4.0 (rising edge!)
    assert!(r_rise.trace[0] < 0.0);
    assert!((r_rise.trace[1] - 2.0).abs() < 1e-12);
    assert!((r_rise.trace[2] - (-3.0)).abs() < 1e-12);
    assert!((r_rise.trace[3] - (-4.0)).abs() < 1e-12);
    assert!((r_rise.trace[4] - 4.0).abs() < 1e-12);

    let r_fall =
        evaluate_formula_on_grid(&parse_stl("fall(w > 0)").unwrap(), &grid, &opts).unwrap();
    // idx 3: min(3, -(-4)) = +3.0 (falling edge!)
    assert!((r_fall.trace[3] - 3.0).abs() < 1e-12);
    assert!(r_fall.trace[1] < 0.0);
    assert!(r_fall.trace[4] < 0.0);
}

#[test]
fn historically_and_once_bounded_window_localization() {
    // Signal spikes to 10 at idx 2 (20ms), zero elsewhere
    let grid = make_uniform_grid(10, vec![("s", vec![0.0, 0.0, 10.0, 0.0, 0.0, 0.0, 0.0])]);
    let opts = EvalOptions::default();

    // once[10ms, 30ms] (s >= 5): true at idx 3 (lookback [0..2]), idx 4 ([1..3]), idx 5 ([2..4]), false at idx 6 ([3..5])
    let r = evaluate_formula_on_grid(
        &parse_stl("once[10ms, 30ms] (s >= 5.0)").unwrap(),
        &grid,
        &opts,
    )
    .unwrap();
    assert!(r.trace[2] < 0.0); // lookback [0..1] misses idx 2
    assert!((r.trace[3] - 5.0).abs() < 1e-12);
    assert!((r.trace[4] - 5.0).abs() < 1e-12);
    assert!((r.trace[5] - 5.0).abs() < 1e-12);
    assert!((r.trace[6] - (-5.0)).abs() < 1e-12);

    // historically[0ms, 20ms] (s < 5.0): fails at idx 2, 3, 4; recovers at idx 5!
    let h = evaluate_formula_on_grid(
        &parse_stl("historically[0ms, 20ms] (s < 5.0)").unwrap(),
        &grid,
        &opts,
    )
    .unwrap();
    assert!((h.trace[1] - 5.0).abs() < 1e-12);
    assert!((h.trace[2] - (-5.0)).abs() < 1e-12);
    assert!((h.trace[4] - (-5.0)).abs() < 1e-12);
    assert!((h.trace[5] - 5.0).abs() < 1e-12);
}

#[test]
fn until_semantics_immediate_target_overrides_false_lhs() {
    // At t=0: lhs is false (-10), rhs is immediately true (+4) -> standard STL until(lhs, rhs) = +4!
    let grid = make_uniform_grid(
        10,
        vec![("a", vec![-10.0, 5.0, 5.0]), ("b", vec![4.0, -2.0, -2.0])],
    );
    let opts = EvalOptions::default();
    let f = parse_stl("until (a > 0, b > 0)").unwrap();
    let res = evaluate_formula_on_grid(&f, &grid, &opts).unwrap();
    assert!((res.robustness - 4.0).abs() < 1e-12);
    assert_eq!(res.outcome, AssertionOutcome::Pass);
}

#[test]
fn since_semantics_immediate_trigger_and_historical_persistence() {
    // Trigger `trig` fires (+3) at idx 2; `hold` stays >= +2 from idx 3..=5, drops to -1 at idx 6.
    let grid = make_uniform_grid(
        10,
        vec![
            ("hold", vec![-5.0, -5.0, -5.0, 2.0, 4.0, 3.0, -1.0]),
            ("trig", vec![-1.0, -1.0, 3.0, -1.0, -1.0, -1.0, -1.0]),
        ],
    );
    let opts = EvalOptions::default();
    let f = parse_stl("since (hold > 0, trig > 0)").unwrap();
    let res = evaluate_formula_on_grid(&f, &grid, &opts).unwrap();
    assert!(res.trace[1] < 0.0);
    assert!((res.trace[2] - 3.0).abs() < 1e-12); // trigger holds immediately at idx 2
    assert!((res.trace[3] - 2.0).abs() < 1e-12); // min(trig[2]=3, hold[3]=2) = 2
    assert!((res.trace[5] - 2.0).abs() < 1e-12); // min(trig[2]=3, hold[3..=5]) = 2
    assert!(res.trace[6] < 0.0); // hold broke at idx 6
}

#[test]
fn max_grid_points_cap_prevents_oom_on_tiny_dt() {
    let mut series = BTreeMap::new();
    let mut s = SignalSeries::new("Sig.A", "");
    s.push(0, 10.0, 10);
    s.push(10_000_000_000, 20.0, 20); // 10 seconds
    series.insert(s.path.clone(), s);

    let opts = EvalOptions {
        dt_ns: 1, // 1 nanosecond would be 10 billion points without cap!
        max_grid_points: 500,
        ..Default::default()
    };
    let grid = EvalGrid::from_series(&series, &opts);
    assert!(grid.len() <= 500);
    assert!(grid.len() >= 2);
}

#[test]
fn non_finite_signal_values_sanitized_without_nan_poisoning() {
    let grid = make_uniform_grid(
        10,
        vec![(
            "x",
            vec![1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 2.0],
        )],
    );
    let opts = EvalOptions::default();
    let f = parse_stl("always[0ms, 20ms] (x <= 5.0)").unwrap();
    let res = evaluate_formula_on_grid(&f, &grid, &opts).unwrap();
    assert!(res.trace.iter().all(|v| v.is_finite()));
    assert_eq!(res.outcome, AssertionOutcome::Pass);
}

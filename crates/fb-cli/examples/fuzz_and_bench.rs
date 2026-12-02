//! Release-mode multi-parser adversarial fuzzing sweep (240,000 hostile inputs across all 16
//! parser groups in Fieldbench) and release performance benchmark suite.

use fb_core::{BusFrame, SimConfig, SplitMix64};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;

fn mutate_bytes(seed_corpus: &[&[u8]], rng: &mut SplitMix64) -> Vec<u8> {
    let base = seed_corpus[(rng.next_u64() as usize) % seed_corpus.len()];
    let mode = rng.next_range(8);
    let mut buf = base.to_vec();
    match mode {
        0 => {
            let n = rng.next_range(256) as usize;
            buf = (0..n).map(|_| rng.next_u32() as u8).collect();
        }
        1 => {
            if !buf.is_empty() {
                let cut = rng.next_range(buf.len() as u64) as usize;
                buf.truncate(cut);
            }
        }
        2 => {
            if !buf.is_empty() {
                let flips = 1 + rng.next_range(8);
                for _ in 0..flips {
                    let idx = (rng.next_u64() as usize) % buf.len();
                    let bit = 1u8 << (rng.next_range(8) as u8);
                    buf[idx] ^= bit;
                }
            }
        }
        3 => {
            let interesting = [
                0x00u8, 0xFF, 0x7F, 0x80, b'"', b'\'', b'\n', b'\r', b'<', b'>', b'{', b'}', b'[',
                b']', b'(', b')', b';', b':', b'\\',
            ];
            if !buf.is_empty() {
                let edits = 1 + rng.next_range(12);
                for _ in 0..edits {
                    let idx = (rng.next_u64() as usize) % buf.len();
                    buf[idx] = interesting[(rng.next_u64() as usize) % interesting.len()];
                }
            }
        }
        4 => {
            let other = seed_corpus[(rng.next_u64() as usize) % seed_corpus.len()];
            let a = if buf.is_empty() {
                0
            } else {
                (rng.next_u64() as usize) % buf.len()
            };
            let b = if other.is_empty() {
                0
            } else {
                (rng.next_u64() as usize) % other.len()
            };
            let mut out = buf[..a].to_vec();
            out.extend_from_slice(&other[b..]);
            out.truncate(4096);
            buf = out;
        }
        5 => {
            let pos = if buf.is_empty() {
                0
            } else {
                (rng.next_u64() as usize) % buf.len()
            };
            let extra: Vec<u8> = (0..1 + rng.next_range(32))
                .map(|_| rng.next_u32() as u8)
                .collect();
            buf.splice(pos..pos, extra);
            buf.truncate(4096);
        }
        6 => {
            let n = 16 + rng.next_range(128) as usize;
            let open = match rng.next_range(4) {
                0 => b'(',
                1 => b'[',
                2 => b'{',
                _ => b'<',
            };
            buf = vec![open; n];
        }
        _ => {
            if buf.len() > 2 {
                let a = (rng.next_u64() as usize) % buf.len();
                let b = a + ((rng.next_u64() as usize) % (buf.len() - a));
                buf.drain(a..b);
            }
        }
    }
    buf
}

fn fuzz_parser<F: Fn(&[u8])>(
    name: &str,
    seeds: &[&[u8]],
    iters: usize,
    rng: &mut SplitMix64,
    f: F,
) {
    let t0 = Instant::now();
    for i in 0..iters {
        let input = mutate_bytes(seeds, rng);
        let res = catch_unwind(AssertUnwindSafe(|| f(&input)));
        if res.is_err() {
            panic!(
                "PANIC in parser '{name}' at iter {i} (input len={}): {:?}",
                input.len(),
                &input[..input.len().min(64)]
            );
        }
    }
    let dt = t0.elapsed();
    let rate = (iters as f64) / dt.as_secs_f64().max(1e-6);
    println!(
        "  [FUZZ PASS] {name:<22} {iters:>6} hostile inputs · 0 panics · {:>5.2}s ({:>8.0} inputs/s)",
        dt.as_secs_f64(),
        rate
    );
}

fn main() {
    println!("=== Fieldbench Release Multi-Parser Adversarial Fuzzing Sweep ===");
    let mut rng = SplitMix64::new(0xF022_F1E1_DBEC);

    let ev_db = fb_sim::ev600::ev600_database();
    let dbc_seed = fb_schema::write_dbc(&ev_db);
    let kcd_seed = fb_schema::kcd::write_kcd(&ev_db);
    let sym_seed = fb_schema::sym::write_sym(&ev_db);
    let arxml_seed = fb_schema::arxml::write_arxml(&ev_db);
    let ldf_seed = "LIN_description_file;\nLIN_protocol_version = \"2.2\";\nLIN_speed = 19.2 kbps;\nNodes { Master: M, 5 ms, 0.1 ms; Slaves: S; }\nSignals { SigA: 8, 0, M, S; }\nFrames { Frm1: 1, M, 2 { SigA, 0; } }\n";
    let odx_seed =
        fb_schema::odx::write_cdd_json(&fb_schema::reference::ev600_reference_database().diag)
            .expect("cdd seed");

    let sim_res = fb_sim::ev600::run_ev600_simulation(
        fb_sim::ev600::Ev600Scenario::NormalDriveCycle,
        SimConfig {
            duration_ms: 500,
            seed: 42,
            ..Default::default()
        },
    )
    .expect("sim 500ms");
    let sim_trace = fb_core::TraceLog::from_frames("sim", sim_res.frames);
    let asc_seed = fb_codec::logs::asc::write_asc(&sim_trace.frames);
    let candump_seed = fb_codec::logs::candump::write_candump(&sim_trace.frames);
    let trc_seed = fb_codec::logs::trc::write_trc(&sim_trace.frames);
    let blf_seed = fb_codec::logs::blf::write_blf(&sim_trace.frames).expect("blf seed");
    let mf4_seed = fb_codec::logs::mf4::write_mf4_can(&sim_trace.frames).expect("mf4 seed");
    let pcapng_seed = fb_codec::logs::pcapng::write_pcapng(&sim_trace.frames);
    let fbt_seed = fb_assert::suite::format_fbt_suite(&fb_assert::suite::ev600_safety_suite());
    let fbs_seed =
        "let c = 0; on start { c = 1; } on message 0x100 { c = c + 1; assert(c > 0, \"ok\"); }";
    let capl_seed = "variables { msTimer t; message 0x100 m; } on start { setTimer(t, 10); } on timer t { m.byte(0) = 1; output(m); }";

    let iters = 15_000usize;

    fuzz_parser(
        "DBC (fb-schema)",
        &[
            dbc_seed.as_bytes(),
            b"BO_ 100 M: 8 N\n SG_ S : 0|8@1+ (1,0) [0|255] \"\" N\n",
        ],
        iters,
        &mut rng,
        |b| {
            if let Ok(s) = std::str::from_utf8(b) {
                let _ = fb_schema::parse_dbc(s);
            }
        },
    );
    fuzz_parser(
        "KCD (fb-schema)",
        &[kcd_seed.as_bytes()],
        iters,
        &mut rng,
        |b| {
            if let Ok(s) = std::str::from_utf8(b) {
                let _ = fb_schema::kcd::parse_kcd(s);
            }
        },
    );
    fuzz_parser(
        "SYM (fb-schema)",
        &[sym_seed.as_bytes()],
        iters,
        &mut rng,
        |b| {
            if let Ok(s) = std::str::from_utf8(b) {
                let _ = fb_schema::sym::parse_sym(s);
            }
        },
    );
    fuzz_parser(
        "ARXML (fb-schema)",
        &[arxml_seed.as_bytes()],
        iters,
        &mut rng,
        |b| {
            if let Ok(s) = std::str::from_utf8(b) {
                let _ = fb_schema::arxml::parse_arxml(s);
            }
        },
    );
    fuzz_parser(
        "LDF (fb-schema)",
        &[ldf_seed.as_bytes()],
        iters,
        &mut rng,
        |b| {
            if let Ok(s) = std::str::from_utf8(b) {
                let _ = fb_schema::ldf::parse_ldf(s);
            }
        },
    );
    fuzz_parser(
        "ODX/CDD (fb-schema)",
        &[odx_seed.as_bytes(), b"<ODX><DIAG-LAYER-CONTAINER/></ODX>"],
        iters,
        &mut rng,
        |b| {
            if let Ok(s) = std::str::from_utf8(b) {
                let _ = fb_schema::odx::parse_cdd_json(s);
                let _ = fb_schema::odx::parse_odx(s);
            }
        },
    );
    fuzz_parser(
        "ASC (fb-codec)",
        &[asc_seed.as_bytes()],
        iters,
        &mut rng,
        |b| {
            if let Ok(s) = std::str::from_utf8(b) {
                let _ = fb_codec::logs::asc::read_asc(s);
            }
        },
    );
    fuzz_parser(
        "Candump (fb-codec)",
        &[candump_seed.as_bytes()],
        iters,
        &mut rng,
        |b| {
            if let Ok(s) = std::str::from_utf8(b) {
                let _ = fb_codec::logs::candump::read_candump(s);
            }
        },
    );
    fuzz_parser(
        "TRC (fb-codec)",
        &[trc_seed.as_bytes()],
        iters,
        &mut rng,
        |b| {
            if let Ok(s) = std::str::from_utf8(b) {
                let _ = fb_codec::logs::trc::read_trc(s);
            }
        },
    );
    fuzz_parser("BLF bin (fb-codec)", &[&blf_seed], iters, &mut rng, |b| {
        let _ = fb_codec::logs::blf::read_blf(b);
    });
    fuzz_parser("MF4 bin (fb-codec)", &[&mf4_seed], iters, &mut rng, |b| {
        let _ = fb_codec::logs::mf4::read_mf4_can(b);
        let _ = fb_codec::logs::mf4::read_mf4_signals(b);
    });
    fuzz_parser(
        "PCAPNG bin (fb-codec)",
        &[&pcapng_seed],
        iters,
        &mut rng,
        |b| {
            let _ = fb_codec::logs::pcapng::read_pcapng(b);
        },
    );
    fuzz_parser(
        "SOMEIP+DoIP (codec)",
        &[
            &[0x00, 0x01, 0x00, 0x02, 0, 0, 0, 8, 0, 1, 0, 1, 1, 1, 0, 0],
            &[
                0x02, 0xFD, 0x80, 0x01, 0, 0, 0, 6, 0x0E, 0x80, 0x0E, 0x00, 0x22, 0xF1,
            ],
        ],
        iters,
        &mut rng,
        |b| {
            let _ = fb_codec::someip::SomeIpPacket::decode(b);
            let _ = fb_codec::someip::DoIpMessage::decode(b);
        },
    );
    fuzz_parser(
        "UDS+OBD+XCP (diag)",
        &[
            &[0x22, 0xF1, 0x90],
            &[0x19, 0x02, 0xFF],
            &[0x36, 0x01, 0xAA, 0xBB],
            &[0x01, 0x0C],
            &[0xFF, 0x00],
        ],
        iters,
        &mut rng,
        |b| {
            let _ = fb_diag::UdsRequest::decode(b);
            let _ = fb_diag::UdsResponse::decode(b);
            let mut ecu = fb_diag::VirtualEcu::ev600_bms();
            let _ = ecu.process_request(b, 1_000_000);
            let mut obd = fb_diag::VirtualObdResponder::ev600_hybrid();
            let _ = obd.process_request(b);
            let mut xcp = fb_diag::XcpSlave::new(0x554, 0x555, 0x1000, 256);
            let _ = xcp.process_cro(b);
        },
    );
    fuzz_parser(
        "FBS+CAPL (fb-sim)",
        &[fbs_seed.as_bytes(), capl_seed.as_bytes()],
        iters,
        &mut rng,
        |b| {
            if let Ok(s) = std::str::from_utf8(b) {
                let _ = fb_sim::fbs_vm::compile_fbs(s);
                let _ = fb_sim::capl::transpile_capl(s);
            }
        },
    );
    fuzz_parser(
        "STL+FBT (fb-assert)",
        &[
            fbt_seed.as_bytes(),
            b"always (rise(BrakePedal > 0.2) -> eventually[0ms, 50ms] (BrakeLight == 1))",
        ],
        iters,
        &mut rng,
        |b| {
            if let Ok(s) = std::str::from_utf8(b) {
                let _ = fb_assert::stl_parser::parse_stl(s);
                let _ = fb_assert::suite::parse_fbt_suite(s);
            }
        },
    );

    let total_fuzz = 16 * iters;
    println!("TOTAL FUZZED: {total_fuzz} hostile inputs across 16 parser groups · 0 PANICS!\n");

    println!("=== Fieldbench Release Performance Benchmarks ===");
    let compiled = fb_codec::bits::CompiledDatabase::compile(&ev_db);
    let mut frames_200k: Vec<BusFrame> = Vec::with_capacity(200_000);
    while frames_200k.len() < 200_000 {
        frames_200k.extend_from_slice(&sim_trace.frames);
    }
    frames_200k.truncate(200_000);
    let t0 = Instant::now();
    let mut decoded_signals = 0usize;
    let mut accum = 0.0f64;
    compiled.decode_frames_streaming(&frames_200k, |_sig_idx, _ts, phys, _raw| {
        decoded_signals += 1;
        accum += phys;
    });
    let dt = t0.elapsed().as_secs_f64();
    std::hint::black_box(accum);
    println!(
        "  [BENCH] Streaming Decode (CompiledDB):   200,000 frames ({decoded_signals} signals) in {:.3}s -> {:.0} frames/s ({:.2}M signals/s)",
        dt,
        200_000.0 / dt,
        (decoded_signals as f64) / dt / 1e6
    );

    let t0 = Instant::now();
    let res_60s = fb_sim::ev600::run_ev600_simulation(
        fb_sim::ev600::Ev600Scenario::NormalDriveCycle,
        SimConfig {
            duration_ms: 60_000,
            seed: 42,
            ..Default::default()
        },
    )
    .expect("sim 60s");
    let trace_60s = fb_core::TraceLog::from_frames("sim", res_60s.frames);
    let dt = t0.elapsed().as_secs_f64();
    println!(
        "  [BENCH] EV-600 6-ECU Twin (60.0s sim):   {} frames in {:.3}s -> {:.1}x real-time",
        trace_60s.frames.len(),
        dt,
        60.0 / dt
    );

    let t0 = Instant::now();
    let blf_bytes = fb_codec::logs::blf::write_blf(&trace_60s.frames).expect("blf write");
    let dt_w = t0.elapsed().as_secs_f64();
    let t1 = Instant::now();
    let blf_back = fb_codec::logs::blf::read_blf(&blf_bytes).expect("blf read");
    let dt_r = t1.elapsed().as_secs_f64();
    assert_eq!(blf_back.frames.len(), trace_60s.frames.len());
    println!(
        "  [BENCH] Binary BLF (zlib):               {} frames ({:.1} KB) write {:.0} f/s · read {:.0} f/s",
        trace_60s.frames.len(),
        blf_bytes.len() as f64 / 1024.0,
        trace_60s.frames.len() as f64 / dt_w,
        trace_60s.frames.len() as f64 / dt_r
    );

    let t0 = Instant::now();
    let mf4_bytes = fb_codec::logs::mf4::write_mf4_can(&trace_60s.frames).expect("mf4 write");
    let dt_w = t0.elapsed().as_secs_f64();
    let t1 = Instant::now();
    let mf4_back = fb_codec::logs::mf4::read_mf4_can(&mf4_bytes).expect("mf4 read");
    let dt_r = t1.elapsed().as_secs_f64();
    assert_eq!(mf4_back.frames.len(), trace_60s.frames.len());
    println!(
        "  [BENCH] Binary ASAM MDF4 (MF4):          {} frames ({:.1} KB) write {:.0} f/s · read {:.0} f/s",
        trace_60s.frames.len(),
        mf4_bytes.len() as f64 / 1024.0,
        trace_60s.frames.len() as f64 / dt_w,
        trace_60s.frames.len() as f64 / dt_r
    );

    let ev600_fbt = r#"
suite "EV-600 60s Benchmark Suite"
assert "Pack Thermal Ceiling" [unit="degC"]: always (BMS_PackStatus.PackTemp <= 60.0)
assert "Thermal Derate Inactive": always (BMS_PackStatus.ThermalDerate == 0)
assert "Cooling & HVIL": always (VCU_ThermalCmd.CoolingFaultFlag == 0 and VCU_ThermalCmd.HVInterlockOk == 1)
assert "SoC Bounds" [unit="%"]: always (BMS_PackStatus.Soc >= 5.0 and BMS_PackStatus.Soc <= 100.0)
assert "HV Bus Voltage" [unit="V"]: always (BMS_PackStatus.PackVoltage >= 500.0 and BMS_PackStatus.PackVoltage <= 720.0)
assert "Cell Imbalance" [unit="V"]: always (BMS_PackStatus.MaxCellVoltage - BMS_PackStatus.MinCellVoltage <= 0.15)
assert "Motor RPM Ceiling" [unit="rpm"]: always (Inverter_Status.MotorRpm <= 14000.0)
assert "Inverter Fault Clear": always (Inverter_Status.FaultCode == 0)
assert "Contactor Closed": always (BMS_PackStatus.ContactorState == 2)
assert "Brake Light Latency": always (rise(VCU_DriveCmd.BrakePedal > 10.0) -> eventually[0ms, 50ms] (ABS_WheelSpeeds.BrakeLightStatus == 1))
assert "Vehicle Speed Ceiling" [unit="km/h"]: always (ABS_WheelSpeeds.VehicleSpeed <= 180.0)
assert "Bus Load Ceiling" [unit="%"]: always (bus_load(0) < 70.0)
assert "VCU Cycle Period": always (cycle_period(0x100) <= 20ms)
assert "VCU Alive Continuity": always (alive_ok(0x100, "AliveCounter"))
assert "BMS Alive Continuity": always (alive_ok(0x110, "AliveCounter"))
"#;
    let suite = fb_assert::suite::parse_fbt_suite(ev600_fbt).expect("ev600 fbt");
    let t0 = Instant::now();
    let rep = fb_assert::suite::run_suite(
        &suite,
        &ev_db,
        &trace_60s,
        &fb_assert::stl_eval::EvalOptions::default(),
    );
    let dt = t0.elapsed().as_secs_f64();
    assert_eq!(
        rep.passed, 15,
        "expected 15/15 EV-600 STL rules passing on 60s normal trace"
    );
    println!(
        "  [BENCH] STL O(N) Suite (15 rules, 60s):  {}/{} pass in {:.3}s ({:.1} ms/rule)",
        rep.passed,
        rep.verdicts.len(),
        dt,
        (dt * 1000.0) / rep.verdicts.len() as f64
    );
}

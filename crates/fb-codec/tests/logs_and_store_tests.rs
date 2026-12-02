use fb_codec::{
    BlfWriteOptions, DoIpMessage, E2eProtector, IsoTpConfig, IsoTpEndpoint, J1939Transport,
    LogFormat, Mf4WriteOptions, MinMaxPyramid, SignalStore, SomeIpPacket, SomeIpSdPayload,
    detect_and_read_log, detect_log_format, encode_frame, read_asc, read_blf, read_candump,
    read_frames_csv, read_jsonl, read_mf4_can, read_mf4_signals, read_pcapng, read_trc, write_asc,
    write_blf, write_blf_with_options, write_candump, write_decoded_csv, write_frames_csv,
    write_jsonl, write_mf4_can, write_mf4_can_with_options, write_mf4_signals,
    write_mf4_signals_with_options, write_pcapng, write_trc, write_trc_v1_1,
};
use fb_core::{
    BusDatabase, BusFrame, E2eConfig, E2eProfile, FrameDir, MessageDef, SignalDef, SignalSeries,
    SplitMix64, TraceLog,
};
use std::collections::BTreeMap;

fn rich_sample_frames() -> Vec<BusFrame> {
    let mut f1 = BusFrame::can(
        10_000_000,
        0,
        0x123,
        &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
    );
    f1.dir = FrameDir::Rx;

    let mut f2 = BusFrame::can_ext(
        25_500_000,
        1,
        0x18FE_F100,
        &[0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02],
    );
    f2.dir = FrameDir::Tx;

    let mut f3 = BusFrame::can_fd(
        50_125_000,
        0,
        0x345,
        false,
        true,
        &(0..24u8).collect::<Vec<_>>(),
    );
    f3.dir = FrameDir::Rx;

    let mut f4 = BusFrame::can_fd(
        100_000_000,
        1,
        0x1ABC_DE01,
        true,
        true,
        &(0..64u8)
            .map(|i| i.wrapping_mul(7).wrapping_add(3))
            .collect::<Vec<_>>(),
    );
    f4.esi = true;
    f4.dir = FrameDir::Tx;

    let mut f5 = BusFrame::can(120_000_000, 0, 0x200, &[]);
    f5.rtr = true;
    f5.len = 4;
    f5.dir = FrameDir::Rx;

    let mut f6 = BusFrame::can_fd(
        150_750_000,
        0,
        0x7E8,
        false,
        false,
        &[
            0x00, 0x0C, 0x62, 0xF1, 0x90, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ],
    );
    f6.dir = FrameDir::Rx;

    vec![f1, f2, f3, f4, f5, f6]
}

fn assert_frames_match(actual: &[BusFrame], expected: &[BusFrame], ts_tol_ns: u64) {
    assert_eq!(actual.len(), expected.len(), "frame count mismatch");
    for (i, (a, e)) in actual.iter().zip(expected.iter()).enumerate() {
        let dt = a.timestamp_ns.abs_diff(e.timestamp_ns);
        assert!(
            dt <= ts_tol_ns,
            "frame {} timestamp mismatch: {} vs {} (diff {})",
            i,
            a.timestamp_ns,
            e.timestamp_ns,
            dt
        );
        assert_eq!(a.channel, e.channel, "frame {} channel", i);
        assert_eq!(a.id, e.id, "frame {} id", i);
        assert_eq!(a.extended, e.extended, "frame {} extended", i);
        assert_eq!(a.fd, e.fd, "frame {} fd", i);
        assert_eq!(a.brs, e.brs, "frame {} brs", i);
        assert_eq!(a.esi, e.esi, "frame {} esi", i);
        assert_eq!(a.rtr, e.rtr, "frame {} rtr", i);
        assert_eq!(a.dir, e.dir, "frame {} dir", i);
        assert_eq!(a.len, e.len, "frame {} len", i);
        if !e.rtr {
            assert_eq!(a.payload(), e.payload(), "frame {} payload", i);
        }
    }
}

// ============================================================================
// Log Format Lossless Round-Trip Tests
// ============================================================================

#[test]
fn asc_roundtrip_classic_fd_ext_rtr_and_errorframe() {
    let mut frames = rich_sample_frames();
    let mut err = BusFrame::can(160_000_000, 0, 0, &[]);
    err.error_frame = true;
    frames.push(err);

    let text = write_asc(&frames);
    let parsed = read_asc(&text).unwrap();
    assert_eq!(parsed.frames.len(), frames.len());
    assert_frames_match(&parsed.frames[..6], &frames[..6], 1_000);
    assert!(parsed.frames[6].error_frame);
}

#[test]
fn asc_relative_timestamps_and_decimal_base() {
    let asc = "\
date Thu Jan 01 00:00:00.000 1970
base dec  timestamps relative
internal events logged
0.010000 1  256             Rx   d 4 10 20 30 40
0.025000 1  256             Tx   d 2 100 200
";
    let log = read_asc(asc).unwrap();
    assert_eq!(log.frames.len(), 2);
    assert_eq!(log.frames[0].timestamp_ns, 10_000_000);
    assert_eq!(log.frames[0].id, 256);
    assert_eq!(log.frames[0].payload(), &[10, 20, 30, 40]);
    assert_eq!(log.frames[1].timestamp_ns, 35_000_000); // relative cumulative!
    assert_eq!(log.frames[1].dir, FrameDir::Tx);
    assert_eq!(log.frames[1].payload(), &[100, 200]);
}

#[test]
fn candump_roundtrip_classic_fd_ext_rtr_and_unix_epoch_precision() {
    let mut frames = rich_sample_frames();
    for f in &mut frames {
        f.timestamp_ns += 1_700_000_000_000_000_000;
    }
    let text = write_candump(&frames);
    let parsed = read_candump(&text).unwrap();
    assert_frames_match(&parsed.frames, &frames, 1_000);
}

#[test]
fn trc_v2_1_roundtrip_classic_and_can_fd() {
    let frames = rich_sample_frames();
    let text = write_trc(&frames);
    let parsed = read_trc(&text).unwrap();
    assert_frames_match(&parsed.frames, &frames, 1_000);
}

#[test]
fn trc_v1_1_roundtrip_classic_frames() {
    let frames: Vec<BusFrame> = rich_sample_frames()
        .into_iter()
        .filter(|f| !f.fd)
        .map(|mut f| {
            f.channel = 0; // TRC v1.1 has no bus column
            f
        })
        .collect();
    let text = write_trc_v1_1(&frames);
    let parsed = read_trc(&text).unwrap();
    assert_frames_match(&parsed.frames, &frames, 1_000);
}

#[test]
fn trc_v1_0_and_v1_3_reader_support() {
    let trc10 = "\
; v1.0 legacy
     1)    12.5 0123 4 11 22 33 44
     2)    25.0 FFFFFFFF 0
";
    let l10 = read_trc(trc10).unwrap();
    assert_eq!(l10.frames.len(), 1);
    assert_eq!(l10.frames[0].id, 0x123);
    assert_eq!(l10.frames[0].timestamp_ns, 12_500_000);
    assert_eq!(l10.frames[0].payload(), &[0x11, 0x22, 0x33, 0x44]);

    let trc13 = "\
;$FILEVERSION=1.3
;$STARTTIME=25569.0
     1) 10.000 2 Tx 18FEF100 - 3 AA BB CC
";
    let l13 = read_trc(trc13).unwrap();
    assert_eq!(l13.frames.len(), 1);
    assert_eq!(l13.frames[0].channel, 1);
    assert_eq!(l13.frames[0].dir, FrameDir::Tx);
    assert!(l13.frames[0].extended);
    assert_eq!(l13.frames[0].id, 0x18FE_F100);
}

#[test]
fn blf_roundtrip_zlib_compressed_lossless() {
    let mut frames = rich_sample_frames();
    let mut err = BusFrame::can(175_000_000, 1, 0x111, &[0xEE, 0xFF]);
    err.error_frame = true;
    frames.push(err);

    let bytes = write_blf(&frames).unwrap();
    assert_eq!(&bytes[0..4], b"LOGG");
    let parsed = read_blf(&bytes).unwrap();
    assert_frames_match(&parsed.frames[..6], &frames[..6], 0);
    assert!(parsed.frames[6].error_frame);
    assert_eq!(parsed.frames[6].id, 0x111);
}

#[test]
fn blf_roundtrip_uncompressed_and_fd64_variants() {
    let frames = rich_sample_frames();

    let raw_uncomp = write_blf_with_options(
        &frames,
        BlfWriteOptions {
            compress: false,
            compression_level: 0,
            use_fd_64: false,
        },
    )
    .unwrap();
    assert_frames_match(&read_blf(&raw_uncomp).unwrap().frames, &frames, 0);

    let raw_fd64 = write_blf_with_options(
        &frames,
        BlfWriteOptions {
            compress: true,
            compression_level: 6,
            use_fd_64: true,
        },
    )
    .unwrap();
    assert_frames_match(&read_blf(&raw_fd64).unwrap().frames, &frames, 0);
}

#[test]
fn blf_multi_container_split_object_over_128kib_and_unix_epoch_systemtime() {
    // 2,400 CAN-FD frames (~278 KiB uncompressed) forces 3 LOG_CONTAINER blocks with split inner objects!
    let base_epoch = 1_735_689_600_000_000_000u64; // 2025-01-01T00:00:00Z
    let frames: Vec<BusFrame> = (0..2_400u64)
        .map(|i| {
            let mut data = [0u8; 64];
            data[0..8].copy_from_slice(&i.to_le_bytes());
            data[63] = (i & 0xFF) as u8;
            BusFrame::can_fd(
                base_epoch + i * 1_000_000,
                (i % 2) as u8,
                0x100 + ((i % 16) as u32),
                false,
                true,
                &data,
            )
        })
        .collect();

    let bytes = write_blf(&frames).unwrap();
    let parsed = read_blf(&bytes).unwrap();
    assert_eq!(parsed.frames.len(), frames.len());
    assert_eq!(parsed.metadata.start_epoch_ns, base_epoch);
    assert_frames_match(&parsed.frames, &frames, 0);
}

#[test]
fn mf4_can_roundtrip_uncompressed_dt_and_compressed_dz() {
    let frames = rich_sample_frames();

    let dt_bytes = write_mf4_can(&frames).unwrap();
    assert_eq!(&dt_bytes[0..8], b"MDF     ");
    let parsed_dt = read_mf4_can(&dt_bytes).unwrap();
    assert_frames_match(&parsed_dt.frames, &frames, 100);

    let dz_bytes = write_mf4_can_with_options(
        &frames,
        Mf4WriteOptions {
            compress: true,
            compression_level: 6,
        },
    )
    .unwrap();
    assert!(dz_bytes.windows(4).any(|w| w == b"##DZ"));
    let parsed_dz = read_mf4_can(&dz_bytes).unwrap();
    assert_frames_match(&parsed_dz.frames, &frames, 100);
}

#[test]
fn mf4_signals_roundtrip_multi_timebase_dt_and_dz() {
    let mut s1 = SignalSeries::new("Motor.RPM", "rpm");
    let mut s2 = SignalSeries::new("Motor.Current", "A");
    let mut s3 = SignalSeries::new("Pack.SoC", "%");
    for i in 0..50u64 {
        s1.push(i * 10_000_000, 500.0 + (i as f64) * 50.0, i as i64);
        s2.push(i * 10_000_000, -10.5 + (i as f64) * 1.25, i as i64);
    }
    for i in 0..20u64 {
        s3.push(i * 50_000_000, 95.0 - (i as f64) * 0.5, i as i64);
    }
    let input = vec![s1, s2, s3];

    for &compress in &[false, true] {
        let bytes = write_mf4_signals_with_options(
            &input,
            Mf4WriteOptions {
                compress,
                compression_level: 6,
            },
        )
        .unwrap();
        let back = read_mf4_signals(&bytes).unwrap();
        assert_eq!(back.len(), 3);
        for (a, e) in back.iter().zip(input.iter()) {
            assert_eq!(a.path, e.path);
            assert_eq!(a.unit, e.unit);
            assert_eq!(a.len(), e.len());
            for (v1, v2) in a.values.iter().zip(e.values.iter()) {
                assert!((v1 - v2).abs() < 1e-12);
            }
            for (t1, t2) in a.timestamps_ns.iter().zip(e.timestamps_ns.iter()) {
                assert!(t1.abs_diff(*t2) <= 10);
            }
        }
    }

    // Default convenience helper
    let plain = write_mf4_signals(&input).unwrap();
    assert_eq!(read_mf4_signals(&plain).unwrap().len(), 3);
}

#[test]
fn pcapng_roundtrip_classic_and_can_fd_exact_nanoseconds() {
    let mut frames = rich_sample_frames();
    let mut err = BusFrame::can(199_999_999, 0, 0x080, &[1, 2, 3, 4]);
    err.error_frame = true;
    frames.push(err);

    let bytes = write_pcapng(&frames);
    let parsed = read_pcapng(&bytes).unwrap();
    assert_frames_match(&parsed.frames[..6], &frames[..6], 0);
    assert!(parsed.frames[6].error_frame);
    assert_eq!(parsed.frames[6].timestamp_ns, 199_999_999);
}

#[test]
fn csv_decoded_csv_and_jsonl_roundtrip() {
    let frames = rich_sample_frames();

    let csv = write_frames_csv(&frames);
    assert_frames_match(&read_frames_csv(&csv).unwrap().frames, &frames, 0);

    let jsonl = write_jsonl(&frames).unwrap();
    assert_frames_match(&read_jsonl(&jsonl).unwrap().frames, &frames, 0);

    // Wide-table decoded CSV (ZOH and sparse)
    let mut db = BusDatabase::default();
    let mut m1 = MessageDef::new(0x123, "Engine", 8);
    m1.signals.push(SignalDef::new("Speed", 0, 16));
    let mut m2 = MessageDef::new(0x345, "Battery", 24);
    m2.is_fd = true;
    m2.signals.push(SignalDef::new("PackV", 0, 16));
    db.messages = vec![m1, m2];

    let zoh_csv = write_decoded_csv(&db, &frames, true);
    assert!(zoh_csv.starts_with("timestamp_ns,timestamp_s,Battery.PackV,Engine.Speed\n"));
    let lines: Vec<&str> = zoh_csv.lines().collect();
    assert_eq!(lines.len(), 3); // header + 2 timestamps (10ms, 50.125ms)
    // ZOH row 2 retains Engine.Speed from row 1
    assert!(!lines[2].ends_with(','));

    let sparse_csv = write_decoded_csv(&db, &frames, false);
    assert!(sparse_csv.lines().nth(2).unwrap().ends_with(','));
}

#[test]
fn detect_log_format_and_auto_read_all_8_formats() {
    let frames = rich_sample_frames();

    let samples: Vec<(LogFormat, &str, Vec<u8>)> = vec![
        (LogFormat::Asc, "a.asc", write_asc(&frames).into_bytes()),
        (
            LogFormat::Candump,
            "a.log",
            write_candump(&frames).into_bytes(),
        ),
        (LogFormat::Trc, "a.trc", write_trc(&frames).into_bytes()),
        (LogFormat::Blf, "a.blf", write_blf(&frames).unwrap()),
        (LogFormat::Mf4, "a.mf4", write_mf4_can(&frames).unwrap()),
        (LogFormat::Pcapng, "a.pcapng", write_pcapng(&frames)),
        (
            LogFormat::Csv,
            "a.csv",
            write_frames_csv(&frames).into_bytes(),
        ),
        (
            LogFormat::Jsonl,
            "a.jsonl",
            write_jsonl(&frames).unwrap().into_bytes(),
        ),
    ];

    for (expected_fmt, name, bytes) in samples {
        // Must detect purely from content/magic bytes even WITHOUT a filename hint!
        assert_eq!(detect_log_format(None, &bytes), Some(expected_fmt));
        let log = detect_and_read_log(Some(name), &bytes).unwrap();
        assert_eq!(
            log.frames.len(),
            frames.len(),
            "auto-read {:?}",
            expected_fmt
        );
    }
}

// ============================================================================
// Columnar SignalStore & MinMaxPyramid Tests
// ============================================================================

#[test]
fn minmax_pyramid_matches_bruteforce_exactly_over_50k_samples() {
    let mut rng = SplitMix64::new(0x51A1_5000);
    let n = 50_000usize;
    let mut series = SignalSeries::new("Osc.Wave", "V");
    for i in 0..n {
        let base = ((i as f64) * 0.017).sin() * 100.0;
        // Inject sharp narrow spikes that naive downsampling would miss
        let spike = if i % 4093 == 137 {
            999.5
        } else if i % 3989 == 211 {
            -888.25
        } else {
            (rng.next_f64() - 0.5) * 4.0
        };
        series.push((i as u64) * 100_000, base + spike, i as i64);
    }

    let pyramid = MinMaxPyramid::build(&series.values);
    assert!(pyramid.level_count() >= 2); // 50,000 / 64 = 781; 781 / 64 = 12

    // 200 random index slices: pyramid MUST equal brute-force linear scan bit-for-bit!
    for _ in 0..200 {
        let a = rng.next_range(n as u64) as usize;
        let b = rng.next_range(n as u64) as usize;
        let (lo, hi) = if a < b {
            (a, b)
        } else {
            (b, a + 1).min((n - 1, n))
        };
        let (p_min, p_max) = pyramid.range_minmax(&series.values, lo, hi).unwrap();
        let mut bf_min = f64::INFINITY;
        let mut bf_max = f64::NEG_INFINITY;
        for &v in &series.values[lo..hi] {
            if v < bf_min {
                bf_min = v;
            }
            if v > bf_max {
                bf_max = v;
            }
        }
        assert_eq!(p_min, bf_min, "min mismatch on [{}..{})", lo, hi);
        assert_eq!(p_max, bf_max, "max mismatch on [{}..{})", lo, hi);
    }

    // ColumnarSignal::query_minmax must preserve exact buckets identical to SignalSeries::downsample_minmax
    let col = fb_codec::ColumnarSignal::from_series(series.clone());
    let q_pyr = col.query_minmax(0, ((n - 1) as u64) * 100_000, 128);
    let q_ref = series.downsample_minmax(0, ((n - 1) as u64) * 100_000, 128);
    assert_eq!(q_pyr.len(), q_ref.len());
    for (a, b) in q_pyr.iter().zip(q_ref.iter()) {
        assert_eq!(a.min, b.min);
        assert_eq!(a.max, b.max);
        assert_eq!(a.first, b.first);
        assert_eq!(a.last, b.last);
        assert_eq!(a.count, b.count);
    }
}

#[test]
fn signal_store_cycle_jitter_e2e_bus_load_and_mf4_export() {
    let mut db = BusDatabase {
        nominal_bitrate: 500_000,
        ..Default::default()
    };
    let mut msg = MessageDef::new(0x120, "Chassis", 8);
    msg.cycle_time_ms = Some(10); // expect 10ms period
    msg.e2e = Some(E2eConfig {
        profile: E2eProfile::Profile01,
        data_id: 0x0120,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 8,
        data_length_bytes: Some(8),
        max_delta_counter: 1,
    });
    let mut yaw = SignalDef::new("YawRate", 16, 16);
    yaw.factor = 0.01;
    yaw.unit = "deg/s".into();
    msg.signals.push(yaw);
    db.messages.push(msg.clone());

    let mut prot = E2eProtector::new(msg.e2e.clone().unwrap());
    let mut frames = Vec::new();
    let mut ts = 0u64;
    for i in 0..150u64 {
        let mut vals = BTreeMap::new();
        vals.insert("YawRate".into(), (i as f64) * 0.5);
        let mut f = encode_frame(&msg, &vals, ts, 0).unwrap();
        prot.protect(&mut f.data[..8]).unwrap();
        // Inject 1 E2E CRC fault at frame 50 and 1 cycle violation (25ms gap) at frame 20
        if i == 50 {
            f.data[7] ^= 0x80;
        }
        frames.push(f);
        ts += if i == 20 { 25_000_000 } else { 10_000_000 };
    }

    let trace = TraceLog::from_frames("sim", frames);
    let store = SignalStore::from_trace(&db, &trace);

    assert_eq!(store.signal_count(), 1);
    assert_eq!(store.signal_paths(), vec!["Chassis.YawRate"]);
    assert!((store.value_at_ns("Chassis.YawRate", 50_000_000).unwrap() - 2.5).abs() < 1e-6);

    let buckets = store.query_minmax("Chassis.YawRate", 0, ts, 10);
    assert_eq!(buckets.len(), 10);

    let id_st = &store.id_stats()[0];
    assert_eq!(id_st.count, 150);
    assert_eq!(id_st.cycle_violations, 1);
    // With max_delta_counter=1: frame 50 is CrcError (last_counter stays at frame 49),
    // so frame 51 sees delta=2 (WrongSequence) -> 148 OK, 2 errors.
    assert_eq!(id_st.e2e_ok_count, 148);
    assert_eq!(id_st.e2e_error_count, 2);
    assert!(id_st.jitter_std_ns.unwrap() > 0.0);

    // With max_delta_counter=2: frame 51 (delta=2 after bad-CRC frame 50) recovers -> 149 OK, 1 error.
    let mut db2 = db.clone();
    db2.messages[0].e2e.as_mut().unwrap().max_delta_counter = 2;
    let store2 = SignalStore::from_trace(&db2, &trace);
    assert_eq!(store2.id_stats()[0].e2e_ok_count, 149);
    assert_eq!(store2.id_stats()[0].e2e_error_count, 1);

    let bus = store.bus_stats();
    assert_eq!(bus.total_frames, 150);
    assert!(bus.avg_bus_load_pct > 1.0 && bus.avg_bus_load_pct < 10.0);
    assert!(bus.peak_1s_bus_load_pct >= bus.avg_bus_load_pct);

    // Export store directly to compressed MF4 and read back
    let mf4 = store
        .export_mf4(Mf4WriteOptions {
            compress: true,
            compression_level: 6,
        })
        .unwrap();
    let read_back = read_mf4_signals(&mf4).unwrap();
    assert_eq!(read_back.len(), 1);
    assert_eq!(read_back[0].path, "Chassis.YawRate");
    assert_eq!(read_back[0].len(), 150);
}

// ============================================================================
// Hostile / Malformed Input Fuzzing Suite (1,000+ mutated inputs -> zero panics/OOMs!)
// ============================================================================

#[test]
fn hostile_fuzz_1000_mutated_binary_and_text_inputs_zero_panics() {
    let mut rng = SplitMix64::new(0xBAD_F00D_9999);
    let seed_frames = rich_sample_frames();
    let seed_blf = write_blf(&seed_frames).unwrap();
    let seed_mf4 = write_mf4_can(&seed_frames).unwrap();
    let seed_pcap = write_pcapng(&seed_frames);
    let seed_asc = write_asc(&seed_frames).into_bytes();
    let seed_trc = write_trc(&seed_frames).into_bytes();
    let seed_cd = write_candump(&seed_frames).into_bytes();

    let corpus: [&[u8]; 6] = [
        &seed_blf, &seed_mf4, &seed_pcap, &seed_asc, &seed_trc, &seed_cd,
    ];

    let mut isotp = IsoTpEndpoint::new(IsoTpConfig::can_fd(0x7E0, 0x7E8, 64));
    let mut j1939 = J1939Transport::node(0x20, 4);

    for iter in 0..1_000usize {
        let mut blob: Vec<u8> = if iter % 3 == 0 {
            // Pure random bytes (0..=256 bytes)
            let len = rng.next_range(257) as usize;
            (0..len).map(|_| rng.next_u32() as u8).collect()
        } else {
            // Mutate a valid seed file (truncate, flip bytes, inject 0xFF lengths)
            let base = corpus[iter % corpus.len()];
            let mut v = base.to_vec();
            let mutations = (rng.next_range(8) + 1) as usize;
            for _ in 0..mutations {
                if !v.is_empty() {
                    let pos = rng.next_range(v.len() as u64) as usize;
                    match rng.next_range(3) {
                        0 => v[pos] ^= (1u8) << rng.next_range(8),
                        1 => v[pos] = 0xFF,
                        _ => v[pos] = 0x00,
                    }
                }
            }
            if rng.next_bool(0.35) && !v.is_empty() {
                let new_len = rng.next_range(v.len() as u64) as usize;
                v.truncate(new_len);
            }
            v
        };

        // Feed mutated bytes into every binary & text parser — MUST NOT panic or OOM!
        let _ = read_blf(&blob);
        let _ = read_mf4_can(&blob);
        let _ = read_mf4_signals(&blob);
        let _ = read_pcapng(&blob);
        let _ = detect_and_read_log(None, &blob);
        let _ = SomeIpPacket::decode(&blob);
        let _ = SomeIpSdPayload::decode(&blob);
        let _ = DoIpMessage::decode(&blob);

        let text = String::from_utf8_lossy(&blob);
        let _ = read_asc(&text);
        let _ = read_candump(&text);
        let _ = read_trc(&text);
        let _ = read_frames_csv(&text);
        let _ = read_jsonl(&text);

        // Feed random/malformed CAN frames into ISO-TP and J1939 transport state machines
        blob.truncate(64);
        let f_isotp = BusFrame::can_fd((iter as u64) * 1_000, 0, 0x7E8, false, true, &blob);
        let _ = isotp.on_frame(&f_isotp, (iter as u64) * 1_000);
        let _ = isotp.poll((iter as u64) * 1_000 + 500);

        let f_j1939 = BusFrame::can_ext(
            (iter as u64) * 1_000,
            0,
            0x1CEC_2000 | ((iter & 0xFF) as u32),
            &blob[..blob.len().min(8)],
        );
        let _ = j1939.on_frame(&f_j1939, (iter as u64) * 1_000);
        let _ = j1939.poll((iter as u64) * 1_000 + 500);
    }
}

#[test]
fn asc_canfd_symbolic_name_and_errorframe_line() {
    let asc = "\
date Thu Jan 01 00:00:00.000 1970
base hex timestamps absolute
internal events logged
0.005000 CANFD 1 Rx 345 MotorTelemetry 1 0 9 12 01 02 03 04 05 06 07 08 09 0A 0B 0C 0 0 3000 0 0 0 0 0
0.010000 CANFD 2 Tx ErrorFrame
";
    let log = read_asc(asc).unwrap();
    assert_eq!(log.frames.len(), 2);
    assert!(log.frames[0].fd && log.frames[0].brs && !log.frames[0].esi);
    assert_eq!(log.frames[0].id, 0x345);
    assert_eq!(log.frames[0].len, 12);
    assert_eq!(log.frames[0].payload()[11], 0x0C);
    assert!(log.frames[1].error_frame && log.frames[1].channel == 1);
}

#[test]
fn candump_vcan_without_direction_and_errorframe() {
    let cd = "\
(0.001000) vcan2 123#01020304
(0.002000) can0 20000080#
(0.003000) can1 18FEF100#R8 T
";
    let log = read_candump(cd).unwrap();
    assert_eq!(log.frames.len(), 3);
    assert_eq!(log.frames[0].channel, 2);
    assert_eq!(log.frames[0].dir, FrameDir::Rx);
    assert!(log.frames[1].error_frame);
    assert!(log.frames[2].rtr && log.frames[2].extended && log.frames[2].len == 8);
}

#[test]
fn pcapng_big_endian_shb_and_microsecond_default_tsresol() {
    // Hand-craft a minimal big-endian PCAPNG (SHB + IDB default tsresol=6 us + EPB classic 16B)
    let mut b = Vec::new();
    // SHB (28 bytes, BE)
    b.extend_from_slice(&0x0A0D_0D0Au32.to_be_bytes());
    b.extend_from_slice(&28u32.to_be_bytes());
    b.extend_from_slice(&0x1A2B_3C4Du32.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(&(-1i64).to_be_bytes());
    b.extend_from_slice(&28u32.to_be_bytes());

    // IDB (20 bytes, BE, LINKTYPE_CAN_SOCKETCAN = 227, no tsresol option -> default 10^-6 s)
    b.extend_from_slice(&1u32.to_be_bytes());
    b.extend_from_slice(&20u32.to_be_bytes());
    b.extend_from_slice(&227u16.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(&72u32.to_be_bytes());
    b.extend_from_slice(&20u32.to_be_bytes());

    // EPB (8 + 20 + 16 + 4 = 48 bytes, BE, ts = 12345 us = 12_345_000 ns)
    b.extend_from_slice(&6u32.to_be_bytes());
    b.extend_from_slice(&48u32.to_be_bytes());
    b.extend_from_slice(&0u32.to_be_bytes()); // iface 0
    b.extend_from_slice(&0u32.to_be_bytes()); // ts_hi
    b.extend_from_slice(&12_345u32.to_be_bytes()); // ts_lo (us)
    b.extend_from_slice(&16u32.to_be_bytes()); // cap_len
    b.extend_from_slice(&16u32.to_be_bytes()); // orig_len
    // SocketCAN classic 16B: big-endian id=0x321, len=3, data=[0xDE,0xAD,0xBE]
    b.extend_from_slice(&0x0000_0321u32.to_be_bytes());
    b.extend_from_slice(&[3, 0, 0, 0, 0xDE, 0xAD, 0xBE, 0, 0, 0, 0, 0]);
    b.extend_from_slice(&48u32.to_be_bytes());

    let log = read_pcapng(&b).unwrap();
    assert_eq!(log.frames.len(), 1);
    assert_eq!(log.frames[0].timestamp_ns, 12_345_000);
    assert_eq!(log.frames[0].id, 0x321);
    assert_eq!(log.frames[0].payload(), &[0xDE, 0xAD, 0xBE]);
}

#[test]
fn blf_header_v2_time_ten_mics_and_can_message2_reader() {
    // Construct a minimal BLF with uncompressed container holding a V2 header + TIME_TEN_MICS + CAN_MESSAGE2 (type 86)
    let mut inner = Vec::new();
    let header_size = 16u16 + 24u16; // V2 header = 40 bytes
    let payload_len = 32usize; // CAN_MESSAGE2 = 16 base + 16 extra
    let obj_size = (header_size as usize + payload_len) as u32;
    inner.extend_from_slice(b"LOBJ");
    inner.extend_from_slice(&header_size.to_le_bytes());
    inner.extend_from_slice(&2u16.to_le_bytes()); // header_version = 2
    inner.extend_from_slice(&obj_size.to_le_bytes());
    inner.extend_from_slice(&86u32.to_le_bytes()); // CAN_MESSAGE2
    // OBJ_HEADER_V2 (24B): flags=1 (TIME_TEN_MICS), ts_status=0, pad=0, obj_ver=0, ts=500 (500 * 10us = 5ms), orig_ts=0
    inner.extend_from_slice(&1u32.to_le_bytes());
    inner.extend_from_slice(&[0u8; 4]);
    inner.extend_from_slice(&500u64.to_le_bytes());
    inner.extend_from_slice(&0u64.to_le_bytes());
    // CAN_MESSAGE2 payload: ch=2 (ch 1), flags=1 (Tx), dlc=4, id=0x456, data=[1,2,3,4,0,0,0,0] + 16 extra bytes
    inner.extend_from_slice(&2u16.to_le_bytes());
    inner.push(0x01); // TX
    inner.push(4);
    inner.extend_from_slice(&0x456u32.to_le_bytes());
    inner.extend_from_slice(&[1, 2, 3, 4, 0, 0, 0, 0]);
    inner.extend_from_slice(&[0u8; 16]);

    let mut blf = vec![0u8; 144];
    blf[0..4].copy_from_slice(b"LOGG");
    blf[4..8].copy_from_slice(&144u32.to_le_bytes());
    let cont_size = (16 + 16 + inner.len()) as u32;
    blf.extend_from_slice(b"LOBJ");
    blf.extend_from_slice(&16u16.to_le_bytes());
    blf.extend_from_slice(&1u16.to_le_bytes());
    blf.extend_from_slice(&cont_size.to_le_bytes());
    blf.extend_from_slice(&10u32.to_le_bytes()); // LOG_CONTAINER
    blf.extend_from_slice(&0u16.to_le_bytes()); // NO_COMPRESSION
    blf.extend_from_slice(&[0u8; 6]);
    blf.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    blf.extend_from_slice(&[0u8; 4]);
    blf.extend_from_slice(&inner);

    let log = read_blf(&blf).unwrap();
    assert_eq!(log.frames.len(), 1);
    assert_eq!(log.frames[0].timestamp_ns, 5_000_000);
    assert_eq!(log.frames[0].channel, 1);
    assert_eq!(log.frames[0].dir, FrameDir::Tx);
    assert_eq!(log.frames[0].id, 0x456);
    assert_eq!(log.frames[0].payload(), &[1, 2, 3, 4]);
}

#[test]
fn signal_store_empty_and_unknown_frames_safe() {
    let db = BusDatabase::default();
    let empty = SignalStore::from_frames(&db, &[]);
    assert_eq!(empty.signal_count(), 0);
    assert_eq!(empty.bus_stats().total_frames, 0);
    assert!(empty.query_minmax("Missing.Sig", 0, 100, 10).is_empty());

    let unknown = vec![BusFrame::can(1000, 0, 0x777, &[1, 2, 3, 4])];
    let store = SignalStore::from_frames(&db, &unknown);
    assert_eq!(store.signal_count(), 0);
    assert_eq!(store.id_stats().len(), 1);
    assert_eq!(store.id_stats()[0].message_name, None);
}

#[test]
fn minmax_pyramid_small_and_single_sample_edge_cases() {
    let single = vec![42.5];
    let p1 = MinMaxPyramid::build(&single);
    assert_eq!(p1.level_count(), 0);
    assert_eq!(p1.range_minmax(&single, 0, 1), Some((42.5, 42.5)));
    assert_eq!(p1.range_minmax(&single, 1, 1), None);

    let medium: Vec<f64> = (0..130).map(|i| (i as f64) - 50.0).collect();
    let p2 = MinMaxPyramid::build(&medium);
    assert_eq!(p2.level_count(), 1);
    assert_eq!(p2.range_minmax(&medium, 0, 130), Some((-50.0, 79.0)));
    assert_eq!(p2.range_minmax(&medium, 10, 120), Some((-40.0, 69.0)));
}

#[test]
fn detect_log_format_extension_fallback_and_unknown() {
    assert_eq!(
        detect_log_format(Some("capture.blf"), b"xxx"),
        Some(LogFormat::Blf)
    );
    assert_eq!(
        detect_log_format(Some("capture.mf4"), b"xxx"),
        Some(LogFormat::Mf4)
    );
    assert_eq!(
        detect_log_format(Some("capture.pcapng"), b"xxx"),
        Some(LogFormat::Pcapng)
    );
    assert_eq!(
        detect_log_format(Some("capture.asc"), b"xxx"),
        Some(LogFormat::Asc)
    );
    assert_eq!(
        detect_log_format(Some("capture.trc"), b"xxx"),
        Some(LogFormat::Trc)
    );
    assert_eq!(
        detect_log_format(Some("capture.log"), b"xxx"),
        Some(LogFormat::Candump)
    );
    assert_eq!(
        detect_log_format(Some("capture.csv"), b"xxx"),
        Some(LogFormat::Csv)
    );
    assert_eq!(
        detect_log_format(Some("capture.jsonl"), b"xxx"),
        Some(LogFormat::Jsonl)
    );
    assert_eq!(detect_log_format(Some("capture.bin"), b"xxx"), None);
    assert!(detect_and_read_log(Some("capture.bin"), b"xxx").is_err());
}

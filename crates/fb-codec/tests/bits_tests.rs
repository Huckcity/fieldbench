use fb_codec::{
    CompiledDatabase, E2eCheckStatus, E2eChecker, E2eProtector, EncodeMode, check_signal_range,
    decode_frame, decode_frame_with_e2e, decode_frame_with_e2e_stateless, decode_frame_with_msg,
    decode_signal, encode_frame, encode_frame_with_mode, encode_signal, encode_signal_with_mode,
    extract_signal_series, pack_raw_u64, sign_extend, unpack_raw_u64,
};
use fb_core::{
    BusDatabase, BusFrame, ByteOrder, E2eConfig, E2eProfile, MessageDef, MuxRole, SignalDef,
    SplitMix64, ValueType,
};
use std::collections::BTreeMap;
use std::time::Instant;

/// Bit-by-bit reference unpacker used to cross-verify our word-level u128 fast path.
fn ref_unpack_raw(data: &[u8], sig: &SignalDef) -> u64 {
    let mut raw = 0u64;
    match sig.byte_order {
        ByteOrder::LittleEndian => {
            for i in 0..sig.bit_length {
                let pos = sig.start_bit as usize + i as usize;
                let bit = ((data[pos / 8] >> (pos % 8)) & 1) as u64;
                raw |= bit << i;
            }
        }
        ByteOrder::BigEndian => {
            let mut byte = (sig.start_bit / 8) as usize;
            let mut bit = (sig.start_bit % 8) as i8;
            for _ in 0..sig.bit_length {
                let b = ((data[byte] >> (bit as u8)) & 1) as u64;
                raw = (raw << 1) | b;
                if bit == 0 {
                    byte += 1;
                    bit = 7;
                } else {
                    bit -= 1;
                }
            }
        }
    }
    raw
}

fn bit_mask(len: u16) -> u64 {
    if len >= 64 {
        u64::MAX
    } else {
        (1u64 << len) - 1
    }
}

#[test]
fn property_random_2500_bit_pack_unpack_invertible_and_zero_bleed() {
    let mut rng = SplitMix64::new(0xFB_C0DE_2026);
    let dlcs = [8usize, 12, 16, 20, 24, 32, 48, 64];

    for case in 0..2500usize {
        let dlc = dlcs[rng.next_range(dlcs.len() as u64) as usize];
        let byte_order = if rng.next_bool(0.5) {
            ByteOrder::LittleEndian
        } else {
            ByteOrder::BigEndian
        };
        let vtype = match rng.next_range(6) {
            0 | 1 => ValueType::Unsigned,
            2 | 3 => ValueType::Signed,
            4 => ValueType::Float32,
            _ => ValueType::Float64,
        };
        let bit_length: u16 = match vtype {
            ValueType::Float32 => 32,
            ValueType::Float64 => 64,
            _ => (rng.next_range(64) + 1) as u16,
        };

        // Pick a valid start_bit fitting inside `dlc` bytes
        let start_bit: u16 = match byte_order {
            ByteOrder::LittleEndian => {
                let max_sb = (dlc * 8) - (bit_length as usize);
                rng.next_range((max_sb + 1) as u64) as u16
            }
            ByteOrder::BigEndian => loop {
                let sb = rng.next_range((dlc * 8) as u64) as u16;
                let start_byte = (sb / 8) as usize;
                let leading = 7 - (sb % 8) as usize;
                let span = (leading + bit_length as usize).div_ceil(8);
                if start_byte + span <= dlc {
                    break sb;
                }
            },
        };

        let mut sig = SignalDef::new(format!("S_{}", case), start_bit, bit_length);
        sig.byte_order = byte_order;
        sig.value_type = vtype;

        // Pre-fill buffer with deterministic pattern to detect ANY cross-signal bit bleed
        let bg_byte = if case.is_multiple_of(2) {
            0xA5u8
        } else {
            0x5Au8
        };
        let original = vec![bg_byte; dlc];
        let mut buf = original.clone();

        let raw_val = rng.next_u64() & bit_mask(bit_length);
        pack_raw_u64(&mut buf, &sig, raw_val).expect("pack_raw_u64");

        // 1. Fast unpack must invert pack exactly
        let unpacked = unpack_raw_u64(&buf, &sig).expect("unpack_raw_u64");
        assert_eq!(
            unpacked, raw_val,
            "case {}: order={:?} start={} len={} dlc={}",
            case, byte_order, start_bit, bit_length, dlc
        );

        // 2. Fast unpack must match bit-by-bit reference unpack
        let ref_val = ref_unpack_raw(&buf, &sig);
        assert_eq!(unpacked, ref_val, "reference mismatch at case {}", case);

        // 3. Zero bit bleed: build mask of touched bits from SignalDef::bit_positions()
        let mut touched = vec![0u8; dlc];
        for (byte_i, bit_i) in sig.bit_positions() {
            touched[byte_i as usize] |= 1u8 << bit_i;
        }
        for b in 0..dlc {
            let untouched_mask = !touched[b];
            assert_eq!(
                buf[b] & untouched_mask,
                original[b] & untouched_mask,
                "bit bleed at byte {} in case {}",
                b,
                case
            );
        }

        // 4. Signed / Float32 / Float64 decode consistency
        let dec = decode_signal(&buf, &sig).expect("decode_signal");
        assert_eq!(dec.raw_u64, raw_val);
        if vtype == ValueType::Signed {
            assert_eq!(dec.raw, sign_extend(raw_val, bit_length));
        }
    }
}

#[test]
fn unaligned_64bit_9byte_span_intel_and_motorola() {
    for &order in &[ByteOrder::LittleEndian, ByteOrder::BigEndian] {
        let start_bit = match order {
            ByteOrder::LittleEndian => 5, // spans bytes 0..=8 (9 bytes!)
            ByteOrder::BigEndian => 2,    // byte 0 bit 2 down through byte 8 bit 3 (9 bytes!)
        };
        let mut sig = SignalDef::new("Wide64", start_bit, 64);
        sig.byte_order = order;
        let mut buf = [0xFFu8; 12];
        let val = 0x0123_4567_89AB_CDEFu64;
        pack_raw_u64(&mut buf, &sig, val).unwrap();
        assert_eq!(unpack_raw_u64(&buf, &sig).unwrap(), val);
        assert_eq!(ref_unpack_raw(&buf, &sig), val);
    }
}

#[test]
fn sign_extension_edge_cases() {
    assert_eq!(sign_extend(0, 0), 0);
    assert_eq!(sign_extend(1, 1), -1);
    assert_eq!(sign_extend(0, 1), 0);
    assert_eq!(sign_extend(0x80, 8), -128);
    assert_eq!(sign_extend(0x7F, 8), 127);
    assert_eq!(sign_extend(0x800, 12), -2048);
    assert_eq!(sign_extend(0xFFF, 12), -1);
    assert_eq!(sign_extend(u64::MAX, 64), -1);
    assert_eq!(sign_extend(1u64 << 63, 64), i64::MIN);
}

#[test]
fn float32_and_float64_roundtrip_both_byte_orders() {
    let mut s_f32_le = SignalDef::new("F32LE", 3, 32);
    s_f32_le.value_type = ValueType::Float32;
    let mut s_f32_be = SignalDef::new("F32BE", 47, 32); // bytes 5..8 (disjoint from F32LE bytes 0..4)
    s_f32_be.byte_order = ByteOrder::BigEndian;
    s_f32_be.value_type = ValueType::Float32;
    let mut s_f64_le = SignalDef::new("F64LE", 80, 64);
    s_f64_le.value_type = ValueType::Float64;
    let mut s_f64_be = SignalDef::new("F64BE", 151, 64);
    s_f64_be.byte_order = ByteOrder::BigEndian;
    s_f64_be.value_type = ValueType::Float64;

    let mut data = [0u8; 32];
    encode_signal(&mut data, &s_f32_le, -42.125).unwrap();
    encode_signal(&mut data, &s_f32_be, 1024.75).unwrap();
    encode_signal(&mut data, &s_f64_le, -987654321.1234567).unwrap();
    encode_signal(&mut data, &s_f64_be, 1e-12).unwrap();

    assert!((decode_signal(&data, &s_f32_le).unwrap().physical - (-42.125)).abs() < 1e-6);
    assert!((decode_signal(&data, &s_f32_be).unwrap().physical - 1024.75).abs() < 1e-6);
    assert!(
        (decode_signal(&data, &s_f64_le).unwrap().physical - (-987654321.1234567)).abs() < 1e-9
    );
    assert!((decode_signal(&data, &s_f64_be).unwrap().physical - 1e-12).abs() < 1e-24);
}

#[test]
fn encode_modes_clamp_strict_wrap_and_range_check() {
    let mut sig = SignalDef::new("Temp", 0, 8);
    sig.value_type = ValueType::Unsigned;
    sig.factor = 1.0;
    sig.offset = -40.0;
    sig.min = Some(-40.0);
    sig.max = Some(200.0);

    assert!(check_signal_range(&sig, 25.0));
    assert!(!check_signal_range(&sig, 201.0));
    assert!(!check_signal_range(&sig, f64::NAN));

    let mut buf = [0u8; 8];
    // Clamp mode clamps 500.0 -> raw 255
    encode_signal_with_mode(&mut buf, &sig, 500.0, EncodeMode::Clamp).unwrap();
    assert_eq!(unpack_raw_u64(&buf, &sig).unwrap(), 255);

    // Strict mode rejects physical > max, NaN, Inf
    assert!(encode_signal_with_mode(&mut buf, &sig, 205.0, EncodeMode::Strict).is_err());
    assert!(encode_signal_with_mode(&mut buf, &sig, f64::NAN, EncodeMode::Strict).is_err());
    assert!(encode_signal_with_mode(&mut buf, &sig, f64::INFINITY, EncodeMode::Strict).is_err());
    encode_signal_with_mode(&mut buf, &sig, 100.0, EncodeMode::Strict).unwrap();
    assert_eq!(decode_signal(&buf, &sig).unwrap().physical, 100.0);

    // Wrap mode wraps raw 258 -> 2 (physical = -40 + 258 = 218 -> raw 258 & 0xFF = 2)
    encode_signal_with_mode(&mut buf, &sig, 218.0, EncodeMode::Wrap).unwrap();
    assert_eq!(unpack_raw_u64(&buf, &sig).unwrap(), 2);

    // Unspecified DBC (0.0, 0.0) min/max always passes range check
    let mut unspec = SignalDef::new("Unspec", 0, 8);
    unspec.min = Some(0.0);
    unspec.max = Some(0.0);
    assert!(check_signal_range(&unspec, 9999.0));
}

#[test]
fn encode_mode_strict_signed_bounds_and_float_widths() {
    let mut s_signed = SignalDef::new("Torque", 0, 8);
    s_signed.value_type = ValueType::Signed;
    let mut buf = [0u8; 8];
    assert!(encode_signal_with_mode(&mut buf, &s_signed, 128.0, EncodeMode::Strict).is_err());
    assert!(encode_signal_with_mode(&mut buf, &s_signed, -129.0, EncodeMode::Strict).is_err());
    encode_signal_with_mode(&mut buf, &s_signed, -128.0, EncodeMode::Strict).unwrap();
    assert_eq!(decode_signal(&buf, &s_signed).unwrap().raw, -128);

    let mut bad_f32 = SignalDef::new("BadF32", 0, 16);
    bad_f32.value_type = ValueType::Float32;
    assert!(encode_signal_with_mode(&mut buf, &bad_f32, 1.0, EncodeMode::Strict).is_err());

    let mut bad_f64 = SignalDef::new("BadF64", 0, 32);
    bad_f64.value_type = ValueType::Float64;
    assert!(encode_signal_with_mode(&mut buf, &bad_f64, 1.0, EncodeMode::Strict).is_err());
}

#[test]
fn invalid_bit_length_and_frame_overflow_rejected() {
    let buf = [0u8; 4];
    let s0 = SignalDef::new("Zero", 0, 0);
    assert!(unpack_raw_u64(&buf, &s0).is_err());

    let s65 = SignalDef::new("TooWide", 0, 65);
    assert!(unpack_raw_u64(&buf, &s65).is_err());

    let s_over_le = SignalDef::new("OverLE", 28, 8);
    assert!(unpack_raw_u64(&buf, &s_over_le).is_err());

    let mut s_over_be = SignalDef::new("OverBE", 31, 12);
    s_over_be.byte_order = ByteOrder::BigEndian;
    assert!(unpack_raw_u64(&buf, &s_over_be).is_err());
}

#[test]
fn extended_three_level_multiplexing_chain_direct_and_compiled() {
    // Mux0 (bits 0..4) selects Mux1 (bits 4..8 when Mux0 in 1..=2)
    // Mux1 selects LeafA (bits 8..16 when Mux1 == 3) or LeafB (bits 8..16 when Mux1 == 5)
    let mut msg = MessageDef::new(0x210, "ExtMuxMsg", 8);
    let mut mux0 = SignalDef::new("Mux0", 0, 4);
    mux0.mux = MuxRole::Multiplexor;
    let mut mux1 = SignalDef::new("Mux1", 4, 4);
    mux1.mux = MuxRole::Multiplexed {
        mux_values: vec![(1, 2)],
        parent_mux: Some("Mux0".into()),
    };
    let mut leaf_a = SignalDef::new("LeafA", 8, 8);
    leaf_a.mux = MuxRole::Multiplexed {
        mux_values: vec![(3, 3)],
        parent_mux: Some("Mux1".into()),
    };
    let mut leaf_b = SignalDef::new("LeafB", 8, 8);
    leaf_b.mux = MuxRole::Multiplexed {
        mux_values: vec![(5, 5)],
        parent_mux: Some("Mux1".into()),
    };
    let plain = SignalDef::new("Common", 16, 8);
    msg.signals = vec![mux0, mux1, leaf_a, leaf_b, plain];

    let mut db = BusDatabase::default();
    db.messages.push(msg.clone());
    let compiled = CompiledDatabase::compile(&db);

    // Case 1: Mux0=2, Mux1=3 -> Mux0, Mux1, LeafA, Common active (LeafB inactive)
    let f1 = BusFrame::can(1_000, 0, 0x210, &[0x32, 0x77, 0x11, 0, 0, 0, 0, 0]);
    let d1 = decode_frame_with_msg(&f1, &msg).unwrap();
    let names1: Vec<&str> = d1.signals.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names1, vec!["Mux0", "Mux1", "LeafA", "Common"]);
    assert_eq!(d1.signals[2].raw, 0x77);

    // Compiled batch decode must match identically
    let cb1 = compiled.decode_batch(std::slice::from_ref(&f1));
    assert_eq!(cb1[0].signals, d1.signals);

    // Case 2: Mux0=0 -> Mux1 inactive -> NEITHER LeafA NOR LeafB active!
    let f2 = BusFrame::can(2_000, 0, 0x210, &[0x30, 0x77, 0x22, 0, 0, 0, 0, 0]);
    let d2 = decode_frame_with_msg(&f2, &msg).unwrap();
    let names2: Vec<&str> = d2.signals.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names2, vec!["Mux0", "Common"]);

    let cb2 = compiled.decode_batch(&[f2]);
    assert_eq!(cb2[0].signals, d2.signals);
}

#[test]
fn decode_frame_with_e2e_and_value_table_labels() {
    let mut msg = MessageDef::new(0x150, "SteeringCmd", 8);
    let mut mode = SignalDef::new("Mode", 16, 4);
    mode.value_table.insert(0, "OFF".into());
    mode.value_table.insert(1, "ACTIVE".into());
    mode.value_table.insert(2, "FAULT".into());
    let angle = SignalDef::new("Angle", 24, 16);
    msg.signals = vec![mode, angle];
    msg.e2e = Some(E2eConfig {
        profile: E2eProfile::Profile01,
        data_id: 0x0150,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 8,
        data_length_bytes: Some(8),
        max_delta_counter: 1,
    });

    let mut protector = E2eProtector::new(msg.e2e.clone().unwrap());
    let mut checker = E2eChecker::new(msg.e2e.clone().unwrap());

    let mut vals = BTreeMap::new();
    vals.insert("Mode".into(), 1.0);
    vals.insert("Angle".into(), 1234.0);
    let mut frame1 = encode_frame(&msg, &vals, 10_000_000, 0).unwrap();
    protector.protect(&mut frame1.data[..8]).unwrap();

    let dec1 = decode_frame_with_e2e(&frame1, &msg, Some(&mut checker)).unwrap();
    assert_eq!(dec1.e2e_ok, Some(true));
    assert_eq!(dec1.e2e_status.as_deref(), Some("initial"));
    assert_eq!(dec1.signals[0].enum_label.as_deref(), Some("ACTIVE"));

    let mut frame2 = encode_frame(&msg, &vals, 20_000_000, 0).unwrap();
    protector.protect(&mut frame2.data[..8]).unwrap();
    let dec2 = decode_frame_with_e2e(&frame2, &msg, Some(&mut checker)).unwrap();
    assert_eq!(dec2.e2e_ok, Some(true));
    assert_eq!(dec2.e2e_status.as_deref(), Some("ok"));

    // Corrupt a payload byte and verify stateless & stateful detection
    frame2.data[5] ^= 0x04;
    let bad_stateful = decode_frame_with_e2e(&frame2, &msg, Some(&mut checker)).unwrap();
    assert_eq!(bad_stateful.e2e_ok, Some(false));
    assert_eq!(
        bad_stateful.e2e_status.as_deref(),
        Some(E2eCheckStatus::CrcError.to_string().as_str())
    );
    let bad_stateless = decode_frame_with_e2e_stateless(&frame2, &msg).unwrap();
    assert_eq!(bad_stateless.e2e_ok, Some(false));
}

#[test]
fn frozen_spine_api_encode_decode_extract_series() {
    let mut db = BusDatabase::default();
    let mut msg = MessageDef::new(0x100, "Powertrain", 8);
    let mut rpm = SignalDef::new("RPM", 0, 16);
    rpm.factor = 0.25;
    let mut temp = SignalDef::new("Temp", 16, 8);
    temp.offset = -40.0;
    msg.signals = vec![rpm, temp];
    db.messages.push(msg.clone());

    let mut frames = Vec::new();
    for i in 0..10u64 {
        let mut vals = BTreeMap::new();
        vals.insert("RPM".into(), 1000.0 + (i as f64) * 100.0);
        vals.insert("Temp".into(), 60.0 + (i as f64));
        frames.push(
            encode_frame_with_mode(&msg, &vals, i * 10_000_000, 0, EncodeMode::Strict).unwrap(),
        );
    }

    assert!(
        decode_frame(&db, &BusFrame::can(0, 0, 0x7FF, &[0; 8]))
            .unwrap()
            .is_none()
    );
    let d0 = decode_frame(&db, &frames[0]).unwrap().unwrap();
    assert_eq!(d0.message_name, "Powertrain");
    assert_eq!(d0.signals[0].physical, 1000.0);
    assert_eq!(d0.signals[1].physical, 60.0);

    let series = extract_signal_series(&db, &frames);
    assert_eq!(series["Powertrain.RPM"].len(), 10);
    assert_eq!(series["Powertrain.RPM"].values[9], 1900.0);
    assert_eq!(series["Powertrain.Temp"].values[9], 69.0);
}

#[test]
fn compiled_batch_decoder_throughput_benchmark() {
    let mut db = BusDatabase::default();
    let mut msg = MessageDef::new(0x300, "FastTelemetry", 8);
    for i in 0..4u16 {
        let mut s = SignalDef::new(format!("Sig{}", i), i * 16, 16);
        s.factor = 0.1;
        msg.signals.push(s);
    }
    db.messages.push(msg);

    let compiled = CompiledDatabase::compile(&db);
    let n_frames = 100_000usize;
    let frames: Vec<BusFrame> = (0..n_frames)
        .map(|i| {
            let v = (i & 0xFFFF) as u16;
            let b = v.to_le_bytes();
            BusFrame::can(
                (i as u64) * 1_000_000,
                0,
                0x300,
                &[b[0], b[1], b[1], b[0], b[0], b[1], 0x12, 0x34],
            )
        })
        .collect();

    let t0 = Instant::now();
    let mut sample_count = 0usize;
    let mut checksum = 0.0f64;
    let decoded_frames = compiled.decode_frames_streaming(&frames, |_idx, _ts, phys, _raw| {
        sample_count += 1;
        checksum += phys;
    });
    let elapsed = t0.elapsed();
    let fps = (decoded_frames as f64) / elapsed.as_secs_f64().max(1e-9);

    assert_eq!(decoded_frames, n_frames);
    assert_eq!(sample_count, n_frames * 4);
    assert!(checksum > 0.0);
    // In debug mode should easily exceed 100k fps; in release mode >1M fps
    assert!(
        fps > 100_000.0,
        "batch decode too slow: {:.0} frames/sec ({:?} for {} frames)",
        fps,
        elapsed,
        n_frames
    );
}

#[test]
fn motorola_cross_byte_sawtooth_exact_bit_mapping() {
    // 12-bit Motorola signal starting at bit 7 (MSB at byte 0 bit 7, LSB at byte 1 bit 4)
    let mut sig = SignalDef::new("Moto12", 7, 12);
    sig.byte_order = ByteOrder::BigEndian;
    let mut buf = [0u8; 8];
    pack_raw_u64(&mut buf, &sig, 0xABC).unwrap();
    // Byte 0 = 0xAB, Byte 1 high nibble = 0xC0
    assert_eq!(buf[0], 0xAB);
    assert_eq!(buf[1], 0xC0);
    assert_eq!(unpack_raw_u64(&buf, &sig).unwrap(), 0xABC);
}

#[test]
fn intel_odd_bit_widths_1_7_13_31_53() {
    let mut buf = [0u8; 32];
    let cases = [
        (0u16, 1u16, 1u64),
        (1, 7, 0x55),
        (8, 13, 0x1A5A),
        (21, 31, 0x7654_3210),
        (52, 53, 0x001F_1234_5678_9ABC),
    ];
    for &(sb, bl, val) in &cases {
        let s = SignalDef::new("Odd", sb, bl);
        pack_raw_u64(&mut buf, &s, val).unwrap();
    }
    for &(sb, bl, val) in &cases {
        let s = SignalDef::new("Odd", sb, bl);
        assert_eq!(unpack_raw_u64(&buf, &s).unwrap(), val);
    }
}

#[test]
fn negative_factor_and_negative_offset_scaling() {
    let mut sig = SignalDef::new("InvScale", 0, 12);
    sig.value_type = ValueType::Unsigned;
    sig.factor = -0.5;
    sig.offset = 100.0;
    let mut buf = [0u8; 8];
    // physical = 50.0 -> unscaled = (50 - 100) / -0.5 = 100
    encode_signal(&mut buf, &sig, 50.0).unwrap();
    assert_eq!(unpack_raw_u64(&buf, &sig).unwrap(), 100);
    assert_eq!(decode_signal(&buf, &sig).unwrap().physical, 50.0);
}

#[test]
fn encode_frame_auto_selects_classic_extended_and_can_fd() {
    let mut m_std = MessageDef::new(0x123, "Std", 8);
    m_std.signals.push(SignalDef::new("A", 0, 8));
    let mut vals = BTreeMap::new();
    vals.insert("A".into(), 42.0);
    let f_std = encode_frame(&m_std, &vals, 1, 0).unwrap();
    assert!(!f_std.extended && !f_std.fd && f_std.len == 8);

    let mut m_ext = MessageDef::new(0x18FE_F100, "Ext", 8);
    m_ext.signals.push(SignalDef::new("A", 0, 8));
    let f_ext = encode_frame(&m_ext, &vals, 2, 1).unwrap();
    assert!(f_ext.extended && !f_ext.fd && f_ext.channel == 1);

    let mut m_fd = MessageDef::new(0x456, "Fd24", 24);
    m_fd.signals.push(SignalDef::new("A", 0, 8));
    let f_fd = encode_frame(&m_fd, &vals, 3, 0).unwrap();
    assert!(!f_fd.extended && f_fd.fd && f_fd.brs && f_fd.len == 24);
}

#[test]
fn compiled_database_skips_unknown_ids_and_preserves_order() {
    let mut db = BusDatabase::default();
    let mut msg = MessageDef::new(0x200, "Known", 8);
    msg.signals.push(SignalDef::new("Val", 0, 16));
    db.messages.push(msg);

    let compiled = CompiledDatabase::compile(&db);
    assert_eq!(compiled.message_count(), 1);
    assert_eq!(compiled.signal_count(), 1);
    assert_eq!(compiled.message_name(0x200, false), Some("Known"));
    assert_eq!(compiled.message_name(0x200, true), None);

    let frames = vec![
        BusFrame::can(10, 0, 0x999 & 0x7FF, &[1, 2, 3, 4, 5, 6, 7, 8]),
        BusFrame::can(20, 0, 0x200, &[0x34, 0x12, 0, 0, 0, 0, 0, 0]),
        BusFrame::can_ext(30, 0, 0x200, &[0xFF, 0xFF, 0, 0, 0, 0, 0, 0]),
        BusFrame::can(40, 0, 0x200, &[0x78, 0x56, 0, 0, 0, 0, 0, 0]),
    ];
    let decoded = compiled.decode_batch(&frames);
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].signals[0].raw, 0x1234);
    assert_eq!(decoded[1].signals[0].raw, 0x5678);
}

#[test]
fn low_level_unpack_and_pack_raw_bits_bounds_safety() {
    let mut buf = [0u8; 4];
    assert!(!fb_codec::pack_raw_bits(
        &mut buf,
        0,
        0,
        ByteOrder::LittleEndian,
        1
    ));
    assert!(!fb_codec::pack_raw_bits(
        &mut buf,
        0,
        65,
        ByteOrder::LittleEndian,
        1
    ));
    assert!(!fb_codec::pack_raw_bits(
        &mut buf,
        30,
        8,
        ByteOrder::LittleEndian,
        1
    ));
    assert!(fb_codec::unpack_raw_bits(&buf, 30, 8, ByteOrder::LittleEndian).is_none());
    assert!(fb_codec::unpack_raw_bits(&buf, 31, 16, ByteOrder::BigEndian).is_none());
}

#[test]
fn value_table_enum_label_none_when_unmapped() {
    let mut sig = SignalDef::new("Gear", 0, 4);
    sig.value_table.insert(0, "P".into());
    sig.value_table.insert(1, "R".into());
    let dec_mapped = decode_signal(&[0x01, 0, 0, 0, 0, 0, 0, 0], &sig).unwrap();
    assert_eq!(dec_mapped.enum_label.as_deref(), Some("R"));
    let dec_unmapped = decode_signal(&[0x05, 0, 0, 0, 0, 0, 0, 0], &sig).unwrap();
    assert_eq!(dec_unmapped.enum_label, None);
}

#[test]
fn zero_factor_clamp_mode_defaults_safely_and_strict_rejects() {
    let mut sig = SignalDef::new("ZeroFac", 0, 8);
    sig.factor = 0.0;
    let mut buf = [0u8; 8];
    assert!(encode_signal_with_mode(&mut buf, &sig, 10.0, EncodeMode::Strict).is_err());
    encode_signal_with_mode(&mut buf, &sig, 10.0, EncodeMode::Clamp).unwrap();
    assert_eq!(buf[0], 10);
}

#[test]
fn float32_subnormal_and_negative_zero_bit_exact() {
    let mut sig = SignalDef::new("SubF32", 0, 32);
    sig.value_type = ValueType::Float32;
    let mut buf = [0u8; 8];
    let subnormal = f32::from_bits(0x0000_0005) as f64;
    encode_signal(&mut buf, &sig, subnormal).unwrap();
    let d = decode_signal(&buf, &sig).unwrap();
    assert_eq!(d.raw_u64 as u32, 0x0000_0005);

    encode_signal(&mut buf, &sig, -0.0).unwrap();
    let d_neg0 = decode_signal(&buf, &sig).unwrap();
    assert_eq!(d_neg0.raw_u64 as u32, (-0.0f32).to_bits());
}

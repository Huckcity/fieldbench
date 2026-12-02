use fb_core::{
    BusDatabase, BusProtocol, ByteOrder, MessageDef, MuxRole, SignalDef, SplitMix64, ValueType,
};
use fb_schema::{
    analyze_schedulability, diff_databases, ev600_diagnostic_database, ev600_reference_database,
    lint_database, message_bit_layout_for_def, parse_arxml, parse_auto, parse_cdd_json, parse_dbc,
    parse_kcd, parse_ldf, parse_odx, parse_sym, write_arxml, write_cdd_json, write_dbc, write_kcd,
    write_ldf, write_odx, write_sym,
};

/// Deterministically mutates a valid corpus string via truncation, random byte flips,
/// splice/insertion of hostile delimiters, and random UTF-8 garbage.
fn mutate_text(rng: &mut SplitMix64, seed_corpus: &str, iter: usize) -> String {
    let bytes = seed_corpus.as_bytes();
    let mode = iter % 6;
    match mode {
        0 => {
            // Prefix truncation at random char boundary
            let cut = (rng.next_range(bytes.len().max(1) as u64)) as usize;
            String::from_utf8_lossy(&bytes[..cut]).into_owned()
        }
        1 => {
            // Suffix truncation
            let cut = (rng.next_range(bytes.len().max(1) as u64)) as usize;
            String::from_utf8_lossy(&bytes[cut..]).into_owned()
        }
        2 => {
            // Byte corruption (1..12 random byte flips)
            let mut copy = bytes.to_vec();
            let flips = 1 + rng.next_range(12) as usize;
            for _ in 0..flips {
                if !copy.is_empty() {
                    let idx = rng.next_range(copy.len() as u64) as usize;
                    copy[idx] = (rng.next_u32() & 0xFF) as u8;
                }
            }
            String::from_utf8_lossy(&copy).into_owned()
        }
        3 => {
            // Hostile delimiter injection (`"`, `;`, `:`, `<`, `>`, `{`, `}`, `\0`, huge ints)
            let hostile = [
                "\"\"\"\\\"",
                "99999999999999999999999999",
                "-999999999999999999999",
                "NaN",
                "inf",
                "<<<<<<<<<<",
                "}}}}}}}}}}",
                "::::||||@@@@",
                "\0\0\0",
                "SG_ x m999999999999999999999999 : 65535|65535@1+ (0,0) [0|0] \"\" ",
                "BO_ 4294967295 X: 255 ",
            ];
            let payload = hostile[rng.next_range(hostile.len() as u64) as usize];
            let mut s = seed_corpus.to_string();
            let char_count = s.chars().count();
            let insert_chars = rng.next_range(char_count.max(1) as u64) as usize;
            let byte_idx = s
                .char_indices()
                .nth(insert_chars)
                .map(|(i, _)| i)
                .unwrap_or(s.len());
            s.insert_str(byte_idx, payload);
            s
        }
        4 => {
            // Line shuffling & dropping
            let lines: Vec<&str> = seed_corpus.lines().collect();
            let mut out = String::new();
            let take = 1 + rng.next_range(lines.len().max(1) as u64) as usize;
            for _ in 0..take.min(40) {
                if !lines.is_empty() {
                    let pick = rng.next_range(lines.len() as u64) as usize;
                    out.push_str(lines[pick]);
                    out.push('\n');
                }
            }
            out
        }
        _ => {
            // Pure random ASCII + multibyte UTF-8 noise
            let len = rng.next_range(256) as usize;
            let mut raw = Vec::with_capacity(len);
            for _ in 0..len {
                raw.push((rng.next_u32() & 0xFF) as u8);
            }
            String::from_utf8_lossy(&raw).into_owned()
        }
    }
}

#[test]
fn fuzz_dbc_250_hostile_inputs_never_panic() {
    let seed = write_dbc(&ev600_reference_database());
    let mut rng = SplitMix64::new(0xDBC0_0001);
    for i in 0..250 {
        let mutated = mutate_text(&mut rng, &seed, i);
        let _ = parse_dbc(&mutated);
    }
    // Edge literals
    for edge in [
        "",
        " ",
        "\n\r\t",
        "BO_",
        "SG_",
        "CM_ \"",
        "VAL_ ;",
        "BA_ \"x\" ;",
    ] {
        let _ = parse_dbc(edge);
    }
}

#[test]
fn fuzz_kcd_200_hostile_inputs_never_panic() {
    let seed = write_kcd(&ev600_reference_database());
    let mut rng = SplitMix64::new(0x6CD0_0002);
    for i in 0..200 {
        let mutated = mutate_text(&mut rng, &seed, i);
        let _ = parse_kcd(&mutated);
    }
}

#[test]
fn fuzz_sym_200_hostile_inputs_never_panic() {
    let seed = write_sym(&ev600_reference_database());
    let mut rng = SplitMix64::new(0x5700_0003);
    for i in 0..200 {
        let mutated = mutate_text(&mut rng, &seed, i);
        let _ = parse_sym(&mutated);
    }
}

#[test]
fn fuzz_arxml_200_hostile_inputs_never_panic() {
    let seed = write_arxml(&ev600_reference_database());
    let mut rng = SplitMix64::new(0xA400_0004);
    for i in 0..200 {
        let mutated = mutate_text(&mut rng, &seed, i);
        let _ = parse_arxml(&mutated);
    }
}

#[test]
fn fuzz_ldf_200_hostile_inputs_never_panic() {
    let seed = write_ldf(&ev600_reference_database());
    let mut rng = SplitMix64::new(0x1DF0_0005);
    for i in 0..200 {
        let mutated = mutate_text(&mut rng, &seed, i);
        let _ = parse_ldf(&mutated);
    }
}

#[test]
fn fuzz_odx_and_cdd_200_hostile_inputs_never_panic() {
    let diag = ev600_diagnostic_database();
    let seed_odx = write_odx(&diag);
    let seed_cdd = write_cdd_json(&diag).expect("write cdd");
    let mut rng = SplitMix64::new(0x0D40_0006);
    for i in 0..100 {
        let m_odx = mutate_text(&mut rng, &seed_odx, i);
        let _ = parse_odx(&m_odx);
        let m_cdd = mutate_text(&mut rng, &seed_cdd, i);
        let _ = parse_cdd_json(&m_cdd);
    }
}

#[test]
fn fuzz_parse_auto_cross_format_confusion_never_panics() {
    let ev = ev600_reference_database();
    let blobs = [
        write_dbc(&ev),
        write_kcd(&ev),
        write_sym(&ev),
        write_arxml(&ev),
        write_ldf(&ev),
        write_odx(&ev.diag),
    ];
    let hints = [
        "a.dbc", "a.kcd", "a.sym", "a.arxml", "a.ldf", "a.odx", "a.json", "unknown",
    ];
    for blob in &blobs {
        for hint in &hints {
            let _ = parse_auto(hint, blob);
        }
    }
}

#[test]
fn pathological_extreme_database_never_panics_in_lint_layout_sched_diff_or_writers() {
    let mut db = BusDatabase {
        name: "Pathological \"Extreme\" <Bus> & Co".to_string(),
        version: "0.0".to_string(),
        protocol: BusProtocol::CanFd,
        nominal_bitrate: 0, // zero bitrate edge case!
        data_bitrate: Some(0),
        ..Default::default()
    };

    let mut m = MessageDef::new(u32::MAX, "ExtremeMsg", 255);
    m.extended = true;
    m.is_fd = true;
    m.cycle_time_ms = Some(0);
    m.comment = Some("Line 1\n\"quoted\" <xml> & // comment".to_string());

    let mut s1 = SignalDef::new("OverflowSig", u16::MAX, 500);
    s1.factor = f64::NAN;
    s1.offset = f64::INFINITY;
    s1.min = Some(100.0);
    s1.max = Some(-100.0);

    let mut s2 = SignalDef::new("ZeroLenMoto", 65000, 0);
    s2.byte_order = ByteOrder::BigEndian;
    s2.value_type = ValueType::Float64;
    s2.mux = MuxRole::Multiplexed {
        mux_values: vec![(0, u64::MAX)],
        parent_mux: Some("MissingMux".to_string()),
    };

    m.signals = vec![s1, s2];
    db.messages.push(m);

    let _layout = message_bit_layout_for_def(&db.messages[0]);
    let findings = lint_database(&db);
    assert!(!findings.is_empty());
    let _sched = analyze_schedulability(&db);
    let _diff = diff_databases(&db, &ev600_reference_database());
    let _ = write_dbc(&db);
    let _ = write_kcd(&db);
    let _ = write_sym(&db);
    let _ = write_arxml(&db);
    let _ = write_ldf(&db);
}

#[test]
fn property_randomized_valid_schemas_roundtrip_across_dbc_kcd_sym_arxml() {
    let mut rng = SplitMix64::new(0x5A1D_2026);
    for case in 0..12 {
        let mut db = BusDatabase {
            name: format!("PropBus_{case}"),
            version: "1.0".to_string(),
            protocol: BusProtocol::CanFd,
            nominal_bitrate: 500_000,
            data_bitrate: Some(2_000_000),
            ..Default::default()
        };

        let msg_count = 1 + (rng.next_range(4) as usize);
        for mi in 0..msg_count {
            let extended = rng.next_bool(0.4);
            let id = if extended {
                0x1800_0000 | ((case as u32) << 8) | (mi as u32 + 1)
            } else {
                0x100 + (case as u32) * 16 + mi as u32
            };
            let is_fd = rng.next_bool(0.5);
            let dlc = if is_fd { 16 } else { 8 };
            let mut msg = MessageDef::new(id, format!("M_{case}_{mi}"), dlc);
            msg.extended = extended;
            msg.is_fd = is_fd;
            msg.cycle_time_ms = Some(10 + (rng.next_range(9) as u32) * 10);

            // Pack 3 non-overlapping 16-bit signals (mix of Intel, Motorola, signed, unsigned)
            for si in 0..3u16 {
                let is_be = rng.next_bool(0.5);
                let is_signed = rng.next_bool(0.5);
                let byte_start = si * 2;
                let start_bit = if is_be {
                    byte_start * 8 + 7
                } else {
                    byte_start * 8
                };
                let mut sig = SignalDef::new(format!("S_{mi}_{si}"), start_bit, 16);
                sig.byte_order = if is_be {
                    ByteOrder::BigEndian
                } else {
                    ByteOrder::LittleEndian
                };
                sig.value_type = if is_signed {
                    ValueType::Signed
                } else {
                    ValueType::Unsigned
                };
                sig.factor = [0.01, 0.1, 0.25, 0.5, 1.0][rng.next_range(5) as usize];
                sig.offset = [-40.0, 0.0, 10.0][rng.next_range(3) as usize];
                let (rlo, rhi) = sig.raw_bounds();
                sig.min = Some(rlo as f64 * sig.factor + sig.offset);
                sig.max = Some(rhi as f64 * sig.factor + sig.offset);
                msg.signals.push(sig);
            }
            db.messages.push(msg);
        }

        // Round-trip through all 4 CAN formats and assert structural equality
        for parsed in [
            parse_dbc(&write_dbc(&db)).expect("prop dbc"),
            parse_kcd(&write_kcd(&db)).expect("prop kcd"),
            parse_sym(&write_sym(&db)).expect("prop sym"),
            parse_arxml(&write_arxml(&db)).expect("prop arxml"),
        ] {
            assert_eq!(parsed.messages.len(), db.messages.len());
            for (om, pm) in db.messages.iter().zip(parsed.messages.iter()) {
                assert_eq!(pm.id, om.id);
                assert_eq!(pm.extended, om.extended);
                assert_eq!(pm.dlc, om.dlc);
                assert_eq!(pm.signals.len(), om.signals.len());
                for (os, ps) in om.signals.iter().zip(pm.signals.iter()) {
                    assert_eq!(ps.start_bit, os.start_bit);
                    assert_eq!(ps.bit_length, os.bit_length);
                    assert_eq!(ps.byte_order, os.byte_order);
                    assert_eq!(ps.value_type, os.value_type);
                    assert!((ps.factor - os.factor).abs() < 1e-9);
                    assert!((ps.offset - os.offset).abs() < 1e-9);
                }
            }
        }
    }
}

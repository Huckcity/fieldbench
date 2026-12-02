use fb_core::{
    BusDatabase, BusProtocol, ByteOrder, EcuNode, LintSeverity, MessageDef, MuxRole, SignalDef,
    ValueType,
};
use fb_schema::{
    analyze_schedulability, diff_databases, ev600_reference_database, frame_air_time_us,
    lint_database, message_bit_layout, message_bit_layout_for_def,
};

fn minimal_valid_db() -> BusDatabase {
    let mut db = BusDatabase {
        name: "TestBus".to_string(),
        protocol: BusProtocol::Can20,
        nominal_bitrate: 500_000,
        ..Default::default()
    };
    db.nodes.insert(
        "ECU1".to_string(),
        EcuNode {
            name: "ECU1".to_string(),
            ..Default::default()
        },
    );
    db.nodes.insert(
        "ECU2".to_string(),
        EcuNode {
            name: "ECU2".to_string(),
            ..Default::default()
        },
    );
    let mut msg = MessageDef::new(0x100, "MsgA", 8);
    msg.transmitter = Some("ECU1".to_string());
    msg.cycle_time_ms = Some(20);
    let mut sig = SignalDef::new("Sig1", 0, 16);
    sig.min = Some(0.0);
    sig.max = Some(65535.0);
    sig.receivers = vec!["ECU2".to_string()];
    msg.signals.push(sig);
    db.messages.push(msg);
    db
}

fn has_code(db: &BusDatabase, code: &str) -> bool {
    lint_database(db).iter().any(|f| f.code == code)
}

#[test]
fn ev600_reference_database_is_completely_lint_clean_and_schedulable() {
    let db = ev600_reference_database();
    assert_eq!(db.nodes.len(), 6);
    assert!(db.messages.len() >= 12);
    let total_sigs: usize = db.messages.iter().map(|m| m.signals.len()).sum();
    assert!(total_sigs >= 60, "expected >= 60 signals, got {total_sigs}");
    assert!(db.diag.dids.len() >= 6);
    assert!(db.diag.dtcs.len() >= 5);
    assert!(db.diag.routines.len() >= 3);

    let findings = lint_database(&db);
    assert!(
        findings.is_empty(),
        "EV-600 reference DB must have 0 lint findings, got: {findings:#?}"
    );

    let sched = analyze_schedulability(&db);
    assert_eq!(sched.len(), db.messages.len());
    assert!(sched.iter().all(|r| r.schedulable));
    let load: f64 = sched.iter().map(|r| r.utilization_pct).sum();
    assert!(
        load > 1.0 && load < 40.0,
        "unexpected EV-600 load {load:.2}%"
    );
}

#[test]
fn bit_layout_intel_and_motorola_msb_lsb_markers_and_utilization() {
    let mut m = MessageDef::new(0x123, "LayoutMsg", 4);
    let s_intel = SignalDef::new("Intel12", 0, 12); // B0.b0 (LSB) .. B1.b3 (MSB)
    let mut s_moto = SignalDef::new("Moto12", 23, 12); // B2.b7 (MSB) .. B3.b4 (LSB)
    s_moto.byte_order = ByteOrder::BigEndian;
    m.signals = vec![s_intel, s_moto];

    let layout = message_bit_layout_for_def(&m);
    assert_eq!(layout.cells.len(), 32);
    assert!(layout.overlaps.is_empty());
    // 24 of 32 bits used = 75%
    assert!((layout.utilization_pct - 75.0).abs() < 1e-9);

    // Intel LSB = (0, 0), MSB = (1, 3)
    let cell_0_0 = layout
        .cells
        .iter()
        .find(|c| c.byte == 0 && c.bit == 0)
        .unwrap();
    let cell_1_3 = layout
        .cells
        .iter()
        .find(|c| c.byte == 1 && c.bit == 3)
        .unwrap();
    assert_eq!(cell_0_0.lsb_of, vec!["Intel12"]);
    assert_eq!(cell_1_3.msb_of, vec!["Intel12"]);

    // Motorola MSB = (2, 7), LSB = (3, 4)
    let cell_2_7 = layout
        .cells
        .iter()
        .find(|c| c.byte == 2 && c.bit == 7)
        .unwrap();
    let cell_3_4 = layout
        .cells
        .iter()
        .find(|c| c.byte == 3 && c.bit == 4)
        .unwrap();
    assert_eq!(cell_2_7.msb_of, vec!["Moto12"]);
    assert_eq!(cell_3_4.lsb_of, vec!["Moto12"]);
}

#[test]
fn bit_layout_mux_branches_do_not_falsely_collide_but_same_mux_does() {
    let ev = ev600_reference_database();
    let layout = message_bit_layout(&ev, 0x111).expect("BMS_CellVoltages layout");
    assert!(
        layout.overlaps.is_empty(),
        "mutually exclusive mux pages must not report overlaps: {:?}",
        layout.overlaps
    );
    assert!((layout.utilization_pct - 100.0).abs() < 1e-9);

    // Now collide two signals active on overlapping mux ranges (0..=2) vs (2..=4)
    let mut m = MessageDef::new(0x500, "BadMux", 8);
    let mut mux = SignalDef::new("Sel", 0, 8);
    mux.mux = MuxRole::Multiplexor;
    let mut a = SignalDef::new("A", 8, 16);
    a.mux = MuxRole::Multiplexed {
        mux_values: vec![(0, 2)],
        parent_mux: Some("Sel".to_string()),
    };
    let mut b = SignalDef::new("B", 16, 16);
    b.mux = MuxRole::Multiplexed {
        mux_values: vec![(2, 4)],
        parent_mux: Some("Sel".to_string()),
    };
    m.signals = vec![mux, a, b];
    let bad_layout = message_bit_layout_for_def(&m);
    assert!(
        bad_layout
            .overlaps
            .iter()
            .any(|o| o.contains("'A'") && o.contains("'B'")),
        "overlapping mux ranges must report collision"
    );
}

#[test]
fn bit_layout_zero_dlc_does_not_divide_by_zero() {
    let m = MessageDef::new(0x700, "EmptyFrame", 0);
    let layout = message_bit_layout_for_def(&m);
    assert_eq!(layout.cells.len(), 0);
    assert_eq!(layout.utilization_pct, 0.0);
    assert!(layout.overlaps.is_empty());
}

#[test]
fn lint_fb001_detects_bit_overlap() {
    let mut db = minimal_valid_db();
    let mut s2 = SignalDef::new("OverlapSig", 8, 16);
    s2.receivers = vec!["ECU2".to_string()];
    db.messages[0].signals.push(s2);
    assert!(has_code(&db, "FB001"));
}

#[test]
fn lint_fb002_detects_dlc_overflow_and_invalid_bit_length() {
    let mut db = minimal_valid_db();
    let mut overflow = SignalDef::new("TooFar", 56, 16);
    overflow.receivers = vec!["ECU2".to_string()];
    db.messages[0].signals.push(overflow);
    assert!(has_code(&db, "FB002"));

    let mut db2 = minimal_valid_db();
    db2.messages[0].signals[0].bit_length = 0;
    assert!(has_code(&db2, "FB002"));
}

#[test]
fn lint_fb003_detects_duplicate_message_id_same_type_only() {
    let mut db = minimal_valid_db();
    let mut dup = MessageDef::new(0x100, "MsgDup", 8);
    dup.transmitter = Some("ECU1".to_string());
    db.messages.push(dup);
    assert!(has_code(&db, "FB003"));

    // Extended ID 0x100 does NOT collide with standard ID 0x100 on CAN wire
    let mut db2 = minimal_valid_db();
    let mut ext_same = MessageDef::new(0x100, "MsgExtSameNum", 8);
    ext_same.extended = true;
    ext_same.transmitter = Some("ECU1".to_string());
    db2.messages.push(ext_same);
    assert!(!has_code(&db2, "FB003"));
}

#[test]
fn lint_fb004_detects_duplicate_signal_name() {
    let mut db = minimal_valid_db();
    let mut dup = SignalDef::new("Sig1", 16, 8);
    dup.receivers = vec!["ECU2".to_string()];
    db.messages[0].signals.push(dup);
    assert!(has_code(&db, "FB004"));
}

#[test]
fn lint_fb005_detects_out_of_range_standard_and_extended_can_ids() {
    let mut db = minimal_valid_db();
    db.messages[0].id = 0x800;
    db.messages[0].extended = false;
    assert!(has_code(&db, "FB005"));

    let mut db2 = minimal_valid_db();
    db2.messages[0].id = 0x2000_0000;
    db2.messages[0].extended = true;
    assert!(has_code(&db2, "FB005"));
}

#[test]
fn lint_fb006_detects_invalid_can20_and_canfd_dlcs() {
    let mut db = minimal_valid_db();
    db.messages[0].is_fd = false;
    db.messages[0].dlc = 12;
    assert!(has_code(&db, "FB006"));

    let mut db2 = minimal_valid_db();
    db2.messages[0].is_fd = true;
    db2.messages[0].dlc = 10; // invalid CAN-FD DLC
    assert!(has_code(&db2, "FB006"));

    let mut db3 = minimal_valid_db();
    db3.messages[0].is_fd = true;
    db3.messages[0].dlc = 24; // valid CAN-FD DLC
    assert!(!has_code(&db3, "FB006"));
}

#[test]
fn lint_fb007_detects_zero_and_nonfinite_factor() {
    let mut db = minimal_valid_db();
    db.messages[0].signals[0].factor = 0.0;
    assert!(has_code(&db, "FB007"));

    let mut db2 = minimal_valid_db();
    db2.messages[0].signals[0].factor = f64::NAN;
    assert!(has_code(&db2, "FB007"));
}

#[test]
fn lint_fb008_detects_min_greater_than_max() {
    let mut db = minimal_valid_db();
    db.messages[0].signals[0].min = Some(100.0);
    db.messages[0].signals[0].max = Some(50.0);
    assert!(has_code(&db, "FB008"));
}

#[test]
fn lint_fb009_detects_physical_range_narrower_than_raw_bounds() {
    let mut db = minimal_valid_db();
    // 16-bit unsigned represents 0..65535; clamping to 0..1000 triggers FB009 warning
    db.messages[0].signals[0].min = Some(0.0);
    db.messages[0].signals[0].max = Some(1000.0);
    let f = lint_database(&db);
    assert!(
        f.iter()
            .any(|x| x.code == "FB009" && x.severity == LintSeverity::Warning)
    );
}

#[test]
fn lint_fb010_detects_missing_multiplexor() {
    let mut db = minimal_valid_db();
    db.messages[0].signals[0].mux = MuxRole::Multiplexed {
        mux_values: vec![(0, 0)],
        parent_mux: None,
    };
    assert!(has_code(&db, "FB010"));
}

#[test]
fn lint_fb011_detects_invalid_float32_and_float64_widths() {
    let mut db = minimal_valid_db();
    db.messages[0].signals[0].value_type = ValueType::Float32;
    db.messages[0].signals[0].bit_length = 16;
    assert!(has_code(&db, "FB011"));

    let mut db2 = minimal_valid_db();
    db2.messages[0].signals[0].value_type = ValueType::Float64;
    db2.messages[0].signals[0].bit_length = 32;
    assert!(has_code(&db2, "FB011"));
}

#[test]
fn lint_fb012_detects_undeclared_and_unreferenced_nodes() {
    let mut db = minimal_valid_db();
    db.messages[0].transmitter = Some("GhostECU".to_string());
    assert!(has_code(&db, "FB012"));

    let mut db2 = minimal_valid_db();
    db2.nodes.insert(
        "OrphanNode".to_string(),
        EcuNode {
            name: "OrphanNode".to_string(),
            ..Default::default()
        },
    );
    assert!(has_code(&db2, "FB012"));
}

#[test]
fn lint_fb013_and_fb014_detect_high_bus_load_and_unschedulable_messages() {
    // 500 kbps CAN 2.0: each 8-byte standard frame takes 270 us.
    // Packing 4 frames at 1 ms period -> 4 * 270 us = 1080 us > 1000 us (>100% load & deadline miss!)
    let mut db = minimal_valid_db();
    db.messages.clear();
    for i in 0..4u32 {
        let mut m = MessageDef::new(0x100 + i, format!("FastMsg{i}"), 8);
        m.transmitter = Some("ECU1".to_string());
        m.cycle_time_ms = Some(1);
        let mut s = SignalDef::new(format!("S{i}"), 0, 16);
        s.receivers = vec!["ECU2".to_string()];
        m.signals.push(s);
        db.messages.push(m);
    }
    let findings = lint_database(&db);
    assert!(findings.iter().any(|f| f.code == "FB013"));
    assert!(findings.iter().any(|f| f.code == "FB014"));

    // 3 frames at 1 ms -> 3 * 270 us = 810 us (81% load -> FB013 warning, but still schedulable!)
    db.messages.pop();
    let findings_81 = lint_database(&db);
    assert!(findings_81.iter().any(|f| f.code == "FB013"));
    assert!(!findings_81.iter().any(|f| f.code == "FB014"));
}

#[test]
fn lint_fb015_detects_value_table_key_outside_raw_bounds() {
    let mut db = minimal_valid_db();
    db.messages[0].signals[0].bit_length = 4; // unsigned 0..15
    db.messages[0].signals[0].min = Some(0.0);
    db.messages[0].signals[0].max = Some(15.0);
    db.messages[0].signals[0]
        .value_table
        .insert(99, "Impossible".to_string());
    assert!(has_code(&db, "FB015"));
}

#[test]
fn tindell_davis_analytical_air_times_and_blocking_and_interference() {
    // Exact Tindell-Davis 1994 classical CAN 2.0 bit-stuffed air times:
    // 11-bit standard, DLC=8 at 500 kbps: 47 + 64 + floor((34+64-1)/4) = 111 + 24 = 135 bits -> 270.0 us
    let m_std8 = MessageDef::new(0x100, "Std8", 8);
    let c_std8 = frame_air_time_us(&m_std8, BusProtocol::Can20, 500_000, None);
    assert!((c_std8 - 270.0).abs() < 1e-9, "got {c_std8}");

    // 11-bit standard, DLC=0 at 500 kbps: 47 + 0 + floor(33/4) = 55 bits -> 110.0 us
    let m_std0 = MessageDef::new(0x050, "Std0", 0);
    let c_std0 = frame_air_time_us(&m_std0, BusProtocol::Can20, 500_000, None);
    assert!((c_std0 - 110.0).abs() < 1e-9, "got {c_std0}");

    // 29-bit extended, DLC=8 at 250 kbps: 67 + 64 + floor((54+64-1)/4) = 131 + 29 = 160 bits -> 640.0 us
    let mut m_ext8 = MessageDef::new(0x18FE_F100, "Ext8", 8);
    m_ext8.extended = true;
    let c_ext8 = frame_air_time_us(&m_ext8, BusProtocol::Can20, 250_000, None);
    assert!((c_ext8 - 640.0).abs() < 1e-9, "got {c_ext8}");

    // Verify exact blocking B_m and higher-priority interference in analyze_schedulability:
    // High-prio 0x050 (DLC 0, C=110 us, T=10 ms), Low-prio 0x200 (DLC 8, C=270 us, T=10 ms)
    // High-prio WCRT = B_high (270 us) + C_high (110 us) = 380.0 us!
    // Low-prio WCRT = B_low (0) + ceil((0+2)/10000)*110 + 270 = 380.0 us!
    let mut db = BusDatabase {
        name: "TdAnalytical".to_string(),
        protocol: BusProtocol::Can20,
        nominal_bitrate: 500_000,
        ..Default::default()
    };
    let mut hi = MessageDef::new(0x050, "Hi", 0);
    hi.cycle_time_ms = Some(10);
    let mut lo = MessageDef::new(0x200, "Lo", 8);
    lo.cycle_time_ms = Some(10);
    db.messages = vec![lo, hi]; // deliberately unsorted to verify priority sorting

    let rows = analyze_schedulability(&db);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].message_name, "Hi");
    assert!(
        (rows[0].wcrt_us - 380.0).abs() < 1e-6,
        "Hi WCRT={}",
        rows[0].wcrt_us
    );
    assert!(rows[0].schedulable);
    assert_eq!(rows[1].message_name, "Lo");
    assert!(
        (rows[1].wcrt_us - 380.0).abs() < 1e-6,
        "Lo WCRT={}",
        rows[1].wcrt_us
    );
    assert!(rows[1].schedulable);
}

#[test]
fn tindell_davis_can_fd_brs_is_faster_than_nominal_bitrate() {
    let mut m64 = MessageDef::new(0x100, "Fd64", 64);
    m64.is_fd = true;
    let slow = frame_air_time_us(&m64, BusProtocol::CanFd, 500_000, None);
    let fast = frame_air_time_us(&m64, BusProtocol::CanFd, 500_000, Some(2_000_000));
    assert!(
        fast < slow * 0.4,
        "2 Mbps BRS data phase ({fast:.1} us) should be much faster than 500 kbps ({slow:.1} us)"
    );
}

#[test]
fn schema_diff_identical_databases_produces_empty_diff() {
    let ev = ev600_reference_database();
    assert!(diff_databases(&ev, &ev).is_empty());
}

#[test]
fn schema_diff_detects_all_breaking_changes() {
    let old = ev600_reference_database();
    let mut new = old.clone();

    // 1. Remove a message (0x200 GW_VehicleTime)
    new.messages.retain(|m| m.id != 0x200);

    // 2. Change DLC + FD flag on 0x100
    let m100 = new.messages.iter_mut().find(|m| m.id == 0x100).unwrap();
    m100.dlc = 16;
    m100.is_fd = true;
    // 3. Remove signal PrechargePerm
    m100.signals.retain(|s| s.name != "PrechargePerm");
    // 4. Shift start_bit, change bit_length, flip byte_order, change value_type, factor, offset, narrow range
    let torque = m100
        .signals
        .iter_mut()
        .find(|s| s.name == "TorqueReq_Nm")
        .unwrap();
    torque.start_bit = 24;
    torque.bit_length = 12;
    torque.byte_order = ByteOrder::BigEndian;
    torque.value_type = ValueType::Unsigned;
    torque.factor = 0.2;
    torque.offset = -10.0;
    torque.min = Some(-1000.0);
    torque.max = Some(1000.0);
    // 5. Modify value table entry
    let mode = m100
        .signals
        .iter_mut()
        .find(|s| s.name == "DriveMode")
        .unwrap();
    mode.value_table.insert(0, "Off_Renamed".to_string());

    // 6. Flip extended flag on 0x130
    let m130 = new.messages.iter_mut().find(|m| m.id == 0x130).unwrap();
    m130.extended = true;

    let diffs = diff_databases(&old, &new);
    let breaking_kinds: Vec<&str> = diffs
        .iter()
        .filter(|d| d.breaking)
        .map(|d| d.kind.as_str())
        .collect();

    for expected in [
        "message_removed",
        "message_dlc_changed",
        "message_fd_changed",
        "message_extended_changed",
        "signal_removed",
        "signal_start_bit_changed",
        "signal_bit_length_changed",
        "signal_byte_order_changed",
        "signal_value_type_changed",
        "signal_factor_changed",
        "signal_offset_changed",
        "signal_range_narrowed",
        "signal_value_table_changed",
    ] {
        assert!(
            breaking_kinds.contains(&expected),
            "missing breaking diff kind '{expected}'; got {breaking_kinds:?}"
        );
    }
}

#[test]
fn schema_diff_classifies_additions_comments_and_range_widening_as_non_breaking() {
    let old = ev600_reference_database();
    let mut new = old.clone();

    // Add a new message
    let mut added = MessageDef::new(0x350, "GW_NewTelemetry", 8);
    added.signals.push(SignalDef::new("NewSig", 0, 8));
    new.messages.push(added);

    // Add a signal, edit comments, widen range, add enum entry
    let m130 = new.messages.iter_mut().find(|m| m.id == 0x130).unwrap();
    m130.comment = Some("Updated documentation comment".to_string());
    m130.cycle_time_ms = Some(50);
    m130.signals.push(SignalDef::new("SpareFlag", 40, 1));
    let pump = m130
        .signals
        .iter_mut()
        .find(|s| s.name == "CoolantPumpDuty_pct")
        .unwrap();
    pump.comment = Some("Clarified PWM duty".to_string());
    pump.max = Some(200.0); // widened
    let precond = m130
        .signals
        .iter_mut()
        .find(|s| s.name == "BatteryPrecondMode")
        .unwrap();
    precond.value_table.insert(4, "EcoWarm".to_string());

    let diffs = diff_databases(&old, &new);
    assert!(!diffs.is_empty());
    assert!(
        diffs.iter().all(|d| !d.breaking),
        "expected only non-breaking diffs, got: {diffs:#?}"
    );
    let kinds: Vec<&str> = diffs.iter().map(|d| d.kind.as_str()).collect();
    for expected in [
        "message_added",
        "message_comment_changed",
        "message_cycle_time_changed",
        "signal_added",
        "signal_comment_changed",
        "signal_range_widened",
        "signal_value_table_added",
    ] {
        assert!(
            kinds.contains(&expected),
            "missing '{expected}' in {kinds:?}"
        );
    }
}

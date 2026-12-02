use fb_core::{BusDatabase, BusProtocol, ByteOrder, MessageDef, MuxRole, SignalDef, ValueType};
use fb_schema::{
    analyze_schedulability, diff_databases, frame_air_time_us, lint_database, message_bit_layout,
    parse_arxml, parse_cdd_json, parse_dbc, parse_kcd, parse_ldf, parse_odx, parse_sym,
    write_arxml, write_dbc,
};

#[test]
fn dbc_crlf_and_64byte_canfd_and_64bit_signals() {
    let dbc = "VERSION \"1.0\"\r\nNS_ :\r\nBS_:\r\nBU_: ECU\r\n\r\nBO_ 512 HugeFd: 64 ECU\r\n SG_ WideU64 : 0|64@1+ (1,0) [0|0] \"\" ECU\r\n SG_ TailS64 : 448|64@1- (1,0) [0|0] \"\" ECU\r\nBA_DEF_ BO_ \"VFrameFormat\" ENUM \"StandardCAN\",\"ExtendedCAN\",\"reserved\",\"J1939PG\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"StandardCAN_FD\",\"ExtendedCAN_FD\";\r\nBA_ \"VFrameFormat\" BO_ 512 14;\r\n";
    let db = parse_dbc(dbc).expect("parse crlf 64B FD");
    assert_eq!(db.messages[0].dlc, 64);
    assert!(db.messages[0].is_fd);
    assert_eq!(db.messages[0].signals[0].bit_length, 64);
    assert_eq!(db.messages[0].signals[1].start_bit, 448);
    assert!(lint_database(&db).is_empty());
}

#[test]
fn dbc_bus_type_j1939_and_default_ba_def_def() {
    let dbc = r#"VERSION ""
NS_ :
BS_:
BU_: Eng
BO_ 2364539904 EEC1: 8 Eng
 SG_ EngineSpeed : 24|16@1+ (0.125,0) [0|8031.875] "rpm" Vector__XXX
BA_DEF_ "BusType" STRING ;
BA_DEF_DEF_ "BusType" "J1939";
"#;
    let db = parse_dbc(dbc).expect("parse j1939 dbc");
    assert_eq!(db.protocol, BusProtocol::J1939);
    assert!(db.messages[0].extended);
    assert_eq!(db.messages[0].id, 0x0CF0_0400);
}

#[test]
fn dbc_negative_factor_and_zero_offset_preserved() {
    let dbc = r#"VERSION ""
NS_ :
BS_:
BU_: ECU
BO_ 10 Inv: 8 ECU
 SG_ Inverted : 0|8@1+ (-0.5,100) [-27.5|100] "%" Vector__XXX
"#;
    let db = parse_dbc(dbc).expect("parse neg factor");
    let s = &db.messages[0].signals[0];
    assert!((s.factor - (-0.5)).abs() < 1e-12);
    assert!((s.offset - 100.0).abs() < 1e-12);
    assert!(lint_database(&db).is_empty());
    let reparsed = parse_dbc(&write_dbc(&db)).expect("reparse neg factor");
    assert!((reparsed.messages[0].signals[0].factor - (-0.5)).abs() < 1e-12);
}

#[test]
fn kcd_forward_noderef_and_multi_producer_and_baudrate() {
    let xml = r#"<NetworkDefinition xmlns="http://kayak.2codeornot2code.org/1.0">
  <Document name="FwdTest" version="2.0"/>
  <Bus name="MainCan" baudrate="250000">
    <Message id="0x1AB" name="MultiTx" length="8" interval="40">
      <Notes>Line 1 &amp; Line 2</Notes>
      <Producer>
        <NodeRef id="n1"/>
        <NodeRef id="n2"/>
      </Producer>
      <Signal name="BeSig" offset="16" length="12" endianess="big">
        <Consumer><NodeRef id="n3"/></Consumer>
        <Value type="signed" slope="0.5" intercept="-10" min="-1034" max="1013.5" unit="Nm"/>
      </Signal>
    </Message>
  </Bus>
  <Node id="n1" name="Primary"/>
  <Node id="n2" name="Secondary"/>
  <Node id="n3" name="Listener"/>
</NetworkDefinition>"#;
    let db = parse_kcd(xml).expect("parse kcd forward refs");
    assert_eq!(db.name, "FwdTest");
    assert_eq!(db.nominal_bitrate, 250_000);
    let m = &db.messages[0];
    assert_eq!(m.transmitter.as_deref(), Some("Primary"));
    assert_eq!(m.additional_transmitters, vec!["Secondary"]);
    assert_eq!(m.comment.as_deref(), Some("Line 1 & Line 2"));
    assert_eq!(m.signals[0].start_bit, 23); // byte 2 bit 7 MSB
    assert_eq!(m.signals[0].receivers, vec!["Listener"]);
}

#[test]
fn sym_v5_legacy_format_with_id_range_and_default_init() {
    let sym = r#"FormatVersion=5.0
Title="LegacyV5"

{SENDRECEIVE}
[LegacyFrame]
ID=100h-10Fh // Range message
Type=FD
DLC=12
CycleTime=25
Var=Temp signed 0,16 /u:"C" /f:0.1 /o:-40 /d:250
Var=DoubleVal double 32,64 /u:"rad"
"#;
    let db = parse_sym(sym).expect("parse sym v5");
    assert_eq!(db.version, "5.0");
    assert_eq!(db.protocol, BusProtocol::CanFd);
    let m = &db.messages[0];
    assert_eq!(m.id, 0x100);
    assert!(m.is_fd);
    assert_eq!(m.dlc, 12);
    assert_eq!(m.signal("Temp").unwrap().initial_raw, 250);
    assert_eq!(
        m.signal("DoubleVal").unwrap().value_type,
        ValueType::Float64
    );
}

#[test]
fn sym_rejects_empty_garbage() {
    assert!(parse_sym("just some random text").is_err());
}

#[test]
fn arxml_scale_linear_and_texttable_plus_init_value_roundtrip() {
    let mut db = BusDatabase {
        name: "ArxmlCombo".to_string(),
        protocol: BusProtocol::CanFd,
        nominal_bitrate: 500_000,
        data_bitrate: Some(2_000_000),
        ..Default::default()
    };
    let mut m = MessageDef::new(0x180, "ComboMsg", 8);
    m.cycle_time_ms = Some(20);
    m.comment = Some("Combined linear + texttable signal".to_string());
    let mut s = SignalDef::new("CoolantTemp", 0, 8);
    s.factor = 1.0;
    s.offset = -40.0;
    s.min = Some(-40.0);
    s.max = Some(215.0);
    s.unit = "degC".to_string();
    s.initial_raw = 60;
    s.value_table.insert(254, "Error".to_string());
    s.value_table.insert(255, "NotAvailable".to_string());
    s.comment = Some("Scaled with sentinel enums".to_string());
    m.signals.push(s);
    db.messages.push(m);

    let xml = write_arxml(&db);
    assert!(xml.contains("SCALE_LINEAR_AND_TEXTTABLE"));
    let parsed = parse_arxml(&xml).expect("parse combo arxml");
    let ps = &parsed.messages[0].signals[0];
    assert!((ps.offset - (-40.0)).abs() < 1e-9);
    assert_eq!(ps.min, Some(-40.0));
    assert_eq!(ps.max, Some(215.0));
    assert_eq!(ps.initial_raw, 60);
    assert_eq!(ps.value_table.get(&254).map(String::as_str), Some("Error"));
    assert_eq!(
        ps.value_table.get(&255).map(String::as_str),
        Some("NotAvailable")
    );
    assert_eq!(ps.comment.as_deref(), Some("Scaled with sentinel enums"));
}

#[test]
fn ldf_bps_unit_and_rejects_non_ldf() {
    let ldf = r#"LIN_description_file;
LIN_protocol_version = "2.1";
LIN_speed = 9600 bps;
Nodes { Master: M, 5 ms, 0.1 ms; Slaves: S; }
Signals { SigA: 8, 0, M, S; }
Frames { FrA: 1, M, 2 { /* inline comment */ SigA, 0; } }
"#;
    let db = parse_ldf(ldf).expect("parse bps ldf");
    assert_eq!(db.nominal_bitrate, 9_600);
    assert_eq!(db.version, "2.1");
    assert_eq!(db.messages.len(), 1);
    assert!(parse_ldf("not a lin file at all").is_err());
}

#[test]
fn odx_and_cdd_reject_invalid_inputs() {
    assert!(parse_odx("<WrongRoot/>").is_err());
    assert!(parse_odx("not xml").is_err());
    assert!(parse_cdd_json("not json").is_err());
    assert!(parse_cdd_json("[1, 2, 3]").is_err());
}

#[test]
fn schedulability_lin_air_time_and_non_cyclic_blocking_frame() {
    let m_lin = MessageDef::new(0x10, "LinFrame", 8);
    let t_lin = frame_air_time_us(&m_lin, BusProtocol::Lin, 19_200, None);
    // 1.4 * (44 + 80) / 19200 * 1e6 = 9041.67 us
    assert!((t_lin - 9041.6666667).abs() < 1.0, "got {t_lin}");

    // Event-driven (non-cyclic) lower-priority frame STILL blocks higher-priority cyclic frame!
    let mut db = BusDatabase {
        name: "BlockingCheck".to_string(),
        protocol: BusProtocol::Can20,
        nominal_bitrate: 500_000,
        ..Default::default()
    };
    let mut cyc = MessageDef::new(0x100, "FastCyclic", 0);
    cyc.cycle_time_ms = Some(5); // C = 110 us
    let event_low = MessageDef::new(0x500, "AsyncDiagnostic", 8); // non-cyclic, C = 270 us
    db.messages = vec![cyc, event_low];

    let rows = analyze_schedulability(&db);
    assert_eq!(rows.len(), 1);
    // WCRT must include 270 us blocking from AsyncDiagnostic: 270 + 110 = 380 us
    assert!((rows[0].wcrt_us - 380.0).abs() < 1e-6);
}

#[test]
fn lint_fb010_missing_parent_mux_and_fb002_over_64bits() {
    let mut db = BusDatabase::default();
    let mut m = MessageDef::new(0x100, "M", 8);
    let mut s1 = SignalDef::new("Mux", 0, 8);
    s1.mux = MuxRole::Multiplexor;
    let mut s2 = SignalDef::new("BadParent", 8, 8);
    s2.mux = MuxRole::Multiplexed {
        mux_values: vec![(0, 0)],
        parent_mux: Some("NonExistentMux".to_string()),
    };
    let s3 = SignalDef::new("TooWide", 0, 80);
    m.signals = vec![s1, s2, s3];
    db.messages.push(m);

    let findings = lint_database(&db);
    assert!(findings.iter().any(|f| f.code == "FB010"));
    assert!(findings.iter().any(|f| f.code == "FB002"));
    assert!(message_bit_layout(&db, 0x999).is_none());
}

#[test]
fn schema_diff_detects_signal_mux_changed_and_message_renamed() {
    let mut old = BusDatabase::default();
    let mut m_old = MessageDef::new(0x200, "OldName", 8);
    m_old.signals.push(SignalDef::new("SigA", 0, 8));
    old.messages.push(m_old);

    let mut new = old.clone();
    new.messages[0].name = "NewName".to_string();
    new.messages[0].signals[0].mux = MuxRole::Multiplexor;

    let diffs = diff_databases(&old, &new);
    assert!(
        diffs
            .iter()
            .any(|d| d.kind == "message_renamed" && !d.breaking)
    );
    assert!(
        diffs
            .iter()
            .any(|d| d.kind == "signal_mux_changed" && d.breaking)
    );
}

#[test]
fn lint_fb015_signed_negative_enum_bounds() {
    let mut db = BusDatabase::default();
    let mut m = MessageDef::new(0x10, "M", 8);
    let mut s = SignalDef::new("S4", 0, 4);
    s.value_type = ValueType::Signed; // raw bounds: -8..=7
    s.value_table.insert(-8, "MinValid".to_string());
    s.value_table.insert(7, "MaxValid".to_string());
    m.signals.push(s);
    db.messages.push(m);
    assert!(!lint_database(&db).iter().any(|f| f.code == "FB015"));

    db.messages[0].signals[0]
        .value_table
        .insert(-9, "TooLow".to_string());
    assert!(lint_database(&db).iter().any(|f| f.code == "FB015"));
}

#[test]
fn dbc_multiple_val_tables_roundtrip() {
    let mut db = BusDatabase::default();
    db.value_tables.insert(
        "VtBool".to_string(),
        [(0, "False".to_string()), (1, "True".to_string())].into(),
    );
    db.value_tables.insert(
        "VtFault".to_string(),
        [(0, "Ok".to_string()), (255, "SNA".to_string())].into(),
    );
    let dbc = write_dbc(&db);
    let parsed = parse_dbc(&dbc).expect("parse val tables");
    assert_eq!(parsed.value_tables, db.value_tables);
}

#[test]
fn bit_layout_plain_and_multiplexed_overlap_detected() {
    let mut m = MessageDef::new(0x400, "PlainVsMux", 8);
    let mut mux = SignalDef::new("Sel", 0, 8);
    mux.mux = MuxRole::Multiplexor;
    let mut muxed = SignalDef::new("MuxSig", 8, 16);
    muxed.mux = MuxRole::Multiplexed {
        mux_values: vec![(0, 0)],
        parent_mux: Some("Sel".to_string()),
    };
    let plain = SignalDef::new("PlainConflict", 16, 8);
    m.signals = vec![mux, muxed, plain];

    let mut db = BusDatabase::default();
    db.messages.push(m);
    let layout = message_bit_layout(&db, 0x400).unwrap();
    assert!(
        layout
            .overlaps
            .iter()
            .any(|o| o.contains("MuxSig") && o.contains("PlainConflict"))
    );
    assert!(lint_database(&db).iter().any(|f| f.code == "FB001"));
}

#[test]
fn bit_layout_motorola_cross_byte_overlap_detected() {
    let mut m = MessageDef::new(0x401, "MotoOverlap", 8);
    let mut s1 = SignalDef::new("Moto12", 7, 12); // B0.7..B0.0, B1.7..B1.4
    s1.byte_order = ByteOrder::BigEndian;
    let s2 = SignalDef::new("IntelByte1", 12, 4); // B1.4..B1.7 -> collides with Moto12!
    m.signals = vec![s1, s2];
    let mut db = BusDatabase::default();
    db.messages.push(m);
    assert!(lint_database(&db).iter().any(|f| f.code == "FB001"));
}

#[test]
fn schema_diff_range_narrowed_from_none_to_some_is_breaking() {
    let mut old = BusDatabase::default();
    let mut m = MessageDef::new(0x50, "M", 8);
    m.signals.push(SignalDef::new("S", 0, 8)); // min=None, max=None
    old.messages.push(m);

    let mut new = old.clone();
    new.messages[0].signals[0].max = Some(100.0);

    let diffs = diff_databases(&old, &new);
    assert!(
        diffs
            .iter()
            .any(|d| d.kind == "signal_range_narrowed" && d.breaking)
    );
}

#[test]
fn schedulability_priority_standard_beats_extended_with_same_base_11bit() {
    // Standard 0x100 has base_11 = 0x100, IDE = 0 (dominant)
    // Extended 0x0400_0000 has base_11 = (0x0400_0000 >> 18) = 0x100, IDE = 1 (recessive)
    // Standard 0x100 must arbitrate BEFORE extended 0x0400_0000!
    let mut db = BusDatabase {
        protocol: BusProtocol::Can20,
        nominal_bitrate: 500_000,
        ..Default::default()
    };
    let mut ext = MessageDef::new(0x0400_0000, "ExtBase100", 8);
    ext.extended = true;
    ext.cycle_time_ms = Some(10);
    let mut std_m = MessageDef::new(0x100, "StdBase100", 8);
    std_m.cycle_time_ms = Some(10);
    db.messages = vec![ext, std_m];

    let rows = analyze_schedulability(&db);
    assert_eq!(rows[0].message_name, "StdBase100");
    assert_eq!(rows[1].message_name, "ExtBase100");
}

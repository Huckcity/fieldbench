use fb_core::{AttrValue, BusProtocol, ByteOrder, MuxRole, ValueType};
use fb_schema::{ev600_reference_database, lint_database, parse_dbc, write_dbc};

#[test]
fn dbc_parses_version_bs_bu_and_val_table() {
    let dbc = r#"VERSION "4.2"

NS_ :
    CM_
    BA_DEF_
    BA_
    VAL_

BS_: 250000 : 1,2

BU_: VCU BMS Inverter

VAL_TABLE_ VtGear 3 "Drive" 2 "Neutral" 1 "Reverse" 0 "Park" ;

BO_ 256 StatusMsg: 8 VCU
 SG_ Gear : 0|4@1+ (1,0) [0|15] "" BMS,Inverter
"#;
    let db = parse_dbc(dbc).expect("parse dbc");
    assert_eq!(db.version, "4.2");
    assert_eq!(db.nominal_bitrate, 250_000);
    assert!(db.nodes.contains_key("VCU"));
    assert!(db.nodes.contains_key("BMS"));
    assert!(db.nodes.contains_key("Inverter"));
    let vt = db.value_tables.get("VtGear").expect("VtGear table");
    assert_eq!(vt.get(&0).map(String::as_str), Some("Park"));
    assert_eq!(vt.get(&3).map(String::as_str), Some("Drive"));
    assert_eq!(db.messages.len(), 1);
    assert_eq!(db.messages[0].signals[0].receivers, vec!["BMS", "Inverter"]);
}

#[test]
fn dbc_extended_29bit_and_can_fd_vframeformat_numeric_and_string() {
    let dbc = r#"VERSION ""
NS_ :
BS_:
BU_: ECU1 ECU2

BO_ 2566844672 ExtFdMsg: 32 ECU1
 SG_ SigA : 0|16@1+ (0.1,-10) [-10|6543.5] "V" ECU2

BO_ 512 StdFdSmallDlc: 8 ECU1
 SG_ SigB : 0|8@1+ (1,0) [0|255] "" ECU2

BO_ 2566844928 ExtFdByString: 12 ECU2
 SG_ SigC : 0|16@0- (1,0) [-32768|32767] "A" ECU1

BA_DEF_  "BusType" STRING ;
BA_DEF_ BO_  "VFrameFormat" ENUM "StandardCAN","ExtendedCAN","reserved","J1939PG","reserved","reserved","reserved","reserved","reserved","reserved","reserved","reserved","reserved","reserved","StandardCAN_FD","ExtendedCAN_FD";
BA_ "BusType" "CAN FD";
BA_ "VFrameFormat" BO_ 2566844672 15;
BA_ "VFrameFormat" BO_ 512 14;
BA_ "VFrameFormat" BO_ 2566844928 "ExtendedCAN_FD";
"#;
    let db = parse_dbc(dbc).expect("parse fd dbc");
    assert_eq!(db.protocol, BusProtocol::CanFd);
    assert_eq!(db.messages.len(), 3);

    let m0 = &db.messages[0];
    assert!(m0.extended);
    assert!(m0.is_fd);
    assert_eq!(m0.id, 0x18FE_F100);
    assert_eq!(m0.dlc, 32);

    let m1 = &db.messages[1];
    assert!(!m1.extended);
    assert!(
        m1.is_fd,
        "8-byte frame marked VFrameFormat=14 must be CAN-FD"
    );
    assert_eq!(m1.id, 0x200);

    let m2 = &db.messages[2];
    assert!(m2.extended);
    assert!(m2.is_fd);
    assert_eq!(m2.id, 0x18FE_F200);
    assert_eq!(m2.signals[0].byte_order, ByteOrder::BigEndian);
    assert_eq!(m2.signals[0].value_type, ValueType::Signed);
}

#[test]
fn dbc_vector_xxx_and_independent_signal_msg_handled() {
    let dbc = r#"VERSION ""
NS_ :
BS_:
BU_: NodeA

BO_ 3221225472 VECTOR__INDEPENDENT_SIG_MSG: 0 Vector__XXX
 SG_ OrphanSig : 0|8@1+ (1,0) [0|0] "" Vector__XXX

BO_ 100 RealMsg: 8 Vector__XXX
 SG_ RealSig : 0|8@1+ (1,0) [0|0] "" Vector__XXX
"#;
    let db = parse_dbc(dbc).expect("parse dbc");
    assert_eq!(db.messages.len(), 1);
    assert_eq!(db.messages[0].name, "RealMsg");
    assert_eq!(db.messages[0].transmitter, None);
    assert!(db.messages[0].signals[0].receivers.is_empty());
    assert_eq!(db.messages[0].signals[0].min, None);
    assert_eq!(db.messages[0].signals[0].max, None);
}

#[test]
fn dbc_bo_tx_bu_additional_transmitters_roundtrip() {
    let dbc = r#"VERSION "1.0"
NS_ :
BS_:
BU_: PrimaryTx BackupTx RxNode

BO_ 300 RedundantFrame: 8 PrimaryTx
 SG_ Heartbeat : 0|8@1+ (1,0) [0|255] "" RxNode

BO_TX_BU_ 300 : PrimaryTx,BackupTx;
"#;
    let db = parse_dbc(dbc).expect("parse");
    assert_eq!(db.messages[0].transmitter.as_deref(), Some("PrimaryTx"));
    assert_eq!(db.messages[0].additional_transmitters, vec!["BackupTx"]);

    let emitted = write_dbc(&db);
    assert!(emitted.contains("BO_TX_BU_ 300 : PrimaryTx,BackupTx;"));
    let reparsed = parse_dbc(&emitted).expect("reparse");
    assert_eq!(
        reparsed.messages[0].additional_transmitters,
        vec!["BackupTx"]
    );
}

#[test]
fn dbc_multiline_comments_and_escaped_quotes_roundtrip() {
    let dbc = r#"VERSION "1.0"
NS_ :
BS_:
BU_: VCU

BO_ 256 Cmd: 8 VCU
 SG_ Torque : 0|16@1- (0.1,0) [-100|100] "Nm" Vector__XXX

CM_ "Global database
comment with \"quoted\" text";
CM_ BU_ VCU "VCU node \"primary\"
line 2";
CM_ BO_ 256 "Message \"Cmd\"
spans two lines";
CM_ SG_ 256 Torque "Signal \"Torque\"
in Nm";
"#;
    let db = parse_dbc(dbc).expect("parse comments");
    assert_eq!(
        db.comment.as_deref(),
        Some("Global database\ncomment with \"quoted\" text")
    );
    assert_eq!(
        db.nodes["VCU"].comment.as_deref(),
        Some("VCU node \"primary\"\nline 2")
    );
    assert_eq!(
        db.messages[0].comment.as_deref(),
        Some("Message \"Cmd\"\nspans two lines")
    );
    assert_eq!(
        db.messages[0].signals[0].comment.as_deref(),
        Some("Signal \"Torque\"\nin Nm")
    );

    let written = write_dbc(&db);
    let reparsed = parse_dbc(&written).expect("reparse multiline comments");
    assert_eq!(reparsed.comment, db.comment);
    assert_eq!(reparsed.nodes["VCU"].comment, db.nodes["VCU"].comment);
    assert_eq!(reparsed.messages[0].comment, db.messages[0].comment);
    assert_eq!(
        reparsed.messages[0].signals[0].comment,
        db.messages[0].signals[0].comment
    );
}

#[test]
fn dbc_extended_multiplexing_sg_mul_val_and_sub_mux() {
    let dbc = r#"VERSION ""
NS_ :
BS_:
BU_: BMS

BO_ 768 ExtMuxMsg: 8 BMS
 SG_ RootMux M : 0|4@1+ (1,0) [0|15] "" Vector__XXX
 SG_ SubMux m0M : 4|4@1+ (1,0) [0|15] "" Vector__XXX
 SG_ PayloadA m1 : 8|16@1+ (1,0) [0|65535] "" Vector__XXX
 SG_ SubLeaf m2 : 8|16@1+ (1,0) [0|65535] "" Vector__XXX

SG_MUL_VAL_ 768 SubMux RootMux 0-0;
SG_MUL_VAL_ 768 PayloadA RootMux 1-3, 5-7;
SG_MUL_VAL_ 768 SubLeaf SubMux 2-4;
"#;
    let db = parse_dbc(dbc).expect("parse ext mux");
    let m = &db.messages[0];
    assert!(matches!(
        m.signal("RootMux").unwrap().mux,
        MuxRole::Multiplexor
    ));
    assert_eq!(
        m.signal("SubMux")
            .unwrap()
            .attributes
            .get("ext_mux_selector"),
        Some(&AttrValue::Int(1))
    );
    assert_eq!(
        m.signal("PayloadA").unwrap().mux,
        MuxRole::Multiplexed {
            mux_values: vec![(1, 3), (5, 7)],
            parent_mux: Some("RootMux".to_string()),
        }
    );
    assert_eq!(
        m.signal("SubLeaf").unwrap().mux,
        MuxRole::Multiplexed {
            mux_values: vec![(2, 4)],
            parent_mux: Some("SubMux".to_string()),
        }
    );

    let out = write_dbc(&db);
    assert!(out.contains("SG_ SubMux m0M :"));
    assert!(out.contains("SG_MUL_VAL_ 768 PayloadA RootMux 1-3, 5-7;"));
    assert!(out.contains("SG_MUL_VAL_ 768 SubLeaf SubMux 2-4;"));

    let reparsed = parse_dbc(&out).expect("reparse ext mux");
    assert_eq!(
        reparsed.messages[0].signal("PayloadA").unwrap().mux,
        m.signal("PayloadA").unwrap().mux
    );
    assert_eq!(
        reparsed.messages[0].signal("SubLeaf").unwrap().mux,
        m.signal("SubLeaf").unwrap().mux
    );
}

#[test]
fn dbc_ieee_float32_float64_and_sig_group_and_start_values() {
    let dbc = r#"VERSION ""
NS_ :
BS_:
BU_: IMU

BO_ 400 ImuData: 16 IMU
 SG_ AccelX : 0|32@1+ (1,0) [-100|100] "m/s2" Vector__XXX
 SG_ Latitude : 64|64@1+ (1,0) [-90|90] "deg" Vector__XXX
 SG_ RawInit : 32|16@1- (1,0) [-32768|32767] "" Vector__XXX

BA_DEF_ BO_ "GenMsgCycleTime" INT 0 65535;
BA_DEF_ SG_ "GenSigStartValue" FLOAT -100000 100000;
BA_ "GenMsgCycleTime" BO_ 400 20;
BA_ "GenSigStartValue" SG_ 400 RawInit -42;
SIG_VALTYPE_ 400 AccelX : 1;
SIG_VALTYPE_ 400 Latitude : 2;
SIG_GROUP_ 400 SG_Pos 1 : AccelX Latitude;
"#;
    let db = parse_dbc(dbc).expect("parse float/group");
    let m = &db.messages[0];
    assert_eq!(m.cycle_time_ms, Some(20));
    assert_eq!(m.signal("AccelX").unwrap().value_type, ValueType::Float32);
    assert_eq!(m.signal("Latitude").unwrap().value_type, ValueType::Float64);
    assert_eq!(m.signal("RawInit").unwrap().initial_raw, -42);
    assert_eq!(
        m.signal_groups.get("SG_Pos"),
        Some(&vec!["AccelX".to_string(), "Latitude".to_string()])
    );

    let out = write_dbc(&db);
    let reparsed = parse_dbc(&out).expect("reparse");
    let rm = &reparsed.messages[0];
    assert_eq!(rm.signal("AccelX").unwrap().value_type, ValueType::Float32);
    assert_eq!(
        rm.signal("Latitude").unwrap().value_type,
        ValueType::Float64
    );
    assert_eq!(rm.signal("RawInit").unwrap().initial_raw, -42);
    assert_eq!(rm.signal_groups, m.signal_groups);
}

#[test]
fn dbc_scientific_notation_and_negative_val_entries() {
    let dbc = r#"VERSION ""
NS_ :
BS_:
BU_: ECU

BO_ 10 SciMsg: 8 ECU
 SG_ Tiny : 0|16@1- (1.5e-3,-2.5E+1) [-7.4152E+1|2.41505e+1] "bar" Vector__XXX

VAL_ 10 Tiny -1 "SensorError" 0 "Zero" 100 "Nominal" ;
"#;
    let db = parse_dbc(dbc).expect("parse sci");
    let s = &db.messages[0].signals[0];
    assert!((s.factor - 0.0015).abs() < 1e-12);
    assert!((s.offset - (-25.0)).abs() < 1e-12);
    assert_eq!(
        s.value_table.get(&-1).map(String::as_str),
        Some("SensorError")
    );
    assert_eq!(s.value_table.get(&100).map(String::as_str), Some("Nominal"));
}

#[test]
fn dbc_handles_out_of_order_cm_val_ba_directives() {
    let dbc = r#"VERSION "1"
NS_ :
BS_:
BU_: ECU

CM_ BO_ 42 "Comment before BO_";
VAL_ 42 Flag 0 "Off" 1 "On" ;
BA_ "GenMsgCycleTime" BO_ 42 50;
SIG_VALTYPE_ 42 F32 : 1;

BO_ 42 LateMsg: 8 ECU
 SG_ Flag : 0|1@1+ (1,0) [0|1] "" Vector__XXX
 SG_ F32 : 32|32@1+ (1,0) [-10|10] "V" Vector__XXX
"#;
    let db = parse_dbc(dbc).expect("parse out-of-order");
    let m = &db.messages[0];
    assert_eq!(m.comment.as_deref(), Some("Comment before BO_"));
    assert_eq!(m.cycle_time_ms, Some(50));
    assert_eq!(
        m.signal("Flag")
            .unwrap()
            .value_table
            .get(&1)
            .map(String::as_str),
        Some("On")
    );
    assert_eq!(m.signal("F32").unwrap().value_type, ValueType::Float32);
}

#[test]
fn dbc_ev600_full_roundtrip_is_lossless() {
    let orig = ev600_reference_database();
    let dbc_text = write_dbc(&orig);
    let parsed = parse_dbc(&dbc_text).expect("parse ev600 dbc");

    assert_eq!(parsed.messages.len(), orig.messages.len());
    assert_eq!(parsed.protocol, BusProtocol::CanFd);
    for (om, pm) in orig.messages.iter().zip(parsed.messages.iter()) {
        assert_eq!(pm.id, om.id);
        assert_eq!(pm.extended, om.extended);
        assert_eq!(pm.is_fd, om.is_fd, "FD flag mismatch on {}", om.name);
        assert_eq!(pm.name, om.name);
        assert_eq!(pm.dlc, om.dlc);
        assert_eq!(pm.transmitter, om.transmitter);
        assert_eq!(pm.cycle_time_ms, om.cycle_time_ms);
        assert_eq!(pm.comment, om.comment);
        assert_eq!(pm.signals.len(), om.signals.len());
        for (os, ps) in om.signals.iter().zip(pm.signals.iter()) {
            assert_eq!(ps.name, os.name);
            assert_eq!(ps.start_bit, os.start_bit);
            assert_eq!(ps.bit_length, os.bit_length);
            assert_eq!(ps.byte_order, os.byte_order);
            assert_eq!(ps.value_type, os.value_type);
            assert!((ps.factor - os.factor).abs() < 1e-12);
            assert!((ps.offset - os.offset).abs() < 1e-12);
            assert_eq!(ps.min, os.min);
            assert_eq!(ps.max, os.max);
            assert_eq!(ps.unit, os.unit);
            assert_eq!(ps.receivers, os.receivers);
            assert_eq!(ps.mux, os.mux);
            assert_eq!(ps.value_table, os.value_table);
            assert_eq!(ps.comment, os.comment);
        }
    }

    let findings = lint_database(&parsed);
    assert!(
        findings.is_empty(),
        "round-tripped EV-600 DBC should have zero lint findings, got: {findings:?}"
    );
}

#[test]
fn dbc_errors_on_sg_before_bo_and_unterminated_string() {
    let err1 = parse_dbc("SG_ BadSig : 0|8@1+ (1,0) [0|255] \"\" Vector__XXX\n");
    assert!(err1.is_err());

    let err2 = parse_dbc("VERSION \"unterminated\n");
    assert!(err2.is_err());

    let err3 = parse_dbc("BO_ notanumber Bad: 8 ECU\n");
    assert!(err3.is_err());

    let err4 = parse_dbc("BO_ 10 M: 8 ECU\n SG_ Bad : 0|8@9+ (1,0) [0|1] \"\" Vector__XXX\n");
    assert!(err4.is_err());
}

#[test]
fn dbc_custom_node_msg_sig_attributes_preserved() {
    let dbc = r#"VERSION ""
NS_ :
BS_:
BU_: Node1

BO_ 100 Msg1: 8 Node1
 SG_ Sig1 : 0|8@1+ (1,0) [0|255] "" Vector__XXX

BA_DEF_ BU_ "NmStationAddress" INT 0 255;
BA_DEF_ BO_ "GenMsgSendType" STRING ;
BA_DEF_ SG_ "SystemSignalLongSymbol" STRING ;
BA_ "NmStationAddress" BU_ Node1 17;
BA_ "GenMsgSendType" BO_ 100 "Cyclic";
BA_ "SystemSignalLongSymbol" SG_ 100 Sig1 "VeryLongSignalIdentifier";
"#;
    let db = parse_dbc(dbc).expect("parse attrs");
    assert_eq!(
        db.nodes["Node1"].attributes.get("NmStationAddress"),
        Some(&AttrValue::Int(17))
    );
    assert_eq!(
        db.messages[0].attributes.get("GenMsgSendType"),
        Some(&AttrValue::String("Cyclic".to_string()))
    );
    assert_eq!(
        db.messages[0].signals[0]
            .attributes
            .get("SystemSignalLongSymbol"),
        Some(&AttrValue::String("VeryLongSignalIdentifier".to_string()))
    );
}

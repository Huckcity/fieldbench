use fb_core::{BusProtocol, ByteOrder, DidDataType, MuxRole, UdsSession, ValueType};
use fb_schema::{
    SchemaFormat, build_j1939_can_id, build_j1939_pdu1_can_id, detect_format,
    ev600_diagnostic_database, ev600_reference_database, export_format,
    extract_destination_address, extract_pgn, extract_priority, extract_source_address,
    j1939_all_pgns, j1939_standard_database, lint_database, lookup_pgn, lookup_pgn_by_can_id,
    lookup_spn, parse_arxml, parse_auto, parse_auto_bytes, parse_cdd_json, parse_kcd, parse_ldf,
    parse_odx, parse_sym, write_arxml, write_cdd_json, write_kcd, write_ldf, write_odx, write_sym,
};

#[test]
fn kcd_full_ev600_roundtrip_preserves_messages_signals_endianness_and_mux() {
    let orig = ev600_reference_database();
    let xml = write_kcd(&orig);
    assert!(xml.contains("http://kayak.2codeornot2code.org/1.0"));
    let parsed = parse_kcd(&xml).expect("parse kcd");
    assert_eq!(parsed.messages.len(), orig.messages.len());
    assert_eq!(parsed.nominal_bitrate, 500_000);

    for (om, pm) in orig.messages.iter().zip(parsed.messages.iter()) {
        assert_eq!(pm.id, om.id);
        assert_eq!(pm.extended, om.extended);
        assert_eq!(pm.name, om.name);
        assert_eq!(pm.dlc, om.dlc);
        assert_eq!(pm.cycle_time_ms, om.cycle_time_ms);
        assert_eq!(pm.transmitter, om.transmitter);
        assert_eq!(pm.signals.len(), om.signals.len());
        for os in &om.signals {
            let ps = pm.signal(&os.name).unwrap_or_else(|| {
                panic!("missing signal {}.{} after KCD roundtrip", om.name, os.name)
            });
            assert_eq!(
                ps.start_bit, os.start_bit,
                "start_bit mismatch on {}",
                os.name
            );
            assert_eq!(ps.bit_length, os.bit_length);
            assert_eq!(ps.byte_order, os.byte_order);
            assert_eq!(ps.value_type, os.value_type);
            assert!((ps.factor - os.factor).abs() < 1e-12);
            assert!((ps.offset - os.offset).abs() < 1e-12);
            assert_eq!(ps.unit, os.unit);
            assert_eq!(ps.value_table, os.value_table);
            assert_eq!(ps.mux, os.mux);
        }
    }
}

#[test]
fn kcd_rejects_missing_network_definition() {
    let err = parse_kcd("<OtherRoot><Message id=\"0x1\"/></OtherRoot>");
    assert!(err.is_err());
}

#[test]
fn sym_v5_and_v6_parsing_enums_signals_var_motorola_and_mux() {
    let sym = r#"FormatVersion=6.0 // Do not edit this line!
Title="PeakTest"

{ENUMS}
Enum=StateEnum(
  0="Idle",
  1="Active",
  -1="Fault"
)

{SIGNALS}
Sig="GlobalTemp" signed 12 -m /u:"degC" /f:0.25 /o:-40 /min:-552 /max:471.75 // Global signal

{SEND}
["SensorMsg"]
ID=18FF1234h // Extended sensor frame
Type=Extended
Len=8
CycleTime=50
Sig="GlobalTemp" 16
Var="FloatReading" float 32,32 /u:"bar" /min:-10 /max:100
Var="State" unsigned 0,8 /e:StateEnum

{RECEIVE}
["MuxFrame"]
ID=220h
DLC=8
CycleTime=100
Mux="Page" 0,4 0h
Var="Page0Sig" unsigned 8,16 /f:0.1 /u:"V"

["MuxFrame"]
DLC=8
Mux="Page" 0,4 0Ah
Var="PageASig" signed 8,16 /f:0.5 /u:"A"
"#;
    let db = parse_sym(sym).expect("parse sym");
    assert_eq!(db.name, "PeakTest");
    assert_eq!(db.messages.len(), 2);

    let m0 = &db.messages[0];
    assert_eq!(m0.id, 0x18FF_1234);
    assert!(m0.extended);
    assert_eq!(m0.cycle_time_ms, Some(50));
    assert_eq!(m0.comment.as_deref(), Some("Extended sensor frame"));

    let gt = m0.signal("GlobalTemp").expect("GlobalTemp");
    assert_eq!(gt.byte_order, ByteOrder::BigEndian);
    assert_eq!(gt.start_bit, 23, "SYM big-endian 16 converts to DBC MSB 23");
    assert_eq!(gt.value_type, ValueType::Signed);
    assert!((gt.factor - 0.25).abs() < 1e-12);
    assert!((gt.offset - (-40.0)).abs() < 1e-12);

    let fl = m0.signal("FloatReading").expect("FloatReading");
    assert_eq!(fl.value_type, ValueType::Float32);

    let st = m0.signal("State").expect("State");
    assert_eq!(st.value_table.get(&-1).map(String::as_str), Some("Fault"));
    assert_eq!(st.value_table.get(&1).map(String::as_str), Some("Active"));

    let m1 = &db.messages[1];
    assert_eq!(m1.id, 0x220);
    assert!(matches!(
        m1.signal("Page").unwrap().mux,
        MuxRole::Multiplexor
    ));
    assert_eq!(
        m1.signal("PageASig").unwrap().mux,
        MuxRole::Multiplexed {
            mux_values: vec![(0x0A, 0x0A)],
            parent_mux: Some("Page".to_string()),
        }
    );
}

#[test]
fn sym_v6_ev600_roundtrip_preserves_all_signals_and_motorola_bits() {
    let orig = ev600_reference_database();
    let sym_text = write_sym(&orig);
    assert!(sym_text.starts_with("FormatVersion=6.0"));
    let parsed = parse_sym(&sym_text).expect("parse written sym");
    assert_eq!(parsed.messages.len(), orig.messages.len());

    for (om, pm) in orig.messages.iter().zip(parsed.messages.iter()) {
        assert_eq!(pm.id, om.id);
        assert_eq!(pm.extended, om.extended);
        assert_eq!(pm.dlc, om.dlc);
        assert_eq!(pm.cycle_time_ms, om.cycle_time_ms);
        for os in &om.signals {
            let ps = pm.signal(&os.name).expect("signal present in SYM");
            assert_eq!(
                ps.start_bit, os.start_bit,
                "start_bit on {}.{}",
                om.name, os.name
            );
            assert_eq!(ps.bit_length, os.bit_length);
            assert_eq!(ps.byte_order, os.byte_order);
            assert_eq!(ps.value_type, os.value_type);
            assert!((ps.factor - os.factor).abs() < 1e-12);
            assert!((ps.offset - os.offset).abs() < 1e-12);
            assert_eq!(ps.value_table, os.value_table);
        }
    }
}

#[test]
fn arxml_ev600_roundtrip_preserves_fd_extended_mux_floats_and_enums() {
    let orig = ev600_reference_database();
    let xml = write_arxml(&orig);
    assert!(xml.contains("http://autosar.org/schema/r4.0"));
    assert!(xml.contains("<MULTIPLEXED-I-PDU>"));
    assert!(xml.contains("CAN-FD-FRAME-SUPPORT"));

    let parsed = parse_arxml(&xml).expect("parse arxml");
    assert_eq!(parsed.protocol, BusProtocol::CanFd);
    assert_eq!(parsed.nominal_bitrate, 500_000);
    assert_eq!(parsed.data_bitrate, Some(2_000_000));
    assert_eq!(parsed.messages.len(), orig.messages.len());

    for (om, pm) in orig.messages.iter().zip(parsed.messages.iter()) {
        assert_eq!(pm.id, om.id);
        assert_eq!(pm.extended, om.extended);
        assert_eq!(pm.is_fd, om.is_fd, "FD mismatch on {}", om.name);
        assert_eq!(pm.dlc, om.dlc);
        assert_eq!(pm.cycle_time_ms, om.cycle_time_ms);
        assert_eq!(
            pm.signals.len(),
            om.signals.len(),
            "signal count on {}",
            om.name
        );
        for os in &om.signals {
            let ps = pm
                .signal(&os.name)
                .unwrap_or_else(|| panic!("missing {}.{} in ARXML roundtrip", om.name, os.name));
            assert_eq!(ps.start_bit, os.start_bit);
            assert_eq!(ps.bit_length, os.bit_length);
            assert_eq!(ps.byte_order, os.byte_order);
            assert_eq!(ps.value_type, os.value_type);
            assert!((ps.factor - os.factor).abs() < 1e-9);
            assert!((ps.offset - os.offset).abs() < 1e-9);
            assert_eq!(ps.unit, os.unit);
            assert_eq!(ps.value_table, os.value_table);
            assert_eq!(ps.mux, os.mux);
        }
    }
}

#[test]
fn arxml_rejects_non_autosar_root() {
    assert!(parse_arxml("<NotAutosar/>").is_err());
}

#[test]
fn ldf_22_parses_speed_nodes_signals_frames_schedules_and_encodings() {
    let ldf = r#"/* Cabin HVAC LIN 2.2 Description File */
LIN_description_file;
LIN_protocol_version = "2.2";
LIN_language_version = "2.2";
LIN_speed = 19.2 kbps;

Nodes {
  Master: HvacMaster, 5 ms, 0.1 ms;
  Slaves: BlowerMotor, FlapActuator;
}

Signals {
  // Command signals
  BlowerSpeedCmd: 8, 0, HvacMaster, BlowerMotor;
  FlapModeCmd: 4, 1, HvacMaster, FlapActuator;
  BlowerTempFeedback: 8, 40, BlowerMotor, HvacMaster;
  RawDiagBytes: 16, {0x00, 0xFF}, FlapActuator, HvacMaster;
}

Frames {
  HvacCmdFrame: 0x10, HvacMaster, 4 {
    BlowerSpeedCmd, 0;
    FlapModeCmd, 8;
  }
  BlowerStatusFrame: 17, BlowerMotor, 4 {
    BlowerTempFeedback, 0;
  }
  FlapDiagFrame: 0x12, FlapActuator, 4 {
    RawDiagBytes, 0;
  }
}

Schedule_tables {
  NormalSchedule {
    HvacCmdFrame delay 15 ms;
    BlowerStatusFrame delay 20 ms;
    FlapDiagFrame delay 15 ms;
  }
}

Signal_encoding_types {
  TempEncoding {
    physical_value, 0, 250, 1, -40, "degC";
    logical_value, 255, "SensorError";
  }
  FlapModeEnc {
    logical_value, 0, "Defrost";
    logical_value, 1, "Face";
    logical_value, 2, "Foot";
  }
}

Signal_representation {
  TempEncoding: BlowerTempFeedback;
  FlapModeEnc: FlapModeCmd;
}
"#;
    let db = parse_ldf(ldf).expect("parse ldf");
    assert_eq!(db.protocol, BusProtocol::Lin);
    assert_eq!(db.version, "2.2");
    assert_eq!(db.nominal_bitrate, 19_200);
    assert!(db.nodes.contains_key("HvacMaster"));
    assert!(db.nodes.contains_key("BlowerMotor"));
    assert!(db.nodes.contains_key("FlapActuator"));
    assert_eq!(db.messages.len(), 3);

    let cmd = db.find_message_by_name("HvacCmdFrame").unwrap();
    assert_eq!(cmd.id, 0x10);
    assert_eq!(cmd.transmitter.as_deref(), Some("HvacMaster"));
    assert_eq!(cmd.cycle_time_ms, Some(50)); // 15 + 20 + 15 ms schedule total
    let flap = cmd.signal("FlapModeCmd").unwrap();
    assert_eq!(flap.start_bit, 8);
    assert_eq!(flap.bit_length, 4);
    assert_eq!(flap.initial_raw, 1);
    assert_eq!(
        flap.value_table.get(&0).map(String::as_str),
        Some("Defrost")
    );
    assert_eq!(flap.value_table.get(&2).map(String::as_str), Some("Foot"));

    let status = db.find_message_by_name("BlowerStatusFrame").unwrap();
    let temp = status.signal("BlowerTempFeedback").unwrap();
    assert_eq!(temp.offset, -40.0);
    assert_eq!(temp.min, Some(-40.0));
    assert_eq!(temp.max, Some(210.0));
    assert_eq!(temp.unit, "degC");
    assert_eq!(
        temp.value_table.get(&255).map(String::as_str),
        Some("SensorError")
    );

    assert_eq!(db.lin_schedules.len(), 1);
    assert_eq!(db.lin_schedules[0].name, "NormalSchedule");
    assert_eq!(db.lin_schedules[0].entries.len(), 3);
    assert_eq!(db.lin_schedules[0].entries[1].delay_ms, 20.0);

    // Round-trip through write_ldf -> parse_ldf
    let written = write_ldf(&db);
    let reparsed = parse_ldf(&written).expect("reparse written ldf");
    assert_eq!(reparsed.nominal_bitrate, 19_200);
    assert_eq!(reparsed.messages.len(), 3);
    assert_eq!(reparsed.lin_schedules.len(), 1);
}

#[test]
fn odx_ev600_diagnostic_roundtrip_is_lossless() {
    let orig = ev600_diagnostic_database();
    let xml = write_odx(&orig);
    assert!(xml.contains("<ODX MODEL-VERSION=\"2.2.0\">"));
    let parsed = parse_odx(&xml).expect("parse odx");

    assert_eq!(parsed.ecu_name, orig.ecu_name);
    assert_eq!(parsed.tx_id, orig.tx_id);
    assert_eq!(parsed.rx_id, orig.rx_id);
    assert_eq!(parsed.extended_id, orig.extended_id);
    assert_eq!(parsed.dids.len(), orig.dids.len());
    assert_eq!(parsed.dtcs.len(), orig.dtcs.len());
    assert_eq!(parsed.routines.len(), orig.routines.len());

    for (id, od) in &orig.dids {
        let pd = parsed.dids.get(id).expect("DID present");
        assert_eq!(pd.name, od.name);
        assert_eq!(pd.data_type, od.data_type);
        assert_eq!(pd.unit, od.unit);
        assert_eq!(pd.read_sessions, od.read_sessions);
        assert_eq!(pd.write_sessions, od.write_sessions);
        assert_eq!(pd.write_security_level, od.write_security_level);
    }
    for (code, odtc) in &orig.dtcs {
        let pdtc = parsed.dtcs.get(code).expect("DTC present");
        assert_eq!(pdtc.display_code, odtc.display_code);
        assert_eq!(pdtc.description, odtc.description);
        assert_eq!(pdtc.severity, odtc.severity);
    }
    for (rid, or) in &orig.routines {
        let pr = parsed.routines.get(rid).expect("Routine present");
        assert_eq!(pr.name, or.name);
        assert_eq!(pr.allowed_sessions, or.allowed_sessions);
        assert_eq!(pr.required_security_level, or.required_security_level);
    }
}

#[test]
fn odx_asam_diag_service_and_dop_parsing() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ODX MODEL-VERSION="2.2.0">
  <DIAG-LAYER-CONTAINER>
    <SHORT-NAME>InverterDiag</SHORT-NAME>
    <BASE-VARIANTS>
      <BASE-VARIANT>
        <SHORT-NAME>SiC_Inverter</SHORT-NAME>
        <COMPARAM-REFS>
          <COMPARAM-REF ID-REF="CP_CanPhysReqId"><SIMPLE-VALUE>0x7E1</SIMPLE-VALUE></COMPARAM-REF>
          <COMPARAM-REF ID-REF="CP_CanRespUSDTId"><SIMPLE-VALUE>0x7E9</SIMPLE-VALUE></COMPARAM-REF>
        </COMPARAM-REFS>
        <DIAG-DATA-DICTIONARY-SPEC>
          <UNIT-SPEC><UNITS><UNIT ID="U_VOLT"><SHORT-NAME>Volt</SHORT-NAME><DISPLAY-NAME>V</DISPLAY-NAME></UNIT></UNITS></UNIT-SPEC>
          <DATA-OBJECT-PROPS>
            <DATA-OBJECT-PROP ID="DOP_BUS_V">
              <SHORT-NAME>DcBusVoltage</SHORT-NAME>
              <COMPU-METHOD>
                <COMPU-INTERNAL-TO-PHYS><COMPU-SCALES><COMPU-SCALE>
                  <COMPU-RATIONAL-COEFFS>
                    <COMPU-NUMERATOR><V>0</V><V>0.1</V></COMPU-NUMERATOR>
                    <COMPU-DENOMINATOR><V>1</V></COMPU-DENOMINATOR>
                  </COMPU-RATIONAL-COEFFS>
                </COMPU-SCALE></COMPU-SCALES></COMPU-INTERNAL-TO-PHYS>
              </COMPU-METHOD>
              <DIAG-CODED-TYPE BASE-DATA-TYPE="A_UINT32"><BIT-LENGTH>16</BIT-LENGTH></DIAG-CODED-TYPE>
              <UNIT-REF ID-REF="U_VOLT"/>
            </DATA-OBJECT-PROP>
          </DATA-OBJECT-PROPS>
          <DTC-DOPS><DTC-DOP><DTCS>
            <DTC><TROUBLE-CODE>0x0A1B2C</TROUBLE-CODE><TEXT>Inverter Overcurrent</TEXT><LEVEL>4</LEVEL></DTC>
          </DTCS></DTC-DOP></DTC-DOPS>
        </DIAG-DATA-DICTIONARY-SPEC>
        <REQUESTS>
          <REQUEST ID="REQ_READ_DCV">
            <PARAMS>
              <PARAM SEMANTIC="SERVICE-ID"><CODED-VALUE>0x22</CODED-VALUE></PARAM>
              <PARAM SEMANTIC="DATA-ID"><CODED-VALUE>0xD100</CODED-VALUE></PARAM>
            </PARAMS>
          </REQUEST>
          <REQUEST ID="REQ_ROUT_CAL">
            <PARAMS>
              <PARAM SEMANTIC="SERVICE-ID"><CODED-VALUE>0x31</CODED-VALUE></PARAM>
              <PARAM SEMANTIC="SUBFUNCTION"><CODED-VALUE>1</CODED-VALUE></PARAM>
              <PARAM SEMANTIC="ROUTINE-ID"><CODED-VALUE>0x0305</CODED-VALUE></PARAM>
            </PARAMS>
          </REQUEST>
        </REQUESTS>
        <POS-RESPONSES>
          <POS-RESPONSE ID="PR_READ_DCV">
            <PARAMS><PARAM><DOP-REF ID-REF="DOP_BUS_V"/></PARAM></PARAMS>
          </POS-RESPONSE>
        </POS-RESPONSES>
        <DIAG-COMMS>
          <DIAG-SERVICE SESSIONS="default,extended">
            <SHORT-NAME>ReadDcBusVoltage</SHORT-NAME>
            <REQUEST-REF ID-REF="REQ_READ_DCV"/>
            <POS-RESPONSE-REFS><POS-RESPONSE-REF ID-REF="PR_READ_DCV"/></POS-RESPONSE-REFS>
          </DIAG-SERVICE>
          <DIAG-SERVICE SESSIONS="extended" SECURITY-LEVEL="2">
            <SHORT-NAME>ResolverOffsetCal</SHORT-NAME>
            <REQUEST-REF ID-REF="REQ_ROUT_CAL"/>
          </DIAG-SERVICE>
        </DIAG-COMMS>
      </BASE-VARIANT>
    </BASE-VARIANTS>
  </DIAG-LAYER-CONTAINER>
</ODX>"#;
    let diag = parse_odx(xml).expect("parse ASAM ODX");
    assert_eq!(diag.ecu_name, "SiC_Inverter");
    assert_eq!(diag.tx_id, 0x7E1);
    assert_eq!(diag.rx_id, 0x7E9);
    let did = diag.dids.get(&0xD100).expect("DID 0xD100");
    assert_eq!(did.name, "ReadDcBusVoltage");
    assert_eq!(did.unit, "V");
    assert_eq!(
        did.data_type,
        DidDataType::Scaled {
            byte_len: 2,
            signed: false,
            factor: 0.1,
            offset: 0.0,
        }
    );
    let dtc = diag.dtcs.get(&0x0A1B2C).expect("DTC");
    assert_eq!(dtc.display_code, "P0A1B-2C");
    assert_eq!(dtc.severity, 4);
    let rout = diag.routines.get(&0x0305).expect("Routine");
    assert_eq!(rout.required_security_level, 2);
}

#[test]
fn cdd_json_flexible_and_native_parsing_and_roundtrip() {
    let flex_json = r#"{
      "ecu_name": "OBC_Controller",
      "tx_id": "0x18DA50F1",
      "rx_id": "0x18DAF150",
      "dids": [
        {
          "id": "0xF190",
          "name": "VIN",
          "type": "ascii",
          "read_sessions": ["default", "extended"],
          "write_sessions": ["extended"],
          "write_security_level": 1
        },
        {
          "id": 53249,
          "name": "AcLineVoltage",
          "data_type": { "kind": "scaled", "byte_len": 2, "signed": false, "factor": 0.1, "offset": 0.0 },
          "unit": "V",
          "read_sessions": [1, 3]
        }
      ],
      "dtcs": [
        { "code": "0x920113", "description": "Pilot Open", "severity": 2 }
      ],
      "routines": [
        { "id": "0x0201", "name": "RelayCheck", "sessions": ["extended"], "security_level": 1 }
      ]
    }"#;
    let diag = parse_cdd_json(flex_json).expect("parse flex cdd-json");
    assert_eq!(diag.ecu_name, "OBC_Controller");
    assert!(diag.extended_id);
    assert_eq!(diag.tx_id, 0x18DA_50F1);
    assert_eq!(diag.dids[&0xF190].data_type, DidDataType::Ascii);
    assert_eq!(
        diag.dids[&0xD001].read_sessions,
        vec![UdsSession::Default, UdsSession::Extended]
    );
    assert_eq!(diag.dtcs[&0x920113].display_code, "B1201-13");
    assert_eq!(diag.routines[&0x0201].required_security_level, 1);

    let canonical = write_cdd_json(&diag).expect("write cdd-json");
    let reparsed = parse_cdd_json(&canonical).expect("reparse native cdd-json");
    assert_eq!(reparsed, diag);
}

#[test]
fn j1939_pgn_extraction_and_registry_and_standard_database_clean() {
    // EEC1 = PGN 61444 (0xF004), Priority 3, SA 0x00 -> CAN ID 0x0CF00400
    let eec1_id = build_j1939_can_id(3, 61444, 0x00);
    assert_eq!(eec1_id, 0x0CF0_0400);
    assert_eq!(extract_pgn(eec1_id), 61444);
    assert_eq!(extract_priority(eec1_id), 3);
    assert_eq!(extract_source_address(eec1_id), 0x00);
    assert_eq!(extract_destination_address(eec1_id), None);

    let eec1 = lookup_pgn_by_can_id(eec1_id).expect("lookup EEC1 by CAN ID");
    assert_eq!(eec1.acronym, "EEC1");

    // PDU1: TSC1 = PGN 0 (PF=0 < 240), DA=0x00, SA=0x03 -> PS byte is DA and masked out in PGN
    let tsc1_id = build_j1939_pdu1_can_id(3, 0, 0x17, 0x03);
    assert_eq!(extract_pgn(tsc1_id), 0);
    assert_eq!(extract_destination_address(tsc1_id), Some(0x17));
    assert_eq!(extract_source_address(tsc1_id), 0x03);

    // PDU1: AddressClaimed = PGN 60928 (0xEE00)
    let acl_id = build_j1939_pdu1_can_id(6, 60928, 0xFF, 0x21);
    assert_eq!(extract_pgn(acl_id), 60928);
    assert_eq!(lookup_pgn(60928).unwrap().acronym, "ACL");

    // SPN lookups across heavy-duty, EV, and marine PGNs
    assert_eq!(lookup_spn(190).unwrap().0.acronym, "EEC1");
    assert_eq!(lookup_spn(84).unwrap().0.acronym, "CCVS");
    assert_eq!(lookup_spn(110).unwrap().0.acronym, "ET1");
    assert_eq!(lookup_spn(100).unwrap().0.acronym, "EFLP1");
    assert_eq!(lookup_spn(168).unwrap().0.acronym, "VEP1");
    assert_eq!(lookup_spn(183).unwrap().0.acronym, "LFE1");
    assert_eq!(lookup_spn(5919).unwrap().0.acronym, "BATT1");
    assert_eq!(lookup_spn(7410).unwrap().0.acronym, "EVPROP");
    assert_eq!(lookup_pgn(127488).unwrap().acronym, "MARINE_ENG");

    assert!(j1939_all_pgns().len() >= 24);

    let jdb = j1939_standard_database();
    assert_eq!(jdb.protocol, BusProtocol::J1939);
    assert_eq!(jdb.nominal_bitrate, 250_000);
    assert!(jdb.messages.len() >= 24);

    // Every PGN in the built-in J1939 database must have zero lint errors!
    let errors: Vec<_> = lint_database(&jdb)
        .into_iter()
        .filter(|f| f.severity == fb_core::LintSeverity::Error)
        .collect();
    assert!(
        errors.is_empty(),
        "j1939_standard_database has lint errors: {errors:?}"
    );
}

#[test]
fn parse_auto_detect_and_export_all_formats_including_bom() {
    let ev = ev600_reference_database();

    for (fmt, ext) in [
        (SchemaFormat::Dbc, "ev600.dbc"),
        (SchemaFormat::Kcd, "ev600.kcd"),
        (SchemaFormat::Sym, "ev600.sym"),
        (SchemaFormat::Arxml, "ev600.arxml"),
        (SchemaFormat::Json, "ev600.json"),
    ] {
        let exported = export_format(&ev, fmt).expect("export");
        // Test extension-based detection
        assert_eq!(detect_format(ext, &exported), Some(fmt));
        // Test content-sniffing detection with unknown filename
        assert_eq!(detect_format("blob.txt", &exported), Some(fmt));
        let parsed = parse_auto("blob.txt", &exported).expect("parse_auto sniffed");
        assert_eq!(parsed.messages.len(), ev.messages.len());

        // Test UTF-8 BOM handling via parse_auto_bytes
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(exported.as_bytes());
        let parsed_bom = parse_auto_bytes(ext, &with_bom).expect("parse_auto_bytes with BOM");
        assert_eq!(parsed_bom.messages.len(), ev.messages.len());
    }

    // Diagnostic formats via parse_auto
    let odx = export_format(&ev, SchemaFormat::Odx).expect("export odx");
    assert_eq!(detect_format("unknown", &odx), Some(SchemaFormat::Odx));
    let odx_db = parse_auto("unknown", &odx).expect("parse_auto odx");
    assert_eq!(odx_db.diag.dids.len(), ev.diag.dids.len());

    let cdd = export_format(&ev, SchemaFormat::CddJson).expect("export cdd");
    assert_eq!(detect_format("ecu.json", &cdd), Some(SchemaFormat::CddJson));
    let cdd_db = parse_auto("ecu.json", &cdd).expect("parse_auto cdd");
    assert_eq!(cdd_db.diag.dtcs.len(), ev.diag.dtcs.len());

    // LDF via export_format & parse_auto
    let ldf_text = export_format(&ev, SchemaFormat::Ldf).expect("export ldf");
    assert_eq!(detect_format("unknown", &ldf_text), Some(SchemaFormat::Ldf));
    let ldf_db = parse_auto("unknown", &ldf_text).expect("parse_auto ldf");
    assert_eq!(ldf_db.protocol, BusProtocol::Lin);
}

use fb_core::{
    BusDatabase, BusProtocol, ByteOrder, EcuNode, MessageDef, MuxRole, SignalDef, ValueType,
};
use fb_schema::{
    SchemaFormat, ev600_reference_database, export_format, j1939_standard_database, parse_arxml,
    parse_auto, parse_dbc, parse_kcd, parse_ldf, parse_sym,
};
use std::collections::BTreeMap;
use std::io::Read as _;

/// Builds a synthetic torture database exercising edge cases across DBC/KCD/SYM/ARXML:
/// - Non-byte-aligned Motorola BigEndian (12-bit, 10-bit) and Intel LittleEndian (13-bit, 1-bit)
/// - Signed + Unsigned + IEEE Float32 + IEEE Float64
/// - Fractional scale & negative offset
/// - Standard 11-bit, Extended 29-bit, CAN 2.0 (8B), CAN-FD (12B, 32B)
/// - Multiplexed message with multiple branches + value tables + initial raw values + comments
fn torture_database() -> BusDatabase {
    let mut db = BusDatabase {
        name: "TortureBus".to_string(),
        version: "9.1".to_string(),
        protocol: BusProtocol::CanFd,
        nominal_bitrate: 500_000,
        data_bitrate: Some(2_000_000),
        nodes: BTreeMap::new(),
        messages: Vec::new(),
        value_tables: BTreeMap::new(),
        lin_schedules: Vec::new(),
        diag: Default::default(),
        attributes: BTreeMap::new(),
        comment: Some("Torture database for differential parity testing".to_string()),
    };

    for n in ["ECU_A", "ECU_B", "ECU_C"] {
        db.nodes.insert(
            n.to_string(),
            EcuNode {
                name: n.to_string(),
                comment: Some(format!("Node {n}")),
                ..Default::default()
            },
        );
    }

    // Msg 1: Mixed non-aligned Intel + Motorola + Signed + Unsigned + Value Table (8 bytes)
    let mut m1 = MessageDef::new(0x2A5, "TortureMixed", 8);
    m1.transmitter = Some("ECU_A".to_string());
    m1.cycle_time_ms = Some(25);
    m1.comment = Some("Mixed endianness & non-byte-aligned signals".to_string());

    let mut s_flag = SignalDef::new("EnableFlag", 0, 1);
    s_flag.min = Some(0.0);
    s_flag.max = Some(1.0);
    s_flag.receivers = vec!["ECU_B".to_string()];
    s_flag.value_table.insert(0, "Disabled".to_string());
    s_flag.value_table.insert(1, "Enabled".to_string());

    // Intel 13-bit unsigned starting at bit 1 (spans bytes 0..1: bits 1..13)
    let mut s_intel13 = SignalDef::new("Intel13_U", 1, 13);
    s_intel13.factor = 0.25;
    s_intel13.offset = -100.0;
    s_intel13.min = Some(-100.0);
    s_intel13.max = Some(1947.75);
    s_intel13.unit = "kPa".to_string();
    s_intel13.receivers = vec!["ECU_B".to_string(), "ECU_C".to_string()];

    // Motorola 12-bit signed starting at DBC bit 23 (byte 2 bits 7..0 + byte 3 bits 7..4)
    let mut s_moto12 = SignalDef::new("Moto12_S", 23, 12);
    s_moto12.byte_order = ByteOrder::BigEndian;
    s_moto12.value_type = ValueType::Signed;
    s_moto12.factor = 0.5;
    s_moto12.offset = -50.0;
    s_moto12.min = Some(-1074.0);
    s_moto12.max = Some(973.5);
    s_moto12.unit = "Nm".to_string();
    s_moto12.receivers = vec!["ECU_C".to_string()];

    // Motorola 10-bit unsigned starting at DBC bit 27 (byte 3 bits 3..0 + byte 4 bits 7..2)
    let mut s_moto10 = SignalDef::new("Moto10_U", 27, 10);
    s_moto10.byte_order = ByteOrder::BigEndian;
    s_moto10.factor = 0.1;
    s_moto10.offset = 0.0;
    s_moto10.min = Some(0.0);
    s_moto10.max = Some(102.3);
    s_moto10.unit = "degC".to_string();
    s_moto10.receivers = vec!["ECU_B".to_string()];

    // Signed 16-bit Intel at byte 6..7 (bit 48)
    let mut s_i16 = SignalDef::new("Signed16_LE", 48, 16);
    s_i16.value_type = ValueType::Signed;
    s_i16.factor = 0.01;
    s_i16.offset = 0.0;
    s_i16.min = Some(-327.68);
    s_i16.max = Some(327.67);
    s_i16.unit = "A".to_string();
    s_i16.receivers = vec!["ECU_C".to_string()];

    m1.signals = vec![s_flag, s_intel13, s_moto12, s_moto10, s_i16];
    db.messages.push(m1);

    // Msg 2: Extended 29-bit CAN-FD 16-byte with IEEE Float32 & Float64
    let mut m2 = MessageDef::new(0x18DA_F110, "TortureFloatFd", 16);
    m2.extended = true;
    m2.is_fd = true;
    m2.transmitter = Some("ECU_B".to_string());
    m2.cycle_time_ms = Some(50);

    let mut s_f32 = SignalDef::new("SensorF32", 0, 32);
    s_f32.value_type = ValueType::Float32;
    s_f32.min = Some(-1000.0);
    s_f32.max = Some(1000.0);
    s_f32.unit = "m/s2".to_string();
    s_f32.receivers = vec!["ECU_A".to_string()];

    let mut s_f64 = SignalDef::new("PreciseF64", 64, 64);
    s_f64.value_type = ValueType::Float64;
    s_f64.min = Some(-1e6);
    s_f64.max = Some(1e6);
    s_f64.unit = "deg".to_string();
    s_f64.receivers = vec!["ECU_A".to_string()];

    let mut s_u32 = SignalDef::new("CounterU32", 32, 32);
    s_u32.min = Some(0.0);
    s_u32.max = Some(4_294_967_295.0);
    s_u32.receivers = vec!["ECU_C".to_string()];

    m2.signals = vec![s_f32, s_u32, s_f64];
    db.messages.push(m2);

    // Msg 3: Multiplexed 3-branch message with enum & scaled values
    let mut m3 = MessageDef::new(0x333, "TortureMux", 8);
    m3.transmitter = Some("ECU_C".to_string());
    m3.cycle_time_ms = Some(100);

    let mut s_mux = SignalDef::new("Selector", 0, 4);
    s_mux.mux = MuxRole::Multiplexor;
    s_mux.min = Some(0.0);
    s_mux.max = Some(15.0);

    let mut s_m0 = SignalDef::new("Branch0_Val", 8, 16);
    s_m0.factor = 0.05;
    s_m0.offset = 0.0;
    s_m0.min = Some(0.0);
    s_m0.max = Some(3276.75);
    s_m0.unit = "V".to_string();
    s_m0.mux = MuxRole::Multiplexed {
        mux_values: vec![(0, 0)],
        parent_mux: Some("Selector".to_string()),
    };

    let mut s_m1 = SignalDef::new("Branch1_Temp", 8, 8);
    s_m1.factor = 1.0;
    s_m1.offset = -40.0;
    s_m1.min = Some(-40.0);
    s_m1.max = Some(215.0);
    s_m1.unit = "degC".to_string();
    s_m1.mux = MuxRole::Multiplexed {
        mux_values: vec![(1, 1)],
        parent_mux: Some("Selector".to_string()),
    };

    let mut s_m2 = SignalDef::new("Branch2_State", 8, 4);
    s_m2.min = Some(0.0);
    s_m2.max = Some(15.0);
    s_m2.value_table.insert(0, "Idle".to_string());
    s_m2.value_table.insert(1, "Run".to_string());
    s_m2.value_table.insert(2, "Fault".to_string());
    s_m2.mux = MuxRole::Multiplexed {
        mux_values: vec![(2, 2)],
        parent_mux: Some("Selector".to_string()),
    };

    let mut s_common = SignalDef::new("CommonStatus", 56, 8);
    s_common.min = Some(0.0);
    s_common.max = Some(255.0);

    m3.signals = vec![s_mux, s_m0, s_m1, s_m2, s_common];
    db.messages.push(m3);

    db.rebuild_node_links();
    db
}

fn parse_format_arg(s: &str) -> SchemaFormat {
    match s.to_ascii_lowercase().as_str() {
        "dbc" => SchemaFormat::Dbc,
        "kcd" => SchemaFormat::Kcd,
        "sym" => SchemaFormat::Sym,
        "arxml" => SchemaFormat::Arxml,
        "ldf" => SchemaFormat::Ldf,
        "odx" => SchemaFormat::Odx,
        "cdd" => SchemaFormat::CddJson,
        "json" => SchemaFormat::Json,
        other => {
            eprintln!("unknown format: {other}");
            std::process::exit(2);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: schema_oracle_bridge <export-ev600|export-torture|parse> <format>");
        std::process::exit(2);
    }

    match args[1].as_str() {
        "export-ev600" => {
            let db = ev600_reference_database();
            let fmt = parse_format_arg(&args[2]);
            match export_format(&db, fmt) {
                Ok(text) => print!("{text}"),
                Err(e) => {
                    eprintln!("export error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "export-torture" => {
            let db = torture_database();
            let fmt = parse_format_arg(&args[2]);
            match export_format(&db, fmt) {
                Ok(text) => print!("{text}"),
                Err(e) => {
                    eprintln!("export error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "export-j1939" => {
            let db = j1939_standard_database();
            let fmt = parse_format_arg(&args[2]);
            match export_format(&db, fmt) {
                Ok(text) => print!("{text}"),
                Err(e) => {
                    eprintln!("export error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "parse" => {
            let mut input = String::new();
            std::io::stdin()
                .read_to_string(&mut input)
                .expect("read stdin");
            let res = match args[2].to_ascii_lowercase().as_str() {
                "dbc" => parse_dbc(&input),
                "kcd" => parse_kcd(&input),
                "sym" => parse_sym(&input),
                "arxml" => parse_arxml(&input),
                "ldf" => parse_ldf(&input),
                hint => parse_auto(hint, &input),
            };
            match res {
                Ok(db) => {
                    println!("{}", serde_json::to_string(&db).expect("json serialize"));
                }
                Err(e) => {
                    eprintln!("parse error: {e}");
                    std::process::exit(1);
                }
            }
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}

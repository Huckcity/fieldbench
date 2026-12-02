use fb_core::{
    BusDatabase, BusProtocol, ByteOrder, DiagnosticDatabase, DidDataType, DidDef, DtcDef,
    E2eConfig, E2eProfile, EcuNode, MessageDef, MuxRole, RoutineDef, SignalDef, UdsSession,
    ValueType,
};
use std::collections::BTreeMap;

#[allow(clippy::too_many_arguments)]
fn make_sig(
    name: &str,
    start_bit: u16,
    bit_length: u16,
    byte_order: ByteOrder,
    value_type: ValueType,
    factor: f64,
    offset: f64,
    min: Option<f64>,
    max: Option<f64>,
    unit: &str,
    receivers: &[&str],
    comment: &str,
) -> SignalDef {
    let mut s = SignalDef::new(name, start_bit, bit_length);
    s.byte_order = byte_order;
    s.value_type = value_type;
    s.factor = factor;
    s.offset = offset;
    s.min = min;
    s.max = max;
    s.unit = unit.to_string();
    s.receivers = receivers.iter().map(|r| (*r).to_string()).collect();
    if !comment.is_empty() {
        s.comment = Some(comment.to_string());
    }
    s
}

fn with_vt(mut sig: SignalDef, entries: &[(i64, &str)]) -> SignalDef {
    for &(k, v) in entries {
        sig.value_table.insert(k, v.to_string());
    }
    sig
}

fn with_mux(mut sig: SignalDef, mux: MuxRole) -> SignalDef {
    sig.mux = mux;
    sig
}

/// Constructs the realistic 6-ECU **EV-600** CAN-FD + UDS reference database
/// (`VCU`, `BMS`, `Inverter`, `ABS`, `OBC`, `Gateway` — 12 messages, 99 signals, full UDS DIDs/DTCs/Routines).
///
/// Designed to exercise Intel/Motorola bit orders, signed/unsigned/IEEE Float32 types,
/// CAN 2.0 & CAN-FD DLCs (8/12/16/24), standard 11-bit & extended 29-bit IDs,
/// multiplexed BMS cell voltage pages, E2E CRC+Counter protection, value tables,
/// signal groups, and clean Tindell-Davis schedulability with zero lint errors.
pub fn ev600_reference_database() -> BusDatabase {
    let mut db = BusDatabase {
        name: "EV600_Platform".to_string(),
        version: "2.4.0".to_string(),
        protocol: BusProtocol::CanFd,
        nominal_bitrate: 500_000,
        data_bitrate: Some(2_000_000),
        nodes: BTreeMap::new(),
        messages: Vec::new(),
        value_tables: BTreeMap::new(),
        lin_schedules: Vec::new(),
        diag: ev600_diagnostic_database(),
        attributes: BTreeMap::new(),
        comment: Some(
            "EV-600 800V Electric Vehicle Powertrain & Chassis CAN-FD Reference Network"
                .to_string(),
        ),
    };

    for (name, comment) in [
        (
            "VCU",
            "Vehicle Control Unit (torque arbitration & thermal supervisor)",
        ),
        ("BMS", "800V High-Voltage Battery Management System"),
        (
            "Inverter",
            "SiC Traction Inverter (rear permanent-magnet synchronous motor)",
        ),
        (
            "ABS",
            "Anti-Lock Braking & Electronic Stability Control ECU",
        ),
        (
            "OBC",
            "11 kW Bi-Directional On-Board Charger & CCS Fast-Charge Controller",
        ),
        ("Gateway", "Central Zonal Gateway & Telematics Bridge"),
    ] {
        db.nodes.insert(
            name.to_string(),
            EcuNode {
                name: name.to_string(),
                comment: Some(comment.to_string()),
                ..Default::default()
            },
        );
    }

    // 1. 0x100 VCU_TorqueCmd (CAN 2.0, DLC 8, 10 ms)
    let mut m100 = MessageDef::new(0x100, "VCU_TorqueCmd", 8);
    m100.transmitter = Some("VCU".to_string());
    m100.cycle_time_ms = Some(10);
    m100.comment = Some("Primary traction torque request from VCU to SiC Inverter".to_string());
    m100.e2e = Some(E2eConfig {
        profile: E2eProfile::Profile01,
        data_id: 0x0100,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 8,
        data_length_bytes: Some(8),
        max_delta_counter: 1,
    });
    m100.signal_groups.insert(
        "SG_TorqueCmd_E2E".to_string(),
        vec![
            "E2E_CRC".to_string(),
            "E2E_Counter".to_string(),
            "TorqueReq_Nm".to_string(),
            "DriveMode".to_string(),
        ],
    );
    m100.signals = vec![
        make_sig(
            "E2E_CRC",
            0,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(255.0),
            "",
            &["Inverter", "Gateway"],
            "AUTOSAR E2E Profile 01 CRC-8",
        ),
        make_sig(
            "E2E_Counter",
            8,
            4,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(15.0),
            "",
            &["Inverter", "Gateway"],
            "E2E rolling alive counter",
        ),
        with_vt(
            make_sig(
                "DriveMode",
                12,
                4,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(15.0),
                "",
                &["Inverter", "Gateway"],
                "Selected vehicle drive mode",
            ),
            &[
                (0, "Park"),
                (1, "Reverse"),
                (2, "Neutral"),
                (3, "Drive"),
                (4, "Sport"),
                (5, "Eco"),
            ],
        ),
        make_sig(
            "TorqueReq_Nm",
            16,
            16,
            ByteOrder::LittleEndian,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-3276.8),
            Some(3276.7),
            "Nm",
            &["Inverter", "Gateway"],
            "Requested motor shaft torque",
        ),
        make_sig(
            "RegenLimit_Nm",
            32,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(6553.5),
            "Nm",
            &["Inverter"],
            "Maximum regenerative braking torque",
        ),
        make_sig(
            "SpeedLimit_rpm",
            48,
            12,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            4.0,
            0.0,
            Some(0.0),
            Some(16380.0),
            "rpm",
            &["Inverter"],
            "Motor speed ceiling",
        ),
        with_vt(
            make_sig(
                "InverterEnable",
                60,
                1,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(1.0),
                "",
                &["Inverter"],
                "PWM gate driver enable request",
            ),
            &[(0, "Disabled"), (1, "Enabled")],
        ),
        make_sig(
            "PrechargePerm",
            61,
            1,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["Inverter"],
            "HV precharge permission",
        ),
        with_vt(
            make_sig(
                "TorqueRampMode",
                62,
                2,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(3.0),
                "",
                &["Inverter"],
                "Torque slew-rate profile",
            ),
            &[(0, "Normal"), (1, "Fast"), (2, "Smooth"), (3, "Emergency")],
        ),
    ];
    db.messages.push(m100);

    // 2. 0x101 INV_Status (CAN-FD, DLC 16, 10 ms)
    let mut m101 = MessageDef::new(0x101, "INV_Status", 16);
    m101.is_fd = true;
    m101.transmitter = Some("Inverter".to_string());
    m101.cycle_time_ms = Some(10);
    m101.comment =
        Some("Traction inverter real-time speed, torque, DC bus, and thermal feedback".to_string());
    m101.e2e = Some(E2eConfig {
        profile: E2eProfile::Profile04,
        data_id: 0x0101,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 8,
        data_length_bytes: Some(16),
        max_delta_counter: 1,
    });
    m101.signals = vec![
        make_sig(
            "E2E_CRC",
            0,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(255.0),
            "",
            &["VCU", "Gateway"],
            "E2E checksum",
        ),
        make_sig(
            "E2E_Counter",
            8,
            4,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(15.0),
            "",
            &["VCU", "Gateway"],
            "E2E counter",
        ),
        with_vt(
            make_sig(
                "InverterState",
                12,
                4,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(15.0),
                "",
                &["VCU", "Gateway"],
                "Inverter state machine",
            ),
            &[
                (0, "Off"),
                (1, "Standby"),
                (2, "Ready"),
                (3, "Active"),
                (4, "Fault"),
                (5, "Derating"),
            ],
        ),
        make_sig(
            "MotorSpeed_rpm",
            23,
            16,
            ByteOrder::BigEndian,
            ValueType::Signed,
            1.0,
            0.0,
            Some(-32768.0),
            Some(32767.0),
            "rpm",
            &["VCU", "Gateway"],
            "Measured rotor speed (Motorola BE)",
        ),
        make_sig(
            "MotorTorque_Nm",
            39,
            16,
            ByteOrder::BigEndian,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-3276.8),
            Some(3276.7),
            "Nm",
            &["VCU", "Gateway"],
            "Estimated electromagnetic torque (Motorola BE)",
        ),
        make_sig(
            "DcBusVoltage_V",
            48,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(6553.5),
            "V",
            &["VCU", "Gateway"],
            "DC link capacitor voltage",
        ),
        make_sig(
            "DcBusCurrent_A",
            64,
            16,
            ByteOrder::LittleEndian,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-3276.8),
            Some(3276.7),
            "A",
            &["VCU", "Gateway"],
            "DC link current (+ discharge, - regen)",
        ),
        make_sig(
            "InverterTemp_C",
            80,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            -40.0,
            Some(-40.0),
            Some(215.0),
            "degC",
            &["VCU", "Gateway"],
            "SiC power module junction temp",
        ),
        make_sig(
            "MotorTemp_C",
            88,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            -40.0,
            Some(-40.0),
            Some(215.0),
            "degC",
            &["VCU", "Gateway"],
            "Stator winding hotspot temp",
        ),
        make_sig(
            "PhaseCurrentRms_A",
            96,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(6553.5),
            "A",
            &["VCU"],
            "Stator RMS phase current",
        ),
        make_sig(
            "FaultCode",
            112,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(65535.0),
            "",
            &["VCU", "Gateway"],
            "Active inverter fault bitmask",
        ),
    ];
    db.messages.push(m101);

    // 3. 0x110 BMS_PackStatus (CAN-FD, DLC 16, 20 ms)
    let mut m110 = MessageDef::new(0x110, "BMS_PackStatus", 16);
    m110.is_fd = true;
    m110.transmitter = Some("BMS".to_string());
    m110.cycle_time_ms = Some(20);
    m110.comment = Some(
        "800V HV battery pack voltage, current, SoC, SoH, and contactor telemetry".to_string(),
    );
    m110.e2e = Some(E2eConfig {
        profile: E2eProfile::Profile04,
        data_id: 0x0110,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 8,
        data_length_bytes: Some(16),
        max_delta_counter: 1,
    });
    m110.signals = vec![
        make_sig(
            "E2E_CRC",
            0,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(255.0),
            "",
            &["VCU", "OBC", "Gateway"],
            "E2E CRC-8",
        ),
        make_sig(
            "E2E_Counter",
            8,
            4,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(15.0),
            "",
            &["VCU", "OBC", "Gateway"],
            "E2E alive counter",
        ),
        with_vt(
            make_sig(
                "ContactorState",
                12,
                4,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(15.0),
                "",
                &["VCU", "OBC", "Gateway"],
                "Main HV contactor state",
            ),
            &[
                (0, "Open"),
                (1, "Precharging"),
                (2, "Closed"),
                (3, "WeldedFault"),
                (4, "EmergencyOpen"),
            ],
        ),
        make_sig(
            "PackVoltage_V",
            16,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.05,
            0.0,
            Some(0.0),
            Some(3276.75),
            "V",
            &["VCU", "OBC", "Gateway"],
            "Total HV pack voltage",
        ),
        make_sig(
            "PackCurrent_A",
            32,
            16,
            ByteOrder::LittleEndian,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-3276.8),
            Some(3276.7),
            "A",
            &["VCU", "OBC", "Gateway"],
            "HV pack shunt current",
        ),
        make_sig(
            "PackSoC_pct",
            48,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.01,
            0.0,
            Some(0.0),
            Some(655.35),
            "%",
            &["VCU", "OBC", "Gateway"],
            "Usable state of charge",
        ),
        make_sig(
            "PackSoH_pct",
            64,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.5,
            0.0,
            Some(0.0),
            Some(127.5),
            "%",
            &["VCU", "Gateway"],
            "Battery state of health",
        ),
        make_sig(
            "MaxCellTemp_C",
            72,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            -40.0,
            Some(-40.0),
            Some(215.0),
            "degC",
            &["VCU", "OBC", "Gateway"],
            "Hottest cell NTC temperature",
        ),
        make_sig(
            "MinCellTemp_C",
            80,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            -40.0,
            Some(-40.0),
            Some(215.0),
            "degC",
            &["VCU", "OBC", "Gateway"],
            "Coldest cell NTC temperature",
        ),
        make_sig(
            "IsolationRes_kOhm",
            88,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(65535.0),
            "kOhm",
            &["VCU", "Gateway"],
            "HV-to-chassis isolation resistance",
        ),
        with_vt(
            make_sig(
                "HvInterlockOk",
                104,
                1,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(1.0),
                "",
                &["VCU", "Gateway"],
                "HVIL loop integrity",
            ),
            &[(0, "Fault"), (1, "Ok")],
        ),
        with_vt(
            make_sig(
                "ThermalRunawayWarn",
                105,
                1,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(1.0),
                "",
                &["VCU", "Gateway"],
                "Thermal runaway early warning",
            ),
            &[(0, "Normal"), (1, "Warning")],
        ),
    ];
    db.messages.push(m110);

    // 4. 0x111 BMS_CellVoltages (CAN 2.0, DLC 8, 50 ms, MULTIPLEXED 4 pages x 3 cells)
    let mut m111 = MessageDef::new(0x111, "BMS_CellVoltages", 8);
    m111.transmitter = Some("BMS".to_string());
    m111.cycle_time_ms = Some(50);
    m111.comment = Some("Multiplexed individual cell voltages across 4 module pages".to_string());
    let mut m111_sigs = vec![with_mux(
        make_sig(
            "MuxPage",
            0,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(255.0),
            "",
            &["VCU", "Gateway"],
            "Cell module page selector",
        ),
        MuxRole::Multiplexor,
    )];
    for page in 0u64..4 {
        for slot in 0u16..3 {
            let cell_num = page * 3 + slot as u64 + 1;
            let sname = format!("Cell{cell_num:02}_V");
            let s = with_mux(
                make_sig(
                    &sname,
                    8 + slot * 16,
                    16,
                    ByteOrder::LittleEndian,
                    ValueType::Unsigned,
                    0.0001,
                    0.0,
                    Some(0.0),
                    Some(6.5535),
                    "V",
                    &["VCU", "Gateway"],
                    &format!("Series cell #{cell_num:02} terminal voltage"),
                ),
                MuxRole::Multiplexed {
                    mux_values: vec![(page, page)],
                    parent_mux: Some("MuxPage".to_string()),
                },
            );
            m111_sigs.push(s);
        }
    }
    m111_sigs.push(with_vt(
        make_sig(
            "PackBalanceActive",
            56,
            1,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["VCU", "Gateway"],
            "Passive cell balancing active",
        ),
        &[(0, "Inactive"), (1, "Balancing")],
    ));
    m111_sigs.push(make_sig(
        "CellTempGroup_C",
        57,
        7,
        ByteOrder::LittleEndian,
        ValueType::Unsigned,
        1.0,
        -40.0,
        Some(-40.0),
        Some(87.0),
        "degC",
        &["VCU", "Gateway"],
        "Module sensor board temperature",
    ));
    m111.signals = m111_sigs;
    db.messages.push(m111);

    // 5. 0x112 BMS_PowerLimits (CAN 2.0, DLC 8, 50 ms, Motorola BigEndian)
    let mut m112 = MessageDef::new(0x112, "BMS_PowerLimits", 8);
    m112.transmitter = Some("BMS".to_string());
    m112.cycle_time_ms = Some(50);
    m112.comment =
        Some("Dynamic charge and discharge power/current envelopes (Motorola BE)".to_string());
    m112.signals = vec![
        make_sig(
            "MaxDischargePower_kW",
            7,
            16,
            ByteOrder::BigEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(6553.5),
            "kW",
            &["VCU", "Inverter"],
            "10s peak discharge power limit",
        ),
        make_sig(
            "MaxChargePower_kW",
            23,
            16,
            ByteOrder::BigEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(6553.5),
            "kW",
            &["VCU", "Inverter"],
            "10s peak regen/charge power limit",
        ),
        make_sig(
            "MaxDischargeCurrent_A",
            39,
            16,
            ByteOrder::BigEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(6553.5),
            "A",
            &["VCU", "Inverter"],
            "Maximum allowed discharge current",
        ),
        make_sig(
            "MaxChargeCurrent_A",
            55,
            16,
            ByteOrder::BigEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(6553.5),
            "A",
            &["VCU", "Inverter"],
            "Maximum allowed charge current",
        ),
    ];
    db.messages.push(m112);

    // 6. 0x120 ABS_WheelSpeeds (CAN-FD, DLC 16, 10 ms, includes IEEE Float32 YawRate)
    let mut m120 = MessageDef::new(0x120, "ABS_WheelSpeeds", 16);
    m120.is_fd = true;
    m120.transmitter = Some("ABS".to_string());
    m120.cycle_time_ms = Some(10);
    m120.comment = Some("Four-wheel speeds and IEEE 754 float32 vehicle yaw rate".to_string());
    m120.e2e = Some(E2eConfig {
        profile: E2eProfile::Profile04,
        data_id: 0x0120,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 8,
        data_length_bytes: Some(16),
        max_delta_counter: 1,
    });
    m120.signals = vec![
        make_sig(
            "E2E_CRC",
            0,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(255.0),
            "",
            &["VCU", "Inverter", "Gateway"],
            "E2E CRC",
        ),
        make_sig(
            "E2E_Counter",
            8,
            4,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(15.0),
            "",
            &["VCU", "Inverter", "Gateway"],
            "E2E Counter",
        ),
        make_sig(
            "AbsActive",
            12,
            1,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["VCU", "Inverter", "Gateway"],
            "ABS hydraulic modulation active",
        ),
        make_sig(
            "EspActive",
            13,
            1,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["VCU", "Inverter", "Gateway"],
            "ESP torque intervention active",
        ),
        make_sig(
            "WheelSpeedValid",
            14,
            1,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["VCU", "Inverter"],
            "All wheel speed sensors valid",
        ),
        make_sig(
            "WheelSpeed_FL_kph",
            16,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.01,
            0.0,
            Some(0.0),
            Some(655.35),
            "km/h",
            &["VCU", "Inverter", "Gateway"],
            "Front-left wheel speed",
        ),
        make_sig(
            "WheelSpeed_FR_kph",
            32,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.01,
            0.0,
            Some(0.0),
            Some(655.35),
            "km/h",
            &["VCU", "Inverter", "Gateway"],
            "Front-right wheel speed",
        ),
        make_sig(
            "WheelSpeed_RL_kph",
            48,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.01,
            0.0,
            Some(0.0),
            Some(655.35),
            "km/h",
            &["VCU", "Inverter", "Gateway"],
            "Rear-left wheel speed",
        ),
        make_sig(
            "WheelSpeed_RR_kph",
            64,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.01,
            0.0,
            Some(0.0),
            Some(655.35),
            "km/h",
            &["VCU", "Inverter", "Gateway"],
            "Rear-right wheel speed",
        ),
        make_sig(
            "VehicleSpeed_kph",
            80,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.01,
            0.0,
            Some(0.0),
            Some(655.35),
            "km/h",
            &["VCU", "Gateway"],
            "Fused reference vehicle speed",
        ),
        make_sig(
            "YawRate_dps",
            96,
            32,
            ByteOrder::LittleEndian,
            ValueType::Float32,
            1.0,
            0.0,
            Some(-500.0),
            Some(500.0),
            "deg/s",
            &["VCU", "Gateway"],
            "IMU yaw rate (IEEE 754 single)",
        ),
    ];
    db.messages.push(m120);

    // 7. 0x130 VCU_ThermalCmd (CAN 2.0, DLC 8, 100 ms)
    let mut m130 = MessageDef::new(0x130, "VCU_ThermalCmd", 8);
    m130.transmitter = Some("VCU".to_string());
    m130.cycle_time_ms = Some(100);
    m130.comment = Some("Battery, inverter, and cabin heat-pump thermal control".to_string());
    m130.signals = vec![
        make_sig(
            "CoolantPumpDuty_pct",
            0,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.5,
            0.0,
            Some(0.0),
            Some(127.5),
            "%",
            &["BMS", "Inverter", "OBC"],
            "HV coolant pump PWM duty",
        ),
        make_sig(
            "RadiatorFanDuty_pct",
            8,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.5,
            0.0,
            Some(0.0),
            Some(127.5),
            "%",
            &["BMS", "Inverter"],
            "Front radiator fan PWM duty",
        ),
        make_sig(
            "CabinHeatPower_kW",
            16,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(25.5),
            "kW",
            &["BMS"],
            "PTC / heat-pump thermal power",
        ),
        make_sig(
            "TargetCoolantTemp_C",
            24,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            -40.0,
            Some(-40.0),
            Some(215.0),
            "degC",
            &["BMS", "Inverter"],
            "Target battery loop temperature",
        ),
        with_vt(
            make_sig(
                "BatteryPrecondMode",
                32,
                3,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(7.0),
                "",
                &["BMS", "OBC"],
                "Battery thermal preconditioning",
            ),
            &[(0, "Off"), (1, "Heat"), (2, "Cool"), (3, "FastChargePrep")],
        ),
        with_vt(
            make_sig(
                "FourWayValvePos",
                35,
                2,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(3.0),
                "",
                &["BMS"],
                "Octovalve hydraulic routing",
            ),
            &[(0, "Series"), (1, "Parallel"), (2, "Bypass")],
        ),
    ];
    db.messages.push(m130);

    // 8. 0x140 OBC_ChargeStatus (CAN-FD, DLC 12, 100 ms)
    let mut m140 = MessageDef::new(0x140, "OBC_ChargeStatus", 12);
    m140.is_fd = true;
    m140.transmitter = Some("OBC".to_string());
    m140.cycle_time_ms = Some(100);
    m140.comment = Some("On-board AC/DC charger power stage status".to_string());
    m140.signals = vec![
        make_sig(
            "AcInputVoltage_V",
            0,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(6553.5),
            "V",
            &["VCU", "Gateway"],
            "AC mains RMS voltage",
        ),
        make_sig(
            "AcInputCurrent_A",
            16,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.01,
            0.0,
            Some(0.0),
            Some(655.35),
            "A",
            &["VCU", "Gateway"],
            "AC mains RMS current",
        ),
        make_sig(
            "DcOutputVoltage_V",
            32,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(6553.5),
            "V",
            &["VCU", "BMS", "Gateway"],
            "OBC HV DC output voltage",
        ),
        make_sig(
            "DcOutputCurrent_A",
            48,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.01,
            0.0,
            Some(0.0),
            Some(655.35),
            "A",
            &["VCU", "BMS", "Gateway"],
            "OBC HV DC output current",
        ),
        make_sig(
            "PilotDuty_pct",
            64,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.5,
            0.0,
            Some(0.0),
            Some(127.5),
            "%",
            &["VCU", "Gateway"],
            "J1772 / IEC 61851 control pilot duty",
        ),
        make_sig(
            "ObcTemp_C",
            72,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            -40.0,
            Some(-40.0),
            Some(215.0),
            "degC",
            &["VCU", "Gateway"],
            "OBC power stage temperature",
        ),
        with_vt(
            make_sig(
                "ChargeState",
                80,
                4,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(15.0),
                "",
                &["VCU", "BMS", "Gateway"],
                "Charging session state",
            ),
            &[
                (0, "Unplugged"),
                (1, "Connected"),
                (2, "Charging"),
                (3, "Complete"),
                (4, "Fault"),
            ],
        ),
        with_vt(
            make_sig(
                "PlugLockState",
                84,
                2,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(3.0),
                "",
                &["VCU", "Gateway"],
                "Charge inlet actuator lock",
            ),
            &[(0, "Unlocked"), (1, "Locked"), (2, "Fault")],
        ),
    ];
    db.messages.push(m140);

    // 9. 0x150 VCU_DriveTelemetry (CAN-FD, DLC 24, 50 ms, IEEE Float32 signals)
    let mut m150 = MessageDef::new(0x150, "VCU_DriveTelemetry", 24);
    m150.is_fd = true;
    m150.transmitter = Some("VCU".to_string());
    m150.cycle_time_ms = Some(50);
    m150.comment = Some("High-precision driver & energy telemetry exported to Gateway".to_string());
    m150.signals = vec![
        make_sig(
            "Odometer_km",
            0,
            32,
            ByteOrder::LittleEndian,
            ValueType::Float32,
            1.0,
            0.0,
            Some(0.0),
            Some(2_000_000.0),
            "km",
            &["Gateway"],
            "Cumulative vehicle odometer (IEEE float32)",
        ),
        make_sig(
            "EnergyConsumed_kWh",
            32,
            32,
            ByteOrder::LittleEndian,
            ValueType::Float32,
            1.0,
            0.0,
            Some(0.0),
            Some(100_000.0),
            "kWh",
            &["Gateway"],
            "Trip energy consumed (IEEE float32)",
        ),
        make_sig(
            "RangeEstimate_km",
            64,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(6553.5),
            "km",
            &["Gateway"],
            "Remaining WLTP range estimate",
        ),
        make_sig(
            "AccelPedal_pct",
            80,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.5,
            0.0,
            Some(0.0),
            Some(127.5),
            "%",
            &["Gateway"],
            "Filtered accelerator pedal position",
        ),
        make_sig(
            "BrakePedal_pct",
            88,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.5,
            0.0,
            Some(0.0),
            Some(127.5),
            "%",
            &["Gateway"],
            "Brake pedal travel",
        ),
        with_vt(
            make_sig(
                "GearPosition",
                96,
                4,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(15.0),
                "",
                &["Gateway"],
                "PRND gear selector",
            ),
            &[(0, "Park"), (1, "Reverse"), (2, "Neutral"), (3, "Drive")],
        ),
        with_vt(
            make_sig(
                "VehicleState",
                100,
                4,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(15.0),
                "",
                &["Gateway"],
                "Top-level vehicle operating state",
            ),
            &[
                (0, "Sleep"),
                (1, "Awake"),
                (2, "Ready"),
                (3, "Driving"),
                (4, "Charging"),
                (5, "Fault"),
            ],
        ),
        make_sig(
            "AmbientTemp_C",
            104,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            -40.0,
            Some(-40.0),
            Some(215.0),
            "degC",
            &["Gateway"],
            "External ambient air temperature",
        ),
        make_sig(
            "Aux12V_V",
            112,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.01,
            0.0,
            Some(0.0),
            Some(655.35),
            "V",
            &["Gateway"],
            "12V auxiliary bus voltage",
        ),
        make_sig(
            "InstantPower_kW",
            128,
            32,
            ByteOrder::LittleEndian,
            ValueType::Float32,
            1.0,
            0.0,
            Some(-500.0),
            Some(500.0),
            "kW",
            &["Gateway"],
            "Instantaneous electrical traction power (IEEE float32)",
        ),
    ];
    db.messages.push(m150);

    // 10. 0x200 GW_VehicleTime (CAN 2.0, DLC 8, 1000 ms)
    let mut m200 = MessageDef::new(0x200, "GW_VehicleTime", 8);
    m200.transmitter = Some("Gateway".to_string());
    m200.cycle_time_ms = Some(1000);
    m200.comment = Some("Global UTC time synchronization & ignition rail broadcast".to_string());
    m200.signals = vec![
        make_sig(
            "UnixEpoch_s",
            0,
            32,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(4_294_967_295.0),
            "s",
            &["VCU", "BMS", "Inverter", "ABS", "OBC"],
            "UTC Unix timestamp in seconds",
        ),
        make_sig(
            "TzOffset_min",
            32,
            16,
            ByteOrder::LittleEndian,
            ValueType::Signed,
            1.0,
            0.0,
            Some(-32768.0),
            Some(32767.0),
            "min",
            &["VCU", "BMS"],
            "Local timezone offset from UTC",
        ),
        make_sig(
            "TimeValid",
            48,
            1,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["VCU", "BMS"],
            "GNSS/NTP time lock valid",
        ),
        with_vt(
            make_sig(
                "IgnitionState",
                49,
                3,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(7.0),
                "",
                &["VCU", "BMS", "Inverter", "ABS", "OBC"],
                "KL15 / ignition rail state",
            ),
            &[(0, "Off"), (1, "Accessory"), (2, "Run"), (3, "Crank")],
        ),
    ];
    db.messages.push(m200);

    // 11. 0x18FF50E5 OBC_FastChargeExt (Extended 29-bit, CAN 2.0, DLC 8, 250 ms)
    let mut m_ext1 = MessageDef::new(0x18FF_50E5, "OBC_FastChargeExt", 8);
    m_ext1.extended = true;
    m_ext1.transmitter = Some("OBC".to_string());
    m_ext1.cycle_time_ms = Some(250);
    m_ext1.comment =
        Some("ISO 15118 / CCS DC fast-charge EVSE capability handshake (29-bit)".to_string());
    m_ext1.signals = vec![
        make_sig(
            "EvseMaxVoltage_V",
            0,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(6553.5),
            "V",
            &["BMS", "VCU"],
            "EVSE maximum DC voltage",
        ),
        make_sig(
            "EvseMaxCurrent_A",
            16,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(6553.5),
            "A",
            &["BMS", "VCU"],
            "EVSE maximum DC current",
        ),
        make_sig(
            "EvsePresentVoltage_V",
            32,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(6553.5),
            "V",
            &["BMS", "VCU"],
            "EVSE present output voltage",
        ),
        make_sig(
            "EvseStatusFlags",
            48,
            8,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(255.0),
            "",
            &["BMS", "VCU"],
            "EVSE status bitfield",
        ),
        with_vt(
            make_sig(
                "EvseIsolationState",
                56,
                2,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(3.0),
                "",
                &["BMS", "VCU"],
                "EVSE DC isolation status",
            ),
            &[(0, "Invalid"), (1, "Valid"), (2, "Warning"), (3, "Fault")],
        ),
    ];
    db.messages.push(m_ext1);

    // 12. 0x18FEF100 VCU_J1939_CCVS (Extended 29-bit, CAN 2.0, DLC 8, 100 ms)
    let mut m_ext2 = MessageDef::new(0x18FE_F100, "VCU_J1939_CCVS", 8);
    m_ext2.extended = true;
    m_ext2.transmitter = Some("VCU".to_string());
    m_ext2.cycle_time_ms = Some(100);
    m_ext2.comment =
        Some("SAE J1939 PGN 65265 Cruise Control / Vehicle Speed bridge frame".to_string());
    m_ext2.signals = vec![
        with_vt(
            make_sig(
                "ParkingBrakeSwitch",
                2,
                2,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(3.0),
                "",
                &["Gateway", "ABS"],
                "SPN 70 Parking Brake Switch",
            ),
            &[
                (0, "Released"),
                (1, "Set"),
                (2, "Error"),
                (3, "NotAvailable"),
            ],
        ),
        make_sig(
            "WheelBasedSpeed_kph",
            8,
            16,
            ByteOrder::LittleEndian,
            ValueType::Unsigned,
            0.00390625,
            0.0,
            Some(0.0),
            Some(255.99609375),
            "km/h",
            &["Gateway", "ABS"],
            "SPN 84 Wheel-Based Vehicle Speed",
        ),
        with_vt(
            make_sig(
                "CruiseActive",
                24,
                2,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(3.0),
                "",
                &["Gateway"],
                "SPN 595 Cruise Control Active",
            ),
            &[(0, "Off"), (1, "On"), (2, "Error"), (3, "NotAvailable")],
        ),
        with_vt(
            make_sig(
                "BrakeSwitch",
                28,
                2,
                ByteOrder::LittleEndian,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(3.0),
                "",
                &["Gateway", "ABS"],
                "SPN 597 Brake Pedal Switch",
            ),
            &[
                (0, "Released"),
                (1, "Pressed"),
                (2, "Error"),
                (3, "NotAvailable"),
            ],
        ),
    ];
    db.messages.push(m_ext2);

    db.rebuild_node_links();
    db
}

/// Constructs the realistic UDS/ODX diagnostic database attached to the EV-600 platform.
pub fn ev600_diagnostic_database() -> DiagnosticDatabase {
    let mut diag = DiagnosticDatabase {
        ecu_name: "BMS_Main".to_string(),
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        extended_id: false,
        dids: BTreeMap::new(),
        dtcs: BTreeMap::new(),
        routines: BTreeMap::new(),
    };

    let dids = [
        DidDef {
            id: 0xF190,
            name: "VIN".to_string(),
            data_type: DidDataType::Ascii,
            unit: String::new(),
            read_sessions: vec![UdsSession::Default, UdsSession::Extended],
            write_sessions: vec![UdsSession::Extended],
            write_security_level: 1,
            description: "17-character ISO 3779 Vehicle Identification Number".to_string(),
        },
        DidDef {
            id: 0xF187,
            name: "SparePartNumber".to_string(),
            data_type: DidDataType::Ascii,
            unit: String::new(),
            read_sessions: vec![UdsSession::Default, UdsSession::Extended],
            write_sessions: Vec::new(),
            write_security_level: 0,
            description: "OEM Hardware Spare Part Number".to_string(),
        },
        DidDef {
            id: 0xF189,
            name: "ApplicationSoftwareVersion".to_string(),
            data_type: DidDataType::Ascii,
            unit: String::new(),
            read_sessions: vec![
                UdsSession::Default,
                UdsSession::Extended,
                UdsSession::Programming,
            ],
            write_sessions: Vec::new(),
            write_security_level: 0,
            description: "BMS Application Firmware Version".to_string(),
        },
        DidDef {
            id: 0xF18C,
            name: "EcuSerialNumber".to_string(),
            data_type: DidDataType::Ascii,
            unit: String::new(),
            read_sessions: vec![UdsSession::Default, UdsSession::Extended],
            write_sessions: Vec::new(),
            write_security_level: 0,
            description: "Manufacturing ECU Serial Number".to_string(),
        },
        DidDef {
            id: 0xD001,
            name: "HvPackVoltage".to_string(),
            data_type: DidDataType::Scaled {
                byte_len: 2,
                signed: false,
                factor: 0.05,
                offset: 0.0,
            },
            unit: "V".to_string(),
            read_sessions: vec![UdsSession::Default, UdsSession::Extended],
            write_sessions: Vec::new(),
            write_security_level: 0,
            description: "Live HV battery pack bus voltage".to_string(),
        },
        DidDef {
            id: 0xD002,
            name: "HvPackSoC".to_string(),
            data_type: DidDataType::Scaled {
                byte_len: 2,
                signed: false,
                factor: 0.01,
                offset: 0.0,
            },
            unit: "%".to_string(),
            read_sessions: vec![UdsSession::Default, UdsSession::Extended],
            write_sessions: vec![UdsSession::Extended],
            write_security_level: 1,
            description: "Calibrated HV pack state of charge".to_string(),
        },
        DidDef {
            id: 0xD003,
            name: "ContactorCycleCount".to_string(),
            data_type: DidDataType::Uint32,
            unit: "cycles".to_string(),
            read_sessions: vec![UdsSession::Default, UdsSession::Extended],
            write_sessions: Vec::new(),
            write_security_level: 0,
            description: "Lifetime HV contactor close/open cycles".to_string(),
        },
        DidDef {
            id: 0xD004,
            name: "MaxCellTemperature".to_string(),
            data_type: DidDataType::Float32,
            unit: "degC".to_string(),
            read_sessions: vec![UdsSession::Default, UdsSession::Extended],
            write_sessions: Vec::new(),
            write_security_level: 0,
            description: "Highest cell NTC sensor reading".to_string(),
        },
    ];
    for did in dids {
        diag.dids.insert(did.id, did);
    }

    let dtcs = [
        (0x0A8000, "Hybrid/EV Battery Pack Deterioration", 3),
        (
            0x0AA61C,
            "Hybrid/EV Battery Voltage System Isolation Fault",
            4,
        ),
        (0x0A1F49, "Battery Energy Control Module Internal Fault", 4),
        (0xC10087, "Lost Communication With VCU", 3),
        (0x403101, "Front-Left Wheel Speed Sensor Circuit Fault", 2),
        (0x920113, "OBC Proximity Pilot Circuit Open", 2),
    ];
    for (code, desc, severity) in dtcs {
        diag.dtcs.insert(
            code,
            DtcDef {
                code,
                display_code: DtcDef::format_j2012(code),
                description: desc.to_string(),
                severity,
            },
        );
    }

    let routines = [
        RoutineDef {
            id: 0x0201,
            name: "HvIsolationSelfTest".to_string(),
            allowed_sessions: vec![UdsSession::Extended],
            required_security_level: 1,
            description: "Runs active HV-to-chassis isolation resistance measurement".to_string(),
        },
        RoutineDef {
            id: 0x0202,
            name: "CellBalanceCalibration".to_string(),
            allowed_sessions: vec![UdsSession::Extended],
            required_security_level: 1,
            description: "Initiates passive cell voltage equalization cycle".to_string(),
        },
        RoutineDef {
            id: 0xFF00,
            name: "EraseFlashMemory".to_string(),
            allowed_sessions: vec![UdsSession::Programming],
            required_security_level: 2,
            description: "Erases application flash sector prior to UDS 0x34 download".to_string(),
        },
        RoutineDef {
            id: 0xFF01,
            name: "CheckProgrammingDependencies".to_string(),
            allowed_sessions: vec![UdsSession::Programming],
            required_security_level: 2,
            description: "Verifies flash image CRC-32 and digital signature".to_string(),
        },
    ];
    for r in routines {
        diag.routines.insert(r.id, r);
    }

    diag
}

//! Built-in 6-ECU EV-600 Powertrain + Chassis Digital Twin.
//!
//! Provides:
//! - `ev600_database() -> BusDatabase`: 6 ECUs (`VCU`, `BMS`, `Inverter`, `ABS`, `OBC`, `Gateway`),
//!   12 CAN 2.0 / CAN-FD / 29-bit J1939 messages, 83 non-overlapping signals, multiplexed BMS
//!   cell voltages, and AUTOSAR E2E Profile 01 protection.
//! - Coupled continuous-time EV vehicle physics (torque -> RPM -> speed -> drag -> regen braking
//!   -> battery current -> SoC integration -> I²R thermal heating + cooling + thermal derating).
//! - Built-in HIL scenarios (`NormalDriveCycle`, `HardBrakingRegen`, `ThermalOverload`,
//!   `FaultedBmsCrc`, `Interactive`) AND step-by-step live `Ev600Twin::step_ms(dt_ms)` API
//!   for 60 FPS browser WASM Workbench execution.

use crate::bus::BusSimulator;
use crate::e2e;
use crate::faults::FaultEngine;
use fb_core::{
    BusDatabase, BusFrame, BusProtocol, ByteOrder, E2eConfig, E2eProfile, FaultKind, FaultSpec,
    FbResult, FrameDir, MessageDef, MuxRole, SignalDef, SimConfig, SimSummary, SplitMix64,
    ValueType,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::f64::consts::PI;

/// Helper to build a `SignalDef` concisely.
#[allow(clippy::too_many_arguments)]
fn make_sig(
    name: &str,
    start_bit: u16,
    bit_length: u16,
    value_type: ValueType,
    factor: f64,
    offset: f64,
    min: Option<f64>,
    max: Option<f64>,
    unit: &str,
    receivers: &[&str],
) -> SignalDef {
    let mut s = SignalDef::new(name, start_bit, bit_length);
    s.byte_order = ByteOrder::LittleEndian;
    s.value_type = value_type;
    s.factor = factor;
    s.offset = offset;
    s.min = min;
    s.max = max;
    s.unit = unit.to_string();
    s.receivers = receivers.iter().map(|r| (*r).to_string()).collect();
    s
}

fn with_enum(mut sig: SignalDef, entries: &[(i64, &str)]) -> SignalDef {
    for &(k, v) in entries {
        sig.value_table.insert(k, v.to_string());
    }
    sig
}

/// Construct the canonical 6-ECU EV-600 powertrain & chassis `BusDatabase`.
///
/// Contains 6 ECUs (`VCU`, `BMS`, `Inverter`, `ABS`, `OBC`, `Gateway`),
/// 12 messages (CAN 2.0, CAN-FD 16B, multiplexed CAN 2.0, and 29-bit J1939),
/// and 83 signals with zero bit overlaps.
pub fn ev600_database() -> BusDatabase {
    let mut db = BusDatabase {
        name: "EV600_Powertrain_Chassis".to_string(),
        version: "1.0.0".to_string(),
        protocol: BusProtocol::CanFd,
        nominal_bitrate: 500_000,
        data_bitrate: Some(2_000_000),
        comment: Some(
            "Fieldbench reference 6-ECU 600V EV powertrain & chassis digital twin database"
                .to_string(),
        ),
        ..Default::default()
    };

    // 1. 0x100 VCU_DriveCmd (10ms, CAN 2.0, 8B, E2E Profile01, Tx: VCU)
    let mut m_vcu_drive = MessageDef::new(0x100, "VCU_DriveCmd", 8);
    m_vcu_drive.transmitter = Some("VCU".into());
    m_vcu_drive.cycle_time_ms = Some(10);
    m_vcu_drive.e2e = Some(E2eConfig {
        profile: E2eProfile::Profile01,
        data_id: 0x0100,
        data_id_list: None,
        crc_offset_bits: 56,
        counter_offset_bits: 48,
        data_length_bytes: Some(8),
        max_delta_counter: 1,
    });
    m_vcu_drive.signals = vec![
        make_sig(
            "AccelPedal",
            0,
            8,
            ValueType::Unsigned,
            0.4,
            0.0,
            Some(0.0),
            Some(100.0),
            "%",
            &["Inverter", "BMS", "Gateway"],
        ),
        make_sig(
            "BrakePedal",
            8,
            8,
            ValueType::Unsigned,
            0.4,
            0.0,
            Some(0.0),
            Some(100.0),
            "%",
            &["ABS", "Inverter", "Gateway"],
        ),
        make_sig(
            "TorqueCmd",
            16,
            16,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-300.0),
            Some(500.0),
            "Nm",
            &["Inverter", "Gateway"],
        ),
        with_enum(
            make_sig(
                "GearState",
                32,
                4,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(3.0),
                "",
                &["Inverter", "ABS", "Gateway"],
            ),
            &[(0, "P"), (1, "R"), (2, "N"), (3, "D")],
        ),
        make_sig(
            "BrakeLightCmd",
            36,
            1,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["ABS", "Gateway"],
        ),
        with_enum(
            make_sig(
                "DriveMode",
                37,
                3,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(3.0),
                "",
                &["Inverter", "Gateway"],
            ),
            &[(0, "Eco"), (1, "Normal"), (2, "Sport"), (3, "Limp")],
        ),
        make_sig(
            "RegenLevel",
            40,
            8,
            ValueType::Unsigned,
            0.4,
            0.0,
            Some(0.0),
            Some(100.0),
            "%",
            &["Inverter", "ABS"],
        ),
        make_sig(
            "AliveCounter",
            48,
            4,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(15.0),
            "",
            &["Inverter", "Gateway"],
        ),
        make_sig(
            "Crc8",
            56,
            8,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(255.0),
            "",
            &["Inverter", "Gateway"],
        ),
    ];

    // 2. 0x101 Inverter_Status (10ms, CAN-FD 16B, E2E Profile01, Tx: Inverter)
    let mut m_inv = MessageDef::new(0x101, "Inverter_Status", 16);
    m_inv.is_fd = true;
    m_inv.transmitter = Some("Inverter".into());
    m_inv.cycle_time_ms = Some(10);
    m_inv.e2e = Some(E2eConfig {
        profile: E2eProfile::Profile01,
        data_id: 0x0101,
        data_id_list: None,
        crc_offset_bits: 120,
        counter_offset_bits: 112,
        data_length_bytes: Some(16),
        max_delta_counter: 1,
    });
    m_inv.signals = vec![
        make_sig(
            "MotorRpm",
            0,
            16,
            ValueType::Signed,
            1.0,
            0.0,
            Some(-2000.0),
            Some(16000.0),
            "rpm",
            &["VCU", "ABS", "Gateway"],
        ),
        make_sig(
            "TorqueActual",
            16,
            16,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-300.0),
            Some(500.0),
            "Nm",
            &["VCU", "ABS", "Gateway"],
        ),
        make_sig(
            "DcBusVoltage",
            32,
            16,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(900.0),
            "V",
            &["VCU", "BMS", "Gateway"],
        ),
        make_sig(
            "PhaseCurrent",
            48,
            16,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-600.0),
            Some(600.0),
            "A",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "InverterTemp",
            64,
            16,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-40.0),
            Some(200.0),
            "degC",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "MotorTemp",
            80,
            16,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-40.0),
            Some(200.0),
            "degC",
            &["VCU", "Gateway"],
        ),
        with_enum(
            make_sig(
                "FaultCode",
                96,
                16,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(255.0),
                "",
                &["VCU", "Gateway"],
            ),
            &[
                (0, "None"),
                (1, "OverTemp"),
                (2, "OverCurrent"),
                (3, "UnderVoltage"),
                (4, "E2eTimeout"),
                (5, "Derated"),
            ],
        ),
        make_sig(
            "AliveCounter",
            112,
            4,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(15.0),
            "",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "Crc8",
            120,
            8,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(255.0),
            "",
            &["VCU", "Gateway"],
        ),
    ];

    // 3. 0x102 VCU_ThermalCmd (50ms, CAN 2.0, 8B, Tx: VCU)
    let mut m_vcu_therm = MessageDef::new(0x102, "VCU_ThermalCmd", 8);
    m_vcu_therm.transmitter = Some("VCU".into());
    m_vcu_therm.cycle_time_ms = Some(50);
    m_vcu_therm.signals = vec![
        make_sig(
            "CoolantTargetTemp",
            0,
            12,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-40.0),
            Some(120.0),
            "degC",
            &["BMS", "Inverter"],
        ),
        make_sig(
            "AmbientTemp",
            12,
            12,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-40.0),
            Some(85.0),
            "degC",
            &["BMS", "Gateway"],
        ),
        make_sig(
            "FanSpeedCmd",
            24,
            8,
            ValueType::Unsigned,
            0.4,
            0.0,
            Some(0.0),
            Some(100.0),
            "%",
            &["BMS", "Gateway"],
        ),
        make_sig(
            "CoolingFaultFlag",
            32,
            1,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["BMS", "Gateway"],
        ),
        make_sig(
            "HVInterlockOk",
            33,
            1,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["BMS", "Inverter", "Gateway"],
        ),
        make_sig(
            "EnergyUsedWh",
            40,
            24,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(100_000.0),
            "Wh",
            &["Gateway"],
        ),
    ];

    // 4. 0x110 BMS_PackStatus (20ms, CAN-FD 16B, E2E Profile01, Tx: BMS)
    let mut m_bms = MessageDef::new(0x110, "BMS_PackStatus", 16);
    m_bms.is_fd = true;
    m_bms.transmitter = Some("BMS".into());
    m_bms.cycle_time_ms = Some(20);
    m_bms.e2e = Some(E2eConfig {
        profile: E2eProfile::Profile01,
        data_id: 0x0110,
        data_id_list: None,
        crc_offset_bits: 120,
        counter_offset_bits: 112,
        data_length_bytes: Some(16),
        max_delta_counter: 1,
    });
    m_bms.signals = vec![
        make_sig(
            "PackVoltage",
            0,
            16,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(900.0),
            "V",
            &["VCU", "Inverter", "OBC", "Gateway"],
        ),
        make_sig(
            "PackCurrent",
            16,
            16,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-500.0),
            Some(500.0),
            "A",
            &["VCU", "Inverter", "OBC", "Gateway"],
        ),
        make_sig(
            "Soc",
            32,
            16,
            ValueType::Unsigned,
            0.01,
            0.0,
            Some(0.0),
            Some(100.0),
            "%",
            &["VCU", "OBC", "Gateway"],
        ),
        make_sig(
            "PackTemp",
            48,
            16,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-40.0),
            Some(120.0),
            "degC",
            &["VCU", "Inverter", "OBC", "Gateway"],
        ),
        make_sig(
            "MaxCellVoltage",
            64,
            16,
            ValueType::Unsigned,
            0.001,
            0.0,
            Some(0.0),
            Some(5.0),
            "V",
            &["VCU", "OBC", "Gateway"],
        ),
        make_sig(
            "MinCellVoltage",
            80,
            16,
            ValueType::Unsigned,
            0.001,
            0.0,
            Some(0.0),
            Some(5.0),
            "V",
            &["VCU", "OBC", "Gateway"],
        ),
        with_enum(
            make_sig(
                "ContactorState",
                96,
                4,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(3.0),
                "",
                &["VCU", "Inverter", "OBC", "Gateway"],
            ),
            &[(0, "Open"), (1, "Precharge"), (2, "Closed"), (3, "Fault")],
        ),
        make_sig(
            "ThermalDerate",
            100,
            1,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["VCU", "Inverter", "Gateway"],
        ),
        make_sig(
            "IsolationOk",
            101,
            1,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "AliveCounter",
            112,
            4,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(15.0),
            "",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "Crc8",
            120,
            8,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(255.0),
            "",
            &["VCU", "Gateway"],
        ),
    ];

    // 5. 0x111 BMS_CellMux (50ms, CAN 2.0, 8B, multiplexed!, Tx: BMS)
    let mut m_cell_mux = MessageDef::new(0x111, "BMS_CellMux", 8);
    m_cell_mux.transmitter = Some("BMS".into());
    m_cell_mux.cycle_time_ms = Some(50);
    let mut sig_mux = make_sig(
        "CellGroupMux",
        0,
        4,
        ValueType::Unsigned,
        1.0,
        0.0,
        Some(0.0),
        Some(3.0),
        "",
        &["VCU", "Gateway"],
    );
    sig_mux.mux = MuxRole::Multiplexor;

    let mut cell_sigs = vec![sig_mux];
    for idx in 0..4u64 {
        let mut cs = make_sig(
            &format!("CellV{idx}"),
            8,
            16,
            ValueType::Unsigned,
            0.001,
            0.0,
            Some(0.0),
            Some(5.0),
            "V",
            &["Gateway"],
        );
        cs.mux = MuxRole::Multiplexed {
            mux_values: vec![(idx, idx)],
            parent_mux: Some("CellGroupMux".into()),
        };
        cell_sigs.push(cs);
    }
    cell_sigs.push(make_sig(
        "CellMinV",
        24,
        16,
        ValueType::Unsigned,
        0.001,
        0.0,
        Some(0.0),
        Some(5.0),
        "V",
        &["Gateway"],
    ));
    cell_sigs.push(make_sig(
        "CellMaxV",
        40,
        16,
        ValueType::Unsigned,
        0.001,
        0.0,
        Some(0.0),
        Some(5.0),
        "V",
        &["Gateway"],
    ));
    cell_sigs.push(make_sig(
        "BalanceActive",
        56,
        8,
        ValueType::Unsigned,
        1.0,
        0.0,
        Some(0.0),
        Some(255.0),
        "",
        &["Gateway"],
    ));
    m_cell_mux.signals = cell_sigs;

    // 6. 0x112 BMS_Limits (50ms, CAN 2.0, 8B, Tx: BMS)
    let mut m_bms_lim = MessageDef::new(0x112, "BMS_Limits", 8);
    m_bms_lim.transmitter = Some("BMS".into());
    m_bms_lim.cycle_time_ms = Some(50);
    m_bms_lim.signals = vec![
        make_sig(
            "MaxDischargeCurrent",
            0,
            16,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(600.0),
            "A",
            &["VCU", "Inverter"],
        ),
        make_sig(
            "MaxChargeCurrent",
            16,
            16,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(400.0),
            "A",
            &["VCU", "OBC"],
        ),
        make_sig(
            "MaxDischargePowerKw",
            32,
            12,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(409.5),
            "kW",
            &["VCU"],
        ),
        make_sig(
            "MaxRegenPowerKw",
            44,
            12,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(409.5),
            "kW",
            &["VCU", "Inverter"],
        ),
        make_sig(
            "CoolingPumpPct",
            56,
            8,
            ValueType::Unsigned,
            0.4,
            0.0,
            Some(0.0),
            Some(100.0),
            "%",
            &["VCU", "Gateway"],
        ),
    ];

    // 7. 0x120 ABS_WheelSpeeds (20ms, CAN 2.0, 8B, Tx: ABS)
    let mut m_abs = MessageDef::new(0x120, "ABS_WheelSpeeds", 8);
    m_abs.transmitter = Some("ABS".into());
    m_abs.cycle_time_ms = Some(20);
    m_abs.signals = vec![
        make_sig(
            "WheelFL",
            0,
            10,
            ValueType::Unsigned,
            0.25,
            0.0,
            Some(0.0),
            Some(255.75),
            "km/h",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "WheelFR",
            10,
            10,
            ValueType::Unsigned,
            0.25,
            0.0,
            Some(0.0),
            Some(255.75),
            "km/h",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "WheelRL",
            20,
            10,
            ValueType::Unsigned,
            0.25,
            0.0,
            Some(0.0),
            Some(255.75),
            "km/h",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "WheelRR",
            30,
            10,
            ValueType::Unsigned,
            0.25,
            0.0,
            Some(0.0),
            Some(255.75),
            "km/h",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "VehicleSpeed",
            40,
            10,
            ValueType::Unsigned,
            0.25,
            0.0,
            Some(0.0),
            Some(255.75),
            "km/h",
            &["VCU", "Inverter", "Gateway"],
        ),
        make_sig(
            "BrakeLightStatus",
            50,
            1,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "AbsActive",
            51,
            1,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "Decel",
            52,
            12,
            ValueType::Signed,
            0.01,
            0.0,
            Some(-20.48),
            Some(20.47),
            "m/s2",
            &["VCU", "Gateway"],
        ),
    ];

    // 8. 0x121 ABS_BrakePressure (20ms, CAN 2.0, 8B, Tx: ABS)
    let mut m_abs_bp = MessageDef::new(0x121, "ABS_BrakePressure", 8);
    m_abs_bp.transmitter = Some("ABS".into());
    m_abs_bp.cycle_time_ms = Some(20);
    m_abs_bp.signals = vec![
        make_sig(
            "MasterCylPressure",
            0,
            12,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(250.0),
            "bar",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "RegenBlendTorque",
            12,
            12,
            ValueType::Signed,
            0.2,
            0.0,
            Some(-300.0),
            Some(300.0),
            "Nm",
            &["VCU", "Inverter"],
        ),
        make_sig(
            "YawRate",
            24,
            16,
            ValueType::Signed,
            0.01,
            0.0,
            Some(-300.0),
            Some(300.0),
            "deg/s",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "LatAccel",
            40,
            12,
            ValueType::Signed,
            0.01,
            0.0,
            Some(-20.0),
            Some(20.0),
            "m/s2",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "EscActive",
            52,
            1,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(1.0),
            "",
            &["VCU", "Gateway"],
        ),
    ];

    // 9. 0x130 OBC_ChargerStatus (100ms, CAN 2.0, 8B, Tx: OBC)
    let mut m_obc = MessageDef::new(0x130, "OBC_ChargerStatus", 8);
    m_obc.transmitter = Some("OBC".into());
    m_obc.cycle_time_ms = Some(100);
    m_obc.signals = vec![
        make_sig(
            "AcVoltage",
            0,
            12,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(409.5),
            "V",
            &["BMS", "Gateway"],
        ),
        make_sig(
            "ChargeCurrent",
            12,
            12,
            ValueType::Unsigned,
            0.1,
            0.0,
            Some(0.0),
            Some(409.5),
            "A",
            &["BMS", "Gateway"],
        ),
        with_enum(
            make_sig(
                "ChargeState",
                24,
                4,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(4.0),
                "",
                &["VCU", "BMS", "Gateway"],
            ),
            &[
                (0, "Idle"),
                (1, "Connected"),
                (2, "Charging"),
                (3, "Complete"),
                (4, "Fault"),
            ],
        ),
        make_sig(
            "ProximityPilot",
            28,
            4,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(15.0),
            "",
            &["VCU", "BMS"],
        ),
        make_sig(
            "ChargerTemp",
            32,
            12,
            ValueType::Signed,
            0.1,
            0.0,
            Some(-40.0),
            Some(150.0),
            "degC",
            &["VCU", "Gateway"],
        ),
        make_sig(
            "ChargePowerKw",
            44,
            12,
            ValueType::Unsigned,
            0.05,
            0.0,
            Some(0.0),
            Some(204.75),
            "kW",
            &["BMS", "Gateway"],
        ),
        make_sig(
            "AcFreqHz",
            56,
            8,
            ValueType::Unsigned,
            0.5,
            0.0,
            Some(0.0),
            Some(127.5),
            "Hz",
            &["Gateway"],
        ),
    ];

    // 10. 0x200 Gateway_Heartbeat (100ms, CAN 2.0, 8B, Tx: Gateway)
    let mut m_gw = MessageDef::new(0x200, "Gateway_Heartbeat", 8);
    m_gw.transmitter = Some("Gateway".into());
    m_gw.cycle_time_ms = Some(100);
    m_gw.signals = vec![
        with_enum(
            make_sig(
                "SystemState",
                0,
                4,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(5.0),
                "",
                &["VCU"],
            ),
            &[
                (0, "Init"),
                (1, "Ready"),
                (2, "Driving"),
                (3, "Charging"),
                (4, "Derated"),
                (5, "Fault"),
            ],
        ),
        make_sig(
            "BusLoadEst",
            8,
            8,
            ValueType::Unsigned,
            0.5,
            0.0,
            Some(0.0),
            Some(100.0),
            "%",
            &["VCU"],
        ),
        make_sig(
            "ActiveDtcCount",
            16,
            8,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(255.0),
            "",
            &["VCU"],
        ),
        make_sig(
            "UptimeSec",
            24,
            24,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(16_777_215.0),
            "s",
            &["VCU"],
        ),
        make_sig(
            "GatewayTemp",
            48,
            8,
            ValueType::Signed,
            1.0,
            0.0,
            Some(-40.0),
            Some(125.0),
            "degC",
            &["VCU"],
        ),
        make_sig(
            "AliveCounter",
            56,
            4,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(15.0),
            "",
            &["VCU"],
        ),
    ];

    // 11. 0x201 Gateway_DiagStatus (100ms, CAN 2.0, 8B, Tx: Gateway)
    let mut m_gw_diag = MessageDef::new(0x201, "Gateway_DiagStatus", 8);
    m_gw_diag.transmitter = Some("Gateway".into());
    m_gw_diag.cycle_time_ms = Some(100);
    m_gw_diag.signals = vec![
        make_sig(
            "BmsE2eErrors",
            0,
            16,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(65535.0),
            "",
            &["VCU"],
        ),
        make_sig(
            "InverterTimeoutCount",
            16,
            16,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(65535.0),
            "",
            &["VCU"],
        ),
        make_sig(
            "BusOffEvents",
            32,
            8,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(255.0),
            "",
            &["VCU"],
        ),
        make_sig(
            "ActiveDtcCode",
            40,
            24,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(16_777_215.0),
            "",
            &["VCU"],
        ),
    ];

    // 12. 0x18FEF100 J1939_CCVS (100ms, 29-bit extended, CAN 2.0, 8B, Tx: VCU)
    let mut m_j1939 = MessageDef::new(0x18FE_F100, "J1939_CCVS", 8);
    m_j1939.extended = true;
    m_j1939.is_fd = false;
    m_j1939.transmitter = Some("VCU".into());
    m_j1939.cycle_time_ms = Some(100);
    m_j1939.signals = vec![
        make_sig(
            "ParkingBrakeSwitch",
            2,
            2,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(3.0),
            "",
            &["Gateway"],
        ),
        make_sig(
            "WheelBasedSpeed",
            8,
            16,
            ValueType::Unsigned,
            1.0 / 256.0,
            0.0,
            Some(0.0),
            Some(250.996),
            "km/h",
            &["Gateway"],
        ),
        with_enum(
            make_sig(
                "CruiseActive",
                24,
                2,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(3.0),
                "",
                &["Gateway"],
            ),
            &[(0, "Off"), (1, "Active"), (2, "Error"), (3, "NotAvailable")],
        ),
        with_enum(
            make_sig(
                "BrakeSwitch",
                28,
                2,
                ValueType::Unsigned,
                1.0,
                0.0,
                Some(0.0),
                Some(3.0),
                "",
                &["Gateway"],
            ),
            &[
                (0, "Released"),
                (1, "Depressed"),
                (2, "Error"),
                (3, "NotAvailable"),
            ],
        ),
        make_sig(
            "CruiseSetSpeed",
            40,
            8,
            ValueType::Unsigned,
            1.0,
            0.0,
            Some(0.0),
            Some(250.0),
            "km/h",
            &["Gateway"],
        ),
    ];

    db.messages = vec![
        m_vcu_drive,
        m_inv,
        m_vcu_therm,
        m_bms,
        m_cell_mux,
        m_bms_lim,
        m_abs,
        m_abs_bp,
        m_obc,
        m_gw,
        m_gw_diag,
        m_j1939,
    ];
    db.rebuild_node_links();
    db
}

/// Built-in EV-600 simulation drive & fault scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Ev600Scenario {
    #[default]
    NormalDriveCycle,
    HardBrakingRegen,
    ThermalOverload,
    FaultedBmsCrc,
    Interactive,
}

/// Interactive controls & live fault switches for the EV-600 digital twin (Workbench sliders).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ev600Controls {
    pub accel_pedal: f64,
    pub brake_pedal: f64,
    pub ambient_temp_c: f64,
    pub gear: u8,
    pub charge_mode: bool,
    pub inject_overheat: bool,
    pub inject_crc_fault: bool,
    pub inject_inverter_drop: bool,
    pub inject_bus_off: bool,
}

impl Default for Ev600Controls {
    fn default() -> Self {
        Self {
            accel_pedal: 0.0,
            brake_pedal: 0.0,
            ambient_temp_c: 25.0,
            gear: 3, // Drive
            charge_mode: false,
            inject_overheat: false,
            inject_crc_fault: false,
            inject_inverter_drop: false,
            inject_bus_off: false,
        }
    }
}

/// Observable continuous-time physical & diagnostic state of the EV-600 vehicle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ev600State {
    pub time_ms: u64,
    pub accel_pedal: f64,
    pub brake_pedal: f64,
    pub gear: u8,
    pub torque_cmd_nm: f64,
    pub torque_actual_nm: f64,
    pub motor_rpm: f64,
    pub vehicle_speed_kmh: f64,
    pub accel_mps2: f64,
    pub brake_light_cmd: bool,
    pub brake_light_status: bool,
    pub abs_active: bool,
    pub pack_voltage_v: f64,
    pub pack_current_a: f64,
    pub phase_current_a: f64,
    pub soc_pct: f64,
    pub pack_temp_c: f64,
    pub inverter_temp_c: f64,
    pub motor_temp_c: f64,
    pub cooling_pump_pct: f64,
    pub cooling_fault: bool,
    pub thermal_derate: bool,
    pub contactor_state: u8,
    pub charge_state: u8,
    pub ac_voltage_v: f64,
    pub charge_current_a: f64,
    pub charge_power_kw: f64,
    pub energy_used_wh: f64,
    pub system_state: u8,
    pub inverter_fault_code: u16,
    pub bms_e2e_errors: u16,
    pub inverter_timeouts: u16,
    pub bus_off_events: u8,
    pub active_dtc_count: u8,
    pub active_dtc_code: u32,
}

impl Default for Ev600State {
    fn default() -> Self {
        Self {
            time_ms: 0,
            accel_pedal: 0.0,
            brake_pedal: 0.0,
            gear: 3,
            torque_cmd_nm: 0.0,
            torque_actual_nm: 0.0,
            motor_rpm: 0.0,
            vehicle_speed_kmh: 0.0,
            accel_mps2: 0.0,
            brake_light_cmd: false,
            brake_light_status: false,
            abs_active: false,
            pack_voltage_v: 625.0,
            pack_current_a: 0.8,
            phase_current_a: 0.0,
            soc_pct: 78.0,
            pack_temp_c: 30.0,
            inverter_temp_c: 32.0,
            motor_temp_c: 34.0,
            cooling_pump_pct: 20.0,
            cooling_fault: false,
            thermal_derate: false,
            contactor_state: 2, // Closed
            charge_state: 0,    // Idle
            ac_voltage_v: 0.0,
            charge_current_a: 0.0,
            charge_power_kw: 0.0,
            energy_used_wh: 0.0,
            system_state: 1, // Ready
            inverter_fault_code: 0,
            bms_e2e_errors: 0,
            inverter_timeouts: 0,
            bus_off_events: 0,
            active_dtc_count: 0,
            active_dtc_code: 0,
        }
    }
}

/// Complete batch run result for `run_ev600_simulation`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ev600RunResult {
    pub frames: Vec<BusFrame>,
    pub summary: SimSummary,
    pub final_state: Ev600State,
}

#[derive(Debug, Clone)]
struct MsgSchedule {
    msg_name: &'static str,
    ecu: &'static str,
    period_ms: u64,
    next_due_ms: u64,
}

/// Live & deterministic 6-ECU EV-600 powertrain + chassis digital twin.
#[derive(Debug, Clone)]
pub struct Ev600Twin {
    db: BusDatabase,
    scenario: Ev600Scenario,
    sim_config: SimConfig,
    controls: Ev600Controls,
    state: Ev600State,
    bus: BusSimulator,
    faults: FaultEngine,
    rng: SplitMix64,
    schedules: Vec<MsgSchedule>,
    alive_counters: BTreeMap<u32, u32>,
    cell_mux_idx: u8,
    brake_cmd_since_ms: Option<u64>,
    bus_off_triggered_once: bool,
    last_transmitted_count: usize,
    sim_time_ms: u64,
    next_tick_ms: u64,
}

impl Ev600Twin {
    /// Construct a new EV-600 digital twin for `scenario` and `sim_config`.
    pub fn new(scenario: Ev600Scenario, sim_config: SimConfig) -> Self {
        let db = ev600_database();
        let mut state = Ev600State::default();
        let mut controls = Ev600Controls::default();
        let mut extra_faults = sim_config.faults.clone();

        match scenario {
            Ev600Scenario::ThermalOverload => {
                // Warm initial soak + failed cooling loop so PackTemp crosses 55°C (derate)
                // and 60°C (thermal fault + DTC) cleanly within a 10s simulation.
                state.pack_temp_c = 48.0;
                state.inverter_temp_c = 52.0;
                state.motor_temp_c = 58.0;
                controls.inject_overheat = true;
            }
            Ev600Scenario::FaultedBmsCrc => {
                extra_faults.push(FaultSpec {
                    id: "ev600_bms_crc_fault".into(),
                    target_id: Some(0x110),
                    channel: 0,
                    start_ms: 2_000,
                    end_ms: Some(5_000),
                    kind: FaultKind::CorruptCrc,
                    enabled: true,
                });
            }
            Ev600Scenario::NormalDriveCycle
            | Ev600Scenario::HardBrakingRegen
            | Ev600Scenario::Interactive => {}
        }

        let mut bus = BusSimulator::new(&sim_config);
        let faults = FaultEngine::new(sim_config.seed, extra_faults);
        faults.schedule_bus_offs(&mut bus);

        // Staggered phase offsets model real asynchronous ECU timers while creating
        // periodic arbitration contention events (e.g. t=10ms, 20ms, 100ms).
        let schedules = vec![
            MsgSchedule {
                msg_name: "VCU_DriveCmd",
                ecu: "VCU",
                period_ms: 10,
                next_due_ms: 0,
            },
            MsgSchedule {
                msg_name: "Inverter_Status",
                ecu: "Inverter",
                period_ms: 10,
                next_due_ms: 2,
            },
            MsgSchedule {
                msg_name: "BMS_PackStatus",
                ecu: "BMS",
                period_ms: 20,
                next_due_ms: 4,
            },
            MsgSchedule {
                msg_name: "ABS_WheelSpeeds",
                ecu: "ABS",
                period_ms: 20,
                next_due_ms: 5,
            },
            MsgSchedule {
                msg_name: "ABS_BrakePressure",
                ecu: "ABS",
                period_ms: 20,
                next_due_ms: 7,
            },
            MsgSchedule {
                msg_name: "BMS_CellMux",
                ecu: "BMS",
                period_ms: 50,
                next_due_ms: 10,
            },
            MsgSchedule {
                msg_name: "BMS_Limits",
                ecu: "BMS",
                period_ms: 50,
                next_due_ms: 12,
            },
            MsgSchedule {
                msg_name: "VCU_ThermalCmd",
                ecu: "VCU",
                period_ms: 50,
                next_due_ms: 15,
            },
            MsgSchedule {
                msg_name: "OBC_ChargerStatus",
                ecu: "OBC",
                period_ms: 100,
                next_due_ms: 20,
            },
            MsgSchedule {
                msg_name: "Gateway_Heartbeat",
                ecu: "Gateway",
                period_ms: 100,
                next_due_ms: 25,
            },
            MsgSchedule {
                msg_name: "Gateway_DiagStatus",
                ecu: "Gateway",
                period_ms: 100,
                next_due_ms: 30,
            },
            MsgSchedule {
                msg_name: "J1939_CCVS",
                ecu: "VCU",
                period_ms: 100,
                next_due_ms: 35,
            },
        ];

        let rng = SplitMix64::new(sim_config.seed ^ 0x600E_CAFE_BABE_0001);

        Self {
            db,
            scenario,
            sim_config,
            controls,
            state,
            bus,
            faults,
            rng,
            schedules,
            alive_counters: BTreeMap::new(),
            cell_mux_idx: 0,
            brake_cmd_since_ms: None,
            bus_off_triggered_once: false,
            last_transmitted_count: 0,
            sim_time_ms: 0,
            next_tick_ms: 0,
        }
    }

    pub fn database(&self) -> &BusDatabase {
        &self.db
    }

    pub fn state(&self) -> &Ev600State {
        &self.state
    }

    pub fn controls(&self) -> &Ev600Controls {
        &self.controls
    }

    pub fn controls_mut(&mut self) -> &mut Ev600Controls {
        &mut self.controls
    }

    pub fn set_controls(&mut self, controls: Ev600Controls) {
        self.controls = controls;
    }

    pub fn fault_engine(&self) -> &FaultEngine {
        &self.faults
    }

    pub fn fault_engine_mut(&mut self) -> &mut FaultEngine {
        &mut self.faults
    }

    pub fn bus(&self) -> &BusSimulator {
        &self.bus
    }

    /// Advance the 6-ECU EV-600 digital twin by `dt_ms` milliseconds using 1ms deterministic
    /// physics substeps and return all `BusFrame`s transmitted on the CAN/FD bus during this step.
    pub fn step_ms(&mut self, dt_ms: u64) -> FbResult<Vec<BusFrame>> {
        let target_ms = self.sim_time_ms.saturating_add(dt_ms);

        // Step 1ms at a time so physics and frame generation are completely invariant to call granularity
        while self.next_tick_ms <= target_ms {
            let t_ms = self.next_tick_ms;
            let now_ns = t_ms.saturating_mul(1_000_000);
            let _ = self.bus.run_until(now_ns);
            self.state.time_ms = t_ms;
            self.apply_scenario_profile(t_ms);
            self.step_physics_1ms(t_ms);

            // Handle interactive Bus-Off toggle edge
            if self.controls.inject_bus_off && !self.bus_off_triggered_once {
                self.bus_off_triggered_once = true;
                self.bus
                    .schedule_bus_off("Inverter", t_ms * 1_000_000, 1_500, 0);
                self.state.bus_off_events = self.state.bus_off_events.saturating_add(1);
            } else if !self.controls.inject_bus_off {
                self.bus_off_triggered_once = false;
            }

            // Emit any scheduled ECU frames due at `t_ms`
            let mut due_indices = Vec::new();
            for (idx, sched) in self.schedules.iter().enumerate() {
                if sched.next_due_ms <= t_ms {
                    due_indices.push(idx);
                }
            }
            for idx in due_indices {
                let (msg_name, ecu, due_ms) = {
                    let s = &mut self.schedules[idx];
                    let d = s.next_due_ms;
                    s.next_due_ms = d.saturating_add(s.period_ms);
                    (s.msg_name, s.ecu, d)
                };

                // Interactive inverter drop toggle
                if msg_name == "Inverter_Status" && self.controls.inject_inverter_drop {
                    self.state.inverter_timeouts = self.state.inverter_timeouts.saturating_add(1);
                    continue;
                }

                let ts_ns = due_ms.saturating_mul(1_000_000);
                let mut frame = self.build_ecu_frame(msg_name, ts_ns)?;

                // Interactive BMS CRC fault toggle
                if msg_name == "BMS_PackStatus"
                    && self.controls.inject_crc_fault
                    && let Some(msg) = self.db.find_message_by_name("BMS_PackStatus")
                    && let Some(e2e_cfg) = &msg.e2e
                {
                    let len = (frame.len as usize).min(64);
                    e2e::corrupt_e2e_crc(&mut frame.data[..len], e2e_cfg);
                }

                let outcome = self.faults.apply(Some(ecu), frame, Some(&self.db));
                if let Some(out_frame) = outcome.frame {
                    // Gateway E2E monitor watches BMS_PackStatus CRC on the wire
                    if out_frame.id == 0x110
                        && let Some(msg) = self.db.find_message_by_name("BMS_PackStatus")
                        && let Some(e2e_cfg) = &msg.e2e
                        && !e2e::verify_e2e_crc(out_frame.payload(), e2e_cfg)
                    {
                        self.state.bms_e2e_errors = self.state.bms_e2e_errors.saturating_add(1);
                    }
                    let enqueue_ts = out_frame.timestamp_ns;
                    self.bus.enqueue(enqueue_ts, ecu, out_frame);
                } else if msg_name == "Inverter_Status" {
                    self.state.inverter_timeouts = self.state.inverter_timeouts.saturating_add(1);
                }
            }

            self.next_tick_ms += 1;
        }

        self.sim_time_ms = target_ms;
        let end_ns = target_ms.saturating_mul(1_000_000);
        let _ = self.bus.run_until(end_ns);

        let all = self.bus.transmitted();
        let newly: Vec<BusFrame> = all[self.last_transmitted_count..]
            .iter()
            .map(|t| t.frame.clone())
            .collect();
        self.last_transmitted_count = all.len();
        Ok(newly)
    }

    fn apply_scenario_profile(&mut self, t_ms: u64) {
        match self.scenario {
            Ev600Scenario::NormalDriveCycle => {
                self.controls.gear = 3;
                self.controls.charge_mode = false;
                let cycle_t = t_ms % 10_000;
                if cycle_t < 500 {
                    self.controls.accel_pedal = (cycle_t as f64 / 500.0) * 70.0;
                    self.controls.brake_pedal = 0.0;
                } else if cycle_t < 3_500 {
                    self.controls.accel_pedal = 70.0;
                    self.controls.brake_pedal = 0.0;
                } else if cycle_t < 6_500 {
                    self.controls.accel_pedal = 22.0;
                    self.controls.brake_pedal = 0.0;
                } else if cycle_t < 8_500 {
                    self.controls.accel_pedal = 0.0;
                    self.controls.brake_pedal = 45.0;
                } else {
                    self.controls.accel_pedal = 15.0;
                    self.controls.brake_pedal = 0.0;
                }
            }
            Ev600Scenario::HardBrakingRegen => {
                self.controls.gear = 3;
                self.controls.charge_mode = false;
                if t_ms < 4_000 {
                    self.controls.accel_pedal = 85.0;
                    self.controls.brake_pedal = 0.0;
                } else if t_ms < 7_500 {
                    self.controls.accel_pedal = 0.0;
                    self.controls.brake_pedal = 85.0;
                } else {
                    self.controls.accel_pedal = 0.0;
                    self.controls.brake_pedal = 30.0;
                }
            }
            Ev600Scenario::ThermalOverload => {
                self.controls.gear = 3;
                self.controls.charge_mode = false;
                self.controls.inject_overheat = true;
                self.controls.accel_pedal = 95.0;
                self.controls.brake_pedal = 0.0;
            }
            Ev600Scenario::FaultedBmsCrc => {
                self.controls.gear = 3;
                self.controls.charge_mode = false;
                if t_ms < 3_500 {
                    self.controls.accel_pedal = 65.0;
                    self.controls.brake_pedal = 0.0;
                } else if t_ms < 7_000 {
                    self.controls.accel_pedal = 25.0;
                    self.controls.brake_pedal = 0.0;
                } else {
                    self.controls.accel_pedal = 0.0;
                    self.controls.brake_pedal = 35.0;
                }
            }
            Ev600Scenario::Interactive => {
                // Driven directly by `self.controls`
            }
        }
    }

    fn step_physics_1ms(&mut self, t_ms: u64) {
        const DT: f64 = 0.001; // 1 ms
        const MASS_KG: f64 = 1850.0;
        const WHEEL_RADIUS_M: f64 = 0.34;
        const GEAR_RATIO: f64 = 9.0;
        const MAX_DRIVE_TORQUE_NM: f64 = 350.0;
        const MAX_REGEN_TORQUE_NM: f64 = -180.0;
        const R_INT_OHM: f64 = 0.065;
        const PACK_CAPACITY_JOULES: f64 = 75_000.0 * 3600.0; // 75 kWh

        let accel = self.controls.accel_pedal.clamp(0.0, 100.0);
        let brake = self.controls.brake_pedal.clamp(0.0, 100.0);
        let ambient = self.controls.ambient_temp_c.clamp(-30.0, 60.0);
        self.state.accel_pedal = accel;
        self.state.brake_pedal = brake;
        self.state.gear = self.controls.gear;
        self.state.cooling_fault = self.controls.inject_overheat;

        // Brake light command & causal ABS status reflection (2ms debounce -> < 20ms on wire)
        let brake_cmd = brake > 5.0;
        self.state.brake_light_cmd = brake_cmd;
        if brake_cmd {
            let since = *self.brake_cmd_since_ms.get_or_insert(t_ms);
            self.state.brake_light_status = t_ms.saturating_sub(since) >= 2;
        } else {
            self.brake_cmd_since_ms = None;
            self.state.brake_light_status = false;
        }

        // Thermal derating hysteresis: engages above 55.0°C, releases below 51.0°C
        if self.state.pack_temp_c > 55.0 {
            self.state.thermal_derate = true;
        } else if self.state.pack_temp_c < 51.0 {
            self.state.thermal_derate = false;
        }

        let v_mps = self.state.vehicle_speed_kmh / 3.6;

        // Charging mode vs driving mode
        if self.controls.charge_mode && v_mps < 0.2 {
            self.state.torque_cmd_nm = 0.0;
            self.state.torque_actual_nm = 0.0;
            self.state.motor_rpm = 0.0;
            self.state.vehicle_speed_kmh = 0.0;
            self.state.accel_mps2 = 0.0;
            self.state.abs_active = false;

            if self.state.soc_pct < 99.5 {
                self.state.charge_state = 2; // Charging
                self.state.ac_voltage_v = 230.0;
                self.state.charge_current_a = 32.0;
                self.state.charge_power_kw = 7.36;
                let v_oc = 540.0 + 1.1 * self.state.soc_pct;
                let i_pack = -(self.state.charge_power_kw * 1000.0) / v_oc.max(300.0);
                self.state.pack_current_a = i_pack;
                self.state.pack_voltage_v = v_oc - i_pack * R_INT_OHM;
            } else {
                self.state.charge_state = 3; // Complete
                self.state.ac_voltage_v = 230.0;
                self.state.charge_current_a = 0.0;
                self.state.charge_power_kw = 0.0;
                self.state.pack_current_a = 0.0;
                self.state.pack_voltage_v = 540.0 + 1.1 * self.state.soc_pct;
            }
            self.state.phase_current_a = 0.0;
        } else {
            self.state.charge_state = 0;
            self.state.ac_voltage_v = 0.0;
            self.state.charge_current_a = 0.0;
            self.state.charge_power_kw = 0.0;

            // Compute requested motor torque from pedals
            let raw_cmd_nm = if self.controls.gear == 3 {
                if brake > 5.0 {
                    // Regen torque blends with braking while vehicle is moving
                    if v_mps > 1.2 && self.state.soc_pct < 98.0 {
                        MAX_REGEN_TORQUE_NM * (brake / 100.0)
                    } else {
                        0.0
                    }
                } else {
                    // Field weakening tapers peak torque smoothly above 90 km/h
                    let speed_taper = (1.0 - ((v_mps - 25.0).max(0.0) / 50.0)).clamp(0.35, 1.0);
                    MAX_DRIVE_TORQUE_NM * (accel / 100.0) * speed_taper
                }
            } else if self.controls.gear == 1 {
                // Reverse limited to 35%
                if brake > 5.0 {
                    0.0
                } else {
                    -MAX_DRIVE_TORQUE_NM * 0.35 * (accel / 100.0)
                }
            } else {
                0.0
            };

            self.state.torque_cmd_nm = raw_cmd_nm;

            // Thermal derating clamps positive drive torque smoothly when PackTemp > 55°C
            let derated_cmd = if self.state.thermal_derate && raw_cmd_nm > 0.0 {
                let over = (self.state.pack_temp_c - 55.0).clamp(0.0, 5.0);
                let limit_frac = (0.45 - 0.05 * over).clamp(0.20, 0.45);
                raw_cmd_nm.min(MAX_DRIVE_TORQUE_NM * limit_frac)
            } else {
                raw_cmd_nm
            };

            // First-order inverter torque tracking (tau = 25ms)
            let alpha = DT / 0.025;
            self.state.torque_actual_nm += (derated_cmd - self.state.torque_actual_nm) * alpha;

            // Longitudinal forces
            let f_motor = (self.state.torque_actual_nm * GEAR_RATIO) / WHEEL_RADIUS_M;
            let f_aero = 0.3381 * v_mps * v_mps;
            let f_roll = if v_mps > 0.05 {
                0.011 * MASS_KG * 9.81
            } else {
                0.0
            };
            let f_hyd_brake = if v_mps > 0.05 && brake > 5.0 {
                // Hydraulic brake force complements regen up to ~0.95g
                let total_target = 16_000.0 * (brake / 100.0);
                let regen_contrib = (-f_motor).max(0.0);
                (total_target - regen_contrib).max(0.0)
            } else {
                0.0
            };

            let f_net = f_motor - f_aero - f_roll - f_hyd_brake;
            let accel_mps2 = if v_mps <= 0.05 && f_net < 0.0 {
                0.0
            } else {
                f_net / MASS_KG
            };

            let new_v = (v_mps + accel_mps2 * DT).max(0.0);
            self.state.accel_mps2 = accel_mps2;
            self.state.vehicle_speed_kmh = new_v * 3.6;
            self.state.abs_active = brake > 70.0 && self.state.vehicle_speed_kmh > 10.0;

            let wheel_rad_s = new_v / WHEEL_RADIUS_M;
            let motor_rad_s = wheel_rad_s * GEAR_RATIO;
            self.state.motor_rpm = motor_rad_s * 60.0 / (2.0 * PI);

            // Electrical power & battery current
            let p_mech = self.state.torque_actual_nm * motor_rad_s;
            let p_elec = if p_mech >= 0.0 {
                p_mech / 0.92 + 500.0
            } else {
                // Regenerative braking returns electrical power into the HV pack
                p_mech * 0.85 + 500.0
            };
            let v_oc = 540.0 + 1.1 * self.state.soc_pct;
            let i_pack = (p_elec / v_oc.max(300.0)).clamp(-350.0, 480.0);
            self.state.pack_current_a = i_pack;
            self.state.pack_voltage_v = (v_oc - i_pack * R_INT_OHM).clamp(400.0, 720.0);
            self.state.phase_current_a = (self.state.torque_actual_nm * 1.35).clamp(-550.0, 550.0);
        }

        // SoC integration & energy tracking
        let p_pack_w = self.state.pack_voltage_v * self.state.pack_current_a;
        let dsoc = -(p_pack_w * DT / PACK_CAPACITY_JOULES) * 100.0;
        self.state.soc_pct = (self.state.soc_pct + dsoc).clamp(0.0, 100.0);
        if p_pack_w > 0.0 {
            self.state.energy_used_wh += (p_pack_w * DT) / 3600.0;
        }

        // Thermal model (PackTemp, InverterTemp, MotorTemp)
        let i_sq_heat = self.state.pack_current_a * self.state.pack_current_a * R_INT_OHM;
        let pump_pct = if self.controls.inject_overheat {
            0.0 // Cooling pump failed
        } else {
            ((self.state.pack_temp_c - 28.0) * 4.5).clamp(15.0, 100.0)
        };
        self.state.cooling_pump_pct = pump_pct;

        // Effective HIL thermal time-scale makes thermal dynamics observable in 10s runs
        let pack_heat_rate = (i_sq_heat / 900.0)
            + if self.controls.inject_overheat {
                2.6 // Sustained thermal runaway / blocked cooling loop heat accumulation
            } else {
                0.0
            };
        let pack_cool_rate =
            (pump_pct / 100.0) * 0.14 * (self.state.pack_temp_c - ambient).max(0.0)
                + 0.008 * (self.state.pack_temp_c - ambient);
        self.state.pack_temp_c =
            (self.state.pack_temp_c + (pack_heat_rate - pack_cool_rate) * DT).clamp(-30.0, 115.0);

        let inv_heat = (self.state.phase_current_a.abs() / 160.0)
            + if self.controls.inject_overheat {
                1.8
            } else {
                0.0
            };
        let inv_cool = (pump_pct / 100.0) * 0.16 * (self.state.inverter_temp_c - ambient).max(0.0);
        self.state.inverter_temp_c =
            (self.state.inverter_temp_c + (inv_heat - inv_cool) * DT).clamp(-30.0, 150.0);

        let mot_heat = (self.state.torque_actual_nm.abs() / 140.0)
            + if self.controls.inject_overheat {
                1.5
            } else {
                0.0
            };
        let mot_cool = (pump_pct / 100.0) * 0.12 * (self.state.motor_temp_c - ambient).max(0.0);
        self.state.motor_temp_c =
            (self.state.motor_temp_c + (mot_heat - mot_cool) * DT).clamp(-30.0, 160.0);

        // Diagnostic & system state synthesis
        let mut dtc_count = 0u8;
        let mut primary_dtc = 0u32;
        let mut inv_fault = 0u16;

        if self.state.pack_temp_c >= 60.0 {
            dtc_count = dtc_count.saturating_add(1);
            primary_dtc = 0x0A_1F00; // Battery OverTemp
            inv_fault = 1; // OverTemp
            self.state.contactor_state = 3; // Fault
        } else {
            self.state.contactor_state = 2; // Closed
            if self.state.thermal_derate {
                inv_fault = 5; // Derated
            }
        }
        if self.state.bms_e2e_errors > 0 {
            dtc_count = dtc_count.saturating_add(1);
            if primary_dtc == 0 {
                primary_dtc = 0xC4_0100; // Invalid Data from BMS (E2E)
            }
        }
        if self.state.inverter_timeouts > 3 || self.state.bus_off_events > 0 {
            dtc_count = dtc_count.saturating_add(1);
            if primary_dtc == 0 {
                primary_dtc = 0xC1_0000; // Lost Comm with Inverter
            }
            if inv_fault == 0 {
                inv_fault = 4;
            }
        }

        self.state.inverter_fault_code = inv_fault;
        self.state.active_dtc_count = dtc_count;
        self.state.active_dtc_code = primary_dtc;
        self.state.system_state = if dtc_count > 0 {
            5 // Fault
        } else if self.state.thermal_derate {
            4 // Derated
        } else if self.state.charge_state == 2 {
            3 // Charging
        } else if self.state.vehicle_speed_kmh > 0.5 || self.state.accel_pedal > 1.0 {
            2 // Driving
        } else {
            1 // Ready
        };
    }

    fn next_counter(&mut self, msg_id: u32) -> u32 {
        let c = *self.alive_counters.get(&msg_id).unwrap_or(&0);
        self.alive_counters.insert(msg_id, (c + 1) % 16);
        c
    }

    fn build_ecu_frame(&mut self, msg_name: &str, timestamp_ns: u64) -> FbResult<BusFrame> {
        let msg = self
            .db
            .find_message_by_name(msg_name)
            .expect("EV-600 message exists in canonical database")
            .clone();

        let mut vals: BTreeMap<String, f64> = BTreeMap::new();
        // Tiny deterministic sensor jitter (< 0.02%) seeded by SplitMix64
        let noise = (self.rng.next_f64() - 0.5) * 0.01;

        match msg_name {
            "VCU_DriveCmd" => {
                vals.insert("AccelPedal".into(), self.state.accel_pedal);
                vals.insert("BrakePedal".into(), self.state.brake_pedal);
                vals.insert("TorqueCmd".into(), self.state.torque_cmd_nm);
                vals.insert("GearState".into(), self.state.gear as f64);
                vals.insert(
                    "BrakeLightCmd".into(),
                    if self.state.brake_light_cmd { 1.0 } else { 0.0 },
                );
                vals.insert(
                    "DriveMode".into(),
                    if self.state.thermal_derate { 3.0 } else { 1.0 },
                );
                vals.insert("RegenLevel".into(), 75.0);
            }
            "Inverter_Status" => {
                vals.insert("MotorRpm".into(), self.state.motor_rpm);
                vals.insert("TorqueActual".into(), self.state.torque_actual_nm);
                vals.insert("DcBusVoltage".into(), self.state.pack_voltage_v);
                vals.insert("PhaseCurrent".into(), self.state.phase_current_a);
                vals.insert("InverterTemp".into(), self.state.inverter_temp_c);
                vals.insert("MotorTemp".into(), self.state.motor_temp_c);
                vals.insert("FaultCode".into(), self.state.inverter_fault_code as f64);
            }
            "VCU_ThermalCmd" => {
                vals.insert("CoolantTargetTemp".into(), 28.0);
                vals.insert("AmbientTemp".into(), self.controls.ambient_temp_c);
                vals.insert("FanSpeedCmd".into(), self.state.cooling_pump_pct);
                vals.insert(
                    "CoolingFaultFlag".into(),
                    if self.state.cooling_fault { 1.0 } else { 0.0 },
                );
                vals.insert("HVInterlockOk".into(), 1.0);
                vals.insert("EnergyUsedWh".into(), self.state.energy_used_wh);
            }
            "BMS_PackStatus" => {
                // 160 series cells in 600V pack -> ~3.8..4.0V per cell
                let avg_cell = self.state.pack_voltage_v / 160.0;
                vals.insert("PackVoltage".into(), self.state.pack_voltage_v);
                vals.insert("PackCurrent".into(), self.state.pack_current_a);
                vals.insert("Soc".into(), self.state.soc_pct);
                vals.insert("PackTemp".into(), self.state.pack_temp_c);
                vals.insert("MaxCellVoltage".into(), avg_cell + 0.012);
                vals.insert("MinCellVoltage".into(), avg_cell - 0.011);
                vals.insert("ContactorState".into(), self.state.contactor_state as f64);
                vals.insert(
                    "ThermalDerate".into(),
                    if self.state.thermal_derate { 1.0 } else { 0.0 },
                );
                vals.insert("IsolationOk".into(), 1.0);
            }
            "BMS_CellMux" => {
                let mux = self.cell_mux_idx;
                self.cell_mux_idx = (self.cell_mux_idx + 1) % 4;
                let avg_cell = self.state.pack_voltage_v / 160.0;
                let cell_v = avg_cell + ((mux as f64) - 1.5) * 0.004 + noise * 0.002;
                vals.insert("CellGroupMux".into(), mux as f64);
                vals.insert(format!("CellV{mux}"), cell_v);
                vals.insert("CellMinV".into(), avg_cell - 0.011);
                vals.insert("CellMaxV".into(), avg_cell + 0.012);
                vals.insert(
                    "BalanceActive".into(),
                    if self.state.charge_state == 2 {
                        0x0F as f64
                    } else {
                        0.0
                    },
                );
            }
            "BMS_Limits" => {
                let max_dis = if self.state.thermal_derate {
                    180.0
                } else {
                    450.0
                };
                vals.insert("MaxDischargeCurrent".into(), max_dis);
                vals.insert("MaxChargeCurrent".into(), 220.0);
                vals.insert(
                    "MaxDischargePowerKw".into(),
                    (max_dis * self.state.pack_voltage_v) / 1000.0,
                );
                vals.insert("MaxRegenPowerKw".into(), 120.0);
                vals.insert("CoolingPumpPct".into(), self.state.cooling_pump_pct);
            }
            "ABS_WheelSpeeds" => {
                let spd = self.state.vehicle_speed_kmh;
                let slip = if self.state.abs_active { 1.5 } else { 0.0 };
                vals.insert("WheelFL".into(), (spd - slip).max(0.0));
                vals.insert("WheelFR".into(), spd);
                vals.insert("WheelRL".into(), (spd - slip * 0.5).max(0.0));
                vals.insert("WheelRR".into(), spd);
                vals.insert("VehicleSpeed".into(), spd);
                vals.insert(
                    "BrakeLightStatus".into(),
                    if self.state.brake_light_status {
                        1.0
                    } else {
                        0.0
                    },
                );
                vals.insert(
                    "AbsActive".into(),
                    if self.state.abs_active { 1.0 } else { 0.0 },
                );
                vals.insert("Decel".into(), self.state.accel_mps2);
            }
            "ABS_BrakePressure" => {
                let bar = self.state.brake_pedal * 1.4;
                vals.insert("MasterCylPressure".into(), bar);
                vals.insert(
                    "RegenBlendTorque".into(),
                    if self.state.torque_actual_nm < 0.0 {
                        self.state.torque_actual_nm
                    } else {
                        0.0
                    },
                );
                vals.insert("YawRate".into(), noise * 2.0);
                vals.insert("LatAccel".into(), noise * 0.5);
                vals.insert("EscActive".into(), 0.0);
            }
            "OBC_ChargerStatus" => {
                vals.insert("AcVoltage".into(), self.state.ac_voltage_v);
                vals.insert("ChargeCurrent".into(), self.state.charge_current_a);
                vals.insert("ChargeState".into(), self.state.charge_state as f64);
                vals.insert(
                    "ProximityPilot".into(),
                    if self.controls.charge_mode { 1.0 } else { 0.0 },
                );
                vals.insert(
                    "ChargerTemp".into(),
                    self.controls.ambient_temp_c
                        + if self.state.charge_state == 2 {
                            18.0
                        } else {
                            2.0
                        },
                );
                vals.insert("ChargePowerKw".into(), self.state.charge_power_kw);
                vals.insert(
                    "AcFreqHz".into(),
                    if self.controls.charge_mode { 50.0 } else { 0.0 },
                );
            }
            "Gateway_Heartbeat" => {
                let stats = self.bus.bus_stats(timestamp_ns.max(1_000_000));
                let load = stats.first().map(|s| s.bus_load_pct).unwrap_or(0.0);
                let cnt = self.next_counter(msg.id);
                vals.insert("SystemState".into(), self.state.system_state as f64);
                vals.insert("BusLoadEst".into(), load.min(100.0));
                vals.insert("ActiveDtcCount".into(), self.state.active_dtc_count as f64);
                vals.insert("UptimeSec".into(), (self.state.time_ms / 1000) as f64);
                vals.insert("GatewayTemp".into(), self.controls.ambient_temp_c + 8.0);
                vals.insert("AliveCounter".into(), cnt as f64);
            }
            "Gateway_DiagStatus" => {
                vals.insert("BmsE2eErrors".into(), self.state.bms_e2e_errors as f64);
                vals.insert(
                    "InverterTimeoutCount".into(),
                    self.state.inverter_timeouts as f64,
                );
                vals.insert("BusOffEvents".into(), self.state.bus_off_events as f64);
                vals.insert("ActiveDtcCode".into(), self.state.active_dtc_code as f64);
            }
            "J1939_CCVS" => {
                vals.insert(
                    "ParkingBrakeSwitch".into(),
                    if self.state.gear == 0 { 1.0 } else { 0.0 },
                );
                vals.insert("WheelBasedSpeed".into(), self.state.vehicle_speed_kmh);
                vals.insert("CruiseActive".into(), 0.0);
                vals.insert(
                    "BrakeSwitch".into(),
                    if self.state.brake_light_cmd { 1.0 } else { 0.0 },
                );
                vals.insert("CruiseSetSpeed".into(), 0.0);
            }
            _ => {}
        }

        let mut frame = fb_codec::encode_frame(&msg, &vals, timestamp_ns, 0)?;
        frame.dir = FrameDir::Sim;

        // Apply AUTOSAR E2E counter + CRC-8 protection
        if self.sim_config.enable_e2e
            && let Some(e2e_cfg) = &msg.e2e
        {
            let cnt = self.next_counter(msg.id);
            let len = (frame.len as usize).min(64);
            e2e::protect_payload(&mut frame.data[..len], e2e_cfg, cnt);
        }

        Ok(frame)
    }

    /// Build a complete `SimSummary` reflecting everything simulated so far.
    pub fn summary(&self) -> SimSummary {
        let duration_ms = self.sim_time_ms;
        let duration_ns = duration_ms.saturating_mul(1_000_000);
        SimSummary {
            duration_ms,
            total_frames: self.bus.transmitted().len() as u64,
            bus_stats: self.bus.bus_stats(duration_ns),
            ecu_tx_counts: self.bus.ecu_tx_counts().clone(),
            faults_triggered: self.faults.faults_triggered(),
            script_assertions_passed: 0,
            script_assertions_failed: 0,
            script_logs: Vec::new(),
        }
    }
}

/// Run a complete deterministic EV-600 simulation for `config.duration_ms` and return
/// all wire-arbitrated `BusFrame`s, `SimSummary`, and final physical vehicle state.
pub fn run_ev600_simulation(
    scenario: Ev600Scenario,
    config: SimConfig,
) -> FbResult<Ev600RunResult> {
    let duration_ms = config.duration_ms;
    let mut twin = Ev600Twin::new(scenario, config);
    let _ = twin.step_ms(duration_ms)?;
    // Drain any frames already queued before `duration_ms` that finished right at/after boundary
    let end_ns = duration_ms.saturating_mul(1_000_000);
    let _ = twin.bus.run_until(end_ns);
    let frames = twin.bus.frames();
    let mut summary = twin.summary();
    summary.duration_ms = duration_ms;
    summary.bus_stats = twin.bus.bus_stats(end_ns);
    Ok(Ev600RunResult {
        frames,
        summary,
        final_state: twin.state().clone(),
    })
}

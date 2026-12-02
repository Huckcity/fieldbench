//! Full stateful ISO 14229-1 Virtual ECU server with S3 timeout, SecurityAccess state machine,
//! DID/DTC/Snapshot/ExtData storage, IOControl overrides, RoutineControl registry,
//! memory read/write, and full 256 KB flash download/CRC-32 verification.

use crate::uds_pdu::{
    Alfid, CommControlType, DtcExtDataRecord, DtcSettingType, DtcSnapshotRecord, DtcStatusMask,
    IoControlParam, ResetType, RoutineControlType, SessionTimings, crc32_ieee, did_fixed_len, sid,
};
use fb_core::{
    DiagnosticDatabase, DidDataType, DidDef, DtcDef, RoutineDef, SplitMix64, UdsNrc, UdsSession,
};
use std::collections::{BTreeMap, BTreeSet};

/// Default S3Server session inactivity timeout (5,000 ms in nanoseconds).
pub const DEFAULT_S3_TIMEOUT_NS: u64 = 5_000_000_000;
/// Default SecurityAccess lockout delay after exceeding max attempts (10,000 ms in nanoseconds).
pub const DEFAULT_SECURITY_DELAY_NS: u64 = 10_000_000_000;
/// Default flash region base address (256 KB flash bank).
pub const DEFAULT_FLASH_BASE: u32 = 0x0800_0000;
/// Default flash region size (256 KB).
pub const DEFAULT_FLASH_SIZE: usize = 256 * 1024;
/// Default calibration RAM base address (16 KB RAM bank).
pub const DEFAULT_RAM_BASE: u32 = 0x2000_0000;
/// Default calibration RAM size (16 KB).
pub const DEFAULT_RAM_SIZE: usize = 16 * 1024;

/// Well-known standard & EV600 DIDs.
pub mod did {
    pub const ACTIVE_DIAG_SESSION: u16 = 0xF186;
    pub const ECU_SERIAL_NUMBER: u16 = 0xF18C;
    pub const VIN: u16 = 0xF190;
    pub const HW_PART_NUMBER: u16 = 0xF191;
    pub const SW_VERSION: u16 = 0xF195;

    // EV600 BMS DIDs
    pub const BMS_PACK_VOLTAGE: u16 = 0xD001;
    pub const BMS_PACK_CURRENT: u16 = 0xD002;
    pub const BMS_PACK_SOC: u16 = 0xD003;
    pub const BMS_MAX_CELL_TEMP: u16 = 0xD004;
    pub const BMS_MAX_CELL_VOLTAGE: u16 = 0xD005;
    pub const BMS_COOLING_FAN_DUTY: u16 = 0xD010;
    pub const BMS_HV_CONTACTOR_CMD: u16 = 0xD011;
    pub const BMS_CHARGE_CURRENT_LIMIT: u16 = 0xD020;
    pub const BMS_EXTENDED_CAL_DATA: u16 = 0xD030;

    // EV600 Inverter DIDs
    pub const INV_DC_BUS_VOLTAGE: u16 = 0xE001;
    pub const INV_MOTOR_RPM: u16 = 0xE002;
    pub const INV_IGBT_TEMP: u16 = 0xE003;
    pub const INV_PHASE_CURRENT_RMS: u16 = 0xE004;
    pub const INV_TORQUE_LIMIT: u16 = 0xE010;
    pub const INV_GATE_DRIVER_ENABLE: u16 = 0xE011;
}

/// Well-known Routine IDs.
pub mod routine {
    pub const SELF_TEST: u16 = 0x0201;
    pub const CELL_BALANCING: u16 = 0x0202;
    pub const RESOLVER_OFFSET_CAL: u16 = 0x0301;
    pub const ERASE_MEMORY: u16 = 0xFF00;
    pub const CHECK_PROGRAMMING_DEPENDENCIES: u16 = 0xFF01;
}

/// Pluggable SecurityAccess (`0x27`) seed-to-key algorithm.
pub trait SecurityAlgo: Send + Sync {
    fn compute_key(&self, level: u8, seed: &[u8]) -> Vec<u8>;
    fn seed_len(&self, _level: u8) -> usize {
        4
    }
}

/// Default deterministic XOR + bit-rotation + per-level secret seed/key algorithm.
#[derive(Debug, Clone)]
pub struct XorRotateSecurityAlgo {
    pub level_secrets: BTreeMap<u8, u32>,
    pub default_secret: u32,
}

impl Default for XorRotateSecurityAlgo {
    fn default() -> Self {
        Self::ev600()
    }
}

impl XorRotateSecurityAlgo {
    pub fn ev600() -> Self {
        let mut level_secrets = BTreeMap::new();
        level_secrets.insert(0x01, 0xA5C3_5A91);
        level_secrets.insert(0x03, 0xD14E_9B27);
        level_secrets.insert(0x05, 0x7F08_C6E3);
        Self {
            level_secrets,
            default_secret: 0x5EED_CAFE,
        }
    }
}

impl SecurityAlgo for XorRotateSecurityAlgo {
    fn compute_key(&self, level: u8, seed: &[u8]) -> Vec<u8> {
        let odd_level = if level.is_multiple_of(2) {
            level.saturating_sub(1)
        } else {
            level
        };
        let secret = *self
            .level_secrets
            .get(&odd_level)
            .unwrap_or(&self.default_secret);
        let mut s = 0u32;
        for &b in seed.iter().take(4) {
            s = (s << 8) | (b as u32);
        }
        let rot = ((odd_level as u32) * 5 + 7) % 31 + 1;
        let mixed = (s ^ secret)
            .rotate_left(rot)
            .wrapping_add(secret ^ 0x9E37_79B9);
        let key = mixed ^ (mixed >> 16);
        key.to_be_bytes().to_vec()
    }
}

/// Stored DTC entry inside a `VirtualEcu`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDtc {
    pub code: u32,
    pub status: u8,
    pub snapshots: Vec<DtcSnapshotRecord>,
    pub ext_data: Vec<DtcExtDataRecord>,
}

/// Active flash download state (`0x34` -> `0x36` -> `0x37`).
#[derive(Debug, Clone)]
pub struct DownloadState {
    pub address: u32,
    pub expected_size: usize,
    pub buffer: Vec<u8>,
    pub expected_bsc: u8,
    pub max_block_length: usize,
    pub blocks_received: usize,
}

/// Runtime state of a routine (`0x31`).
#[derive(Debug, Clone, Default)]
pub struct RoutineRuntimeState {
    pub started: bool,
    pub running: bool,
    pub last_result: Vec<u8>,
}

/// Custom routine callback signature.
pub type RoutineHandler =
    Box<dyn Fn(RoutineControlType, &[u8]) -> Result<Vec<u8>, UdsNrc> + Send + Sync>;

/// Complete stateful ISO 14229-1 Virtual ECU server.
pub struct VirtualEcu {
    pub db: DiagnosticDatabase,
    pub timings: SessionTimings,
    pub s3_timeout_ns: u64,
    pub max_block_length: usize,

    // Active session & timing
    session: UdsSession,
    last_activity_ns: u64,
    reset_count: u32,
    vehicle_speed_kph: f64,

    // SecurityAccess state machine
    security_algo: Box<dyn SecurityAlgo>,
    supported_security_levels: BTreeSet<u8>,
    unlocked_level: u8,
    pending_seed: Option<(u8, Vec<u8>)>,
    failed_attempts: u8,
    max_security_attempts: u8,
    security_delay_ns: u64,
    lockout_until_ns: Option<u64>,
    rng: SplitMix64,

    // Communication & DTC setting flags
    comm_rx_enabled: bool,
    comm_tx_enabled: bool,
    dtc_setting_enabled: bool,

    // DID values, factory defaults, optional read security, IOControl overrides
    did_values: BTreeMap<u16, Vec<u8>>,
    did_defaults: BTreeMap<u16, Vec<u8>>,
    did_read_security: BTreeMap<u16, u8>,
    io_controllable_dids: BTreeMap<u16, u8>,
    io_overrides: BTreeMap<u16, Vec<u8>>,

    // DTC catalog & active/stored DTC table
    dtc_availability_mask: u8,
    stored_dtcs: BTreeMap<u32, StoredDtc>,

    // Routine states & custom handlers
    routine_states: BTreeMap<u16, RoutineRuntimeState>,
    custom_routines: BTreeMap<u16, RoutineHandler>,

    // Memory (Flash + Calibration RAM) & Flashing state
    flash_base: u32,
    flash: Vec<u8>,
    ram_base: u32,
    ram: Vec<u8>,
    flash_erased: bool,
    flash_verified: bool,
    flash_crc32: u32,
    programming_dependencies_ok: bool,
    download_state: Option<DownloadState>,
    fw_version_prefix: String,
}

impl VirtualEcu {
    /// Construct a minimal blank `VirtualEcu` from a `DiagnosticDatabase`.
    pub fn new(db: DiagnosticDatabase) -> Self {
        let mut supported_security_levels = BTreeSet::new();
        supported_security_levels.insert(1);
        supported_security_levels.insert(3);
        supported_security_levels.insert(5);

        let fw_prefix = if db.ecu_name.is_empty() {
            "ECU".to_string()
        } else {
            db.ecu_name.clone()
        };

        Self {
            db,
            timings: SessionTimings::default(),
            s3_timeout_ns: DEFAULT_S3_TIMEOUT_NS,
            max_block_length: 4096,
            session: UdsSession::Default,
            last_activity_ns: 0,
            reset_count: 0,
            vehicle_speed_kph: 0.0,
            security_algo: Box::new(XorRotateSecurityAlgo::ev600()),
            supported_security_levels,
            unlocked_level: 0,
            pending_seed: None,
            failed_attempts: 0,
            max_security_attempts: 3,
            security_delay_ns: DEFAULT_SECURITY_DELAY_NS,
            lockout_until_ns: None,
            rng: SplitMix64::new(0xF1E1_DB3C_2026_0001),
            comm_rx_enabled: true,
            comm_tx_enabled: true,
            dtc_setting_enabled: true,
            did_values: BTreeMap::new(),
            did_defaults: BTreeMap::new(),
            did_read_security: BTreeMap::new(),
            io_controllable_dids: BTreeMap::new(),
            io_overrides: BTreeMap::new(),
            dtc_availability_mask: 0xFF,
            stored_dtcs: BTreeMap::new(),
            routine_states: BTreeMap::new(),
            custom_routines: BTreeMap::new(),
            flash_base: DEFAULT_FLASH_BASE,
            flash: vec![0xFF; DEFAULT_FLASH_SIZE],
            ram_base: DEFAULT_RAM_BASE,
            ram: vec![0x00; DEFAULT_RAM_SIZE],
            flash_erased: false,
            flash_verified: false,
            flash_crc32: 0,
            programming_dependencies_ok: false,
            download_state: None,
            fw_version_prefix: fw_prefix,
        }
    }

    /// Preconfigured realistic **EV600 Battery Management System (BMS)** ECU
    /// (`TX 0x7E4 / RX 0x7EC`, 256 KB flash, EV pack DIDs, active EV DTCs with snapshots & ext data).
    pub fn ev600_bms() -> Self {
        let mut db = DiagnosticDatabase {
            ecu_name: "EV600-BMS".to_string(),
            tx_id: 0x7E4,
            rx_id: 0x7EC,
            extended_id: false,
            dids: BTreeMap::new(),
            dtcs: BTreeMap::new(),
            routines: BTreeMap::new(),
        };

        let all_sessions = vec![
            UdsSession::Default,
            UdsSession::Programming,
            UdsSession::Extended,
            UdsSession::SafetySystem,
        ];
        let non_default = vec![
            UdsSession::Extended,
            UdsSession::Programming,
            UdsSession::SafetySystem,
        ];

        let mut add_did = |id: u16,
                           name: &str,
                           data_type: DidDataType,
                           unit: &str,
                           read_sessions: Vec<UdsSession>,
                           write_sessions: Vec<UdsSession>,
                           write_security_level: u8,
                           description: &str| {
            db.dids.insert(
                id,
                DidDef {
                    id,
                    name: name.to_string(),
                    data_type,
                    unit: unit.to_string(),
                    read_sessions,
                    write_sessions,
                    write_security_level,
                    description: description.to_string(),
                },
            );
        };

        add_did(
            did::ACTIVE_DIAG_SESSION,
            "ActiveDiagnosticSession",
            DidDataType::Uint8,
            "",
            all_sessions.clone(),
            vec![],
            0,
            "Active ISO 14229 diagnostic session",
        );
        add_did(
            did::ECU_SERIAL_NUMBER,
            "ECUSerialNumber",
            DidDataType::Ascii,
            "",
            all_sessions.clone(),
            vec![],
            0,
            "Factory BMS serial number",
        );
        add_did(
            did::VIN,
            "VIN",
            DidDataType::Ascii,
            "",
            all_sessions.clone(),
            vec![UdsSession::Extended, UdsSession::Programming],
            1,
            "17-character Vehicle Identification Number",
        );
        add_did(
            did::HW_PART_NUMBER,
            "HardwarePartNumber",
            DidDataType::Ascii,
            "",
            all_sessions.clone(),
            vec![],
            0,
            "BMS hardware revision part number",
        );
        add_did(
            did::SW_VERSION,
            "SoftwareVersion",
            DidDataType::Ascii,
            "",
            all_sessions.clone(),
            vec![],
            0,
            "Active BMS application firmware version",
        );
        add_did(
            did::BMS_PACK_VOLTAGE,
            "PackVoltage",
            DidDataType::Scaled {
                byte_len: 2,
                signed: false,
                factor: 0.1,
                offset: 0.0,
            },
            "V",
            all_sessions.clone(),
            vec![],
            0,
            "High-voltage battery pack bus voltage",
        );
        add_did(
            did::BMS_PACK_CURRENT,
            "PackCurrent",
            DidDataType::Scaled {
                byte_len: 2,
                signed: true,
                factor: 0.1,
                offset: 0.0,
            },
            "A",
            all_sessions.clone(),
            vec![],
            0,
            "High-voltage pack current (+charge, -discharge)",
        );
        add_did(
            did::BMS_PACK_SOC,
            "PackSoC",
            DidDataType::Scaled {
                byte_len: 2,
                signed: false,
                factor: 0.01,
                offset: 0.0,
            },
            "%",
            all_sessions.clone(),
            vec![],
            0,
            "Pack state of charge",
        );
        add_did(
            did::BMS_MAX_CELL_TEMP,
            "MaxCellTemp",
            DidDataType::Scaled {
                byte_len: 1,
                signed: false,
                factor: 1.0,
                offset: -40.0,
            },
            "degC",
            all_sessions.clone(),
            vec![],
            0,
            "Maximum cell module temperature",
        );
        add_did(
            did::BMS_MAX_CELL_VOLTAGE,
            "MaxCellVoltage",
            DidDataType::Scaled {
                byte_len: 2,
                signed: false,
                factor: 0.001,
                offset: 0.0,
            },
            "V",
            all_sessions.clone(),
            vec![],
            0,
            "Highest individual cell voltage",
        );
        add_did(
            did::BMS_COOLING_FAN_DUTY,
            "CoolingFanDuty",
            DidDataType::Uint8,
            "%",
            all_sessions.clone(),
            vec![UdsSession::Extended],
            0,
            "Battery thermal cooling fan PWM duty cycle",
        );
        add_did(
            did::BMS_HV_CONTACTOR_CMD,
            "HvContactorCommand",
            DidDataType::Uint8,
            "",
            all_sessions.clone(),
            vec![UdsSession::Extended],
            1,
            "Main HV positive/negative contactor actuator state",
        );
        add_did(
            did::BMS_CHARGE_CURRENT_LIMIT,
            "ChargeCurrentLimit",
            DidDataType::Uint16,
            "A",
            all_sessions.clone(),
            non_default.clone(),
            1,
            "DC fast-charge current ceiling calibration",
        );
        add_did(
            did::BMS_EXTENDED_CAL_DATA,
            "ExtendedCalibrationData",
            DidDataType::Uint32,
            "",
            vec![UdsSession::Extended, UdsSession::Programming],
            vec![UdsSession::Extended, UdsSession::Programming],
            1,
            "Session-gated extended calibration parameter",
        );

        // Supported DTC catalog
        let dtc_defs = [
            (0x0A804B, "Battery Pack Cell Overtemperature", 3u8),
            (0x0A0A13, "High Voltage System Interlock Circuit Open", 3u8),
            (
                0x0AA600,
                "Hybrid/EV Battery Voltage System Isolation Fault",
                3u8,
            ),
            (0xC10087, "Lost Communication With Inverter/VCU", 2u8),
        ];
        for (code, desc, severity) in dtc_defs {
            db.dtcs.insert(
                code,
                DtcDef {
                    code,
                    display_code: DtcDef::format_j2012(code),
                    description: desc.to_string(),
                    severity,
                },
            );
        }

        // Routines
        db.routines.insert(
            routine::SELF_TEST,
            RoutineDef {
                id: routine::SELF_TEST,
                name: "BmsSelfTest".to_string(),
                allowed_sessions: vec![
                    UdsSession::Default,
                    UdsSession::Extended,
                    UdsSession::SafetySystem,
                ],
                required_security_level: 0,
                description: "Run BMS cell voltage, thermistor, and HVIL self-test".to_string(),
            },
        );
        db.routines.insert(
            routine::CELL_BALANCING,
            RoutineDef {
                id: routine::CELL_BALANCING,
                name: "CellBalancing".to_string(),
                allowed_sessions: vec![UdsSession::Extended],
                required_security_level: 1,
                description: "Passive bleed cell balancing routine".to_string(),
            },
        );
        db.routines.insert(
            routine::ERASE_MEMORY,
            RoutineDef {
                id: routine::ERASE_MEMORY,
                name: "EraseMemory".to_string(),
                allowed_sessions: vec![UdsSession::Programming],
                required_security_level: 1,
                description: "Erase 256 KB application flash bank".to_string(),
            },
        );
        db.routines.insert(
            routine::CHECK_PROGRAMMING_DEPENDENCIES,
            RoutineDef {
                id: routine::CHECK_PROGRAMMING_DEPENDENCIES,
                name: "CheckProgrammingDependencies".to_string(),
                allowed_sessions: vec![UdsSession::Programming],
                required_security_level: 1,
                description: "Verify flashed image CRC-32 and bootloader compatibility".to_string(),
            },
        );

        let mut ecu = Self::new(db);
        ecu.fw_version_prefix = "EV600-BMS".to_string();

        ecu.set_did_default(did::ACTIVE_DIAG_SESSION, vec![0x01]);
        ecu.set_did_default(did::ECU_SERIAL_NUMBER, b"BMS202612020042".to_vec());
        ecu.set_did_default(did::VIN, b"5YJEV6000TB000600".to_vec());
        ecu.set_did_default(did::HW_PART_NUMBER, b"FB-BMS-HW-R4".to_vec());
        ecu.set_did_default(did::SW_VERSION, b"EV600-BMS-2.4.1".to_vec());
        ecu.set_did_default(did::BMS_PACK_VOLTAGE, 3964u16.to_be_bytes().to_vec()); // 396.4 V
        ecu.set_did_default(did::BMS_PACK_CURRENT, (-425i16).to_be_bytes().to_vec()); // -42.5 A
        ecu.set_did_default(did::BMS_PACK_SOC, 8250u16.to_be_bytes().to_vec()); // 82.50 %
        ecu.set_did_default(did::BMS_MAX_CELL_TEMP, vec![74]); // 34 degC (74 - 40)
        ecu.set_did_default(did::BMS_MAX_CELL_VOLTAGE, 4125u16.to_be_bytes().to_vec()); // 4.125 V
        ecu.set_did_default(did::BMS_COOLING_FAN_DUTY, vec![35]); // 35%
        ecu.set_did_default(did::BMS_HV_CONTACTOR_CMD, vec![1]); // Closed
        ecu.set_did_default(did::BMS_CHARGE_CURRENT_LIMIT, 250u16.to_be_bytes().to_vec());
        ecu.set_did_default(
            did::BMS_EXTENDED_CAL_DATA,
            0x1234_5678u32.to_be_bytes().to_vec(),
        );

        // IO-controllable DIDs (did -> required security level)
        ecu.io_controllable_dids
            .insert(did::BMS_COOLING_FAN_DUTY, 0);
        ecu.io_controllable_dids
            .insert(did::BMS_HV_CONTACTOR_CMD, 1);

        // Seed realistic active/stored EV DTCs with freeze-frame snapshots & extended data
        ecu.insert_dtc(StoredDtc {
            code: 0x0A804B, // P0A80-4B
            status: DtcStatusMask::TEST_FAILED
                | DtcStatusMask::TEST_FAILED_THIS_OP_CYCLE
                | DtcStatusMask::CONFIRMED_DTC,
            snapshots: vec![DtcSnapshotRecord {
                record_number: 0x01,
                dids: vec![
                    (did::BMS_PACK_VOLTAGE, 3910u16.to_be_bytes().to_vec()),
                    (did::BMS_MAX_CELL_TEMP, vec![102]), // 62 degC
                    (did::BMS_PACK_SOC, 7800u16.to_be_bytes().to_vec()),
                ],
            }],
            ext_data: vec![DtcExtDataRecord {
                record_number: 0x01,
                data: vec![0x04, 0x0C, 0x02], // occurrence=4, aging=12, priority=2
            }],
        });

        ecu.insert_dtc(StoredDtc {
            code: 0x0A0A13, // P0A0A-13
            status: DtcStatusMask::PENDING_DTC | DtcStatusMask::CONFIRMED_DTC,
            snapshots: vec![DtcSnapshotRecord {
                record_number: 0x01,
                dids: vec![
                    (did::BMS_PACK_VOLTAGE, 3964u16.to_be_bytes().to_vec()),
                    (did::BMS_HV_CONTACTOR_CMD, vec![0]),
                ],
            }],
            ext_data: vec![DtcExtDataRecord {
                record_number: 0x01,
                data: vec![0x02, 0x05, 0x01], // occurrence=2, aging=5, priority=1
            }],
        });

        ecu.insert_dtc(StoredDtc {
            code: 0x0AA600, // P0AA6-00
            status: DtcStatusMask::TEST_FAILED
                | DtcStatusMask::CONFIRMED_DTC
                | DtcStatusMask::WARNING_INDICATOR_REQUESTED,
            snapshots: vec![DtcSnapshotRecord {
                record_number: 0x01,
                dids: vec![(did::BMS_PACK_VOLTAGE, 3982u16.to_be_bytes().to_vec())],
            }],
            ext_data: vec![DtcExtDataRecord {
                record_number: 0x01,
                data: vec![0x01, 0x01, 0x01],
            }],
        });

        // Pre-fill RAM calibration header
        ecu.ram[0..8].copy_from_slice(b"EV600CAL");
        ecu
    }

    /// Preconfigured realistic **EV600 SiC Traction Inverter** ECU
    /// (`TX 0x7E0 / RX 0x7E8`, 256 KB flash, motor/IGBT DIDs, inverter DTCs).
    pub fn ev600_inverter() -> Self {
        let mut db = DiagnosticDatabase {
            ecu_name: "EV600-INV".to_string(),
            tx_id: 0x7E0,
            rx_id: 0x7E8,
            extended_id: false,
            dids: BTreeMap::new(),
            dtcs: BTreeMap::new(),
            routines: BTreeMap::new(),
        };

        let all_sessions = vec![
            UdsSession::Default,
            UdsSession::Programming,
            UdsSession::Extended,
            UdsSession::SafetySystem,
        ];

        let mut add_did = |id: u16,
                           name: &str,
                           data_type: DidDataType,
                           unit: &str,
                           write_sessions: Vec<UdsSession>,
                           write_security_level: u8| {
            db.dids.insert(
                id,
                DidDef {
                    id,
                    name: name.to_string(),
                    data_type,
                    unit: unit.to_string(),
                    read_sessions: all_sessions.clone(),
                    write_sessions,
                    write_security_level,
                    description: name.to_string(),
                },
            );
        };

        add_did(
            did::ACTIVE_DIAG_SESSION,
            "ActiveDiagnosticSession",
            DidDataType::Uint8,
            "",
            vec![],
            0,
        );
        add_did(
            did::VIN,
            "VIN",
            DidDataType::Ascii,
            "",
            vec![UdsSession::Extended, UdsSession::Programming],
            1,
        );
        add_did(
            did::HW_PART_NUMBER,
            "HardwarePartNumber",
            DidDataType::Ascii,
            "",
            vec![],
            0,
        );
        add_did(
            did::SW_VERSION,
            "SoftwareVersion",
            DidDataType::Ascii,
            "",
            vec![],
            0,
        );
        add_did(
            did::INV_DC_BUS_VOLTAGE,
            "DcBusVoltage",
            DidDataType::Scaled {
                byte_len: 2,
                signed: false,
                factor: 0.1,
                offset: 0.0,
            },
            "V",
            vec![],
            0,
        );
        add_did(
            did::INV_MOTOR_RPM,
            "MotorRPM",
            DidDataType::Int16,
            "rpm",
            vec![],
            0,
        );
        add_did(
            did::INV_IGBT_TEMP,
            "IgbtJunctionTemp",
            DidDataType::Scaled {
                byte_len: 1,
                signed: false,
                factor: 1.0,
                offset: -40.0,
            },
            "degC",
            vec![],
            0,
        );
        add_did(
            did::INV_PHASE_CURRENT_RMS,
            "PhaseCurrentRms",
            DidDataType::Scaled {
                byte_len: 2,
                signed: false,
                factor: 0.1,
                offset: 0.0,
            },
            "A",
            vec![],
            0,
        );
        add_did(
            did::INV_TORQUE_LIMIT,
            "TorqueLimit",
            DidDataType::Uint16,
            "Nm",
            vec![UdsSession::Extended, UdsSession::Programming],
            1,
        );
        add_did(
            did::INV_GATE_DRIVER_ENABLE,
            "GateDriverEnable",
            DidDataType::Uint8,
            "",
            vec![UdsSession::Extended],
            1,
        );

        for (code, desc, sev) in [
            (0x0A7800u32, "Drive Motor A Inverter Performance", 3u8),
            (0x0A1A04, "Module Power Supply Under-Voltage", 2u8),
            (0x0A941C, "DC/DC Converter Voltage Out of Range", 2u8),
        ] {
            db.dtcs.insert(
                code,
                DtcDef {
                    code,
                    display_code: DtcDef::format_j2012(code),
                    description: desc.to_string(),
                    severity: sev,
                },
            );
        }

        db.routines.insert(
            routine::SELF_TEST,
            RoutineDef {
                id: routine::SELF_TEST,
                name: "InverterSelfTest".to_string(),
                allowed_sessions: vec![
                    UdsSession::Default,
                    UdsSession::Extended,
                    UdsSession::SafetySystem,
                ],
                required_security_level: 0,
                description: "Gate driver & phase current sensor offset self-test".to_string(),
            },
        );
        db.routines.insert(
            routine::RESOLVER_OFFSET_CAL,
            RoutineDef {
                id: routine::RESOLVER_OFFSET_CAL,
                name: "ResolverOffsetCalibration".to_string(),
                allowed_sessions: vec![UdsSession::Extended],
                required_security_level: 1,
                description: "Calibrate rotor position resolver electrical zero".to_string(),
            },
        );
        db.routines.insert(
            routine::ERASE_MEMORY,
            RoutineDef {
                id: routine::ERASE_MEMORY,
                name: "EraseMemory".to_string(),
                allowed_sessions: vec![UdsSession::Programming],
                required_security_level: 1,
                description: "Erase 256 KB inverter application flash".to_string(),
            },
        );
        db.routines.insert(
            routine::CHECK_PROGRAMMING_DEPENDENCIES,
            RoutineDef {
                id: routine::CHECK_PROGRAMMING_DEPENDENCIES,
                name: "CheckProgrammingDependencies".to_string(),
                allowed_sessions: vec![UdsSession::Programming],
                required_security_level: 1,
                description: "Check inverter firmware CRC and dependencies".to_string(),
            },
        );

        let mut ecu = Self::new(db);
        ecu.fw_version_prefix = "EV600-INV".to_string();
        ecu.set_did_default(did::ACTIVE_DIAG_SESSION, vec![0x01]);
        ecu.set_did_default(did::VIN, b"5YJEV6000TB000600".to_vec());
        ecu.set_did_default(did::HW_PART_NUMBER, b"FB-INV-SIC-R3".to_vec());
        ecu.set_did_default(did::SW_VERSION, b"EV600-INV-1.9.3".to_vec());
        ecu.set_did_default(did::INV_DC_BUS_VOLTAGE, 3960u16.to_be_bytes().to_vec());
        ecu.set_did_default(did::INV_MOTOR_RPM, 3250i16.to_be_bytes().to_vec());
        ecu.set_did_default(did::INV_IGBT_TEMP, vec![108]); // 68 degC
        ecu.set_did_default(did::INV_PHASE_CURRENT_RMS, 1850u16.to_be_bytes().to_vec()); // 185.0 A
        ecu.set_did_default(did::INV_TORQUE_LIMIT, 420u16.to_be_bytes().to_vec());
        ecu.set_did_default(did::INV_GATE_DRIVER_ENABLE, vec![1]);

        ecu.io_controllable_dids
            .insert(did::INV_GATE_DRIVER_ENABLE, 1);

        ecu.insert_dtc(StoredDtc {
            code: 0x0A7800,
            status: DtcStatusMask::TEST_FAILED_SINCE_LAST_CLEAR | DtcStatusMask::CONFIRMED_DTC,
            snapshots: vec![DtcSnapshotRecord {
                record_number: 0x01,
                dids: vec![
                    (did::INV_DC_BUS_VOLTAGE, 3890u16.to_be_bytes().to_vec()),
                    (did::INV_IGBT_TEMP, vec![145]), // 105 degC
                ],
            }],
            ext_data: vec![DtcExtDataRecord {
                record_number: 0x01,
                data: vec![0x03, 0x08, 0x02],
            }],
        });

        ecu.ram[0..8].copy_from_slice(b"INVCAL01");
        ecu
    }

    pub fn set_security_algo(&mut self, algo: Box<dyn SecurityAlgo>) {
        self.security_algo = algo;
    }

    pub fn set_max_security_attempts(&mut self, max_attempts: u8) {
        self.max_security_attempts = max_attempts.max(1);
    }

    pub fn set_security_delay_ns(&mut self, delay_ns: u64) {
        self.security_delay_ns = delay_ns;
    }

    pub fn set_vehicle_speed_kph(&mut self, kph: f64) {
        self.vehicle_speed_kph = kph;
    }

    pub fn set_did_default(&mut self, id: u16, value: Vec<u8>) {
        self.did_defaults.insert(id, value.clone());
        self.did_values.insert(id, value);
    }

    pub fn set_did_read_security(&mut self, id: u16, level: u8) {
        self.did_read_security.insert(id, level);
    }

    pub fn register_routine(&mut self, def: RoutineDef, handler: RoutineHandler) {
        let id = def.id;
        self.db.routines.insert(id, def);
        self.custom_routines.insert(id, handler);
    }

    pub fn insert_dtc(&mut self, dtc: StoredDtc) {
        self.stored_dtcs.insert(dtc.code & 0x00FF_FFFF, dtc);
    }

    /// Record a new fault if DTC setting (`0x85`) is currently ON. Returns `true` if stored.
    pub fn record_fault(&mut self, dtc: StoredDtc) -> bool {
        if !self.dtc_setting_enabled {
            return false;
        }
        self.stored_dtcs.insert(dtc.code & 0x00FF_FFFF, dtc);
        true
    }

    pub fn session(&self) -> UdsSession {
        self.session
    }

    pub fn unlocked_security_level(&self) -> u8 {
        self.unlocked_level
    }

    pub fn dtc_setting_enabled(&self) -> bool {
        self.dtc_setting_enabled
    }

    pub fn comm_rx_enabled(&self) -> bool {
        self.comm_rx_enabled
    }

    pub fn comm_tx_enabled(&self) -> bool {
        self.comm_tx_enabled
    }

    pub fn reset_count(&self) -> u32 {
        self.reset_count
    }

    pub fn flash_memory(&self) -> &[u8] {
        &self.flash
    }

    pub fn flash_base(&self) -> u32 {
        self.flash_base
    }

    pub fn flash_crc32(&self) -> u32 {
        self.flash_crc32
    }

    pub fn ram_memory(&self) -> &[u8] {
        &self.ram
    }

    pub fn ram_base(&self) -> u32 {
        self.ram_base
    }

    pub fn io_override(&self, id: u16) -> Option<&[u8]> {
        self.io_overrides.get(&id).map(Vec::as_slice)
    }

    pub fn database(&self) -> &DiagnosticDatabase {
        &self.db
    }

    /// Advance ECU time and apply `S3Server` inactivity timeout if expired.
    pub fn tick(&mut self, now_ns: u64) {
        if self.session != UdsSession::Default
            && now_ns.saturating_sub(self.last_activity_ns) > self.s3_timeout_ns
        {
            self.revert_to_default_session();
        }
    }

    fn revert_to_default_session(&mut self) {
        self.session = UdsSession::Default;
        self.unlocked_level = 0;
        self.pending_seed = None;
        self.download_state = None;
        self.dtc_setting_enabled = true;
        self.comm_rx_enabled = true;
        self.comm_tx_enabled = true;
        self.io_overrides.clear();
    }

    fn nrc(req_sid: u8, nrc: UdsNrc) -> Option<Vec<u8>> {
        Some(vec![sid::NEGATIVE_RESPONSE, req_sid, nrc.code()])
    }

    fn pos(suppress: bool, bytes: Vec<u8>) -> Option<Vec<u8>> {
        if suppress { None } else { Some(bytes) }
    }

    /// Process a raw UDS request PDU at deterministic timestamp `now_ns`.
    ///
    /// Returns `None` when the positive response is suppressed via bit 7
    /// (`suppressPosRspMsgIndicationBit`). Negative responses are NEVER suppressed.
    pub fn process_request(&mut self, req: &[u8], now_ns: u64) -> Option<Vec<u8>> {
        self.tick(now_ns);
        if req.is_empty() {
            return None;
        }
        let req_sid = req[0];
        // Refresh S3 activity timer on any request while in non-default session.
        if self.session != UdsSession::Default {
            self.last_activity_ns = now_ns;
        }

        match req_sid {
            sid::DIAGNOSTIC_SESSION_CONTROL => self.handle_session_control(req, now_ns),
            sid::ECU_RESET => self.handle_ecu_reset(req),
            sid::CLEAR_DIAGNOSTIC_INFORMATION => self.handle_clear_dtc(req),
            sid::READ_DTC_INFORMATION => self.handle_read_dtc(req),
            sid::READ_DATA_BY_IDENTIFIER => self.handle_read_did(req),
            sid::READ_MEMORY_BY_ADDRESS => self.handle_read_memory(req),
            sid::SECURITY_ACCESS => self.handle_security_access(req, now_ns),
            sid::COMMUNICATION_CONTROL => self.handle_comm_control(req),
            sid::WRITE_DATA_BY_IDENTIFIER => self.handle_write_did(req),
            sid::INPUT_OUTPUT_CONTROL_BY_IDENTIFIER => self.handle_io_control(req),
            sid::ROUTINE_CONTROL => self.handle_routine_control(req),
            sid::REQUEST_DOWNLOAD => self.handle_request_download(req),
            sid::TRANSFER_DATA => self.handle_transfer_data(req),
            sid::REQUEST_TRANSFER_EXIT => self.handle_transfer_exit(req),
            sid::WRITE_MEMORY_BY_ADDRESS => self.handle_write_memory(req),
            sid::TESTER_PRESENT => self.handle_tester_present(req, now_ns),
            sid::CONTROL_DTC_SETTING => self.handle_control_dtc_setting(req),
            _ => Self::nrc(req_sid, UdsNrc::ServiceNotSupported),
        }
    }

    fn handle_session_control(&mut self, req: &[u8], now_ns: u64) -> Option<Vec<u8>> {
        if req.len() < 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let suppress = (req[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
        let sub = req[1] & 0x7F;
        let Some(target) = UdsSession::from_u8(sub) else {
            return Self::nrc(req[0], UdsNrc::SubFunctionNotSupported);
        };
        if req.len() != 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        if target == UdsSession::Programming && self.vehicle_speed_kph > 0.0 {
            return Self::nrc(req[0], UdsNrc::ConditionsNotCorrect);
        }

        // ISO 14229-1 Table 29: any session transition relocks security and aborts active download;
        // returning to Default also restores DTC setting, CommControl, and IO overrides.
        if target == UdsSession::Default {
            self.revert_to_default_session();
        } else {
            self.session = target;
            self.unlocked_level = 0;
            self.pending_seed = None;
            self.download_state = None;
            self.last_activity_ns = now_ns;
        }

        let mut rsp = vec![0x50, target as u8];
        rsp.extend_from_slice(&self.timings.p2_ms.to_be_bytes());
        rsp.extend_from_slice(&self.timings.p2_star_10ms.to_be_bytes());
        Self::pos(suppress, rsp)
    }

    fn handle_ecu_reset(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let suppress = (req[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
        let sub = req[1] & 0x7F;
        let Some(rt) = ResetType::from_u8(sub) else {
            return Self::nrc(req[0], UdsNrc::SubFunctionNotSupported);
        };
        // KeyOffOn reset requires a non-default session (demonstrates NRC 0x7E).
        if rt == ResetType::KeyOffOn && self.session == UdsSession::Default {
            return Self::nrc(req[0], UdsNrc::SubFunctionNotSupportedInActiveSession);
        }
        if req.len() != 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        if self.vehicle_speed_kph > 0.0 {
            return Self::nrc(req[0], UdsNrc::ConditionsNotCorrect);
        }

        self.reset_count = self.reset_count.saturating_add(1);
        self.revert_to_default_session();
        let mut rsp = vec![0x51, rt as u8];
        if rt == ResetType::EnableRapidPowerShutDown {
            rsp.push(0x05);
        }
        Self::pos(suppress, rsp)
    }

    fn handle_clear_dtc(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() != 4 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        if self.vehicle_speed_kph > 0.0 {
            return Self::nrc(req[0], UdsNrc::ConditionsNotCorrect);
        }
        let group = ((req[1] as u32) << 16) | ((req[2] as u32) << 8) | (req[3] as u32);
        if group == 0x000000 {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        }
        match group {
            0xFFFFFF => self.stored_dtcs.clear(),
            0x00FFFF => self.stored_dtcs.retain(|&c, _| (c >> 22) != 0),
            0x40FFFF => self.stored_dtcs.retain(|&c, _| (c >> 22) != 1),
            0x80FFFF => self.stored_dtcs.retain(|&c, _| (c >> 22) != 2),
            0xC0FFFF => self.stored_dtcs.retain(|&c, _| (c >> 22) != 3),
            specific => {
                if !self.db.dtcs.contains_key(&specific)
                    && !self.stored_dtcs.contains_key(&specific)
                {
                    return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
                }
                self.stored_dtcs.remove(&specific);
            }
        }
        Some(vec![0x54])
    }

    fn handle_read_dtc(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let suppress = (req[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
        let sub = req[1] & 0x7F;
        match sub {
            0x01 => {
                if req.len() != 3 {
                    return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
                }
                let mask = req[2];
                let count = self
                    .stored_dtcs
                    .values()
                    .filter(|d| (d.status & mask) != 0)
                    .count() as u16;
                let mut rsp = vec![0x59, 0x01, self.dtc_availability_mask, 0x01];
                rsp.extend_from_slice(&count.to_be_bytes());
                Self::pos(suppress, rsp)
            }
            0x02 => {
                if req.len() != 3 {
                    return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
                }
                let mask = req[2];
                let mut rsp = vec![0x59, 0x02, self.dtc_availability_mask];
                for d in self.stored_dtcs.values() {
                    if (d.status & mask) != 0 {
                        rsp.push(((d.code >> 16) & 0xFF) as u8);
                        rsp.push(((d.code >> 8) & 0xFF) as u8);
                        rsp.push((d.code & 0xFF) as u8);
                        rsp.push(d.status);
                    }
                }
                Self::pos(suppress, rsp)
            }
            0x04 => {
                if req.len() != 6 {
                    return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
                }
                let code = ((req[2] as u32) << 16) | ((req[3] as u32) << 8) | (req[4] as u32);
                let rec_num = req[5];
                let Some(dtc) = self.stored_dtcs.get(&code) else {
                    return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
                };
                let matching: Vec<&DtcSnapshotRecord> = dtc
                    .snapshots
                    .iter()
                    .filter(|s| rec_num == 0xFF || s.record_number == rec_num)
                    .collect();
                if matching.is_empty() {
                    return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
                }
                let mut rsp = vec![
                    0x59,
                    0x04,
                    ((dtc.code >> 16) & 0xFF) as u8,
                    ((dtc.code >> 8) & 0xFF) as u8,
                    (dtc.code & 0xFF) as u8,
                    dtc.status,
                ];
                for snap in matching {
                    rsp.push(snap.record_number);
                    rsp.push(snap.dids.len() as u8);
                    for (did_id, val) in &snap.dids {
                        rsp.extend_from_slice(&did_id.to_be_bytes());
                        rsp.extend_from_slice(val);
                    }
                }
                Self::pos(suppress, rsp)
            }
            0x06 => {
                if req.len() != 6 {
                    return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
                }
                let code = ((req[2] as u32) << 16) | ((req[3] as u32) << 8) | (req[4] as u32);
                let rec_num = req[5];
                let Some(dtc) = self.stored_dtcs.get(&code) else {
                    return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
                };
                let matching: Vec<&DtcExtDataRecord> = dtc
                    .ext_data
                    .iter()
                    .filter(|e| rec_num == 0xFF || e.record_number == rec_num)
                    .collect();
                if matching.is_empty() {
                    return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
                }
                let mut rsp = vec![
                    0x59,
                    0x06,
                    ((dtc.code >> 16) & 0xFF) as u8,
                    ((dtc.code >> 8) & 0xFF) as u8,
                    (dtc.code & 0xFF) as u8,
                    dtc.status,
                ];
                for ext in matching {
                    rsp.push(ext.record_number);
                    rsp.extend_from_slice(&ext.data);
                }
                Self::pos(suppress, rsp)
            }
            0x0A => {
                if req.len() != 2 {
                    return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
                }
                let mut rsp = vec![0x59, 0x0A, self.dtc_availability_mask];
                let mut all_codes: BTreeSet<u32> = self.db.dtcs.keys().copied().collect();
                all_codes.extend(self.stored_dtcs.keys().copied());
                for code in all_codes {
                    let status = self
                        .stored_dtcs
                        .get(&code)
                        .map(|d| d.status)
                        .unwrap_or(0x00);
                    rsp.push(((code >> 16) & 0xFF) as u8);
                    rsp.push(((code >> 8) & 0xFF) as u8);
                    rsp.push((code & 0xFF) as u8);
                    rsp.push(status);
                }
                Self::pos(suppress, rsp)
            }
            _ => Self::nrc(req[0], UdsNrc::SubFunctionNotSupported),
        }
    }

    fn handle_read_did(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < 3 || !(req.len() - 1).is_multiple_of(2) {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let mut rsp = vec![0x62];
        for &[hi, lo] in req[1..].as_chunks::<2>().0 {
            let id = u16::from_be_bytes([hi, lo]);
            let Some(def) = self.db.dids.get(&id) else {
                return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
            };
            if !def.read_sessions.is_empty() && !def.read_sessions.contains(&self.session) {
                return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
            }
            if let Some(&sec_lvl) = self.did_read_security.get(&id)
                && sec_lvl > 0
                && self.unlocked_level < sec_lvl
            {
                return Self::nrc(req[0], UdsNrc::SecurityAccessDenied);
            }
            rsp.extend_from_slice(&id.to_be_bytes());
            if id == did::ACTIVE_DIAG_SESSION {
                rsp.push(self.session as u8);
            } else if let Some(ov) = self.io_overrides.get(&id) {
                rsp.extend_from_slice(ov);
            } else if let Some(val) = self.did_values.get(&id) {
                rsp.extend_from_slice(val);
            } else {
                return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
            }
        }
        Some(rsp)
    }

    fn handle_read_memory(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if self.session == UdsSession::Default {
            return Self::nrc(req[0], UdsNrc::ServiceNotSupportedInActiveSession);
        }
        if req.len() < 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        if self.unlocked_level < 1 {
            return Self::nrc(req[0], UdsNrc::SecurityAccessDenied);
        }
        let Some(alfid) = Alfid::from_byte(req[1]) else {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        };
        let expected_len = 2 + (alfid.addr_len + alfid.size_len) as usize;
        if req.len() != expected_len {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let Ok((addr, size, _)) = alfid.parse_addr_size(&req[2..]) else {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        };
        let size_usize = size as usize;
        if size_usize == 0 || size_usize > 4096 {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        }
        let slice = if let Some(off) = addr.checked_sub(self.ram_base)
            && (off as usize).saturating_add(size_usize) <= self.ram.len()
        {
            &self.ram[off as usize..off as usize + size_usize]
        } else if let Some(off) = addr.checked_sub(self.flash_base)
            && (off as usize).saturating_add(size_usize) <= self.flash.len()
        {
            &self.flash[off as usize..off as usize + size_usize]
        } else {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        };
        let mut rsp = Vec::with_capacity(1 + slice.len());
        rsp.push(0x63);
        rsp.extend_from_slice(slice);
        Some(rsp)
    }

    fn handle_security_access(&mut self, req: &[u8], now_ns: u64) -> Option<Vec<u8>> {
        if self.session == UdsSession::Default {
            return Self::nrc(req[0], UdsNrc::ServiceNotSupportedInActiveSession);
        }
        if req.len() < 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let suppress = (req[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
        let sub = req[1] & 0x7F;
        if sub == 0 {
            return Self::nrc(req[0], UdsNrc::SubFunctionNotSupported);
        }
        let is_request_seed = sub % 2 == 1;
        let odd_level = if is_request_seed { sub } else { sub - 1 };

        if !self.supported_security_levels.contains(&odd_level) {
            return Self::nrc(req[0], UdsNrc::SubFunctionNotSupported);
        }
        // Engineering/safety level 5 is only allowed in Programming or SafetySystem sessions.
        if odd_level == 5
            && !matches!(
                self.session,
                UdsSession::Programming | UdsSession::SafetySystem
            )
        {
            return Self::nrc(req[0], UdsNrc::SubFunctionNotSupportedInActiveSession);
        }

        let seed_len = self.security_algo.seed_len(odd_level);

        if is_request_seed {
            if req.len() != 2 {
                return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
            }
            if let Some(until) = self.lockout_until_ns {
                if now_ns < until {
                    return Self::nrc(req[0], UdsNrc::RequiredTimeDelayNotExpired);
                }
                self.lockout_until_ns = None;
                self.failed_attempts = 0;
            }
            // ISO 14229-1 §9.4.2: if requested security level is already unlocked,
            // server MUST return an all-zero seed and not expect a sendKey.
            if self.unlocked_level == odd_level {
                self.pending_seed = None;
                let mut rsp = Vec::with_capacity(2 + seed_len);
                rsp.push(0x67);
                rsp.push(sub);
                rsp.resize(2 + seed_len, 0x00);
                return Self::pos(suppress, rsp);
            }

            let mut seed = vec![0u8; seed_len];
            loop {
                for b in &mut seed {
                    *b = (self.rng.next_u32() & 0xFF) as u8;
                }
                if seed.iter().any(|&b| b != 0) {
                    break;
                }
            }
            self.pending_seed = Some((odd_level, seed.clone()));
            let mut rsp = Vec::with_capacity(2 + seed_len);
            rsp.push(0x67);
            rsp.push(sub);
            rsp.extend_from_slice(&seed);
            Self::pos(suppress, rsp)
        } else {
            // sendKey (even subfunction)
            if req.len() != 2 + seed_len {
                return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
            }
            if let Some(until) = self.lockout_until_ns {
                if now_ns < until {
                    return Self::nrc(req[0], UdsNrc::RequiredTimeDelayNotExpired);
                }
                self.lockout_until_ns = None;
                self.failed_attempts = 0;
            }
            let Some((pending_lvl, seed)) = self.pending_seed.take() else {
                return Self::nrc(req[0], UdsNrc::RequestSequenceError);
            };
            if pending_lvl != odd_level {
                return Self::nrc(req[0], UdsNrc::RequestSequenceError);
            }
            let expected_key = self.security_algo.compute_key(odd_level, &seed);
            if req[2..] == expected_key[..] {
                self.unlocked_level = odd_level;
                self.failed_attempts = 0;
                self.lockout_until_ns = None;
                Self::pos(suppress, vec![0x67, sub])
            } else {
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                if self.failed_attempts >= self.max_security_attempts {
                    self.lockout_until_ns = Some(now_ns.saturating_add(self.security_delay_ns));
                    Self::nrc(req[0], UdsNrc::ExceededNumberOfAttempts)
                } else {
                    Self::nrc(req[0], UdsNrc::InvalidKey)
                }
            }
        }
    }

    fn handle_comm_control(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if self.session == UdsSession::Default {
            return Self::nrc(req[0], UdsNrc::ServiceNotSupportedInActiveSession);
        }
        if req.len() < 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let suppress = (req[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
        let sub = req[1] & 0x7F;
        let Some(ctrl) = CommControlType::from_u8(sub) else {
            return Self::nrc(req[0], UdsNrc::SubFunctionNotSupported);
        };
        if req.len() != 3 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let comm_type = req[2] & 0x03;
        if comm_type == 0 {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        }
        match ctrl {
            CommControlType::EnableRxAndTx => {
                self.comm_rx_enabled = true;
                self.comm_tx_enabled = true;
            }
            CommControlType::EnableRxAndDisableTx => {
                self.comm_rx_enabled = true;
                self.comm_tx_enabled = false;
            }
            CommControlType::DisableRxAndEnableTx => {
                self.comm_rx_enabled = false;
                self.comm_tx_enabled = true;
            }
            CommControlType::DisableRxAndTx => {
                self.comm_rx_enabled = false;
                self.comm_tx_enabled = false;
            }
        }
        Self::pos(suppress, vec![0x68, sub])
    }

    fn handle_write_did(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if self.session == UdsSession::Default {
            return Self::nrc(req[0], UdsNrc::ServiceNotSupportedInActiveSession);
        }
        if req.len() < 4 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let id = u16::from_be_bytes([req[1], req[2]]);
        let data = &req[3..];
        let Some(def) = self.db.dids.get(&id) else {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        };
        if def.write_sessions.is_empty() || !def.write_sessions.contains(&self.session) {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        }
        if def.write_security_level > 0 && self.unlocked_level < def.write_security_level {
            return Self::nrc(req[0], UdsNrc::SecurityAccessDenied);
        }
        if let Some(fixed) = did_fixed_len(&def.data_type)
            && data.len() != fixed
        {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        self.did_values.insert(id, data.to_vec());
        Some(vec![0x6E, req[1], req[2]])
    }

    fn handle_io_control(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if !matches!(
            self.session,
            UdsSession::Extended | UdsSession::SafetySystem
        ) {
            return Self::nrc(req[0], UdsNrc::ServiceNotSupportedInActiveSession);
        }
        if req.len() < 4 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let id = u16::from_be_bytes([req[1], req[2]]);
        let Some(&req_sec) = self.io_controllable_dids.get(&id) else {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        };
        let Some(param) = IoControlParam::from_u8(req[3]) else {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        };
        if req_sec > 0 && self.unlocked_level < req_sec {
            return Self::nrc(req[0], UdsNrc::SecurityAccessDenied);
        }
        let state_bytes = &req[4..];
        let expected_len = self
            .db
            .dids
            .get(&id)
            .and_then(|d| did_fixed_len(&d.data_type));

        let resulting_value = match param {
            IoControlParam::ReturnControlToEcu => {
                if !state_bytes.is_empty() {
                    return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
                }
                self.io_overrides.remove(&id);
                self.did_values.get(&id).cloned().unwrap_or_default()
            }
            IoControlParam::ResetToDefault => {
                if !state_bytes.is_empty() {
                    return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
                }
                self.io_overrides.remove(&id);
                let def_val = self.did_defaults.get(&id).cloned().unwrap_or_default();
                self.did_values.insert(id, def_val.clone());
                def_val
            }
            IoControlParam::FreezeCurrentState => {
                if !state_bytes.is_empty() {
                    return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
                }
                let current = self
                    .io_overrides
                    .get(&id)
                    .or_else(|| self.did_values.get(&id))
                    .cloned()
                    .unwrap_or_default();
                self.io_overrides.insert(id, current.clone());
                current
            }
            IoControlParam::ShortTermAdjustment => {
                if state_bytes.is_empty() {
                    return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
                }
                if let Some(exp) = expected_len
                    && state_bytes.len() != exp
                {
                    return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
                }
                let adjusted = state_bytes.to_vec();
                self.io_overrides.insert(id, adjusted.clone());
                adjusted
            }
        };

        let mut rsp = vec![0x6F, req[1], req[2], param as u8];
        rsp.extend_from_slice(&resulting_value);
        Some(rsp)
    }

    fn handle_routine_control(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let suppress = (req[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
        let sub = req[1] & 0x7F;
        let Some(ctrl) = RoutineControlType::from_u8(sub) else {
            return Self::nrc(req[0], UdsNrc::SubFunctionNotSupported);
        };
        if req.len() < 4 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let rid = u16::from_be_bytes([req[2], req[3]]);
        let option = &req[4..];
        let Some(def) = self.db.routines.get(&rid).cloned() else {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        };
        if !def.allowed_sessions.is_empty() && !def.allowed_sessions.contains(&self.session) {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        }
        if def.required_security_level > 0 && self.unlocked_level < def.required_security_level {
            return Self::nrc(req[0], UdsNrc::SecurityAccessDenied);
        }

        if let Some(handler) = self.custom_routines.get(&rid) {
            return match handler(ctrl, option) {
                Ok(status) => {
                    let mut rsp = vec![0x71, sub, req[2], req[3]];
                    rsp.extend_from_slice(&status);
                    Self::pos(suppress, rsp)
                }
                Err(nrc) => Self::nrc(req[0], nrc),
            };
        }

        // Built-in routines
        let result: Result<Vec<u8>, UdsNrc> = match rid {
            routine::ERASE_MEMORY => match ctrl {
                RoutineControlType::Start => {
                    // Optional 8-byte option_record: [addr: u32_be, size: u32_be]
                    if !option.is_empty() && option.len() != 8 {
                        Err(UdsNrc::IncorrectMessageLengthOrInvalidFormat)
                    } else {
                        if option.len() == 8 {
                            let addr =
                                u32::from_be_bytes([option[0], option[1], option[2], option[3]]);
                            let size =
                                u32::from_be_bytes([option[4], option[5], option[6], option[7]])
                                    as usize;
                            let Some(off) = addr.checked_sub(self.flash_base) else {
                                return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
                            };
                            if size == 0 || (off as usize).saturating_add(size) > self.flash.len() {
                                return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
                            }
                            self.flash[off as usize..off as usize + size].fill(0xFF);
                        } else {
                            self.flash.fill(0xFF);
                        }
                        self.flash_erased = true;
                        self.flash_verified = false;
                        self.programming_dependencies_ok = false;
                        self.download_state = None;
                        let st = self.routine_states.entry(rid).or_default();
                        st.started = true;
                        st.running = false;
                        st.last_result = vec![0x00];
                        Ok(vec![0x00])
                    }
                }
                RoutineControlType::Stop => {
                    let st = self.routine_states.entry(rid).or_default();
                    if !st.started {
                        Err(UdsNrc::RequestSequenceError)
                    } else {
                        st.running = false;
                        Ok(vec![0x00])
                    }
                }
                RoutineControlType::RequestResults => {
                    let st = self.routine_states.entry(rid).or_default();
                    if !st.started {
                        Err(UdsNrc::RequestSequenceError)
                    } else {
                        Ok(st.last_result.clone())
                    }
                }
            },
            routine::CHECK_PROGRAMMING_DEPENDENCIES => match ctrl {
                RoutineControlType::Start => {
                    if !self.flash_verified {
                        Err(UdsNrc::ConditionsNotCorrect)
                    } else {
                        self.programming_dependencies_ok = true;
                        let mut res = vec![0x00];
                        res.extend_from_slice(&self.flash_crc32.to_be_bytes());
                        let st = self.routine_states.entry(rid).or_default();
                        st.started = true;
                        st.running = false;
                        st.last_result = res.clone();
                        Ok(res)
                    }
                }
                RoutineControlType::Stop => {
                    let st = self.routine_states.entry(rid).or_default();
                    if !st.started {
                        Err(UdsNrc::RequestSequenceError)
                    } else {
                        st.running = false;
                        Ok(vec![0x00])
                    }
                }
                RoutineControlType::RequestResults => {
                    let st = self.routine_states.entry(rid).or_default();
                    if !st.started {
                        Err(UdsNrc::RequestSequenceError)
                    } else {
                        Ok(st.last_result.clone())
                    }
                }
            },
            routine::SELF_TEST => match ctrl {
                RoutineControlType::Start => {
                    let active_cnt = self
                        .stored_dtcs
                        .values()
                        .filter(|d| (d.status & DtcStatusMask::TEST_FAILED) != 0)
                        .count() as u8;
                    let pass = u8::from(active_cnt == 0);
                    let res = vec![pass, active_cnt, 0x01, 0x01];
                    let st = self.routine_states.entry(rid).or_default();
                    st.started = true;
                    st.running = true;
                    st.last_result = res.clone();
                    Ok(res)
                }
                RoutineControlType::Stop => {
                    let st = self.routine_states.entry(rid).or_default();
                    if !st.started {
                        Err(UdsNrc::RequestSequenceError)
                    } else {
                        st.running = false;
                        Ok(vec![0x00])
                    }
                }
                RoutineControlType::RequestResults => {
                    let st = self.routine_states.entry(rid).or_default();
                    if !st.started {
                        Err(UdsNrc::RequestSequenceError)
                    } else {
                        Ok(st.last_result.clone())
                    }
                }
            },
            _ => match ctrl {
                RoutineControlType::Start => {
                    let st = self.routine_states.entry(rid).or_default();
                    st.started = true;
                    st.running = true;
                    st.last_result = vec![0x00];
                    Ok(vec![0x00])
                }
                RoutineControlType::Stop => {
                    let st = self.routine_states.entry(rid).or_default();
                    if !st.started {
                        Err(UdsNrc::RequestSequenceError)
                    } else {
                        st.running = false;
                        Ok(vec![0x00])
                    }
                }
                RoutineControlType::RequestResults => {
                    let st = self.routine_states.entry(rid).or_default();
                    if !st.started {
                        Err(UdsNrc::RequestSequenceError)
                    } else {
                        Ok(st.last_result.clone())
                    }
                }
            },
        };

        match result {
            Ok(status) => {
                let mut rsp = vec![0x71, sub, req[2], req[3]];
                rsp.extend_from_slice(&status);
                Self::pos(suppress, rsp)
            }
            Err(nrc) => Self::nrc(req[0], nrc),
        }
    }

    fn handle_request_download(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if self.session != UdsSession::Programming {
            return Self::nrc(req[0], UdsNrc::ServiceNotSupportedInActiveSession);
        }
        if self.unlocked_level < 1 {
            return Self::nrc(req[0], UdsNrc::SecurityAccessDenied);
        }
        if req.len() < 3 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let data_format_id = req[1];
        if data_format_id != 0x00 {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        }
        let Some(alfid) = Alfid::from_byte(req[2]) else {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        };
        let expected_len = 3 + (alfid.addr_len + alfid.size_len) as usize;
        if req.len() != expected_len {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let Ok((addr, size, _)) = alfid.parse_addr_size(&req[3..]) else {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        };
        let size_usize = size as usize;
        let Some(off) = addr.checked_sub(self.flash_base) else {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        };
        if size_usize == 0 || (off as usize).saturating_add(size_usize) > self.flash.len() {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        }
        if !self.flash_erased || self.download_state.is_some() {
            return Self::nrc(req[0], UdsNrc::UploadDownloadNotAccepted);
        }

        let mbl = self.max_block_length.clamp(16, 65535);
        self.download_state = Some(DownloadState {
            address: addr,
            expected_size: size_usize,
            buffer: Vec::with_capacity(size_usize),
            expected_bsc: 1,
            max_block_length: mbl,
            blocks_received: 0,
        });

        let mbl_u16 = mbl as u16;
        let mut rsp = vec![0x74, 0x20];
        rsp.extend_from_slice(&mbl_u16.to_be_bytes());
        Some(rsp)
    }

    fn handle_transfer_data(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if self.session != UdsSession::Programming {
            return Self::nrc(req[0], UdsNrc::ServiceNotSupportedInActiveSession);
        }
        if self.unlocked_level < 1 {
            return Self::nrc(req[0], UdsNrc::SecurityAccessDenied);
        }
        if req.len() < 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let Some(dl) = self.download_state.as_mut() else {
            return Self::nrc(req[0], UdsNrc::RequestSequenceError);
        };
        if req.len() > dl.max_block_length {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let bsc = req[1];
        if bsc != dl.expected_bsc {
            return Self::nrc(req[0], UdsNrc::WrongBlockSequenceCounter);
        }
        let chunk = &req[2..];
        if dl.buffer.len() + chunk.len() > dl.expected_size {
            return Self::nrc(req[0], UdsNrc::TransferDataSuspended);
        }
        dl.buffer.extend_from_slice(chunk);
        dl.expected_bsc = dl.expected_bsc.wrapping_add(1);
        dl.blocks_received += 1;
        Some(vec![0x76, bsc])
    }

    fn handle_transfer_exit(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if self.session != UdsSession::Programming {
            return Self::nrc(req[0], UdsNrc::ServiceNotSupportedInActiveSession);
        }
        if self.unlocked_level < 1 {
            return Self::nrc(req[0], UdsNrc::SecurityAccessDenied);
        }
        let Some(dl) = self.download_state.take() else {
            return Self::nrc(req[0], UdsNrc::RequestSequenceError);
        };
        if req.len() != 1 && req.len() != 5 {
            self.download_state = Some(dl);
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        if dl.buffer.len() != dl.expected_size {
            return Self::nrc(req[0], UdsNrc::GeneralProgrammingFailure);
        }
        let actual_crc = crc32_ieee(&dl.buffer);
        if req.len() == 5 {
            let expected_crc = u32::from_be_bytes([req[1], req[2], req[3], req[4]]);
            if expected_crc != actual_crc {
                return Self::nrc(req[0], UdsNrc::GeneralProgrammingFailure);
            }
        }

        // Commit flashed image into ECU flash memory
        let off = (dl.address - self.flash_base) as usize;
        self.flash[off..off + dl.buffer.len()].copy_from_slice(&dl.buffer);
        self.flash_crc32 = actual_crc;
        self.flash_verified = true;
        self.flash_erased = false;

        // Extract optional embedded firmware version header `FWVER:<ver>\0` or derive from CRC.
        let new_version = extract_firmware_version(&dl.buffer)
            .unwrap_or_else(|| format!("{}-FLASH-{actual_crc:08X}", self.fw_version_prefix));
        self.did_values
            .insert(did::SW_VERSION, new_version.into_bytes());

        let mut rsp = vec![0x77];
        rsp.extend_from_slice(&actual_crc.to_be_bytes());
        Some(rsp)
    }

    fn handle_write_memory(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if self.session == UdsSession::Default {
            return Self::nrc(req[0], UdsNrc::ServiceNotSupportedInActiveSession);
        }
        if req.len() < 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        if self.unlocked_level < 1 {
            return Self::nrc(req[0], UdsNrc::SecurityAccessDenied);
        }
        let Some(alfid) = Alfid::from_byte(req[1]) else {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        };
        let header_len = 2 + (alfid.addr_len + alfid.size_len) as usize;
        if req.len() < header_len {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let Ok((addr, size, _)) = alfid.parse_addr_size(&req[2..]) else {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        };
        let size_usize = size as usize;
        if size_usize == 0 || req.len() != header_len + size_usize {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let Some(off) = addr.checked_sub(self.ram_base) else {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        };
        if (off as usize).saturating_add(size_usize) > self.ram.len() {
            return Self::nrc(req[0], UdsNrc::RequestOutOfRange);
        }
        self.ram[off as usize..off as usize + size_usize].copy_from_slice(&req[header_len..]);
        let mut rsp = vec![0x7D, alfid.to_byte()];
        alfid.push_addr_size(&mut rsp, addr, size);
        Some(rsp)
    }

    fn handle_tester_present(&mut self, req: &[u8], now_ns: u64) -> Option<Vec<u8>> {
        if req.len() < 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let suppress = (req[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
        let sub = req[1] & 0x7F;
        if sub != 0x00 {
            return Self::nrc(req[0], UdsNrc::SubFunctionNotSupported);
        }
        if req.len() != 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        self.last_activity_ns = now_ns;
        Self::pos(suppress, vec![0x7E, 0x00])
    }

    fn handle_control_dtc_setting(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if self.session == UdsSession::Default {
            return Self::nrc(req[0], UdsNrc::ServiceNotSupportedInActiveSession);
        }
        if req.len() < 2 {
            return Self::nrc(req[0], UdsNrc::IncorrectMessageLengthOrInvalidFormat);
        }
        let suppress = (req[1] & sid::SUPPRESS_POS_RSP_MASK) != 0;
        let sub = req[1] & 0x7F;
        let Some(setting) = DtcSettingType::from_u8(sub) else {
            return Self::nrc(req[0], UdsNrc::SubFunctionNotSupported);
        };
        self.dtc_setting_enabled = setting == DtcSettingType::On;
        Self::pos(suppress, vec![0xC5, sub])
    }
}

/// Extract an optional embedded `FWVER:<version>\0` (or `\n`) marker from the start of a firmware image.
fn extract_firmware_version(image: &[u8]) -> Option<String> {
    const PREFIX: &[u8] = b"FWVER:";
    let head = &image[..image.len().min(128)];
    let pos = head.windows(PREFIX.len()).position(|w| w == PREFIX)?;
    let rest = &head[pos + PREFIX.len()..];
    let end = rest
        .iter()
        .position(|&b| b == 0 || b == b'\n' || b == b'\r')
        .unwrap_or(rest.len())
        .min(48);
    if end == 0 {
        return None;
    }
    let s = std::str::from_utf8(&rest[..end]).ok()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

//! SAE J1979 / ISO 15031-5 OBD-II Request/Response Codec, 55+ Standard Mode 01 PIDs,
//! Supported-PID Bitmask Codec, SAE J2012 2-Byte DTC Codec, and Virtual OBD-II Responder.

use fb_core::{FbError, FbResult, UdsNrc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Standard CAN 11-bit functional broadcast ID for OBD-II.
pub const OBD_FUNCTIONAL_TX_ID: u32 = 0x7DF;
/// Standard primary Engine/Powertrain ECU physical request/response IDs.
pub const OBD_PRIMARY_TX_ID: u32 = 0x7E0;
pub const OBD_PRIMARY_RX_ID: u32 = 0x7E8;

/// SAE J1979 Service / Mode Identifiers.
pub mod mode {
    pub const CURRENT_DATA: u8 = 0x01;
    pub const FREEZE_FRAME: u8 = 0x02;
    pub const STORED_DTCS: u8 = 0x03;
    pub const CLEAR_DTCS: u8 = 0x04;
    pub const PENDING_DTCS: u8 = 0x07;
    pub const VEHICLE_INFO: u8 = 0x09;
    pub const PERMANENT_DTCS: u8 = 0x0A;
}

/// Formula kinds for SAE J1979 Mode 01 / Mode 02 PIDs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PidFormula {
    /// Raw unsigned value (1, 2, or 4 bytes) scaled by `factor` + `offset`.
    LinearUnsigned { factor: f64, offset: f64 },
    /// Two's complement signed 16-bit integer scaled by `factor` + `offset`.
    LinearSigned16 { factor: f64, offset: f64 },
    /// 2-byte O2 sensor voltage (byte A / 200.0 V).
    O2VoltageA,
    /// 2-byte coolant sensor 1 (byte B - 40.0 degC, PID 0x67).
    TempByteB,
    /// 32-bit raw bitmask / status integer (PID 0x01, supported PIDs).
    Bitfield,
}

/// Definition of a standard SAE J1979 Mode 01 PID.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ObdPidDef {
    pub pid: u8,
    pub name: &'static str,
    pub data_bytes: u8,
    pub unit: &'static str,
    pub min: f64,
    pub max: f64,
    pub formula: PidFormula,
}

impl ObdPidDef {
    /// Decode raw wire bytes for this PID into its physical engineering value.
    pub fn decode(&self, raw: &[u8]) -> FbResult<f64> {
        let need = self.data_bytes as usize;
        if raw.len() < need {
            return Err(FbError::Diagnostic(format!(
                "OBD PID 0x{:02X} ({}) expects {need} bytes, got {}",
                self.pid,
                self.name,
                raw.len()
            )));
        }
        let val = match self.formula {
            PidFormula::LinearUnsigned { factor, offset } => {
                let mut u = 0u32;
                for &b in &raw[..need] {
                    u = (u << 8) | (b as u32);
                }
                (u as f64) * factor + offset
            }
            PidFormula::LinearSigned16 { factor, offset } => {
                let s = i16::from_be_bytes([raw[0], raw[1]]);
                (s as f64) * factor + offset
            }
            PidFormula::O2VoltageA => (raw[0] as f64) / 200.0,
            PidFormula::TempByteB => (raw[1] as f64) - 40.0,
            PidFormula::Bitfield => {
                let mut u = 0u32;
                for &b in &raw[..need] {
                    u = (u << 8) | (b as u32);
                }
                u as f64
            }
        };
        Ok(val)
    }

    /// Encode a physical engineering value into SAE J1979 wire bytes for this PID.
    pub fn encode(&self, physical: f64) -> Vec<u8> {
        let need = self.data_bytes as usize;
        match self.formula {
            PidFormula::LinearUnsigned { factor, offset } => {
                let f = if factor == 0.0 { 1.0 } else { factor };
                let max_u = if need >= 4 {
                    u32::MAX as f64
                } else {
                    ((1u32 << (need * 8)) - 1) as f64
                };
                let raw = ((physical - offset) / f).round().clamp(0.0, max_u) as u32;
                let bytes = raw.to_be_bytes();
                bytes[4 - need..].to_vec()
            }
            PidFormula::LinearSigned16 { factor, offset } => {
                let f = if factor == 0.0 { 1.0 } else { factor };
                let raw = ((physical - offset) / f)
                    .round()
                    .clamp(i16::MIN as f64, i16::MAX as f64) as i16;
                raw.to_be_bytes().to_vec()
            }
            PidFormula::O2VoltageA => {
                let a = (physical * 200.0).round().clamp(0.0, 255.0) as u8;
                vec![a, 0xFF]
            }
            PidFormula::TempByteB => {
                let b = (physical + 40.0).round().clamp(0.0, 255.0) as u8;
                vec![0x01, b]
            }
            PidFormula::Bitfield => {
                let raw = physical.round().clamp(0.0, u32::MAX as f64) as u32;
                let bytes = raw.to_be_bytes();
                bytes[4 - need..].to_vec()
            }
        }
    }
}

/// Complete built-in table of 56 standard SAE J1979 Mode 01 PIDs.
pub const STANDARD_OBD_PIDS: &[ObdPidDef] = &[
    ObdPidDef {
        pid: 0x01,
        name: "MonitorStatusSinceDtcCleared",
        data_bytes: 4,
        unit: "",
        min: 0.0,
        max: 4_294_967_295.0,
        formula: PidFormula::Bitfield,
    },
    ObdPidDef {
        pid: 0x03,
        name: "FuelSystemStatus",
        data_bytes: 2,
        unit: "",
        min: 0.0,
        max: 65535.0,
        formula: PidFormula::Bitfield,
    },
    ObdPidDef {
        pid: 0x04,
        name: "CalculatedEngineLoad",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x05,
        name: "EngineCoolantTemp",
        data_bytes: 1,
        unit: "degC",
        min: -40.0,
        max: 215.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: -40.0,
        },
    },
    ObdPidDef {
        pid: 0x06,
        name: "ShortTermFuelTrimBank1",
        data_bytes: 1,
        unit: "%",
        min: -100.0,
        max: 99.21875,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 128.0,
            offset: -100.0,
        },
    },
    ObdPidDef {
        pid: 0x07,
        name: "LongTermFuelTrimBank1",
        data_bytes: 1,
        unit: "%",
        min: -100.0,
        max: 99.21875,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 128.0,
            offset: -100.0,
        },
    },
    ObdPidDef {
        pid: 0x08,
        name: "ShortTermFuelTrimBank2",
        data_bytes: 1,
        unit: "%",
        min: -100.0,
        max: 99.21875,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 128.0,
            offset: -100.0,
        },
    },
    ObdPidDef {
        pid: 0x09,
        name: "LongTermFuelTrimBank2",
        data_bytes: 1,
        unit: "%",
        min: -100.0,
        max: 99.21875,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 128.0,
            offset: -100.0,
        },
    },
    ObdPidDef {
        pid: 0x0A,
        name: "FuelPressureGauge",
        data_bytes: 1,
        unit: "kPa",
        min: 0.0,
        max: 765.0,
        formula: PidFormula::LinearUnsigned {
            factor: 3.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x0B,
        name: "IntakeManifoldAbsPressure",
        data_bytes: 1,
        unit: "kPa",
        min: 0.0,
        max: 255.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x0C,
        name: "EngineSpeed",
        data_bytes: 2,
        unit: "rpm",
        min: 0.0,
        max: 16383.75,
        formula: PidFormula::LinearUnsigned {
            factor: 0.25,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x0D,
        name: "VehicleSpeed",
        data_bytes: 1,
        unit: "km/h",
        min: 0.0,
        max: 255.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x0E,
        name: "TimingAdvance",
        data_bytes: 1,
        unit: "deg",
        min: -64.0,
        max: 63.5,
        formula: PidFormula::LinearUnsigned {
            factor: 0.5,
            offset: -64.0,
        },
    },
    ObdPidDef {
        pid: 0x0F,
        name: "IntakeAirTemp",
        data_bytes: 1,
        unit: "degC",
        min: -40.0,
        max: 215.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: -40.0,
        },
    },
    ObdPidDef {
        pid: 0x10,
        name: "MassAirFlowRate",
        data_bytes: 2,
        unit: "g/s",
        min: 0.0,
        max: 655.35,
        formula: PidFormula::LinearUnsigned {
            factor: 0.01,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x11,
        name: "ThrottlePosition",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x14,
        name: "OxygenSensor1Voltage",
        data_bytes: 2,
        unit: "V",
        min: 0.0,
        max: 1.275,
        formula: PidFormula::O2VoltageA,
    },
    ObdPidDef {
        pid: 0x15,
        name: "OxygenSensor2Voltage",
        data_bytes: 2,
        unit: "V",
        min: 0.0,
        max: 1.275,
        formula: PidFormula::O2VoltageA,
    },
    ObdPidDef {
        pid: 0x1C,
        name: "ObdStandards",
        data_bytes: 1,
        unit: "",
        min: 0.0,
        max: 255.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x1F,
        name: "RunTimeSinceEngineStart",
        data_bytes: 2,
        unit: "s",
        min: 0.0,
        max: 65535.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x21,
        name: "DistanceTraveledWithMilOn",
        data_bytes: 2,
        unit: "km",
        min: 0.0,
        max: 65535.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x22,
        name: "FuelRailPressureVacuum",
        data_bytes: 2,
        unit: "kPa",
        min: 0.0,
        max: 5177.265,
        formula: PidFormula::LinearUnsigned {
            factor: 0.079,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x23,
        name: "FuelRailGaugePressure",
        data_bytes: 2,
        unit: "kPa",
        min: 0.0,
        max: 655_350.0,
        formula: PidFormula::LinearUnsigned {
            factor: 10.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x2C,
        name: "CommandedEgr",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x2D,
        name: "EgrError",
        data_bytes: 1,
        unit: "%",
        min: -100.0,
        max: 99.21875,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 128.0,
            offset: -100.0,
        },
    },
    ObdPidDef {
        pid: 0x2E,
        name: "CommandedEvaporativePurge",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x2F,
        name: "FuelTankLevelInput",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x30,
        name: "WarmUpsSinceCodesCleared",
        data_bytes: 1,
        unit: "count",
        min: 0.0,
        max: 255.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x31,
        name: "DistanceSinceCodesCleared",
        data_bytes: 2,
        unit: "km",
        min: 0.0,
        max: 65535.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x32,
        name: "EvapSystemVaporPressure",
        data_bytes: 2,
        unit: "Pa",
        min: -8192.0,
        max: 8191.75,
        formula: PidFormula::LinearSigned16 {
            factor: 0.25,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x33,
        name: "AbsoluteBarometricPressure",
        data_bytes: 1,
        unit: "kPa",
        min: 0.0,
        max: 255.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x3C,
        name: "CatalystTempBank1Sensor1",
        data_bytes: 2,
        unit: "degC",
        min: -40.0,
        max: 6513.5,
        formula: PidFormula::LinearUnsigned {
            factor: 0.1,
            offset: -40.0,
        },
    },
    ObdPidDef {
        pid: 0x3D,
        name: "CatalystTempBank2Sensor1",
        data_bytes: 2,
        unit: "degC",
        min: -40.0,
        max: 6513.5,
        formula: PidFormula::LinearUnsigned {
            factor: 0.1,
            offset: -40.0,
        },
    },
    ObdPidDef {
        pid: 0x3E,
        name: "CatalystTempBank1Sensor2",
        data_bytes: 2,
        unit: "degC",
        min: -40.0,
        max: 6513.5,
        formula: PidFormula::LinearUnsigned {
            factor: 0.1,
            offset: -40.0,
        },
    },
    ObdPidDef {
        pid: 0x3F,
        name: "CatalystTempBank2Sensor2",
        data_bytes: 2,
        unit: "degC",
        min: -40.0,
        max: 6513.5,
        formula: PidFormula::LinearUnsigned {
            factor: 0.1,
            offset: -40.0,
        },
    },
    ObdPidDef {
        pid: 0x42,
        name: "ControlModuleVoltage",
        data_bytes: 2,
        unit: "V",
        min: 0.0,
        max: 65.535,
        formula: PidFormula::LinearUnsigned {
            factor: 0.001,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x43,
        name: "AbsoluteLoadValue",
        data_bytes: 2,
        unit: "%",
        min: 0.0,
        max: 25700.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x44,
        name: "CommandedEquivalenceRatio",
        data_bytes: 2,
        unit: "lambda",
        min: 0.0,
        max: 2.0,
        formula: PidFormula::LinearUnsigned {
            factor: 2.0 / 65536.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x45,
        name: "RelativeThrottlePosition",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x46,
        name: "AmbientAirTemp",
        data_bytes: 1,
        unit: "degC",
        min: -40.0,
        max: 215.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: -40.0,
        },
    },
    ObdPidDef {
        pid: 0x47,
        name: "AbsoluteThrottlePositionB",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x48,
        name: "AbsoluteThrottlePositionC",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x49,
        name: "AcceleratorPedalPositionD",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x4A,
        name: "AcceleratorPedalPositionE",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x4C,
        name: "CommandedThrottleActuator",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x4D,
        name: "TimeRunWithMilOn",
        data_bytes: 2,
        unit: "min",
        min: 0.0,
        max: 65535.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x4E,
        name: "TimeSinceTroubleCodesCleared",
        data_bytes: 2,
        unit: "min",
        min: 0.0,
        max: 65535.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x51,
        name: "FuelType",
        data_bytes: 1,
        unit: "",
        min: 0.0,
        max: 255.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x52,
        name: "EthanolFuelPercent",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x5A,
        name: "RelativeAcceleratorPedalPos",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x5B,
        name: "HvBatteryPackRemainingLife",
        data_bytes: 1,
        unit: "%",
        min: 0.0,
        max: 100.0,
        formula: PidFormula::LinearUnsigned {
            factor: 100.0 / 255.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x5C,
        name: "EngineOilTemp",
        data_bytes: 1,
        unit: "degC",
        min: -40.0,
        max: 215.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: -40.0,
        },
    },
    ObdPidDef {
        pid: 0x5E,
        name: "EngineFuelRate",
        data_bytes: 2,
        unit: "L/h",
        min: 0.0,
        max: 3276.75,
        formula: PidFormula::LinearUnsigned {
            factor: 0.05,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x61,
        name: "DriversDemandEngineTorque",
        data_bytes: 1,
        unit: "%",
        min: -125.0,
        max: 130.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: -125.0,
        },
    },
    ObdPidDef {
        pid: 0x62,
        name: "ActualEngineTorque",
        data_bytes: 1,
        unit: "%",
        min: -125.0,
        max: 130.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: -125.0,
        },
    },
    ObdPidDef {
        pid: 0x63,
        name: "EngineReferenceTorque",
        data_bytes: 2,
        unit: "Nm",
        min: 0.0,
        max: 65535.0,
        formula: PidFormula::LinearUnsigned {
            factor: 1.0,
            offset: 0.0,
        },
    },
    ObdPidDef {
        pid: 0x67,
        name: "EngineCoolantTempSensor1",
        data_bytes: 2,
        unit: "degC",
        min: -40.0,
        max: 215.0,
        formula: PidFormula::TempByteB,
    },
];

/// Look up a standard SAE J1979 Mode 01 PID definition.
pub fn pid_definition(pid: u8) -> Option<&'static ObdPidDef> {
    STANDARD_OBD_PIDS.iter().find(|d| d.pid == pid)
}

/// Returns `true` if `pid` is a supported-PIDs bitmask query (`0x00`, `0x20`, `0x40`, `0x60`, `0x80`).
pub fn is_supported_pids_query(pid: u8) -> bool {
    matches!(pid, 0x00 | 0x20 | 0x40 | 0x60 | 0x80)
}

/// Encode a 4-byte SAE J1979 supported-PIDs bitmask for `base` (`0x00`, `0x20`, `0x40`, `0x60`).
/// Bit 31 (MSB of byte 0) corresponds to `base + 1`, ..., bit 0 (LSB of byte 3) corresponds to `base + 0x20`.
pub fn encode_supported_pids_mask(base: u8, supported_pids: &[u8]) -> [u8; 4] {
    let mut mask = 0u32;
    for &p in supported_pids {
        if p > base && p <= base.saturating_add(0x20) {
            let offset = (p - base) as u32; // 1..=32
            let bit = 32 - offset; // 31..=0
            mask |= 1u32 << bit;
        }
    }
    mask.to_be_bytes()
}

/// Decode a 4-byte SAE J1979 supported-PIDs bitmask into sorted PID numbers.
pub fn decode_supported_pids_mask(base: u8, mask_bytes: &[u8; 4]) -> Vec<u8> {
    let mask = u32::from_be_bytes(*mask_bytes);
    let mut out = Vec::new();
    for offset in 1u8..=32 {
        let bit = 32 - (offset as u32);
        if (mask & (1u32 << bit)) != 0 {
            out.push(base.wrapping_add(offset));
        }
    }
    out
}

/// Format a 2-byte SAE J2012 OBD-II DTC (e.g. `0x0115` -> `"P0115"`, `0xC100` -> `"U0100"`).
pub fn format_obd_dtc(code: u16) -> String {
    let high = (code >> 8) as u8;
    let low = (code & 0xFF) as u8;
    let prefix = match high >> 6 {
        0 => 'P',
        1 => 'C',
        2 => 'B',
        _ => 'U',
    };
    let d1 = (high >> 4) & 0x03;
    let d2 = high & 0x0F;
    let d3 = (low >> 4) & 0x0F;
    let d4 = low & 0x0F;
    format!("{prefix}{d1}{d2:X}{d3:X}{d4:X}")
}

/// Parse an SAE J2012 5-char OBD-II DTC string (e.g. `"P0A80"`) into its 2-byte wire encoding.
pub fn parse_obd_dtc(s: &str) -> Option<u16> {
    let b = s.trim().as_bytes();
    if b.len() != 5 {
        return None;
    }
    let prefix_bits: u16 = match b[0].to_ascii_uppercase() {
        b'P' => 0,
        b'C' => 1,
        b'B' => 2,
        b'U' => 3,
        _ => return None,
    };
    let d1 = (b[1] as char).to_digit(4)? as u16;
    let d2 = (b[2] as char).to_digit(16)? as u16;
    let d3 = (b[3] as char).to_digit(16)? as u16;
    let d4 = (b[4] as char).to_digit(16)? as u16;
    Some((prefix_bits << 14) | (d1 << 12) | (d2 << 8) | (d3 << 4) | d4)
}

/// Decoded single OBD-II Mode 01 / Mode 02 PID measurement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ObdDecodedPid {
    pub pid: u8,
    pub name: String,
    pub value: f64,
    pub unit: String,
    pub raw: Vec<u8>,
}

/// Typed decoded SAE J1979 OBD-II response PDU.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ObdResponse {
    CurrentData {
        pids: Vec<ObdDecodedPid>,
        supported_pids: Vec<u8>,
    },
    FreezeFrame {
        frame_number: u8,
        pid: ObdDecodedPid,
    },
    StoredDtcs(Vec<String>),
    ClearDtcsOk,
    PendingDtcs(Vec<String>),
    PermanentDtcs(Vec<String>),
    VehicleInfo {
        info_type: u8,
        text: Option<String>,
        supported_info_types: Vec<u8>,
        raw: Vec<u8>,
    },
    NegativeResponse {
        mode: u8,
        nrc: UdsNrc,
    },
}

/// Decode a raw SAE J1979 OBD-II response PDU (`0x41`, `0x42`, `0x43`, `0x44`, `0x47`, `0x49`, `0x4A`, `0x7F`).
pub fn decode_obd_response(bytes: &[u8]) -> FbResult<ObdResponse> {
    if bytes.is_empty() {
        return Err(FbError::Diagnostic("empty OBD-II response PDU".into()));
    }
    match bytes[0] {
        0x41 => {
            let mut pos = 1usize;
            let mut pids = Vec::new();
            let mut supported_pids = Vec::new();
            while pos < bytes.len() {
                let pid = bytes[pos];
                pos += 1;
                if is_supported_pids_query(pid) {
                    if pos + 4 > bytes.len() {
                        return Err(FbError::Diagnostic(format!(
                            "truncated OBD supported-PIDs mask for 0x{pid:02X}"
                        )));
                    }
                    let mask: [u8; 4] = bytes[pos..pos + 4].try_into().unwrap();
                    supported_pids.extend(decode_supported_pids_mask(pid, &mask));
                    pos += 4;
                } else if let Some(def) = pid_definition(pid) {
                    let n = def.data_bytes as usize;
                    if pos + n > bytes.len() {
                        return Err(FbError::Diagnostic(format!(
                            "truncated OBD Mode 01 PID 0x{pid:02X}"
                        )));
                    }
                    let raw = bytes[pos..pos + n].to_vec();
                    let value = def.decode(&raw)?;
                    pids.push(ObdDecodedPid {
                        pid,
                        name: def.name.to_string(),
                        value,
                        unit: def.unit.to_string(),
                        raw,
                    });
                    pos += n;
                } else {
                    return Err(FbError::Diagnostic(format!(
                        "unknown OBD Mode 01 PID 0x{pid:02X}"
                    )));
                }
            }
            Ok(ObdResponse::CurrentData {
                pids,
                supported_pids,
            })
        }
        0x42 => {
            if bytes.len() < 4 {
                return Err(FbError::Diagnostic("truncated OBD Mode 02 response".into()));
            }
            let pid = bytes[1];
            let frame_number = bytes[2];
            let def = pid_definition(pid).ok_or_else(|| {
                FbError::Diagnostic(format!("unknown OBD Mode 02 PID 0x{pid:02X}"))
            })?;
            let n = def.data_bytes as usize;
            if bytes.len() < 3 + n {
                return Err(FbError::Diagnostic("truncated OBD Mode 02 payload".into()));
            }
            let raw = bytes[3..3 + n].to_vec();
            let value = def.decode(&raw)?;
            Ok(ObdResponse::FreezeFrame {
                frame_number,
                pid: ObdDecodedPid {
                    pid,
                    name: def.name.to_string(),
                    value,
                    unit: def.unit.to_string(),
                    raw,
                },
            })
        }
        0x43 | 0x47 | 0x4A => {
            if bytes.len() < 2 {
                return Err(FbError::Diagnostic(
                    "truncated OBD DTC list response".into(),
                ));
            }
            let declared_count = bytes[1] as usize;
            let mut dtcs = Vec::new();
            for &[hi, lo] in bytes[2..].as_chunks::<2>().0 {
                let code = u16::from_be_bytes([hi, lo]);
                if code != 0 {
                    dtcs.push(format_obd_dtc(code));
                }
            }
            if dtcs.len() > declared_count && declared_count > 0 {
                dtcs.truncate(declared_count);
            }
            match bytes[0] {
                0x43 => Ok(ObdResponse::StoredDtcs(dtcs)),
                0x47 => Ok(ObdResponse::PendingDtcs(dtcs)),
                _ => Ok(ObdResponse::PermanentDtcs(dtcs)),
            }
        }
        0x44 => Ok(ObdResponse::ClearDtcsOk),
        0x49 => {
            if bytes.len() < 3 {
                return Err(FbError::Diagnostic("truncated OBD Mode 09 response".into()));
            }
            let info_type = bytes[1];
            if info_type == 0x00 {
                if bytes.len() < 6 {
                    return Err(FbError::Diagnostic(
                        "truncated OBD Mode 09 0x00 mask".into(),
                    ));
                }
                let mask: [u8; 4] = bytes[2..6].try_into().unwrap();
                return Ok(ObdResponse::VehicleInfo {
                    info_type,
                    text: None,
                    supported_info_types: decode_supported_pids_mask(0x00, &mask),
                    raw: bytes[2..].to_vec(),
                });
            }
            // Format: 0x49 <info_type> <num_items> <ascii...>
            let raw = bytes[3..].to_vec();
            let text = String::from_utf8_lossy(&raw)
                .trim_end_matches('\0')
                .trim()
                .to_string();
            Ok(ObdResponse::VehicleInfo {
                info_type,
                text: Some(text),
                supported_info_types: Vec::new(),
                raw,
            })
        }
        0x7F => {
            if bytes.len() != 3 {
                return Err(FbError::Diagnostic("invalid OBD 0x7F length".into()));
            }
            let nrc = UdsNrc::from_u8(bytes[2]).unwrap_or(UdsNrc::GeneralReject);
            Ok(ObdResponse::NegativeResponse {
                mode: bytes[1],
                nrc,
            })
        }
        other => Err(FbError::Diagnostic(format!(
            "unsupported OBD-II response SID 0x{other:02X}"
        ))),
    }
}

/// Stateful SAE J1979 Virtual OBD-II Responder supporting Modes `0x01`, `0x02`, `0x03`,
/// `0x04`, `0x07`, `0x09`, and `0x0A`.
#[derive(Debug, Clone)]
pub struct VirtualObdResponder {
    pub vin: String,
    pub calibration_id: String,
    pub ecu_name: String,
    pub current_pids: BTreeMap<u8, Vec<u8>>,
    pub freeze_frame_pids: BTreeMap<u8, Vec<u8>>,
    pub stored_dtcs: Vec<u16>,
    pub pending_dtcs: Vec<u16>,
    pub permanent_dtcs: Vec<u16>,
}

impl Default for VirtualObdResponder {
    fn default() -> Self {
        Self::ev600_hybrid()
    }
}

impl VirtualObdResponder {
    /// Preconfigured realistic vehicle OBD-II responder populated with all 56 standard PIDs,
    /// freeze-frame snapshot, stored/pending/permanent DTCs, VIN, Calibration ID, and ECU Name.
    pub fn ev600_hybrid() -> Self {
        let mut current_pids = BTreeMap::new();
        let presets: &[(u8, f64)] = &[
            (0x01, 0x8307_E500u32 as f64), // MIL on, 3 DTCs
            (0x03, 0x0200u32 as f64),      // Closed loop
            (0x04, 34.5),                  // Engine Load 34.5%
            (0x05, 88.0),                  // Coolant Temp 88 degC
            (0x06, 1.5625),                // STFT B1
            (0x07, -0.78125),              // LTFT B1
            (0x08, 0.78125),               // STFT B2
            (0x09, -1.5625),               // LTFT B2
            (0x0A, 345.0),                 // Fuel pressure 345 kPa
            (0x0B, 102.0),                 // MAP 102 kPa
            (0x0C, 2150.0),                // RPM 2150 rpm
            (0x0D, 84.0),                  // Speed 84 km/h
            (0x0E, 14.5),                  // Timing advance 14.5 deg
            (0x0F, 29.0),                  // Intake temp 29 degC
            (0x10, 18.42),                 // MAF 18.42 g/s
            (0x11, 24.0),                  // Throttle 24%
            (0x14, 0.72),                  // O2 S1 0.72 V
            (0x15, 0.68),                  // O2 S2 0.68 V
            (0x1C, 6.0),                   // EOBD
            (0x1F, 1420.0),                // Run time 1420 s
            (0x21, 18.0),                  // Distance w/ MIL 18 km
            (0x22, 240.0),                 // Rail pressure vacuum
            (0x23, 35_400.0),              // Rail gauge pressure 35,400 kPa
            (0x2C, 15.0),                  // Commanded EGR 15%
            (0x2D, -1.5625),               // EGR error
            (0x2E, 22.0),                  // Evap purge 22%
            (0x2F, 68.0),                  // Fuel level 68%
            (0x30, 12.0),                  // Warm-ups 12
            (0x31, 480.0),                 // Distance since clear 480 km
            (0x32, -125.0),                // Evap vapor pressure -125 Pa
            (0x33, 101.0),                 // Baro 101 kPa
            (0x3C, 540.5),                 // Cat temp B1S1
            (0x3D, 535.0),                 // Cat temp B2S1
            (0x3E, 492.0),                 // Cat temp B1S2
            (0x3F, 488.5),                 // Cat temp B2S2
            (0x42, 14.125),                // Control module voltage 14.125 V
            (0x43, 42.0),                  // Absolute load 42%
            (0x44, 1.0),                   // Commanded lambda 1.0
            (0x45, 19.0),                  // Relative throttle 19%
            (0x46, 21.0),                  // Ambient temp 21 degC
            (0x47, 25.0),                  // Abs throttle B
            (0x48, 25.0),                  // Abs throttle C
            (0x49, 28.0),                  // Accel pedal D
            (0x4A, 14.0),                  // Accel pedal E
            (0x4C, 24.0),                  // Commanded throttle
            (0x4D, 14.0),                  // Time with MIL 14 min
            (0x4E, 610.0),                 // Time since clear 610 min
            (0x51, 17.0),                  // Hybrid electric
            (0x52, 10.0),                  // Ethanol 10%
            (0x5A, 22.0),                  // Relative accel pedal
            (0x5B, 82.0),                  // HV Battery Pack Remaining Life 82%
            (0x5C, 94.0),                  // Oil temp 94 degC
            (0x5E, 6.4),                   // Fuel rate 6.4 L/h
            (0x61, 35.0),                  // Driver demand torque 35%
            (0x62, 33.0),                  // Actual torque 33%
            (0x63, 450.0),                 // Reference torque 450 Nm
            (0x67, 89.0),                  // Coolant sensor 1 89 degC
        ];
        for &(pid, phys) in presets {
            if let Some(def) = pid_definition(pid) {
                current_pids.insert(pid, def.encode(phys));
            }
        }

        let mut freeze_frame_pids = BTreeMap::new();
        for &(pid, phys) in &[(0x05u8, 104.0), (0x0C, 3400.0), (0x0D, 112.0), (0x5B, 78.0)] {
            if let Some(def) = pid_definition(pid) {
                freeze_frame_pids.insert(pid, def.encode(phys));
            }
        }

        Self {
            vin: "5YJEV6000TB000600".to_string(),
            calibration_id: "FB_EV600_CAL_021".to_string(),
            ecu_name: "FIELDBENCH-ECM-EV600".to_string(),
            current_pids,
            freeze_frame_pids,
            stored_dtcs: vec![
                parse_obd_dtc("P0A80").unwrap(),
                parse_obd_dtc("P0115").unwrap(),
            ],
            pending_dtcs: vec![parse_obd_dtc("P0A0A").unwrap()],
            permanent_dtcs: vec![parse_obd_dtc("P0AA6").unwrap()],
        }
    }

    pub fn set_pid_physical(&mut self, pid: u8, physical: f64) -> FbResult<()> {
        let def = pid_definition(pid)
            .ok_or_else(|| FbError::Diagnostic(format!("unknown OBD PID 0x{pid:02X}")))?;
        self.current_pids.insert(pid, def.encode(physical));
        Ok(())
    }

    fn supported_mask_for(&self, base: u8) -> [u8; 4] {
        let mut list: Vec<u8> = self.current_pids.keys().copied().collect();
        // Set continuation bit (base + 0x20) if any higher PID exists
        let next_base = base.saturating_add(0x20);
        if next_base <= 0x60 && self.current_pids.keys().any(|&p| p > next_base) {
            list.push(next_base);
        }
        encode_supported_pids_mask(base, &list)
    }

    /// Process a raw SAE J1979 OBD-II request PDU and return the response bytes.
    pub fn process_request(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if req.is_empty() {
            return None;
        }
        match req[0] {
            mode::CURRENT_DATA => {
                if req.len() < 2 {
                    return Some(vec![
                        0x7F,
                        req[0],
                        UdsNrc::IncorrectMessageLengthOrInvalidFormat.code(),
                    ]);
                }
                let mut rsp = vec![0x41];
                let mut any_found = false;
                for &pid in &req[1..] {
                    if is_supported_pids_query(pid) {
                        rsp.push(pid);
                        rsp.extend_from_slice(&self.supported_mask_for(pid));
                        any_found = true;
                    } else if let Some(raw) = self.current_pids.get(&pid) {
                        rsp.push(pid);
                        rsp.extend_from_slice(raw);
                        any_found = true;
                    }
                }
                if !any_found {
                    return Some(vec![0x7F, req[0], UdsNrc::RequestOutOfRange.code()]);
                }
                Some(rsp)
            }
            mode::FREEZE_FRAME => {
                if req.len() != 3 {
                    return Some(vec![
                        0x7F,
                        req[0],
                        UdsNrc::IncorrectMessageLengthOrInvalidFormat.code(),
                    ]);
                }
                let pid = req[1];
                let frame_no = req[2];
                if frame_no != 0x00 {
                    return Some(vec![0x7F, req[0], UdsNrc::RequestOutOfRange.code()]);
                }
                let Some(raw) = self.freeze_frame_pids.get(&pid) else {
                    return Some(vec![0x7F, req[0], UdsNrc::RequestOutOfRange.code()]);
                };
                let mut rsp = vec![0x42, pid, frame_no];
                rsp.extend_from_slice(raw);
                Some(rsp)
            }
            mode::STORED_DTCS => Some(encode_dtc_list_response(0x43, &self.stored_dtcs)),
            mode::CLEAR_DTCS => {
                // SAE J1979: Mode 04 clears stored DTCs, pending DTCs, and freeze-frame data;
                // Permanent DTCs (Mode 0A) are NOT cleared by Mode 04.
                self.stored_dtcs.clear();
                self.pending_dtcs.clear();
                self.freeze_frame_pids.clear();
                Some(vec![0x44])
            }
            mode::PENDING_DTCS => Some(encode_dtc_list_response(0x47, &self.pending_dtcs)),
            mode::PERMANENT_DTCS => Some(encode_dtc_list_response(0x4A, &self.permanent_dtcs)),
            mode::VEHICLE_INFO => {
                if req.len() != 2 {
                    return Some(vec![
                        0x7F,
                        req[0],
                        UdsNrc::IncorrectMessageLengthOrInvalidFormat.code(),
                    ]);
                }
                match req[1] {
                    0x00 => {
                        let mask = encode_supported_pids_mask(0x00, &[0x02, 0x04, 0x0A]);
                        let mut rsp = vec![0x49, 0x00];
                        rsp.extend_from_slice(&mask);
                        Some(rsp)
                    }
                    0x02 => {
                        let mut rsp = vec![0x49, 0x02, 0x01];
                        let mut vin_bytes = self.vin.as_bytes().to_vec();
                        vin_bytes.resize(17, b' ');
                        rsp.extend_from_slice(&vin_bytes[..17]);
                        Some(rsp)
                    }
                    0x04 => {
                        let mut rsp = vec![0x49, 0x04, 0x01];
                        let mut cal_bytes = self.calibration_id.as_bytes().to_vec();
                        cal_bytes.resize(16, 0x00);
                        rsp.extend_from_slice(&cal_bytes[..16]);
                        Some(rsp)
                    }
                    0x0A => {
                        let mut rsp = vec![0x49, 0x0A, 0x01];
                        let mut name_bytes = self.ecu_name.as_bytes().to_vec();
                        name_bytes.resize(20, 0x00);
                        rsp.extend_from_slice(&name_bytes[..20]);
                        Some(rsp)
                    }
                    _ => Some(vec![0x7F, req[0], UdsNrc::RequestOutOfRange.code()]),
                }
            }
            _ => Some(vec![0x7F, req[0], UdsNrc::ServiceNotSupported.code()]),
        }
    }

    /// Convenience helper to query and decode a single Mode 01 PID.
    pub fn query_mode01_pid(&mut self, pid: u8) -> FbResult<ObdDecodedPid> {
        let rsp = self
            .process_request(&[mode::CURRENT_DATA, pid])
            .ok_or_else(|| FbError::Diagnostic("no OBD response".into()))?;
        match decode_obd_response(&rsp)? {
            ObdResponse::CurrentData { mut pids, .. } if !pids.is_empty() => Ok(pids.remove(0)),
            ObdResponse::NegativeResponse { nrc, .. } => Err(FbError::Diagnostic(format!(
                "OBD Mode 01 PID 0x{pid:02X} rejected: NRC 0x{:02X} ({})",
                nrc.code(),
                nrc.name()
            ))),
            other => Err(FbError::Diagnostic(format!(
                "unexpected OBD Mode 01 response: {other:?}"
            ))),
        }
    }
}

fn encode_dtc_list_response(pos_sid: u8, dtcs: &[u16]) -> Vec<u8> {
    let mut rsp = Vec::with_capacity(2 + dtcs.len() * 2);
    rsp.push(pos_sid);
    rsp.push(dtcs.len() as u8);
    for &code in dtcs {
        rsp.extend_from_slice(&code.to_be_bytes());
    }
    rsp
}

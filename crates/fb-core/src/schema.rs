use crate::diag::DiagnosticDatabase;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BusProtocol {
    #[default]
    Can20,
    CanFd,
    J1939,
    Lin,
    SomeIp,
    FlexRay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ByteOrder {
    /// Intel / little-endian (DBC `@1`). `start_bit` is LSB position (`byte * 8 + bit_in_byte`).
    #[default]
    LittleEndian,
    /// Motorola / big-endian sawtooth (DBC `@0`). `start_bit` is MSB position (`byte * 8 + bit_in_byte`).
    BigEndian,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ValueType {
    #[default]
    Unsigned,
    Signed,
    Float32,
    Float64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MuxRole {
    #[default]
    Plain,
    Multiplexor,
    Multiplexed {
        /// Inclusive ranges `(low, high)` of parent multiplexor values where this signal is active.
        mux_values: Vec<(u64, u64)>,
        /// Optional explicit parent multiplexor signal name (for extended multiplexing `SG_MUL_VAL_`).
        parent_mux: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E2eProfile {
    Profile01,
    Profile02,
    Profile04,
    Profile05,
    Profile06,
    Profile07,
    Profile11,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eConfig {
    pub profile: E2eProfile,
    pub data_id: u32,
    #[serde(default)]
    pub data_id_list: Option<Vec<u8>>,
    pub crc_offset_bits: u16,
    pub counter_offset_bits: u16,
    #[serde(default)]
    pub data_length_bytes: Option<u16>,
    #[serde(default = "default_max_delta")]
    pub max_delta_counter: u8,
}

fn default_max_delta() -> u8 {
    1
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AttrValue {
    Int(i64),
    Float(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalDef {
    pub name: String,
    pub start_bit: u16,
    pub bit_length: u16,
    pub byte_order: ByteOrder,
    pub value_type: ValueType,
    pub factor: f64,
    pub offset: f64,
    #[serde(default)]
    pub min: Option<f64>,
    #[serde(default)]
    pub max: Option<f64>,
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub receivers: Vec<String>,
    #[serde(default)]
    pub mux: MuxRole,
    #[serde(default)]
    pub initial_raw: i64,
    #[serde(default)]
    pub value_table: BTreeMap<i64, String>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, AttrValue>,
}

impl SignalDef {
    pub fn new(name: impl Into<String>, start_bit: u16, bit_length: u16) -> Self {
        Self {
            name: name.into(),
            start_bit,
            bit_length,
            byte_order: ByteOrder::LittleEndian,
            value_type: ValueType::Unsigned,
            factor: 1.0,
            offset: 0.0,
            min: None,
            max: None,
            unit: String::new(),
            receivers: Vec::new(),
            mux: MuxRole::Plain,
            initial_raw: 0,
            value_table: BTreeMap::new(),
            comment: None,
            attributes: BTreeMap::new(),
        }
    }

    pub fn raw_bounds(&self) -> (i64, i64) {
        if self.bit_length == 0 {
            return (0, 0);
        }
        match self.value_type {
            ValueType::Unsigned => {
                if self.bit_length >= 63 {
                    (0, i64::MAX)
                } else {
                    (0, (1i64 << self.bit_length) - 1)
                }
            }
            ValueType::Signed => {
                if self.bit_length >= 64 {
                    (i64::MIN, i64::MAX)
                } else if self.bit_length == 1 {
                    (-1, 0)
                } else {
                    let half = 1i64 << (self.bit_length - 1);
                    (-half, half - 1)
                }
            }
            ValueType::Float32 | ValueType::Float64 => (i64::MIN, i64::MAX),
        }
    }

    /// Returns the ordered list of `(byte_index, bit_in_byte)` positions occupied by this signal,
    /// from LSB (index 0) to MSB (index `bit_length - 1`) for LittleEndian, or from MSB (index 0)
    /// to LSB (index `bit_length - 1`) for BigEndian, following exact DBC/ISO 11898 bit ordering.
    pub fn bit_positions(&self) -> Vec<(u8, u8)> {
        let mut out = Vec::with_capacity(self.bit_length as usize);
        if self.bit_length == 0 {
            return out;
        }
        match self.byte_order {
            ByteOrder::LittleEndian => {
                for i in 0..self.bit_length {
                    let pos = self.start_bit as usize + i as usize;
                    out.push(((pos / 8) as u8, (pos % 8) as u8));
                }
            }
            ByteOrder::BigEndian => {
                let mut byte = (self.start_bit / 8) as usize;
                let mut bit = (self.start_bit % 8) as i8;
                for _ in 0..self.bit_length {
                    out.push((byte as u8, bit as u8));
                    if bit == 0 {
                        byte += 1;
                        bit = 7;
                    } else {
                        bit -= 1;
                    }
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MessageDef {
    pub id: u32,
    #[serde(default)]
    pub extended: bool,
    #[serde(default)]
    pub is_fd: bool,
    pub name: String,
    pub dlc: u8,
    #[serde(default)]
    pub transmitter: Option<String>,
    #[serde(default)]
    pub additional_transmitters: Vec<String>,
    #[serde(default)]
    pub cycle_time_ms: Option<u32>,
    #[serde(default)]
    pub signals: Vec<SignalDef>,
    #[serde(default)]
    pub signal_groups: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub e2e: Option<E2eConfig>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, AttrValue>,
}

impl MessageDef {
    pub fn new(id: u32, name: impl Into<String>, dlc: u8) -> Self {
        Self {
            id,
            extended: id > 0x7FF,
            is_fd: dlc > 8,
            name: name.into(),
            dlc,
            transmitter: None,
            additional_transmitters: Vec::new(),
            cycle_time_ms: None,
            signals: Vec::new(),
            signal_groups: BTreeMap::new(),
            e2e: None,
            comment: None,
            attributes: BTreeMap::new(),
        }
    }

    pub fn dbc_raw_id(&self) -> u32 {
        if self.extended {
            self.id | 0x8000_0000
        } else {
            self.id & 0x7FF
        }
    }

    pub fn signal(&self, name: &str) -> Option<&SignalDef> {
        self.signals.iter().find(|s| s.name == name)
    }

    pub fn multiplexor(&self) -> Option<&SignalDef> {
        self.signals
            .iter()
            .find(|s| matches!(s.mux, MuxRole::Multiplexor))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct EcuNode {
    pub name: String,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub tx_messages: Vec<u32>,
    #[serde(default)]
    pub rx_messages: Vec<u32>,
    #[serde(default)]
    pub attributes: BTreeMap<String, AttrValue>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinScheduleEntry {
    pub frame_name: String,
    pub delay_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinScheduleTable {
    pub name: String,
    pub entries: Vec<LinScheduleEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BusDatabase {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub protocol: BusProtocol,
    #[serde(default = "default_nominal_bitrate")]
    pub nominal_bitrate: u32,
    #[serde(default)]
    pub data_bitrate: Option<u32>,
    #[serde(default)]
    pub nodes: BTreeMap<String, EcuNode>,
    #[serde(default)]
    pub messages: Vec<MessageDef>,
    #[serde(default)]
    pub value_tables: BTreeMap<String, BTreeMap<i64, String>>,
    #[serde(default)]
    pub lin_schedules: Vec<LinScheduleTable>,
    #[serde(default)]
    pub diag: DiagnosticDatabase,
    #[serde(default)]
    pub attributes: BTreeMap<String, AttrValue>,
    #[serde(default)]
    pub comment: Option<String>,
}

fn default_nominal_bitrate() -> u32 {
    500_000
}

impl Default for BusDatabase {
    fn default() -> Self {
        Self {
            name: "unnamed".to_string(),
            version: String::new(),
            protocol: BusProtocol::Can20,
            nominal_bitrate: 500_000,
            data_bitrate: None,
            nodes: BTreeMap::new(),
            messages: Vec::new(),
            value_tables: BTreeMap::new(),
            lin_schedules: Vec::new(),
            diag: DiagnosticDatabase::default(),
            attributes: BTreeMap::new(),
            comment: None,
        }
    }
}

impl BusDatabase {
    pub fn find_message(&self, id: u32, extended: bool) -> Option<&MessageDef> {
        self.messages
            .iter()
            .find(|m| m.id == id && m.extended == extended)
    }

    pub fn find_message_by_id_any(&self, id: u32) -> Option<&MessageDef> {
        self.messages.iter().find(|m| m.id == id)
    }

    pub fn find_message_by_name(&self, name: &str) -> Option<&MessageDef> {
        self.messages.iter().find(|m| m.name == name)
    }

    pub fn all_signal_paths(&self) -> Vec<String> {
        let mut out = Vec::new();
        for m in &self.messages {
            for s in &m.signals {
                out.push(format!("{}.{}", m.name, s.name));
            }
        }
        out
    }

    pub fn rebuild_node_links(&mut self) {
        for node in self.nodes.values_mut() {
            node.tx_messages.clear();
            node.rx_messages.clear();
        }
        for msg in &self.messages {
            if let Some(tx) = &msg.transmitter {
                let entry = self.nodes.entry(tx.clone()).or_insert_with(|| EcuNode {
                    name: tx.clone(),
                    ..Default::default()
                });
                if !entry.tx_messages.contains(&msg.id) {
                    entry.tx_messages.push(msg.id);
                }
            }
            for sig in &msg.signals {
                for rx in &sig.receivers {
                    if rx == "Vector__XXX" {
                        continue;
                    }
                    let entry = self.nodes.entry(rx.clone()).or_insert_with(|| EcuNode {
                        name: rx.clone(),
                        ..Default::default()
                    });
                    if !entry.rx_messages.contains(&msg.id) {
                        entry.rx_messages.push(msg.id);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn motorola_and_intel_bit_positions_follow_dbc_sawtooth() {
        let mut s_be = SignalDef::new("Moto12", 7, 12);
        s_be.byte_order = ByteOrder::BigEndian;
        let pos = s_be.bit_positions();
        assert_eq!(pos.len(), 12);
        assert_eq!(pos[0], (0, 7));
        assert_eq!(pos[7], (0, 0));
        assert_eq!(pos[8], (1, 7));
        assert_eq!(pos[11], (1, 4));

        let s_le = SignalDef::new("Intel12", 4, 12);
        let pos_le = s_le.bit_positions();
        assert_eq!(pos_le.len(), 12);
        assert_eq!(pos_le[0], (0, 4));
        assert_eq!(pos_le[3], (0, 7));
        assert_eq!(pos_le[4], (1, 0));
        assert_eq!(pos_le[11], (1, 7));
    }

    #[test]
    fn raw_bounds_cover_signed_and_unsigned_edges() {
        let mut s = SignalDef::new("S8", 0, 8);
        assert_eq!(s.raw_bounds(), (0, 255));
        s.value_type = ValueType::Signed;
        assert_eq!(s.raw_bounds(), (-128, 127));
        s.bit_length = 1;
        assert_eq!(s.raw_bounds(), (-1, 0));
    }
}

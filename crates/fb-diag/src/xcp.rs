//! ASAM MCD-1 XCP-on-CAN Calibration & Dynamic DAQ/ODT Measurement Engine.
//!
//! Implements XCP 1.x Master & Virtual Slave with full calibration RAM access (`SET_MTA`,
//! `UPLOAD`, `SHORT_UPLOAD`, `DOWNLOAD`, `BUILD_CHECKSUM`), dynamic DAQ list allocation
//! (`FREE_DAQ`, `ALLOC_DAQ`, `ALLOC_ODT`, `ALLOC_ODT_ENTRY`, `SET_DAQ_PTR`, `WRITE_DAQ`,
//! `SET_DAQ_LIST_MODE`, `START_STOP_DAQ_LIST`, `START_STOP_SYNCH`), and cyclic DAQ DTO
//! `BusFrame` streaming.

use crate::uds_pdu::crc32_ieee;
use fb_core::{BusFrame, FbError, FbResult, FrameDir};
use serde::{Deserialize, Serialize};

/// ASAM MCD-1 XCP Command Codes (CRO byte 0).
pub mod xcp_cmd {
    pub const CONNECT: u8 = 0xFF;
    pub const DISCONNECT: u8 = 0xFE;
    pub const GET_STATUS: u8 = 0xFD;
    pub const SYNCH: u8 = 0xFC;
    pub const GET_COMM_MODE_INFO: u8 = 0xFB;

    pub const SET_MTA: u8 = 0xF6;
    pub const UPLOAD: u8 = 0xF5;
    pub const SHORT_UPLOAD: u8 = 0xF4;
    pub const BUILD_CHECKSUM: u8 = 0xF3;
    pub const DOWNLOAD: u8 = 0xF0;

    pub const SET_DAQ_PTR: u8 = 0xE2;
    pub const WRITE_DAQ: u8 = 0xE1;
    pub const SET_DAQ_LIST_MODE: u8 = 0xE0;
    pub const START_STOP_DAQ_LIST: u8 = 0xDE;
    pub const START_STOP_SYNCH: u8 = 0xDD;
    pub const FREE_DAQ: u8 = 0xD6;
    pub const ALLOC_DAQ: u8 = 0xD5;
    pub const ALLOC_ODT: u8 = 0xD4;
    pub const ALLOC_ODT_ENTRY: u8 = 0xD3;
}

/// XCP Packet Identification bytes (DTO byte 0).
pub mod xcp_pid {
    pub const RES: u8 = 0xFF;
    pub const ERR: u8 = 0xFE;
    pub const EV: u8 = 0xFD;
    pub const SERV: u8 = 0xFC;
}

/// ASAM MCD-1 XCP Error Codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum XcpError {
    CmdSynch = 0x00,
    CmdBusy = 0x10,
    DaqActive = 0x11,
    PgmActive = 0x12,
    CmdUnknown = 0x20,
    CmdSyntax = 0x21,
    OutOfRange = 0x22,
    WriteProtected = 0x23,
    AccessDenied = 0x24,
    AccessLocked = 0x25,
    PageNotValid = 0x26,
    ModeNotValid = 0x27,
    SegmentNotValid = 0x28,
    Sequence = 0x29,
    DaqConfig = 0x2A,
    MemoryOverflow = 0x30,
    Generic = 0x31,
    Verify = 0x32,
}

impl XcpError {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::CmdSynch),
            0x10 => Some(Self::CmdBusy),
            0x11 => Some(Self::DaqActive),
            0x12 => Some(Self::PgmActive),
            0x20 => Some(Self::CmdUnknown),
            0x21 => Some(Self::CmdSyntax),
            0x22 => Some(Self::OutOfRange),
            0x23 => Some(Self::WriteProtected),
            0x24 => Some(Self::AccessDenied),
            0x25 => Some(Self::AccessLocked),
            0x26 => Some(Self::PageNotValid),
            0x27 => Some(Self::ModeNotValid),
            0x28 => Some(Self::SegmentNotValid),
            0x29 => Some(Self::Sequence),
            0x2A => Some(Self::DaqConfig),
            0x30 => Some(Self::MemoryOverflow),
            0x31 => Some(Self::Generic),
            0x32 => Some(Self::Verify),
            _ => None,
        }
    }
}

/// ASAM MCD-1 XCP Checksum Algorithm Identifier (`BUILD_CHECKSUM` response byte 1).
pub const XCP_CHECKSUM_CRC32: u8 = 0x09;

/// Resource capability flags reported by `CONNECT`.
pub mod xcp_resource {
    pub const CAL_PAG: u8 = 0x01;
    pub const DAQ: u8 = 0x04;
    pub const STIM: u8 = 0x08;
    pub const PGM: u8 = 0x10;
}

/// Session status flags reported by `GET_STATUS`.
pub mod xcp_session_status {
    pub const STORE_CAL_REQ: u8 = 0x01;
    pub const STORE_DAQ_REQ: u8 = 0x04;
    pub const CLEAR_DAQ_REQ: u8 = 0x08;
    pub const DAQ_RUNNING: u8 = 0x40;
    pub const RESUME: u8 = 0x80;
}

/// Single ODT entry pointing to a calibration/measurement variable in slave RAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OdtEntry {
    pub bit_offset: u8,
    pub size: u8,
    pub addr_ext: u8,
    pub address: u32,
}

/// Single Object Descriptor Table (ODT) corresponding to one DAQ DTO frame PID.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Odt {
    pub pid: u8,
    pub entries: Vec<OdtEntry>,
}

/// Dynamic DAQ List composed of one or more ODTs bound to an ECU event channel.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DaqList {
    pub odts: Vec<Odt>,
    pub mode: u8,
    pub event_channel: u16,
    pub prescaler: u8,
    pub priority: u8,
    pub selected: bool,
    pub running: bool,
    pub event_counter: u32,
}

/// Slave capabilities returned by `CONNECT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcpConnectInfo {
    pub resource: u8,
    pub comm_mode_basic: u8,
    pub max_cto: u8,
    pub max_dto: u16,
    pub protocol_version: u8,
    pub transport_version: u8,
}

/// Slave status returned by `GET_STATUS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcpStatus {
    pub session_status: u8,
    pub resource_protection: u8,
    pub session_config_id: u16,
}

/// Slave comm mode info returned by `GET_COMM_MODE_INFO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcpCommModeInfo {
    pub comm_mode_optional: u8,
    pub max_bs: u8,
    pub min_st: u8,
    pub queue_size: u8,
    pub xcp_driver_version: u8,
}

/// Decoded DAQ measurement DTO frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedDaqDto {
    pub timestamp_ns: u64,
    pub pid: u8,
    pub data: Vec<u8>,
}

/// Virtual ASAM MCD-1 XCP-on-CAN Slave with 64 KB calibration RAM and dynamic DAQ engine.
pub struct XcpSlave {
    pub cro_id: u32,
    pub dto_id: u32,
    pub max_cto: u8,
    pub max_dto: u16,
    pub can_fd: bool,
    pub channel: u8,
    pub base_addr: u32,
    pub ram: Vec<u8>,

    connected: bool,
    mta_addr: u32,
    mta_ext: u8,
    session_config_id: u16,
    daq_lists: Vec<DaqList>,
    daq_ptr: Option<(u16, u8, u8)>,
    next_absolute_pid: u8,
}

impl XcpSlave {
    /// Create a Classic CAN XCP Slave (`CRO 0x554 / DTO 0x555`, 8-byte CTO/DTO, 64 KB RAM at `0x2000_0000`).
    pub fn new(cro_id: u32, dto_id: u32, base_addr: u32, ram_size: usize) -> Self {
        Self {
            cro_id,
            dto_id,
            max_cto: 8,
            max_dto: 8,
            can_fd: false,
            channel: 0,
            base_addr,
            ram: vec![0u8; ram_size],
            connected: false,
            mta_addr: base_addr,
            mta_ext: 0,
            session_config_id: 0x0100,
            daq_lists: Vec::new(),
            daq_ptr: None,
            next_absolute_pid: 0,
        }
    }

    /// Create a CAN-FD XCP Slave (`max_cto = 64`, `max_dto = 64`).
    pub fn can_fd(cro_id: u32, dto_id: u32, base_addr: u32, ram_size: usize) -> Self {
        let mut s = Self::new(cro_id, dto_id, base_addr, ram_size);
        s.max_cto = 64;
        s.max_dto = 64;
        s.can_fd = true;
        s
    }

    /// Preconfigured EV600 Calibration Slave (`CRO 0x554`, `DTO 0x555`, 64 KB RAM at `0x2000_0000`)
    /// with realistic calibration maps and measurement variables seeded in RAM.
    pub fn ev600_cal() -> Self {
        let mut slave = Self::new(0x554, 0x555, 0x2000_0000, 64 * 1024);
        // Seed live measurement variables at known offsets:
        // 0x2000_0000: u16 MotorRPM (LE) = 2400
        // 0x2000_0002: i16 TorqueNm_x10 (LE) = 1850 (185.0 Nm)
        // 0x2000_0004: u16 DcBusV_x10 (LE) = 3965 (396.5 V)
        // 0x2000_0006: u8  IgbtTempC = 64
        slave.write_ram(0x2000_0000, &2400u16.to_le_bytes());
        slave.write_ram(0x2000_0002, &1850i16.to_le_bytes());
        slave.write_ram(0x2000_0004, &3965u16.to_le_bytes());
        slave.write_ram(0x2000_0006, &[64u8]);
        // Seed calibration map at 0x2000_0100 (16x u16 torque curve)
        for i in 0..16u16 {
            let val = 100u16 + i * 25;
            slave.write_ram(0x2000_0100 + (i as u32) * 2, &val.to_le_bytes());
        }
        slave
    }

    pub fn is_connected(&self) -> bool {
        self.connected
    }

    pub fn mta(&self) -> (u8, u32) {
        (self.mta_ext, self.mta_addr)
    }

    pub fn is_daq_running(&self) -> bool {
        self.daq_lists.iter().any(|l| l.running)
    }

    pub fn daq_lists(&self) -> &[DaqList] {
        &self.daq_lists
    }

    /// Directly write into slave calibration/measurement RAM (for test/plant simulation updates).
    pub fn write_ram(&mut self, addr: u32, data: &[u8]) -> bool {
        let Some(off) = addr.checked_sub(self.base_addr) else {
            return false;
        };
        let off = off as usize;
        if off.saturating_add(data.len()) > self.ram.len() {
            return false;
        }
        self.ram[off..off + data.len()].copy_from_slice(data);
        true
    }

    /// Directly read from slave calibration/measurement RAM.
    pub fn read_ram(&self, addr: u32, len: usize) -> Option<&[u8]> {
        let off = addr.checked_sub(self.base_addr)? as usize;
        let end = off.checked_add(len)?;
        if end > self.ram.len() {
            return None;
        }
        Some(&self.ram[off..end])
    }

    fn err(e: XcpError) -> Vec<u8> {
        vec![xcp_pid::ERR, e as u8]
    }

    /// Process one XCP CRO command payload and return the DTO response bytes.
    pub fn process_cro(&mut self, cro: &[u8]) -> Vec<u8> {
        if cro.is_empty() {
            return Self::err(XcpError::CmdSyntax);
        }
        let cmd = cro[0];

        // CONNECT and SYNCH work regardless of connection state; other commands require CONNECT.
        if cmd == xcp_cmd::CONNECT {
            if cro.len() < 2 {
                return Self::err(XcpError::CmdSyntax);
            }
            let mode = cro[1];
            if mode > 1 {
                return Self::err(XcpError::OutOfRange);
            }
            self.connected = true;
            let dto_bytes = self.max_dto.to_le_bytes();
            return vec![
                xcp_pid::RES,
                xcp_resource::CAL_PAG | xcp_resource::DAQ,
                0x00, // Intel (little-endian), address granularity = 1 byte
                self.max_cto,
                dto_bytes[0],
                dto_bytes[1],
                0x01, // XCP Protocol layer v1
                0x01, // XCP Transport layer v1
            ];
        }

        if cmd == xcp_cmd::SYNCH {
            // ASAM MCD-1 XCP §7.5.1.4: SYNCH always answers with ERR_CMD_SYNCH (0xFE 0x00).
            return Self::err(XcpError::CmdSynch);
        }

        if !self.connected {
            return Self::err(XcpError::AccessDenied);
        }

        match cmd {
            xcp_cmd::DISCONNECT => {
                self.connected = false;
                for list in &mut self.daq_lists {
                    list.running = false;
                    list.selected = false;
                }
                vec![xcp_pid::RES]
            }
            xcp_cmd::GET_STATUS => {
                let mut status = 0u8;
                if self.is_daq_running() {
                    status |= xcp_session_status::DAQ_RUNNING;
                }
                let cfg = self.session_config_id.to_le_bytes();
                vec![xcp_pid::RES, status, 0x00, 0x00, cfg[0], cfg[1]]
            }
            xcp_cmd::GET_COMM_MODE_INFO => {
                vec![
                    xcp_pid::RES,
                    0x00, // reserved
                    0x01, // MASTER_BLOCK_MODE optional flag
                    0x00, // reserved
                    0x10, // MAX_BS
                    0x00, // MIN_ST
                    0x00, // QUEUE_SIZE
                    0x10, // XCP Driver Version 1.0
                ]
            }
            xcp_cmd::SET_MTA => {
                if cro.len() < 8 {
                    return Self::err(XcpError::CmdSyntax);
                }
                self.mta_ext = cro[3];
                self.mta_addr = u32::from_le_bytes([cro[4], cro[5], cro[6], cro[7]]);
                vec![xcp_pid::RES]
            }
            xcp_cmd::UPLOAD => {
                if cro.len() < 2 {
                    return Self::err(XcpError::CmdSyntax);
                }
                let count = cro[1] as usize;
                if count == 0 || count + 1 > self.max_cto as usize {
                    return Self::err(XcpError::OutOfRange);
                }
                let Some(slice) = self.read_ram(self.mta_addr, count) else {
                    return Self::err(XcpError::OutOfRange);
                };
                let mut rsp = Vec::with_capacity(1 + count);
                rsp.push(xcp_pid::RES);
                rsp.extend_from_slice(slice);
                self.mta_addr = self.mta_addr.wrapping_add(count as u32);
                rsp
            }
            xcp_cmd::SHORT_UPLOAD => {
                if cro.len() < 8 {
                    return Self::err(XcpError::CmdSyntax);
                }
                let count = cro[1] as usize;
                if count == 0 || count + 1 > self.max_cto as usize {
                    return Self::err(XcpError::OutOfRange);
                }
                let ext = cro[3];
                let addr = u32::from_le_bytes([cro[4], cro[5], cro[6], cro[7]]);
                let Some(slice) = self.read_ram(addr, count) else {
                    return Self::err(XcpError::OutOfRange);
                };
                let mut rsp = Vec::with_capacity(1 + count);
                rsp.push(xcp_pid::RES);
                rsp.extend_from_slice(slice);
                self.mta_ext = ext;
                self.mta_addr = addr.wrapping_add(count as u32);
                rsp
            }
            xcp_cmd::DOWNLOAD => {
                if cro.len() < 2 {
                    return Self::err(XcpError::CmdSyntax);
                }
                let count = cro[1] as usize;
                if count == 0 || count + 2 > self.max_cto as usize || cro.len() < 2 + count {
                    return Self::err(XcpError::OutOfRange);
                }
                if !self.write_ram(self.mta_addr, &cro[2..2 + count]) {
                    return Self::err(XcpError::OutOfRange);
                }
                self.mta_addr = self.mta_addr.wrapping_add(count as u32);
                vec![xcp_pid::RES]
            }
            xcp_cmd::BUILD_CHECKSUM => {
                if cro.len() < 8 {
                    return Self::err(XcpError::CmdSyntax);
                }
                let block_size = u32::from_le_bytes([cro[4], cro[5], cro[6], cro[7]]) as usize;
                if block_size == 0 {
                    return Self::err(XcpError::OutOfRange);
                }
                let Some(slice) = self.read_ram(self.mta_addr, block_size) else {
                    return Self::err(XcpError::OutOfRange);
                };
                let crc = crc32_ieee(slice);
                self.mta_addr = self.mta_addr.wrapping_add(block_size as u32);
                let crc_le = crc.to_le_bytes();
                vec![
                    xcp_pid::RES,
                    XCP_CHECKSUM_CRC32,
                    0x00,
                    0x00,
                    crc_le[0],
                    crc_le[1],
                    crc_le[2],
                    crc_le[3],
                ]
            }
            xcp_cmd::FREE_DAQ => {
                self.daq_lists.clear();
                self.daq_ptr = None;
                self.next_absolute_pid = 0;
                vec![xcp_pid::RES]
            }
            xcp_cmd::ALLOC_DAQ => {
                if cro.len() < 4 {
                    return Self::err(XcpError::CmdSyntax);
                }
                if !self.daq_lists.is_empty() {
                    return Self::err(XcpError::Sequence);
                }
                let count = u16::from_le_bytes([cro[2], cro[3]]) as usize;
                if count == 0 || count > 32 {
                    return Self::err(XcpError::MemoryOverflow);
                }
                self.daq_lists = (0..count).map(|_| DaqList::default()).collect();
                vec![xcp_pid::RES]
            }
            xcp_cmd::ALLOC_ODT => {
                if cro.len() < 5 {
                    return Self::err(XcpError::CmdSyntax);
                }
                let list_idx = u16::from_le_bytes([cro[2], cro[3]]) as usize;
                let odt_count = cro[4] as usize;
                let Some(list) = self.daq_lists.get_mut(list_idx) else {
                    return Self::err(XcpError::OutOfRange);
                };
                if odt_count == 0 || (self.next_absolute_pid as usize) + odt_count > 0xFB {
                    return Self::err(XcpError::MemoryOverflow);
                }
                list.odts.clear();
                for _ in 0..odt_count {
                    list.odts.push(Odt {
                        pid: self.next_absolute_pid,
                        entries: Vec::new(),
                    });
                    self.next_absolute_pid = self.next_absolute_pid.saturating_add(1);
                }
                vec![xcp_pid::RES]
            }
            xcp_cmd::ALLOC_ODT_ENTRY => {
                if cro.len() < 6 {
                    return Self::err(XcpError::CmdSyntax);
                }
                let list_idx = u16::from_le_bytes([cro[2], cro[3]]) as usize;
                let odt_idx = cro[4] as usize;
                let entry_count = cro[5] as usize;
                let Some(list) = self.daq_lists.get_mut(list_idx) else {
                    return Self::err(XcpError::OutOfRange);
                };
                let Some(odt) = list.odts.get_mut(odt_idx) else {
                    return Self::err(XcpError::OutOfRange);
                };
                if entry_count == 0 || entry_count > (self.max_dto as usize - 1) {
                    return Self::err(XcpError::MemoryOverflow);
                }
                odt.entries = vec![OdtEntry::default(); entry_count];
                vec![xcp_pid::RES]
            }
            xcp_cmd::SET_DAQ_PTR => {
                if cro.len() < 6 {
                    return Self::err(XcpError::CmdSyntax);
                }
                let list_idx = u16::from_le_bytes([cro[2], cro[3]]);
                let odt_idx = cro[4];
                let entry_idx = cro[5];
                let valid = self
                    .daq_lists
                    .get(list_idx as usize)
                    .and_then(|l| l.odts.get(odt_idx as usize))
                    .and_then(|o| o.entries.get(entry_idx as usize))
                    .is_some();
                if !valid {
                    return Self::err(XcpError::OutOfRange);
                }
                self.daq_ptr = Some((list_idx, odt_idx, entry_idx));
                vec![xcp_pid::RES]
            }
            xcp_cmd::WRITE_DAQ => {
                if cro.len() < 8 {
                    return Self::err(XcpError::CmdSyntax);
                }
                let Some((list_idx, odt_idx, entry_idx)) = self.daq_ptr else {
                    return Self::err(XcpError::Sequence);
                };
                let bit_offset = cro[1];
                let size = cro[2];
                let addr_ext = cro[3];
                let address = u32::from_le_bytes([cro[4], cro[5], cro[6], cro[7]]);

                if size == 0 || self.read_ram(address, size as usize).is_none() {
                    return Self::err(XcpError::OutOfRange);
                }
                let Some(odt) = self
                    .daq_lists
                    .get_mut(list_idx as usize)
                    .and_then(|l| l.odts.get_mut(odt_idx as usize))
                else {
                    return Self::err(XcpError::OutOfRange);
                };
                if (entry_idx as usize) >= odt.entries.len() {
                    return Self::err(XcpError::OutOfRange);
                }
                // Check total ODT byte count does not exceed max_dto - 1
                let other_bytes: usize = odt
                    .entries
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i != entry_idx as usize)
                    .map(|(_, e)| e.size as usize)
                    .sum();
                if other_bytes + (size as usize) > (self.max_dto as usize - 1) {
                    return Self::err(XcpError::DaqConfig);
                }
                odt.entries[entry_idx as usize] = OdtEntry {
                    bit_offset,
                    size,
                    addr_ext,
                    address,
                };
                // Auto-increment ODT entry pointer per ASAM XCP §7.5.4.7
                if (entry_idx as usize + 1) < odt.entries.len() {
                    self.daq_ptr = Some((list_idx, odt_idx, entry_idx + 1));
                } else {
                    self.daq_ptr = None;
                }
                vec![xcp_pid::RES]
            }
            xcp_cmd::SET_DAQ_LIST_MODE => {
                if cro.len() < 8 {
                    return Self::err(XcpError::CmdSyntax);
                }
                let mode = cro[1];
                let list_idx = u16::from_le_bytes([cro[2], cro[3]]) as usize;
                let event_channel = u16::from_le_bytes([cro[4], cro[5]]);
                let prescaler = cro[6].max(1);
                let priority = cro[7];
                let Some(list) = self.daq_lists.get_mut(list_idx) else {
                    return Self::err(XcpError::OutOfRange);
                };
                list.mode = mode;
                list.event_channel = event_channel;
                list.prescaler = prescaler;
                list.priority = priority;
                vec![xcp_pid::RES]
            }
            xcp_cmd::START_STOP_DAQ_LIST => {
                if cro.len() < 4 {
                    return Self::err(XcpError::CmdSyntax);
                }
                let mode = cro[1];
                let list_idx = u16::from_le_bytes([cro[2], cro[3]]) as usize;
                let Some(list) = self.daq_lists.get_mut(list_idx) else {
                    return Self::err(XcpError::OutOfRange);
                };
                let first_pid = list.odts.first().map(|o| o.pid).unwrap_or(0);
                match mode {
                    0x00 => {
                        list.running = false;
                        list.selected = false;
                    }
                    0x01 => {
                        list.running = true;
                        list.event_counter = 0;
                    }
                    0x02 => {
                        list.selected = true;
                    }
                    _ => return Self::err(XcpError::ModeNotValid),
                }
                vec![xcp_pid::RES, first_pid]
            }
            xcp_cmd::START_STOP_SYNCH => {
                if cro.len() < 2 {
                    return Self::err(XcpError::CmdSyntax);
                }
                match cro[1] {
                    0x00 => {
                        for l in &mut self.daq_lists {
                            l.running = false;
                            l.selected = false;
                        }
                    }
                    0x01 => {
                        for l in &mut self.daq_lists {
                            if l.selected {
                                l.running = true;
                                l.selected = false;
                                l.event_counter = 0;
                            }
                        }
                    }
                    0x02 => {
                        for l in &mut self.daq_lists {
                            if l.selected {
                                l.running = false;
                                l.selected = false;
                            }
                        }
                    }
                    _ => return Self::err(XcpError::ModeNotValid),
                }
                vec![xcp_pid::RES]
            }
            _ => Self::err(XcpError::CmdUnknown),
        }
    }

    /// Trigger one cyclic ECU DAQ event channel tick at `timestamp_ns`, sampling all running
    /// DAQ lists bound to `event_channel` (honoring each list's `prescaler`) and emitting
    /// authentic XCP DAQ DTO `BusFrame`s on `self.dto_id`.
    pub fn sample_daq_event(&mut self, event_channel: u16, timestamp_ns: u64) -> Vec<BusFrame> {
        let mut frames = Vec::new();
        let dto_id = self.dto_id;
        let can_fd = self.can_fd;
        let channel = self.channel;
        let base_addr = self.base_addr;
        let ram = &self.ram;

        for list in &mut self.daq_lists {
            if !list.running || list.event_channel != event_channel {
                continue;
            }
            let prescaler = list.prescaler.max(1) as u32;
            let fire = list.event_counter.is_multiple_of(prescaler);
            list.event_counter = list.event_counter.wrapping_add(1);
            if !fire {
                continue;
            }
            for odt in &list.odts {
                let mut payload = Vec::with_capacity(self.max_dto as usize);
                payload.push(odt.pid);
                for entry in &odt.entries {
                    if entry.size == 0 {
                        continue;
                    }
                    if let Some(off) = entry.address.checked_sub(base_addr) {
                        let start = off as usize;
                        let end = start.saturating_add(entry.size as usize);
                        if end <= ram.len() {
                            payload.extend_from_slice(&ram[start..end]);
                        }
                    }
                }
                let mut f = if can_fd {
                    BusFrame::can_fd(timestamp_ns, channel, dto_id, false, true, &payload)
                } else {
                    BusFrame::can(timestamp_ns, channel, dto_id, &payload)
                };
                f.dir = FrameDir::Rx;
                frames.push(f);
            }
        }
        frames
    }
}

/// High-level ASAM MCD-1 XCP Master driving an `XcpSlave` with optional CAN wire-frame capture.
pub struct XcpMaster {
    pub max_cto: u8,
    pub max_dto: u16,
    pub wire_frames: Vec<BusFrame>,
    now_ns: u64,
}

impl Default for XcpMaster {
    fn default() -> Self {
        Self::new()
    }
}

impl XcpMaster {
    pub fn new() -> Self {
        Self {
            max_cto: 8,
            max_dto: 8,
            wire_frames: Vec::new(),
            now_ns: 0,
        }
    }

    fn exchange(&mut self, slave: &mut XcpSlave, cro: &[u8]) -> FbResult<Vec<u8>> {
        let mut tx = if slave.can_fd {
            BusFrame::can_fd(self.now_ns, slave.channel, slave.cro_id, false, true, cro)
        } else {
            BusFrame::can(self.now_ns, slave.channel, slave.cro_id, cro)
        };
        tx.dir = FrameDir::Tx;
        self.wire_frames.push(tx);
        self.now_ns = self.now_ns.saturating_add(200_000);

        let rsp = slave.process_cro(cro);
        let mut rx = if slave.can_fd {
            BusFrame::can_fd(self.now_ns, slave.channel, slave.dto_id, false, true, &rsp)
        } else {
            BusFrame::can(self.now_ns, slave.channel, slave.dto_id, &rsp)
        };
        rx.dir = FrameDir::Rx;
        self.wire_frames.push(rx);
        self.now_ns = self.now_ns.saturating_add(200_000);

        if rsp.first() == Some(&xcp_pid::ERR) {
            let code = rsp.get(1).copied().unwrap_or(0x31);
            let err = XcpError::from_u8(code).unwrap_or(XcpError::Generic);
            return Err(FbError::Diagnostic(format!(
                "XCP ERR 0x{code:02X} ({err:?}) for CMD 0x{:02X}",
                cro.first().copied().unwrap_or(0)
            )));
        }
        if rsp.first() != Some(&xcp_pid::RES) {
            return Err(FbError::Diagnostic(format!(
                "unexpected XCP response PID 0x{:02X}",
                rsp.first().copied().unwrap_or(0)
            )));
        }
        Ok(rsp)
    }

    pub fn connect(&mut self, slave: &mut XcpSlave) -> FbResult<XcpConnectInfo> {
        let rsp = self.exchange(slave, &[xcp_cmd::CONNECT, 0x00])?;
        if rsp.len() < 8 {
            return Err(FbError::Diagnostic("truncated XCP CONNECT response".into()));
        }
        let info = XcpConnectInfo {
            resource: rsp[1],
            comm_mode_basic: rsp[2],
            max_cto: rsp[3],
            max_dto: u16::from_le_bytes([rsp[4], rsp[5]]),
            protocol_version: rsp[6],
            transport_version: rsp[7],
        };
        self.max_cto = info.max_cto;
        self.max_dto = info.max_dto;
        Ok(info)
    }

    pub fn disconnect(&mut self, slave: &mut XcpSlave) -> FbResult<()> {
        self.exchange(slave, &[xcp_cmd::DISCONNECT])?;
        Ok(())
    }

    pub fn get_status(&mut self, slave: &mut XcpSlave) -> FbResult<XcpStatus> {
        let rsp = self.exchange(slave, &[xcp_cmd::GET_STATUS])?;
        if rsp.len() < 6 {
            return Err(FbError::Diagnostic(
                "truncated XCP GET_STATUS response".into(),
            ));
        }
        Ok(XcpStatus {
            session_status: rsp[1],
            resource_protection: rsp[2],
            session_config_id: u16::from_le_bytes([rsp[4], rsp[5]]),
        })
    }

    /// Send `SYNCH (0xFC)` and confirm slave answers with `ERR_CMD_SYNCH (0xFE 0x00)`.
    pub fn synch(&mut self, slave: &mut XcpSlave) -> FbResult<()> {
        let rsp = slave.process_cro(&[xcp_cmd::SYNCH]);
        if rsp == [xcp_pid::ERR, XcpError::CmdSynch as u8] {
            Ok(())
        } else {
            Err(FbError::Diagnostic(format!(
                "XCP SYNCH expected [FE, 00], got {rsp:02X?}"
            )))
        }
    }

    pub fn get_comm_mode_info(&mut self, slave: &mut XcpSlave) -> FbResult<XcpCommModeInfo> {
        let rsp = self.exchange(slave, &[xcp_cmd::GET_COMM_MODE_INFO])?;
        if rsp.len() < 8 {
            return Err(FbError::Diagnostic(
                "truncated XCP GET_COMM_MODE_INFO response".into(),
            ));
        }
        Ok(XcpCommModeInfo {
            comm_mode_optional: rsp[2],
            max_bs: rsp[4],
            min_st: rsp[5],
            queue_size: rsp[6],
            xcp_driver_version: rsp[7],
        })
    }

    pub fn set_mta(&mut self, slave: &mut XcpSlave, addr: u32, addr_ext: u8) -> FbResult<()> {
        let a = addr.to_le_bytes();
        self.exchange(
            slave,
            &[
                xcp_cmd::SET_MTA,
                0x00,
                0x00,
                addr_ext,
                a[0],
                a[1],
                a[2],
                a[3],
            ],
        )?;
        Ok(())
    }

    pub fn upload(&mut self, slave: &mut XcpSlave, count: u8) -> FbResult<Vec<u8>> {
        let rsp = self.exchange(slave, &[xcp_cmd::UPLOAD, count])?;
        Ok(rsp[1..].to_vec())
    }

    pub fn short_upload(
        &mut self,
        slave: &mut XcpSlave,
        addr: u32,
        addr_ext: u8,
        count: u8,
    ) -> FbResult<Vec<u8>> {
        let a = addr.to_le_bytes();
        let rsp = self.exchange(
            slave,
            &[
                xcp_cmd::SHORT_UPLOAD,
                count,
                0x00,
                addr_ext,
                a[0],
                a[1],
                a[2],
                a[3],
            ],
        )?;
        Ok(rsp[1..].to_vec())
    }

    pub fn download(&mut self, slave: &mut XcpSlave, data: &[u8]) -> FbResult<()> {
        let mut cro = Vec::with_capacity(2 + data.len());
        cro.push(xcp_cmd::DOWNLOAD);
        cro.push(data.len() as u8);
        cro.extend_from_slice(data);
        self.exchange(slave, &cro)?;
        Ok(())
    }

    /// Read an arbitrary-length memory region using `SET_MTA` + chunked `UPLOAD`.
    pub fn read_memory(
        &mut self,
        slave: &mut XcpSlave,
        addr: u32,
        len: usize,
    ) -> FbResult<Vec<u8>> {
        self.set_mta(slave, addr, 0)?;
        let chunk_cap = (self.max_cto as usize).saturating_sub(1).max(1);
        let mut out = Vec::with_capacity(len);
        let mut remaining = len;
        while remaining > 0 {
            let take = remaining.min(chunk_cap) as u8;
            let part = self.upload(slave, take)?;
            out.extend_from_slice(&part);
            remaining -= take as usize;
        }
        Ok(out)
    }

    /// Write an arbitrary-length memory region using `SET_MTA` + chunked `DOWNLOAD`.
    pub fn write_memory(&mut self, slave: &mut XcpSlave, addr: u32, data: &[u8]) -> FbResult<()> {
        self.set_mta(slave, addr, 0)?;
        let chunk_cap = (self.max_cto as usize).saturating_sub(2).max(1);
        for chunk in data.chunks(chunk_cap) {
            self.download(slave, chunk)?;
        }
        Ok(())
    }

    /// Compute slave-side checksum (`SET_MTA` + `BUILD_CHECKSUM`), returning `(checksum_type, checksum)`.
    pub fn build_checksum(
        &mut self,
        slave: &mut XcpSlave,
        addr: u32,
        block_size: u32,
    ) -> FbResult<(u8, u32)> {
        self.set_mta(slave, addr, 0)?;
        let b = block_size.to_le_bytes();
        let rsp = self.exchange(
            slave,
            &[
                xcp_cmd::BUILD_CHECKSUM,
                0x00,
                0x00,
                0x00,
                b[0],
                b[1],
                b[2],
                b[3],
            ],
        )?;
        if rsp.len() < 8 {
            return Err(FbError::Diagnostic(
                "truncated XCP BUILD_CHECKSUM response".into(),
            ));
        }
        let checksum_type = rsp[1];
        let checksum = u32::from_le_bytes([rsp[4], rsp[5], rsp[6], rsp[7]]);
        Ok((checksum_type, checksum))
    }

    pub fn free_daq(&mut self, slave: &mut XcpSlave) -> FbResult<()> {
        self.exchange(slave, &[xcp_cmd::FREE_DAQ])?;
        Ok(())
    }

    pub fn alloc_daq(&mut self, slave: &mut XcpSlave, count: u16) -> FbResult<()> {
        let c = count.to_le_bytes();
        self.exchange(slave, &[xcp_cmd::ALLOC_DAQ, 0x00, c[0], c[1]])?;
        Ok(())
    }

    pub fn alloc_odt(
        &mut self,
        slave: &mut XcpSlave,
        daq_list: u16,
        odt_count: u8,
    ) -> FbResult<()> {
        let l = daq_list.to_le_bytes();
        self.exchange(slave, &[xcp_cmd::ALLOC_ODT, 0x00, l[0], l[1], odt_count])?;
        Ok(())
    }

    pub fn alloc_odt_entry(
        &mut self,
        slave: &mut XcpSlave,
        daq_list: u16,
        odt: u8,
        entry_count: u8,
    ) -> FbResult<()> {
        let l = daq_list.to_le_bytes();
        self.exchange(
            slave,
            &[xcp_cmd::ALLOC_ODT_ENTRY, 0x00, l[0], l[1], odt, entry_count],
        )?;
        Ok(())
    }

    pub fn set_daq_ptr(
        &mut self,
        slave: &mut XcpSlave,
        daq_list: u16,
        odt: u8,
        entry: u8,
    ) -> FbResult<()> {
        let l = daq_list.to_le_bytes();
        self.exchange(slave, &[xcp_cmd::SET_DAQ_PTR, 0x00, l[0], l[1], odt, entry])?;
        Ok(())
    }

    pub fn write_daq(
        &mut self,
        slave: &mut XcpSlave,
        bit_offset: u8,
        size: u8,
        addr_ext: u8,
        address: u32,
    ) -> FbResult<()> {
        let a = address.to_le_bytes();
        self.exchange(
            slave,
            &[
                xcp_cmd::WRITE_DAQ,
                bit_offset,
                size,
                addr_ext,
                a[0],
                a[1],
                a[2],
                a[3],
            ],
        )?;
        Ok(())
    }

    pub fn set_daq_list_mode(
        &mut self,
        slave: &mut XcpSlave,
        mode: u8,
        daq_list: u16,
        event_channel: u16,
        prescaler: u8,
        priority: u8,
    ) -> FbResult<()> {
        let l = daq_list.to_le_bytes();
        let ev = event_channel.to_le_bytes();
        self.exchange(
            slave,
            &[
                xcp_cmd::SET_DAQ_LIST_MODE,
                mode,
                l[0],
                l[1],
                ev[0],
                ev[1],
                prescaler,
                priority,
            ],
        )?;
        Ok(())
    }

    /// Mode: `0x00`=stop, `0x01`=start, `0x02`=select. Returns `first_pid`.
    pub fn start_stop_daq_list(
        &mut self,
        slave: &mut XcpSlave,
        mode: u8,
        daq_list: u16,
    ) -> FbResult<u8> {
        let l = daq_list.to_le_bytes();
        let rsp = self.exchange(slave, &[xcp_cmd::START_STOP_DAQ_LIST, mode, l[0], l[1]])?;
        Ok(rsp.get(1).copied().unwrap_or(0))
    }

    /// Mode: `0x00`=stop all, `0x01`=start selected, `0x02`=stop selected.
    pub fn start_stop_synch(&mut self, slave: &mut XcpSlave, mode: u8) -> FbResult<()> {
        self.exchange(slave, &[xcp_cmd::START_STOP_SYNCH, mode])?;
        Ok(())
    }

    /// Decode a received XCP DAQ DTO `BusFrame` into PID + packed measurement bytes.
    pub fn decode_daq_frame(frame: &BusFrame) -> Option<DecodedDaqDto> {
        let p = frame.payload();
        if p.is_empty() || p[0] >= 0xFC {
            return None;
        }
        Some(DecodedDaqDto {
            timestamp_ns: frame.timestamp_ns,
            pid: p[0],
            data: p[1..].to_vec(),
        })
    }
}

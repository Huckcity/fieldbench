//! Linux SocketCAN kernel ABI frame codecs (`struct can_frame` 16B & `struct canfd_frame` 72B)
//! and rootless `/sys/class/net/*/type == 280` CAN interface discovery.
//!
//! Bit layouts match Linux `<linux/can.h>` byte-for-byte on the host endianness.

use fb_core::{BusFrame, FbError, FbResult, FrameDir};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Extended frame format (29-bit ID) flag in `can_id` (`<linux/can.h>`).
pub const CAN_EFF_FLAG: u32 = 0x8000_0000;

/// Remote transmission request flag in `can_id` (`<linux/can.h>`).
pub const CAN_RTR_FLAG: u32 = 0x4000_0000;

/// Error message frame flag in `can_id` (`<linux/can.h>`).
pub const CAN_ERR_FLAG: u32 = 0x2000_0000;

/// Standard 11-bit CAN ID mask (`<linux/can.h>`).
pub const CAN_SFF_MASK: u32 = 0x0000_07FF;

/// Extended 29-bit CAN ID mask (`<linux/can.h>`).
pub const CAN_EFF_MASK: u32 = 0x1FFF_FFFF;

/// Error class mask omitting EFF/RTR/ERR flags (`<linux/can.h>`).
pub const CAN_ERR_MASK: u32 = 0x1FFF_FFFF;

/// CAN-FD Bit Rate Switch flag in `struct canfd_frame.flags`.
pub const CANFD_BRS: u8 = 0x01;

/// CAN-FD Error State Indicator flag in `struct canfd_frame.flags`.
pub const CANFD_ESI: u8 = 0x02;

/// CAN-FD frame marker flag in `struct canfd_frame.flags` (Linux 5.14+).
pub const CANFD_FDF: u8 = 0x04;

/// Size in bytes of Linux `struct can_frame`.
pub const CAN_MTU: usize = 16;

/// Size in bytes of Linux `struct canfd_frame`.
pub const CANFD_MTU: usize = 72;

/// Linux ARP hardware type (`ARPHRD_CAN`) reported in `/sys/class/net/<iface>/type`.
pub const ARPHRD_CAN: u16 = 280;

/// Linux `IFF_UP` flag bit in `/sys/class/net/<iface>/flags`.
const IFF_UP: u32 = 0x1;

/// Encode a Classic CAN [`BusFrame`] into the exact 16-byte Linux `struct can_frame` ABI.
///
/// Layout:
/// - `0..4`: `can_id: u32` (native endian, OR'd with `CAN_EFF_FLAG`, `CAN_RTR_FLAG`, `CAN_ERR_FLAG`)
/// - `4`: `len: u8` (`0..=8`)
/// - `5..8`: `__pad`, `__res0`, `len8_dlc` (`0`)
/// - `8..16`: `data: [u8; 8]`
pub fn encode_can_frame_16(frame: &BusFrame) -> FbResult<[u8; CAN_MTU]> {
    if frame.fd {
        return Err(FbError::Codec(
            "cannot encode CAN-FD frame into 16-byte Classic struct can_frame; use encode_canfd_frame_72"
                .to_string(),
        ));
    }
    if frame.len > 8 {
        return Err(FbError::Codec(format!(
            "Classic struct can_frame payload len {} exceeds 8 bytes",
            frame.len
        )));
    }
    let id_mask = if frame.extended || frame.error_frame {
        CAN_EFF_MASK
    } else {
        CAN_SFF_MASK
    };
    if frame.id > id_mask {
        return Err(FbError::Codec(format!(
            "CAN ID 0x{:X} exceeds mask 0x{:X}",
            frame.id, id_mask
        )));
    }

    let mut can_id = frame.id & id_mask;
    if frame.extended {
        can_id |= CAN_EFF_FLAG;
    }
    if frame.rtr {
        can_id |= CAN_RTR_FLAG;
    }
    if frame.error_frame {
        can_id |= CAN_ERR_FLAG;
    }

    let mut out = [0u8; CAN_MTU];
    out[0..4].copy_from_slice(&can_id.to_ne_bytes());
    out[4] = frame.len;
    let copy_len = frame.len as usize;
    out[8..8 + copy_len].copy_from_slice(&frame.data[..copy_len]);
    Ok(out)
}

/// Decode a 16-byte Linux `struct can_frame` buffer into a [`BusFrame`].
pub fn decode_can_frame_16(
    raw: &[u8; CAN_MTU],
    timestamp_ns: u64,
    channel: u8,
) -> FbResult<BusFrame> {
    let can_id = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let len = raw[4];
    if len > 8 {
        return Err(FbError::Codec(format!(
            "invalid Classic struct can_frame len {len} (must be 0..=8)"
        )));
    }

    let extended = (can_id & CAN_EFF_FLAG) != 0;
    let rtr = (can_id & CAN_RTR_FLAG) != 0;
    let error_frame = (can_id & CAN_ERR_FLAG) != 0;
    let id = if extended || error_frame {
        can_id & CAN_EFF_MASK
    } else {
        can_id & CAN_SFF_MASK
    };

    let mut data = [0u8; 64];
    data[..len as usize].copy_from_slice(&raw[8..8 + len as usize]);

    Ok(BusFrame {
        timestamp_ns,
        channel,
        id,
        extended,
        fd: false,
        brs: false,
        esi: false,
        rtr,
        error_frame,
        dir: FrameDir::Rx,
        len,
        data,
    })
}

/// Encode a CAN-FD [`BusFrame`] into the exact 72-byte Linux `struct canfd_frame` ABI.
///
/// Layout:
/// - `0..4`: `can_id: u32` (native endian, OR'd with `CAN_EFF_FLAG`, `CAN_ERR_FLAG`)
/// - `4`: `len: u8` (`0..=64`)
/// - `5`: `flags: u8` (`CANFD_BRS` | `CANFD_ESI` | `CANFD_FDF`)
/// - `6..8`: `__res0`, `__res1` (`0`)
/// - `8..72`: `data: [u8; 64]`
pub fn encode_canfd_frame_72(frame: &BusFrame) -> FbResult<[u8; CANFD_MTU]> {
    if frame.rtr {
        return Err(FbError::Codec(
            "CAN-FD struct canfd_frame does not permit the RTR flag (ISO 11898-1)".to_string(),
        ));
    }
    if frame.len > 64 {
        return Err(FbError::Codec(format!(
            "CAN-FD struct canfd_frame payload len {} exceeds 64 bytes",
            frame.len
        )));
    }
    let id_mask = if frame.extended || frame.error_frame {
        CAN_EFF_MASK
    } else {
        CAN_SFF_MASK
    };
    if frame.id > id_mask {
        return Err(FbError::Codec(format!(
            "CAN-FD ID 0x{:X} exceeds mask 0x{:X}",
            frame.id, id_mask
        )));
    }

    let mut can_id = frame.id & id_mask;
    if frame.extended {
        can_id |= CAN_EFF_FLAG;
    }
    if frame.error_frame {
        can_id |= CAN_ERR_FLAG;
    }

    let mut flags = 0u8;
    if frame.brs {
        flags |= CANFD_BRS;
    }
    if frame.esi {
        flags |= CANFD_ESI;
    }
    if frame.fd {
        flags |= CANFD_FDF;
    }

    let mut out = [0u8; CANFD_MTU];
    out[0..4].copy_from_slice(&can_id.to_ne_bytes());
    out[4] = frame.len;
    out[5] = flags;
    let copy_len = frame.len as usize;
    out[8..8 + copy_len].copy_from_slice(&frame.data[..copy_len]);
    Ok(out)
}

/// Decode a 72-byte Linux `struct canfd_frame` buffer into a [`BusFrame`].
pub fn decode_canfd_frame_72(
    raw: &[u8; CANFD_MTU],
    timestamp_ns: u64,
    channel: u8,
) -> FbResult<BusFrame> {
    let can_id = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let len = raw[4];
    if len > 64 {
        return Err(FbError::Codec(format!(
            "invalid struct canfd_frame len {len} (must be 0..=64)"
        )));
    }

    let extended = (can_id & CAN_EFF_FLAG) != 0;
    let error_frame = (can_id & CAN_ERR_FLAG) != 0;
    let id = if extended || error_frame {
        can_id & CAN_EFF_MASK
    } else {
        can_id & CAN_SFF_MASK
    };

    let flags = raw[5];
    let brs = (flags & CANFD_BRS) != 0;
    let esi = (flags & CANFD_ESI) != 0;

    let mut data = [0u8; 64];
    data[..len as usize].copy_from_slice(&raw[8..8 + len as usize]);

    Ok(BusFrame {
        timestamp_ns,
        channel,
        id,
        extended,
        fd: true,
        brs,
        esi,
        rtr: false,
        error_frame,
        dir: FrameDir::Rx,
        len,
        data,
    })
}

/// Decode a raw SocketCAN read slice (automatically selecting 16B `can_frame` or 72B `canfd_frame`).
pub fn decode_socketcan_bytes(raw: &[u8], timestamp_ns: u64, channel: u8) -> FbResult<BusFrame> {
    match raw.len() {
        CAN_MTU => {
            let arr: &[u8; CAN_MTU] = raw.try_into().unwrap();
            decode_can_frame_16(arr, timestamp_ns, channel)
        }
        CANFD_MTU => {
            let arr: &[u8; CANFD_MTU] = raw.try_into().unwrap();
            decode_canfd_frame_72(arr, timestamp_ns, channel)
        }
        other => Err(FbError::Codec(format!(
            "invalid SocketCAN buffer size {other} (expected {CAN_MTU} or {CANFD_MTU} bytes)"
        ))),
    }
}

/// Discovered Linux SocketCAN network interface (`can*`, `vcan*`, `slcan*`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketCanInterface {
    pub name: String,
    pub mtu: u32,
    pub supports_fd: bool,
    pub operstate: String,
    pub is_up: bool,
    pub is_virtual: bool,
}

impl SocketCanInterface {
    /// Enumerate available Linux SocketCAN interfaces from `/sys/class/net/*/type == 280`
    /// without requiring root privileges or opening raw sockets.
    ///
    /// Returns an empty list on non-Linux operating systems or hosts without CAN interfaces.
    pub fn enumerate() -> FbResult<Vec<Self>> {
        #[cfg(target_os = "linux")]
        {
            Self::enumerate_in_sysfs(Path::new("/sys/class/net"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Vec::new())
        }
    }

    /// Enumerate SocketCAN interfaces under a given sysfs `class/net` root directory.
    ///
    /// Keeps every interface whose `<iface>/type` equals [`ARPHRD_CAN`] (`280`), sorted by name.
    pub fn enumerate_in_sysfs(sys_class_net: &Path) -> FbResult<Vec<Self>> {
        if !sys_class_net.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(sys_class_net)? {
            let entry = entry?;
            let iface_dir = entry.path();
            if !iface_dir.is_dir() {
                continue;
            }
            let type_text = match std::fs::read_to_string(iface_dir.join("type")) {
                Ok(t) => t,
                Err(_) => continue,
            };
            let arphrd: u16 = match type_text.trim().parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            if arphrd != ARPHRD_CAN {
                continue;
            }

            let name = entry.file_name().to_string_lossy().into_owned();
            let mtu = std::fs::read_to_string(iface_dir.join("mtu"))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(CAN_MTU as u32);
            let operstate = std::fs::read_to_string(iface_dir.join("operstate"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            let flags = std::fs::read_to_string(iface_dir.join("flags"))
                .ok()
                .and_then(|s| parse_sysfs_hex_u32(s.trim()))
                .unwrap_or(0);
            let is_up = operstate.eq_ignore_ascii_case("up") || (flags & IFF_UP) != 0;
            let is_virtual = name.starts_with("vcan")
                || name.starts_with("vxcan")
                || !iface_dir.join("device").exists();

            out.push(Self {
                name,
                mtu,
                supports_fd: mtu >= CANFD_MTU as u32,
                operstate,
                is_up,
                is_virtual,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Look up a single SocketCAN interface by name (e.g. `"vcan0"` or `"can0"`).
    pub fn find(name: &str) -> FbResult<Option<Self>> {
        Ok(Self::enumerate()?.into_iter().find(|i| i.name == name))
    }
}

fn parse_sysfs_hex_u32(text: &str) -> Option<u32> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        text.parse::<u32>().ok()
    }
}

//! PCAPNG binary trace reader and writer with `LINKTYPE_CAN_SOCKETCAN = 227`.
//!
//! Supports Section Header Block (SHB), Interface Description Block (IDB with `if_tsresol`),
//! and Enhanced Packet Block (EPB with SocketCAN classic 16-byte & CAN-FD 72-byte frames
//! and optional `epb_flags` direction metadata).

use fb_core::{BusFrame, FbError, FbResult, FrameDir, TraceLog};

pub const PCAPNG_SHB_TYPE: u32 = 0x0A0D_0D0A;
pub const PCAPNG_IDB_TYPE: u32 = 0x0000_0001;
pub const PCAPNG_EPB_TYPE: u32 = 0x0000_0006;
pub const PCAPNG_BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
pub const LINKTYPE_CAN_SOCKETCAN: u16 = 227;

const OPT_END_OF_OPT: u16 = 0;
const OPT_IDB_TSRESOL: u16 = 9;
const OPT_EPB_FLAGS: u16 = 2;

const CAN_EFF_FLAG: u32 = 0x8000_0000;
const CAN_RTR_FLAG: u32 = 0x4000_0000;
const CAN_ERR_FLAG: u32 = 0x2000_0000;
const CANFD_BRS: u8 = 0x01;
const CANFD_ESI: u8 = 0x02;
const CANFD_FDF: u8 = 0x04;

#[inline]
fn pad4(n: usize) -> usize {
    (n + 3) & !3
}

#[inline]
fn read_u16_end(b: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        u16::from_be_bytes([s[0], s[1]])
    })
}

#[inline]
fn read_u32_end(b: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    })
}

fn ts_units_to_ns(raw_ts: u64, tsresol: u8) -> u64 {
    if (tsresol & 0x80) == 0 {
        // Decimal resolution 10^-tsresol seconds
        let exp = tsresol & 0x7F;
        match exp {
            9 => raw_ts,
            6 => raw_ts.saturating_mul(1_000),
            3 => raw_ts.saturating_mul(1_000_000),
            0 => raw_ts.saturating_mul(1_000_000_000),
            e if e < 9 => raw_ts.saturating_mul(10u64.saturating_pow((9 - e) as u32)),
            e => raw_ts / 10u64.saturating_pow((e - 9).min(18) as u32),
        }
    } else {
        // Binary resolution 2^-(tsresol & 0x7F) seconds
        let shift = (tsresol & 0x7F).min(63) as u32;
        (((raw_ts as u128).saturating_mul(1_000_000_000)) >> shift) as u64
    }
}

/// Write CAN / CAN-FD frames to a PCAPNG binary capture using `LINKTYPE_CAN_SOCKETCAN` (227)
/// and nanosecond timestamp resolution (`if_tsresol = 9`).
pub fn write_pcapng(frames: &[BusFrame]) -> Vec<u8> {
    let mut out = Vec::with_capacity(frames.len() * 112 + 128);

    // 1. Section Header Block (SHB, 28 bytes)
    let shb_len: u32 = 28;
    out.extend_from_slice(&PCAPNG_SHB_TYPE.to_le_bytes());
    out.extend_from_slice(&shb_len.to_le_bytes());
    out.extend_from_slice(&PCAPNG_BYTE_ORDER_MAGIC.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // major version
    out.extend_from_slice(&0u16.to_le_bytes()); // minor version
    out.extend_from_slice(&(-1i64).to_le_bytes()); // section length unspecified
    out.extend_from_slice(&shb_len.to_le_bytes());

    // 2. Interface Description Block (IDB) per distinct channel (indexed densely from 0..=max_ch)
    let max_channel = frames.iter().map(|f| f.channel).max().unwrap_or(0);
    for _ch in 0..=max_channel {
        // IDB body: link_type(2) + reserved(2) + snaplen(4) + opt(tsresol: 2+2+1+3pad = 8) + opt(end: 4) = 20
        // Total block length = 8 (hdr) + 20 + 4 (trailer) = 32
        let idb_len: u32 = 32;
        out.extend_from_slice(&PCAPNG_IDB_TYPE.to_le_bytes());
        out.extend_from_slice(&idb_len.to_le_bytes());
        out.extend_from_slice(&LINKTYPE_CAN_SOCKETCAN.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&72u32.to_le_bytes()); // snaplen = 72 bytes (CAN-FD max)
        // Option: if_tsresol = 9 (10^-9 s = nanoseconds)
        out.extend_from_slice(&OPT_IDB_TSRESOL.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&[9u8, 0, 0, 0]);
        // Option: opt_endofopt
        out.extend_from_slice(&OPT_END_OF_OPT.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&idb_len.to_le_bytes());
    }

    // 3. Enhanced Packet Blocks (EPB)
    for f in frames {
        let mut pkt = [0u8; 72];
        let mut can_id = if f.extended {
            (f.id & 0x1FFF_FFFF) | CAN_EFF_FLAG
        } else {
            f.id & 0x7FF
        };
        if f.rtr {
            can_id |= CAN_RTR_FLAG;
        }
        if f.error_frame {
            can_id |= CAN_ERR_FLAG;
        }
        // LINKTYPE_CAN_SOCKETCAN specifies big-endian can_id
        pkt[0..4].copy_from_slice(&can_id.to_be_bytes());
        let pkt_len = if f.fd {
            let len = (f.len as usize).min(64);
            pkt[4] = len as u8;
            let mut flags = CANFD_FDF;
            if f.brs {
                flags |= CANFD_BRS;
            }
            if f.esi {
                flags |= CANFD_ESI;
            }
            pkt[5] = flags;
            pkt[8..8 + len].copy_from_slice(&f.data[..len]);
            72usize
        } else {
            let len = (f.len as usize).min(8);
            pkt[4] = len as u8;
            pkt[8..8 + len].copy_from_slice(&f.data[..len]);
            16usize
        };

        // EPB header (8) + fixed fields (20) + pkt_len (16 or 72, multiple of 4) + epb_flags opt (8) + end opt (4) + trailer (4)
        let block_len = (8 + 20 + pkt_len + 8 + 4 + 4) as u32;
        let ts_hi = (f.timestamp_ns >> 32) as u32;
        let ts_lo = (f.timestamp_ns & 0xFFFF_FFFF) as u32;
        let epb_flags: u32 = match f.dir {
            FrameDir::Tx => 2,                 // outbound
            FrameDir::Rx | FrameDir::Sim => 1, // inbound
        };

        out.extend_from_slice(&PCAPNG_EPB_TYPE.to_le_bytes());
        out.extend_from_slice(&block_len.to_le_bytes());
        out.extend_from_slice(&(f.channel as u32).to_le_bytes());
        out.extend_from_slice(&ts_hi.to_le_bytes());
        out.extend_from_slice(&ts_lo.to_le_bytes());
        out.extend_from_slice(&(pkt_len as u32).to_le_bytes()); // captured_len
        out.extend_from_slice(&(pkt_len as u32).to_le_bytes()); // original_len
        out.extend_from_slice(&pkt[..pkt_len]);
        // Option: epb_flags (direction)
        out.extend_from_slice(&OPT_EPB_FLAGS.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&epb_flags.to_le_bytes());
        // Option: opt_endofopt
        out.extend_from_slice(&OPT_END_OF_OPT.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&block_len.to_le_bytes());
    }

    out
}

/// Read a PCAPNG binary capture with `LINKTYPE_CAN_SOCKETCAN` (227) packets into a `TraceLog`.
pub fn read_pcapng(bytes: &[u8]) -> FbResult<TraceLog> {
    if bytes.len() < 28 {
        return Err(FbError::Parse {
            format: "pcapng".into(),
            line: 0,
            message: format!("PCAPNG too short: {} bytes", bytes.len()),
        });
    }
    let first_type = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if first_type != PCAPNG_SHB_TYPE {
        return Err(FbError::Parse {
            format: "pcapng".into(),
            line: 0,
            message: "missing PCAPNG Section Header Block (0x0A0D0D0A)".into(),
        });
    }

    let mut le = true;
    let mut interfaces: Vec<(u16, u8)> = Vec::new(); // (link_type, tsresol)
    let mut frames = Vec::new();
    let mut pos = 0usize;

    while pos + 12 <= bytes.len() {
        let btype_le =
            u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        if btype_le == PCAPNG_SHB_TYPE {
            if pos + 28 > bytes.len() {
                break;
            }
            let magic_le = u32::from_le_bytes([
                bytes[pos + 8],
                bytes[pos + 9],
                bytes[pos + 10],
                bytes[pos + 11],
            ]);
            let magic_be = u32::from_be_bytes([
                bytes[pos + 8],
                bytes[pos + 9],
                bytes[pos + 10],
                bytes[pos + 11],
            ]);
            if magic_le == PCAPNG_BYTE_ORDER_MAGIC {
                le = true;
            } else if magic_be == PCAPNG_BYTE_ORDER_MAGIC {
                le = false;
            } else {
                return Err(FbError::Parse {
                    format: "pcapng".into(),
                    line: 0,
                    message: "invalid PCAPNG SHB byte-order magic".into(),
                });
            }
            interfaces.clear();
        }

        let Some(block_type) = read_u32_end(bytes, pos, le) else {
            break;
        };
        let Some(block_len_u32) = read_u32_end(bytes, pos + 4, le) else {
            break;
        };
        let block_len = block_len_u32 as usize;
        if block_len < 12 || !block_len.is_multiple_of(4) {
            return Err(FbError::Parse {
                format: "pcapng".into(),
                line: 0,
                message: format!(
                    "invalid PCAPNG block length {} at offset {}",
                    block_len, pos
                ),
            });
        }
        let Some(block_end) = pos.checked_add(block_len) else {
            break;
        };
        if block_end > bytes.len() {
            break;
        }
        let body = &bytes[pos + 8..block_end - 4];

        match block_type {
            PCAPNG_IDB_TYPE => {
                if body.len() >= 8 {
                    let link_type = read_u16_end(body, 0, le).unwrap_or(0);
                    let mut tsresol: u8 = 6; // PCAPNG default is 10^-6 s (microseconds)
                    let mut opt_pos = 8usize;
                    while opt_pos + 4 <= body.len() {
                        let code = read_u16_end(body, opt_pos, le).unwrap_or(0);
                        let len = read_u16_end(body, opt_pos + 2, le).unwrap_or(0) as usize;
                        opt_pos += 4;
                        if code == OPT_END_OF_OPT {
                            break;
                        }
                        if opt_pos + len > body.len() {
                            break;
                        }
                        if code == OPT_IDB_TSRESOL && len >= 1 {
                            tsresol = body[opt_pos];
                        }
                        opt_pos += pad4(len);
                    }
                    interfaces.push((link_type, tsresol));
                }
            }
            PCAPNG_EPB_TYPE if body.len() >= 20 => {
                let iface_id = read_u32_end(body, 0, le).unwrap_or(0) as usize;
                let ts_hi = read_u32_end(body, 4, le).unwrap_or(0) as u64;
                let ts_lo = read_u32_end(body, 8, le).unwrap_or(0) as u64;
                let cap_len = read_u32_end(body, 12, le).unwrap_or(0) as usize;
                let (link_type, tsresol) = interfaces
                    .get(iface_id)
                    .copied()
                    .unwrap_or((LINKTYPE_CAN_SOCKETCAN, 6));

                if link_type == LINKTYPE_CAN_SOCKETCAN && cap_len >= 8 && 20 + cap_len <= body.len()
                {
                    let raw_ts = (ts_hi << 32) | ts_lo;
                    let ts_ns = ts_units_to_ns(raw_ts, tsresol);

                    // Parse optional epb_flags for direction
                    let mut dir = FrameDir::Rx;
                    let mut opt_pos = 20 + pad4(cap_len);
                    while opt_pos + 4 <= body.len() {
                        let code = read_u16_end(body, opt_pos, le).unwrap_or(0);
                        let len = read_u16_end(body, opt_pos + 2, le).unwrap_or(0) as usize;
                        opt_pos += 4;
                        if code == OPT_END_OF_OPT {
                            break;
                        }
                        if opt_pos + len > body.len() {
                            break;
                        }
                        if code == OPT_EPB_FLAGS && len >= 4 {
                            let flags = read_u32_end(body, opt_pos, le).unwrap_or(0);
                            if (flags & 0x03) == 2 {
                                dir = FrameDir::Tx;
                            }
                        }
                        opt_pos += pad4(len);
                    }

                    let pkt = &body[20..20 + cap_len];
                    let raw_id = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
                    let extended = (raw_id & CAN_EFF_FLAG) != 0;
                    let rtr = (raw_id & CAN_RTR_FLAG) != 0;
                    let error_frame = (raw_id & CAN_ERR_FLAG) != 0;
                    let id = if extended {
                        raw_id & 0x1FFF_FFFF
                    } else {
                        raw_id & 0x7FF
                    };
                    let data_len = pkt[4] as usize;
                    let fd_flags = pkt[5];
                    let is_fd = cap_len == 72 || (fd_flags & CANFD_FDF) != 0 || data_len > 8;
                    let brs = (fd_flags & CANFD_BRS) != 0;
                    let esi = (fd_flags & CANFD_ESI) != 0;

                    let avail = cap_len.saturating_sub(8);
                    let copy_len = data_len.min(avail).min(if is_fd { 64 } else { 8 });
                    let payload = &pkt[8..8 + copy_len];
                    let ch = iface_id as u8;

                    let mut f = if is_fd {
                        BusFrame::can_fd(ts_ns, ch, id, extended, brs, payload)
                    } else if extended {
                        BusFrame::can_ext(ts_ns, ch, id, payload)
                    } else {
                        BusFrame::can(ts_ns, ch, id, payload)
                    };
                    f.esi = esi;
                    f.rtr = rtr;
                    f.error_frame = error_frame;
                    f.dir = dir;
                    if rtr {
                        f.len = (data_len as u8).min(8);
                    }
                    frames.push(f);
                }
            }
            _ => {}
        }

        pos = block_end;
    }

    Ok(TraceLog::from_frames("pcapng", frames))
}

//! Vector Binary Logging Format (`.blf`) native binary reader and writer.
//!
//! Supports:
//! - 144-byte `LOGG` file header with Windows `SYSTEMTIME` start/stop timestamps
//! - `LOG_CONTAINER` (type 10) with both `ZLIB_DEFLATE` (method 2) and `NO_COMPRESSION` (method 0)
//! - `CAN_MESSAGE` (type 1), `CAN_MESSAGE2` (type 86)
//! - `CAN_FD_MESSAGE` (type 100), `CAN_FD_MESSAGE_64` (type 101)
//! - `CAN_ERROR_EXT` (type 73)
//! - Object header V1 & V2, `TIME_TEN_MICS` & `TIME_ONE_NANS`, split-container object reassembly
//! - 100% compatible with Vector CANoe/CANalyzer and `python-can`'s `BLFReader`/`BLFWriter`.

use fb_core::{BusFrame, FbError, FbResult, FrameDir, TraceLog};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use std::io::{Read, Write};

const FILE_HEADER_SIZE: usize = 144;
const OBJ_HEADER_BASE_SIZE: usize = 16;
const OBJ_HEADER_V1_SIZE: usize = 16;
const OBJ_HEADER_V2_SIZE: usize = 24;
const LOG_CONTAINER_HDR_SIZE: usize = 16;
const MAX_CONTAINER_UNCOMPRESSED: usize = 128 * 1024;
const MAX_DECOMPRESSED_CONTAINER_BYTES: u64 = 64 * 1024 * 1024;

const OBJ_CAN_MESSAGE: u32 = 1;
const OBJ_LOG_CONTAINER: u32 = 10;
const OBJ_CAN_ERROR_EXT: u32 = 73;
const OBJ_CAN_MESSAGE2: u32 = 86;
const OBJ_CAN_FD_MESSAGE: u32 = 100;
const OBJ_CAN_FD_MESSAGE_64: u32 = 101;
const OBJ_CAN_FD_ERROR_64: u32 = 104;

const COMP_NONE: u16 = 0;
const COMP_ZLIB: u16 = 2;

const CAN_MSG_EXT: u32 = 0x8000_0000;
const CAN_FLAG_DIR_TX: u8 = 0x01;
const CAN_FLAG_REMOTE: u8 = 0x80;
const FD_FLAG_EDL: u8 = 0x01;
const FD_FLAG_BRS: u8 = 0x02;
const FD_FLAG_ESI: u8 = 0x04;

const TIME_TEN_MICS: u32 = 1;
const TIME_ONE_NANS: u32 = 2;

/// Minimum Unix epoch (1990-01-01T00:00:00Z in ns) treated as absolute wall-clock time for SYSTEMTIME.
const MIN_EPOCH_NS: u64 = 631_152_000_000_000_000;

/// Options for writing `.blf` binary logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlfWriteOptions {
    /// If `true`, compress `LOG_CONTAINER` payloads with zlib (method 2); if `false`, uncompressed (method 0).
    pub compress: bool,
    /// Compression level (1..=9, default 6).
    pub compression_level: u32,
    /// If `true`, emit CAN-FD frames as `CAN_FD_MESSAGE_64` (type 101) instead of `CAN_FD_MESSAGE` (type 100).
    pub use_fd_64: bool,
}

impl Default for BlfWriteOptions {
    fn default() -> Self {
        Self {
            compress: true,
            compression_level: 6,
            use_fd_64: false,
        }
    }
}

/// Convert Unix epoch milliseconds to Windows `SYSTEMTIME` `[year, month, dow, day, hour, min, sec, ms]`.
fn unix_ms_to_systemtime(unix_ms: u64) -> [u16; 8] {
    let total_secs = (unix_ms / 1_000) as i64;
    let ms = (unix_ms % 1_000) as u16;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = (secs_of_day / 3_600) as u16;
    let minute = ((secs_of_day % 3_600) / 60) as u16;
    let second = (secs_of_day % 60) as u16;

    // Howard Hinnant's civil-from-days algorithm (epoch 1970-01-01 = Thursday -> dow 4)
    let dow = (days + 4).rem_euclid(7) as u16;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u16;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u16;
    let year = (y + i64::from(month <= 2)) as u16;

    [year, month, dow, day, hour, minute, second, ms]
}

/// Convert Windows `SYSTEMTIME` `[year, month, dow, day, hour, min, sec, ms]` to Unix epoch nanoseconds.
fn systemtime_to_unix_ns(st: [u16; 8]) -> u64 {
    let (year, month, day, hour, min, sec, ms) = (st[0], st[1], st[3], st[4], st[5], st[6], st[7]);
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return 0;
    }
    if hour > 23 || min > 59 || sec > 59 || ms > 999 {
        return 0;
    }
    let y = (year as i64) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return 0;
    }
    let secs = (days as u64) * 86_400 + (hour as u64) * 3_600 + (min as u64) * 60 + (sec as u64);
    secs.saturating_mul(1_000_000_000)
        .saturating_add((ms as u64) * 1_000_000)
}

#[inline]
fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Read a binary Vector `.blf` file from raw bytes into a `TraceLog`.
pub fn read_blf(bytes: &[u8]) -> FbResult<TraceLog> {
    if bytes.len() < 72 {
        return Err(FbError::Parse {
            format: "blf".into(),
            line: 0,
            message: format!("BLF file too short: {} bytes (need >= 72)", bytes.len()),
        });
    }
    if &bytes[0..4] != b"LOGG" {
        return Err(FbError::Parse {
            format: "blf".into(),
            line: 0,
            message: "missing LOGG file signature".into(),
        });
    }
    let header_size = read_u32_le(bytes, 4).unwrap_or(0) as usize;
    if header_size < 72 || header_size > bytes.len() {
        return Err(FbError::Parse {
            format: "blf".into(),
            line: 0,
            message: format!("invalid BLF header size {}", header_size),
        });
    }

    let mut st_start = [0u16; 8];
    for (i, slot) in st_start.iter_mut().enumerate() {
        *slot = read_u16_le(bytes, 40 + i * 2).unwrap_or(0);
    }
    let start_epoch_ns = systemtime_to_unix_ns(st_start);

    let mut frames = Vec::new();
    let mut tail: Vec<u8> = Vec::new();
    let mut pos = header_size;

    while pos + OBJ_HEADER_BASE_SIZE <= bytes.len() {
        // Align / locate LOBJ signature (handles both `obj_size % 4` and `(4 - obj_size % 4) % 4` padding)
        if &bytes[pos..pos + 4] != b"LOBJ" {
            let mut found = None;
            for skip in 1..=7 {
                if pos + skip + 4 <= bytes.len() && &bytes[pos + skip..pos + skip + 4] == b"LOBJ" {
                    found = Some(pos + skip);
                    break;
                }
            }
            match found {
                Some(next) => pos = next,
                None => break,
            }
        }
        if pos + OBJ_HEADER_BASE_SIZE > bytes.len() {
            break;
        }
        let obj_size = read_u32_le(bytes, pos + 8).unwrap_or(0) as usize;
        let obj_type = read_u32_le(bytes, pos + 12).unwrap_or(0);
        if obj_size < OBJ_HEADER_BASE_SIZE {
            return Err(FbError::Parse {
                format: "blf".into(),
                line: 0,
                message: format!("invalid BLF object size {} at offset {}", obj_size, pos),
            });
        }
        let obj_end = match pos.checked_add(obj_size) {
            Some(e) if e <= bytes.len() => e,
            _ => break,
        };
        let obj_body = &bytes[pos + OBJ_HEADER_BASE_SIZE..obj_end];

        if obj_type == OBJ_LOG_CONTAINER {
            if obj_body.len() >= LOG_CONTAINER_HDR_SIZE {
                let method = read_u16_le(obj_body, 0).unwrap_or(0);
                let payload = &obj_body[LOG_CONTAINER_HDR_SIZE..];
                let decompressed = match method {
                    COMP_NONE => payload.to_vec(),
                    COMP_ZLIB => {
                        let mut decoder =
                            ZlibDecoder::new(payload).take(MAX_DECOMPRESSED_CONTAINER_BYTES);
                        let mut out = Vec::new();
                        decoder.read_to_end(&mut out).map_err(|e| FbError::Parse {
                            format: "blf".into(),
                            line: 0,
                            message: format!("BLF zlib decompression failed: {}", e),
                        })?;
                        out
                    }
                    _ => Vec::new(),
                };
                if !decompressed.is_empty() {
                    if tail.is_empty() {
                        let consumed =
                            parse_container_objects(&decompressed, start_epoch_ns, &mut frames);
                        if consumed < decompressed.len() {
                            tail.extend_from_slice(&decompressed[consumed..]);
                        }
                    } else {
                        tail.extend_from_slice(&decompressed);
                        let consumed = parse_container_objects(&tail, start_epoch_ns, &mut frames);
                        if consumed >= tail.len() {
                            tail.clear();
                        } else if consumed > 0 {
                            tail.drain(..consumed);
                        }
                    }
                }
            }
        } else {
            // Handle rare uncompressed top-level CAN objects directly outside containers
            parse_container_objects(&bytes[pos..obj_end], start_epoch_ns, &mut frames);
        }

        // Advance past object + padding (`obj_size % 4` per Vector BLF / python-can)
        pos = obj_end.saturating_add(obj_size % 4);
    }

    let mut log = TraceLog::from_frames("blf", frames);
    log.metadata.start_epoch_ns = start_epoch_ns;
    Ok(log)
}

fn parse_container_objects(data: &[u8], start_epoch_ns: u64, frames: &mut Vec<BusFrame>) -> usize {
    let mut pos = 0usize;
    let max_pos = data.len();

    while pos < max_pos {
        let mut sig_pos = None;
        let search_limit = (pos + 8).min(max_pos);
        if search_limit >= pos + 4 {
            for p in pos..=search_limit - 4 {
                if &data[p..p + 4] == b"LOBJ" {
                    sig_pos = Some(p);
                    break;
                }
            }
        }
        let Some(p) = sig_pos else {
            return pos;
        };
        if p + OBJ_HEADER_BASE_SIZE > max_pos {
            return p;
        }

        let header_size = read_u16_le(data, p + 4).unwrap_or(0) as usize;
        let header_version = read_u16_le(data, p + 6).unwrap_or(0);
        let obj_size = read_u32_le(data, p + 8).unwrap_or(0) as usize;
        let obj_type = read_u32_le(data, p + 12).unwrap_or(0);

        if obj_size < OBJ_HEADER_BASE_SIZE
            || header_size < OBJ_HEADER_BASE_SIZE
            || header_size > obj_size
        {
            // Skip malformed marker byte and continue safely
            pos = p + 4;
            continue;
        }
        let Some(next_pos) = p.checked_add(obj_size) else {
            return p;
        };
        if next_pos > max_pos {
            // Object continues in next LOG_CONTAINER
            return p;
        }

        let vhdr_off = p + OBJ_HEADER_BASE_SIZE;
        let (time_flags, raw_ts, body_off) = match header_version {
            1 => {
                if vhdr_off + OBJ_HEADER_V1_SIZE > next_pos {
                    pos = next_pos;
                    continue;
                }
                let flags = read_u32_le(data, vhdr_off).unwrap_or(TIME_ONE_NANS);
                let ts = read_u64_le(data, vhdr_off + 8).unwrap_or(0);
                (flags, ts, vhdr_off + OBJ_HEADER_V1_SIZE)
            }
            2 => {
                if vhdr_off + OBJ_HEADER_V2_SIZE > next_pos {
                    pos = next_pos;
                    continue;
                }
                let flags = read_u32_le(data, vhdr_off).unwrap_or(TIME_ONE_NANS);
                let ts = read_u64_le(data, vhdr_off + 8).unwrap_or(0);
                (flags, ts, vhdr_off + OBJ_HEADER_V2_SIZE)
            }
            _ => {
                pos = next_pos;
                continue;
            }
        };

        let rel_ns = if time_flags == TIME_TEN_MICS {
            raw_ts.saturating_mul(10_000)
        } else {
            raw_ts
        };
        let timestamp_ns = start_epoch_ns.saturating_add(rel_ns);
        let body = &data[body_off..next_pos];

        match obj_type {
            OBJ_CAN_MESSAGE | OBJ_CAN_MESSAGE2 => {
                if body.len() >= 16 {
                    let ch = read_u16_le(body, 0).unwrap_or(1).saturating_sub(1) as u8;
                    let flags = body[2];
                    let dlc = body[3].min(8);
                    let raw_id = read_u32_le(body, 4).unwrap_or(0);
                    let extended = (raw_id & CAN_MSG_EXT) != 0;
                    let id = raw_id & 0x1FFF_FFFF;
                    let rtr = (flags & CAN_FLAG_REMOTE) != 0;
                    let dir = if (flags & CAN_FLAG_DIR_TX) != 0 {
                        FrameDir::Tx
                    } else {
                        FrameDir::Rx
                    };
                    let mut f = if extended {
                        BusFrame::can_ext(timestamp_ns, ch, id, &body[8..8 + dlc as usize])
                    } else {
                        BusFrame::can(timestamp_ns, ch, id, &body[8..8 + dlc as usize])
                    };
                    f.rtr = rtr;
                    f.dir = dir;
                    if rtr {
                        f.len = dlc;
                    }
                    frames.push(f);
                }
            }
            OBJ_CAN_FD_MESSAGE => {
                if body.len() >= 84 {
                    let ch = read_u16_le(body, 0).unwrap_or(1).saturating_sub(1) as u8;
                    let flags = body[2];
                    let dlc_code = body[3];
                    let raw_id = read_u32_le(body, 4).unwrap_or(0);
                    let fd_flags = body[13];
                    let valid_bytes = (body[14] as usize).min(64);
                    let extended = (raw_id & CAN_MSG_EXT) != 0;
                    let id = raw_id & 0x1FFF_FFFF;
                    let is_fd = (fd_flags & FD_FLAG_EDL) != 0;
                    let brs = (fd_flags & FD_FLAG_BRS) != 0;
                    let esi = (fd_flags & FD_FLAG_ESI) != 0;
                    let rtr = (flags & CAN_FLAG_REMOTE) != 0;
                    let dir = if (flags & CAN_FLAG_DIR_TX) != 0 {
                        FrameDir::Tx
                    } else {
                        FrameDir::Rx
                    };
                    let payload = &body[20..20 + valid_bytes];
                    let mut f = if is_fd {
                        BusFrame::can_fd(timestamp_ns, ch, id, extended, brs, payload)
                    } else if extended {
                        BusFrame::can_ext(timestamp_ns, ch, id, payload)
                    } else {
                        BusFrame::can(timestamp_ns, ch, id, payload)
                    };
                    f.esi = esi;
                    f.rtr = rtr;
                    f.dir = dir;
                    if !is_fd && valid_bytes == 0 {
                        f.len = BusFrame::can_fd_len_from_dlc(dlc_code).min(8);
                    }
                    frames.push(f);
                }
            }
            OBJ_CAN_FD_MESSAGE_64 => {
                if body.len() >= 40 {
                    let ch = body[0].saturating_sub(1);
                    let _dlc_code = body[1];
                    let valid_bytes = (body[2] as usize).min(64);
                    let raw_id = read_u32_le(body, 4).unwrap_or(0);
                    let fd_flags = read_u32_le(body, 12).unwrap_or(0);
                    let direction = body[34];
                    let ext_data_offset = body[35] as usize;

                    let extended = (raw_id & CAN_MSG_EXT) != 0;
                    let id = raw_id & 0x1FFF_FFFF;
                    let rtr = (fd_flags & 0x0010) != 0;
                    let is_fd = (fd_flags & 0x1000) != 0;
                    let brs = (fd_flags & 0x2000) != 0;
                    let esi = (fd_flags & 0x4000) != 0;
                    let dir = if direction != 0 {
                        FrameDir::Tx
                    } else {
                        FrameDir::Rx
                    };

                    let avail_limit = if ext_data_offset > header_size + 40 {
                        ext_data_offset - header_size - 40
                    } else {
                        body.len() - 40
                    };
                    let take = valid_bytes.min(avail_limit).min(body.len() - 40);
                    let mut padded = [0u8; 64];
                    padded[..take].copy_from_slice(&body[40..40 + take]);

                    let mut f = if is_fd {
                        BusFrame::can_fd(
                            timestamp_ns,
                            ch,
                            id,
                            extended,
                            brs,
                            &padded[..valid_bytes],
                        )
                    } else if extended {
                        BusFrame::can_ext(timestamp_ns, ch, id, &padded[..valid_bytes.min(8)])
                    } else {
                        BusFrame::can(timestamp_ns, ch, id, &padded[..valid_bytes.min(8)])
                    };
                    f.esi = esi;
                    f.rtr = rtr;
                    f.dir = dir;
                    frames.push(f);
                }
            }
            OBJ_CAN_ERROR_EXT if body.len() >= 32 => {
                let ch = read_u16_le(body, 0).unwrap_or(1).saturating_sub(1) as u8;
                let dlc = body[10].min(8);
                let raw_id = read_u32_le(body, 16).unwrap_or(0);
                let extended = (raw_id & CAN_MSG_EXT) != 0;
                let id = raw_id & 0x1FFF_FFFF;
                let mut f = if extended {
                    BusFrame::can_ext(timestamp_ns, ch, id, &body[24..24 + dlc as usize])
                } else {
                    BusFrame::can(timestamp_ns, ch, id, &body[24..24 + dlc as usize])
                };
                f.error_frame = true;
                frames.push(f);
            }
            OBJ_CAN_FD_ERROR_64 if body.len() >= 44 => {
                let ch = body[0].saturating_sub(1);
                let raw_id = read_u32_le(body, 12).unwrap_or(0);
                let data = &body[44..body.len().min(44 + usize::from(body[2].min(64)))];
                let extended = (raw_id & CAN_MSG_EXT) != 0;
                let id = raw_id & 0x1FFF_FFFF;
                let mut f = BusFrame::can_fd(timestamp_ns, ch, id, extended, false, data);
                f.error_frame = true;
                frames.push(f);
            }
            _ => {}
        }

        pos = next_pos;
    }

    pos
}

/// Write CAN / CAN-FD frames to binary Vector `.blf` format using default zlib compression.
pub fn write_blf(frames: &[BusFrame]) -> FbResult<Vec<u8>> {
    write_blf_with_options(frames, BlfWriteOptions::default())
}

/// Write CAN / CAN-FD frames to binary Vector `.blf` format with explicit options.
pub fn write_blf_with_options(frames: &[BusFrame], opts: BlfWriteOptions) -> FbResult<Vec<u8>> {
    let first_ts = frames.first().map(|f| f.timestamp_ns).unwrap_or(0);
    let last_ts = frames.last().map(|f| f.timestamp_ns).unwrap_or(0);

    // If timestamps look like absolute Unix epoch (>= 1990), populate SYSTEMTIME at ms resolution
    // so relative object timestamps stay small and exact. Otherwise use zero SYSTEMTIME (relative from 0).
    let (base_epoch_ns, st_start, st_stop) = if first_ts >= MIN_EPOCH_NS {
        let start_ms = first_ts / 1_000_000;
        let stop_ms = last_ts / 1_000_000;
        (
            start_ms * 1_000_000,
            unix_ms_to_systemtime(start_ms),
            unix_ms_to_systemtime(stop_ms),
        )
    } else {
        (0u64, [0u16; 8], [0u16; 8])
    };

    let mut inner_buf = Vec::with_capacity(frames.len() * 64);
    let mut object_count: u32 = 0;

    for f in frames {
        let rel_ns = f.timestamp_ns.saturating_sub(base_epoch_ns);
        let ch1 = (f.channel as u16) + 1;
        let mut raw_id = if f.extended {
            (f.id & 0x1FFF_FFFF) | CAN_MSG_EXT
        } else {
            f.id & 0x7FF
        };
        let mut flags = 0u8;
        if f.rtr {
            flags |= CAN_FLAG_REMOTE;
        }
        if matches!(f.dir, FrameDir::Tx) {
            flags |= CAN_FLAG_DIR_TX;
        }

        if f.error_frame {
            let mut obj = [0u8; 32];
            obj[0..2].copy_from_slice(&ch1.to_le_bytes());
            obj[10] = f.dlc_code();
            obj[16..20].copy_from_slice(&raw_id.to_le_bytes());
            let copy_len = (f.len as usize).min(8);
            obj[24..24 + copy_len].copy_from_slice(&f.data[..copy_len]);
            push_inner_object(&mut inner_buf, OBJ_CAN_ERROR_EXT, rel_ns, &obj);
        } else if f.fd && opts.use_fd_64 {
            let valid = (f.len as usize).min(64);
            let mut obj = Vec::with_capacity(40 + valid);
            obj.push(ch1 as u8);
            obj.push(f.dlc_code());
            obj.push(valid as u8);
            obj.push(0); // tx_count
            obj.extend_from_slice(&raw_id.to_le_bytes());
            obj.extend_from_slice(&0u32.to_le_bytes()); // frame_length
            let mut fd_flags = 0x1000u32; // EDL
            if f.rtr {
                fd_flags |= 0x0010;
            }
            if f.brs {
                fd_flags |= 0x2000;
            }
            if f.esi {
                fd_flags |= 0x4000;
            }
            obj.extend_from_slice(&fd_flags.to_le_bytes());
            obj.extend_from_slice(&[0u8; 16]); // bitrates & offsets
            obj.extend_from_slice(&0u16.to_le_bytes()); // bit_count
            obj.push(u8::from(matches!(f.dir, FrameDir::Tx)));
            obj.push(0); // ext_data_offset
            obj.extend_from_slice(&0u32.to_le_bytes()); // crc
            obj.extend_from_slice(&f.data[..valid]);
            push_inner_object(&mut inner_buf, OBJ_CAN_FD_MESSAGE_64, rel_ns, &obj);
        } else if f.fd {
            let mut obj = [0u8; 84];
            obj[0..2].copy_from_slice(&ch1.to_le_bytes());
            obj[2] = flags;
            obj[3] = f.dlc_code();
            obj[4..8].copy_from_slice(&raw_id.to_le_bytes());
            let mut fd_flags = FD_FLAG_EDL;
            if f.brs {
                fd_flags |= FD_FLAG_BRS;
            }
            if f.esi {
                fd_flags |= FD_FLAG_ESI;
            }
            obj[13] = fd_flags;
            let valid = (f.len as usize).min(64);
            obj[14] = valid as u8;
            obj[20..20 + valid].copy_from_slice(&f.data[..valid]);
            push_inner_object(&mut inner_buf, OBJ_CAN_FD_MESSAGE, rel_ns, &obj);
        } else {
            // Classic CAN_MESSAGE (type 1, 16-byte payload)
            if !f.extended {
                raw_id &= 0x7FF;
            }
            let mut obj = [0u8; 16];
            obj[0..2].copy_from_slice(&ch1.to_le_bytes());
            obj[2] = flags;
            let dlc = f.len.min(8);
            obj[3] = dlc;
            obj[4..8].copy_from_slice(&raw_id.to_le_bytes());
            obj[8..8 + dlc as usize].copy_from_slice(&f.data[..dlc as usize]);
            push_inner_object(&mut inner_buf, OBJ_CAN_MESSAGE, rel_ns, &obj);
        }
        object_count = object_count.saturating_add(1);
    }

    // Reserve 144-byte file header and emit <=128 KiB LOG_CONTAINER chunks
    let mut file_bytes = vec![0u8; FILE_HEADER_SIZE];
    let mut uncompressed_total: u64 = FILE_HEADER_SIZE as u64;

    for chunk in inner_buf.chunks(MAX_CONTAINER_UNCOMPRESSED) {
        let (method, payload_bytes) = if opts.compress {
            let mut encoder =
                ZlibEncoder::new(Vec::new(), Compression::new(opts.compression_level));
            encoder.write_all(chunk)?;
            let compressed = encoder.finish()?;
            (COMP_ZLIB, compressed)
        } else {
            (COMP_NONE, chunk.to_vec())
        };

        let obj_size = (OBJ_HEADER_BASE_SIZE + LOG_CONTAINER_HDR_SIZE + payload_bytes.len()) as u32;
        file_bytes.extend_from_slice(b"LOBJ");
        file_bytes.extend_from_slice(&(OBJ_HEADER_BASE_SIZE as u16).to_le_bytes());
        file_bytes.extend_from_slice(&1u16.to_le_bytes());
        file_bytes.extend_from_slice(&obj_size.to_le_bytes());
        file_bytes.extend_from_slice(&OBJ_LOG_CONTAINER.to_le_bytes());

        // LOG_CONTAINER_STRUCT (<H6xL4x)
        file_bytes.extend_from_slice(&method.to_le_bytes());
        file_bytes.extend_from_slice(&[0u8; 6]);
        file_bytes.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        file_bytes.extend_from_slice(&[0u8; 4]);
        file_bytes.extend_from_slice(&payload_bytes);

        // Padding per Vector BLF / python-can (`obj_size % 4`)
        let pad = (obj_size as usize) % 4;
        file_bytes.extend(std::iter::repeat_n(0u8, pad));

        uncompressed_total += (OBJ_HEADER_BASE_SIZE + LOG_CONTAINER_HDR_SIZE + chunk.len()) as u64;
    }

    // Patch 144-byte LOGG file header
    let file_size = file_bytes.len() as u64;
    file_bytes[0..4].copy_from_slice(b"LOGG");
    file_bytes[4..8].copy_from_slice(&(FILE_HEADER_SIZE as u32).to_le_bytes());
    file_bytes[8] = 5; // application_id
    file_bytes[12] = 2; // bin_log_major
    file_bytes[13] = 6; // bin_log_minor
    file_bytes[14] = 8; // bin_log_build
    file_bytes[15] = 1; // bin_log_patch
    file_bytes[16..24].copy_from_slice(&file_size.to_le_bytes());
    file_bytes[24..32].copy_from_slice(&uncompressed_total.to_le_bytes());
    file_bytes[32..36].copy_from_slice(&object_count.to_le_bytes());
    file_bytes[36..40].copy_from_slice(&0u32.to_le_bytes());
    for (i, &w) in st_start.iter().enumerate() {
        file_bytes[40 + i * 2..42 + i * 2].copy_from_slice(&w.to_le_bytes());
    }
    for (i, &w) in st_stop.iter().enumerate() {
        file_bytes[56 + i * 2..58 + i * 2].copy_from_slice(&w.to_le_bytes());
    }

    Ok(file_bytes)
}

fn push_inner_object(buf: &mut Vec<u8>, obj_type: u32, timestamp_ns: u64, payload: &[u8]) {
    let header_size = (OBJ_HEADER_BASE_SIZE + OBJ_HEADER_V1_SIZE) as u16;
    let obj_size = (header_size as usize + payload.len()) as u32;

    buf.extend_from_slice(b"LOBJ");
    buf.extend_from_slice(&header_size.to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes()); // header_version = 1
    buf.extend_from_slice(&obj_size.to_le_bytes());
    buf.extend_from_slice(&obj_type.to_le_bytes());

    // OBJ_HEADER_V1_STRUCT (<LHHQ)
    buf.extend_from_slice(&TIME_ONE_NANS.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // client_index
    buf.extend_from_slice(&0u16.to_le_bytes()); // object_version
    buf.extend_from_slice(&timestamp_ns.to_le_bytes());

    buf.extend_from_slice(payload);
    let pad = payload.len() % 4;
    for _ in 0..pad {
        buf.push(0);
    }
}

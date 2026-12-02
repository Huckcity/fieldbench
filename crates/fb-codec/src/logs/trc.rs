//! PEAK PCAN-View `.trc` reader (v1.0, v1.1, v1.3, v2.0, v2.1) and writer (v2.1 & v1.1).
//!
//! Supports classic CAN (`DT`, `RR`) and CAN-FD (`FD`, `FB`, `FE`, `BI`), compatible with
//! PEAK PCAN-View and `python-can`'s `TRCReader`.

use fb_core::{BusFrame, FbResult, FrameDir, TraceLog};
use std::collections::HashMap;
use std::fmt::Write;

/// Excel serial days for Unix epoch `1970-01-01T00:00:00Z` relative to `1899-12-30T00:00:00Z`.
const EXCEL_UNIX_EPOCH_DAYS: f64 = 25569.0;

/// Parse a decimal millisecond string (e.g. `"12.345"` or `"0.500"`) into exact nanoseconds.
fn parse_decimal_ms_to_ns(s: &str) -> Option<u64> {
    let s = s.trim().trim_start_matches('+');
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    if let Some((ms_part, frac_part)) = s.split_once('.') {
        let ms: u64 = if ms_part.is_empty() {
            0
        } else {
            ms_part.parse().ok()?
        };
        let mut frac_ns: u64 = 0;
        let mut scale: u64 = 100_000; // 0.1 ms = 100,000 ns
        for b in frac_part.bytes() {
            if !b.is_ascii_digit() {
                return None;
            }
            if scale > 0 {
                frac_ns += ((b - b'0') as u64) * scale;
                scale /= 10;
            }
        }
        ms.checked_mul(1_000_000)?.checked_add(frac_ns)
    } else {
        let ms: u64 = s.parse().ok()?;
        ms.checked_mul(1_000_000)
    }
}

fn parse_excel_starttime_ns(val: &str) -> u64 {
    let Ok(days) = val.trim().parse::<f64>() else {
        return 0;
    };
    if !days.is_finite() || days <= EXCEL_UNIX_EPOCH_DAYS {
        return 0;
    }
    let secs = (days - EXCEL_UNIX_EPOCH_DAYS) * 86_400.0;
    if secs <= 0.0 || !secs.is_finite() {
        0
    } else {
        (secs * 1_000_000_000.0).round() as u64
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrcVersion {
    V1_0,
    V1_1,
    V1_3,
    V2X,
}

/// Read a PEAK `.trc` file (versions 1.0, 1.1, 1.3, 2.0, 2.1) into a `TraceLog`.
pub fn read_trc(input: &str) -> FbResult<TraceLog> {
    let mut version = TrcVersion::V1_0;
    let mut start_epoch_ns: u64 = 0;
    let mut columns: HashMap<String, usize> = HashMap::new();
    let mut frames = Vec::new();

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix(";$FILEVERSION=") {
            version = match rest.trim() {
                "1.1" => TrcVersion::V1_1,
                "1.3" => TrcVersion::V1_3,
                "2.0" | "2.1" => TrcVersion::V2X,
                _ => TrcVersion::V1_0,
            };
            continue;
        }
        if let Some(rest) = line.strip_prefix(";$STARTTIME=") {
            start_epoch_ns = parse_excel_starttime_ns(rest);
            continue;
        }
        if let Some(rest) = line.strip_prefix(";$COLUMNS=") {
            columns.clear();
            for (idx, col) in rest.split(',').enumerate() {
                columns.insert(col.trim().to_string(), idx);
            }
            continue;
        }
        if line.starts_with(';') {
            continue;
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        match version {
            TrcVersion::V1_0 => {
                // <nr>) <offset_ms> <id_hex> <dlc> <d0> <d1> ...
                if tokens.len() < 4 {
                    continue;
                }
                let Some(off_ns) = parse_decimal_ms_to_ns(tokens[1]) else {
                    continue;
                };
                let id_str = tokens[2];
                if id_str.eq_ignore_ascii_case("FFFFFFFF") {
                    continue;
                }
                let Ok(id) = u32::from_str_radix(id_str, 16) else {
                    continue;
                };
                let extended = id_str.len() > 4 || id > 0x7FF;
                let dlc = tokens[3].parse::<usize>().unwrap_or(0).min(8);
                let rtr = tokens.get(4).is_some_and(|t| t.eq_ignore_ascii_case("RTR"));
                let mut payload = Vec::with_capacity(dlc);
                if !rtr {
                    for tok in tokens.iter().skip(4).take(dlc) {
                        if let Ok(b) = u8::from_str_radix(tok, 16) {
                            payload.push(b);
                        }
                    }
                }
                let ts = start_epoch_ns.saturating_add(off_ns);
                let mut f = if extended {
                    BusFrame::can_ext(ts, 0, id, &payload)
                } else {
                    BusFrame::can(ts, 0, id, &payload)
                };
                if rtr {
                    f.rtr = true;
                    f.len = dlc as u8;
                }
                frames.push(f);
            }
            TrcVersion::V1_1 => {
                // <nr>) <offset_ms> <Rx|Tx> <id_hex> <dlc> <d0> <d1> ...
                if tokens.len() < 5 {
                    continue;
                }
                let Some(off_ns) = parse_decimal_ms_to_ns(tokens[1]) else {
                    continue;
                };
                let dir_tok = tokens[2];
                if !dir_tok.eq_ignore_ascii_case("Rx") && !dir_tok.eq_ignore_ascii_case("Tx") {
                    continue;
                }
                let dir = if dir_tok.eq_ignore_ascii_case("Tx") {
                    FrameDir::Tx
                } else {
                    FrameDir::Rx
                };
                let id_str = tokens[3];
                let Ok(id) = u32::from_str_radix(id_str, 16) else {
                    continue;
                };
                let extended = id_str.len() > 4 || id > 0x7FF;
                let dlc = tokens[4].parse::<usize>().unwrap_or(0).min(8);
                let rtr = tokens.get(5).is_some_and(|t| t.eq_ignore_ascii_case("RTR"));
                let mut payload = Vec::with_capacity(dlc);
                if !rtr {
                    for tok in tokens.iter().skip(5).take(dlc) {
                        if let Ok(b) = u8::from_str_radix(tok, 16) {
                            payload.push(b);
                        }
                    }
                }
                let ts = start_epoch_ns.saturating_add(off_ns);
                let mut f = if extended {
                    BusFrame::can_ext(ts, 0, id, &payload)
                } else {
                    BusFrame::can(ts, 0, id, &payload)
                };
                f.dir = dir;
                if rtr {
                    f.rtr = true;
                    f.len = dlc as u8;
                }
                frames.push(f);
            }
            TrcVersion::V1_3 => {
                // <nr>) <offset_ms> <bus> <Rx|Tx> <id_hex> <reserved> <dlc> <d0>...
                if tokens.len() < 7 {
                    continue;
                }
                let Some(off_ns) = parse_decimal_ms_to_ns(tokens[1]) else {
                    continue;
                };
                let bus = tokens[2].parse::<u16>().unwrap_or(1);
                let channel = bus.saturating_sub(1) as u8;
                let dir_tok = tokens[3];
                if !dir_tok.eq_ignore_ascii_case("Rx") && !dir_tok.eq_ignore_ascii_case("Tx") {
                    continue;
                }
                let dir = if dir_tok.eq_ignore_ascii_case("Tx") {
                    FrameDir::Tx
                } else {
                    FrameDir::Rx
                };
                let id_str = tokens[4];
                let Ok(id) = u32::from_str_radix(id_str, 16) else {
                    continue;
                };
                let extended = id_str.len() > 4 || id > 0x7FF;
                let dlc = tokens[6].parse::<usize>().unwrap_or(0).min(8);
                let rtr = tokens.get(7).is_some_and(|t| t.eq_ignore_ascii_case("RTR"));
                let mut payload = Vec::with_capacity(dlc);
                if !rtr {
                    for tok in tokens.iter().skip(7).take(dlc) {
                        if let Ok(b) = u8::from_str_radix(tok, 16) {
                            payload.push(b);
                        }
                    }
                }
                let ts = start_epoch_ns.saturating_add(off_ns);
                let mut f = if extended {
                    BusFrame::can_ext(ts, channel, id, &payload)
                } else {
                    BusFrame::can(ts, channel, id, &payload)
                };
                f.dir = dir;
                if rtr {
                    f.rtr = true;
                    f.len = dlc as u8;
                }
                frames.push(f);
            }
            TrcVersion::V2X => {
                let Some(&idx_o) = columns.get("O") else {
                    continue;
                };
                let Some(&idx_t) = columns.get("T") else {
                    continue;
                };
                let Some(&idx_i) = columns.get("I") else {
                    continue;
                };
                let idx_d_dir = columns.get("d").copied();
                let idx_bus = columns.get("B").copied();
                let idx_len = columns.get("l").or_else(|| columns.get("L")).copied();
                let idx_data = columns.get("D").copied();

                let min_cols = [idx_o, idx_t, idx_i]
                    .into_iter()
                    .chain(idx_len)
                    .max()
                    .unwrap_or(0)
                    + 1;
                if tokens.len() < min_cols {
                    continue;
                }

                let frame_type = tokens[idx_t];
                let Some(off_ns) = parse_decimal_ms_to_ns(tokens[idx_o]) else {
                    continue;
                };
                let ts = start_epoch_ns.saturating_add(off_ns);
                let channel = idx_bus
                    .and_then(|b| tokens.get(b))
                    .and_then(|s| s.parse::<u16>().ok())
                    .map(|b| b.saturating_sub(1) as u8)
                    .unwrap_or(0);

                if frame_type == "ER" {
                    let mut f = BusFrame::can(ts, channel, 0, &[]);
                    f.error_frame = true;
                    frames.push(f);
                    continue;
                }

                if !matches!(frame_type, "DT" | "FD" | "FB" | "FE" | "BI" | "RR") {
                    continue;
                }

                let id_str = tokens[idx_i];
                let Ok(id) = u32::from_str_radix(id_str, 16) else {
                    continue;
                };
                let extended = id_str.len() > 4 || id > 0x7FF;

                let dir = idx_d_dir
                    .and_then(|i| tokens.get(i))
                    .map(|s| {
                        if s.eq_ignore_ascii_case("Tx") {
                            FrameDir::Tx
                        } else {
                            FrameDir::Rx
                        }
                    })
                    .unwrap_or(FrameDir::Rx);

                let is_fd = matches!(frame_type, "FD" | "FB" | "FE" | "BI");
                let brs = matches!(frame_type, "FB" | "FE");
                let esi = matches!(frame_type, "FE" | "BI");
                let rtr = frame_type == "RR";

                let data_len = idx_len
                    .and_then(|i| tokens.get(i))
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0)
                    .min(if is_fd { 64 } else { 8 });

                let mut payload = Vec::with_capacity(data_len);
                if !rtr && let Some(d_start) = idx_data {
                    for tok in tokens.iter().skip(d_start).take(data_len) {
                        if let Ok(b) = u8::from_str_radix(tok, 16) {
                            payload.push(b);
                        }
                    }
                }

                let mut f = if is_fd {
                    BusFrame::can_fd(ts, channel, id, extended, brs, &payload)
                } else if extended {
                    BusFrame::can_ext(ts, channel, id, &payload)
                } else {
                    BusFrame::can(ts, channel, id, &payload)
                };
                f.esi = esi;
                f.dir = dir;
                if rtr {
                    f.rtr = true;
                    f.len = data_len as u8;
                }
                frames.push(f);
            }
        }
    }

    let mut log = TraceLog::from_frames("trc", frames);
    log.metadata.start_epoch_ns = start_epoch_ns;
    Ok(log)
}

/// Write CAN / CAN-FD frames to PEAK `.trc` v2.1 format (readable by PCAN-View and `python-can`).
pub fn write_trc(frames: &[BusFrame]) -> String {
    let mut out = String::with_capacity(frames.len() * 64 + 200);
    out.push_str(";$FILEVERSION=2.1\n");
    // 25569.0 == 1970-01-01T00:00:00Z, so python-can's _start_time is 0.0 and offsets match directly
    out.push_str(";$STARTTIME=25569.0\n");
    out.push_str(";$COLUMNS=N,O,T,B,I,d,L,D\n");
    out.push_str(";\n");
    out.push_str(";   Generated by Fieldbench fb-codec\n");
    out.push_str(";\n");

    for (idx, f) in frames.iter().enumerate() {
        let nr = idx + 1;
        let ms_int = f.timestamp_ns / 1_000_000;
        let ms_frac = f.timestamp_ns % 1_000_000;
        let ch = (f.channel as u16) + 1;
        let dir = match f.dir {
            FrameDir::Tx => "Tx",
            FrameDir::Rx | FrameDir::Sim => "Rx",
        };
        let frame_type = if f.error_frame {
            "ER"
        } else if f.rtr {
            "RR"
        } else if f.fd {
            match (f.brs, f.esi) {
                (true, true) => "FE",
                (true, false) => "FB",
                (false, true) => "BI",
                (false, false) => "FD",
            }
        } else {
            "DT"
        };

        let id_str = if f.extended {
            format!("{:08X}", f.id & 0x1FFF_FFFF)
        } else {
            format!("{:04X}", f.id & 0x7FF)
        };

        let _ = write!(
            out,
            "{:>7} {:>7}.{:06} {:<2} {:>2} {:>8} {:>2} {:<2}",
            nr, ms_int, ms_frac, frame_type, ch, id_str, dir, f.len
        );
        if !f.rtr && !f.error_frame && f.len > 0 {
            out.push(' ');
            for (i, &b) in f.payload().iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                let _ = write!(out, "{:02X}", b);
            }
        }
        out.push('\n');
    }

    out
}

/// Write classic CAN frames to legacy PEAK `.trc` v1.1 format.
pub fn write_trc_v1_1(frames: &[BusFrame]) -> String {
    let mut out = String::with_capacity(frames.len() * 48 + 128);
    out.push_str(";$FILEVERSION=1.1\n");
    out.push_str(";$STARTTIME=25569.0\n");
    out.push_str(";\n");

    for (idx, f) in frames.iter().enumerate() {
        let nr = idx + 1;
        let ms_int = f.timestamp_ns / 1_000_000;
        let ms_frac = (f.timestamp_ns % 1_000_000) / 1_000;
        let dir = match f.dir {
            FrameDir::Tx => "Tx",
            FrameDir::Rx | FrameDir::Sim => "Rx",
        };
        let id_str = if f.extended {
            format!("{:08X}", f.id & 0x1FFF_FFFF)
        } else {
            format!("{:04X}", f.id & 0x7FF)
        };
        let len = f.len.min(8);
        let _ = write!(
            out,
            "{:>6}) {:>7}.{:03} {:<2} {:>8} {}",
            nr, ms_int, ms_frac, dir, id_str, len
        );
        if f.rtr {
            out.push_str(" RTR");
        } else {
            for &b in &f.data[..len as usize] {
                let _ = write!(out, " {:02X}", b);
            }
        }
        out.push('\n');
    }

    out
}

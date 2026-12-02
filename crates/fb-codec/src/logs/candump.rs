//! Linux SocketCAN `candump -L` (`.log`) reader and writer.
//!
//! Compatible with `can-utils` (`candump -L`) and `python-can`'s `CanutilsLogReader`.

use crate::logs::asc::parse_decimal_secs_to_ns;
use fb_core::{BusFrame, FbResult, FrameDir, TraceLog};
use std::fmt::Write;

const CAN_ERR_FLAG: u32 = 0x2000_0000;
const CAN_ERR_BUSERROR: u32 = 0x0000_0080;
const CANFD_BRS: u8 = 0x01;
const CANFD_ESI: u8 = 0x02;

fn parse_channel(tok: &str) -> u8 {
    let digits: String = tok
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        0
    } else {
        let rev: String = digits.chars().rev().collect();
        rev.parse::<u8>().unwrap_or(0)
    }
}

fn parse_hex_bytes(hex: &str, max_len: usize) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let count = (hex.len() / 2).min(max_len);
    let mut out = Vec::with_capacity(count);
    let bytes = hex.as_bytes();
    for i in 0..count {
        let s = std::str::from_utf8(&bytes[i * 2..i * 2 + 2]).ok()?;
        let b = u8::from_str_radix(s, 16).ok()?;
        out.push(b);
    }
    Some(out)
}

/// Read a SocketCAN `candump -L` trace into a `TraceLog`.
pub fn read_candump(input: &str) -> FbResult<TraceLog> {
    let mut frames = Vec::new();

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }
        let ts_tok = tokens[0];
        if !(ts_tok.starts_with('(') && ts_tok.ends_with(')')) {
            continue;
        }
        let Some(ts_ns) = parse_decimal_secs_to_ns(&ts_tok[1..ts_tok.len() - 1]) else {
            continue;
        };

        let channel = parse_channel(tokens[1]);
        let frame_tok = tokens[2];
        let dir = match tokens.get(3).copied() {
            Some("T") | Some("t") => FrameDir::Tx,
            _ => FrameDir::Rx,
        };

        let Some((id_str, rest)) = frame_tok.split_once('#') else {
            continue;
        };
        if id_str.is_empty() {
            continue;
        }
        let Ok(raw_id) = u32::from_str_radix(id_str, 16) else {
            continue;
        };

        if (raw_id & CAN_ERR_FLAG) != 0 && (raw_id & CAN_ERR_BUSERROR) != 0 {
            let mut f = BusFrame::can(ts_ns, channel, 0, &[]);
            f.error_frame = true;
            f.dir = dir;
            frames.push(f);
            continue;
        }

        let extended = id_str.len() > 3 || raw_id > 0x7FF;
        let can_id = if extended {
            raw_id & 0x1FFF_FFFF
        } else {
            raw_id & 0x7FF
        };

        if let Some(fd_rest) = rest.strip_prefix('#') {
            if fd_rest.is_empty() {
                continue;
            }
            let Some(flag_ch) = fd_rest.chars().next() else {
                continue;
            };
            let Ok(fd_flags) = u8::from_str_radix(&flag_ch.to_string(), 16) else {
                continue;
            };
            let brs = (fd_flags & CANFD_BRS) != 0;
            let esi = (fd_flags & CANFD_ESI) != 0;
            let data_hex = &fd_rest[flag_ch.len_utf8()..];
            let Some(payload) = parse_hex_bytes(data_hex, 64) else {
                continue;
            };
            let mut f = BusFrame::can_fd(ts_ns, channel, can_id, extended, brs, &payload);
            f.esi = esi;
            f.dir = dir;
            frames.push(f);
        } else if let Some(rtr_rest) = rest.strip_prefix('R').or_else(|| rest.strip_prefix('r')) {
            let dlc = if rtr_rest.is_empty() {
                0
            } else {
                rtr_rest.parse::<u8>().unwrap_or(0).min(8)
            };
            let mut f = if extended {
                BusFrame::can_ext(ts_ns, channel, can_id, &[])
            } else {
                BusFrame::can(ts_ns, channel, can_id, &[])
            };
            f.rtr = true;
            f.len = dlc;
            f.dir = dir;
            frames.push(f);
        } else {
            let Some(payload) = parse_hex_bytes(rest, 8) else {
                continue;
            };
            let mut f = if extended {
                BusFrame::can_ext(ts_ns, channel, can_id, &payload)
            } else {
                BusFrame::can(ts_ns, channel, can_id, &payload)
            };
            f.dir = dir;
            frames.push(f);
        }
    }

    Ok(TraceLog::from_frames("candump", frames))
}

/// Write CAN / CAN-FD frames to Linux SocketCAN `candump -L` format.
pub fn write_candump(frames: &[BusFrame]) -> String {
    let mut out = String::with_capacity(frames.len() * 48);

    for f in frames {
        let secs = f.timestamp_ns / 1_000_000_000;
        let usec = (f.timestamp_ns % 1_000_000_000) / 1_000;
        let _ = write!(out, "({}.{:06}) can{} ", secs, usec, f.channel);

        if f.error_frame {
            let _ = writeln!(out, "{:08X}#", CAN_ERR_FLAG | CAN_ERR_BUSERROR);
            continue;
        }

        if f.extended {
            let _ = write!(out, "{:08X}#", f.id & 0x1FFF_FFFF);
        } else {
            let _ = write!(out, "{:03X}#", f.id & 0x7FF);
        }

        let dir_char = match f.dir {
            FrameDir::Tx => 'T',
            FrameDir::Rx | FrameDir::Sim => 'R',
        };

        if f.rtr {
            if f.len > 0 {
                let _ = writeln!(out, "R{} {}", f.len.min(8), dir_char);
            } else {
                let _ = writeln!(out, "R {}", dir_char);
            }
        } else {
            if f.fd {
                let mut flags = 0u8;
                if f.brs {
                    flags |= CANFD_BRS;
                }
                if f.esi {
                    flags |= CANFD_ESI;
                }
                let _ = write!(out, "#{:X}", flags);
            }
            for &b in f.payload() {
                let _ = write!(out, "{:02X}", b);
            }
            let _ = writeln!(out, " {}", dir_char);
        }
    }

    out
}

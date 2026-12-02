//! Vector ASCII (`.asc`) CAN / CAN-FD trace reader and writer.
//!
//! Compatible with Vector CANoe/CANalyzer and `python-can`'s `ASCReader`/`ASCWriter`.

use fb_core::{BusFrame, FbError, FbResult, FrameDir, TraceLog};
use std::fmt::Write;

/// Parse a decimal seconds string (e.g. `"1.234567"` or `"1700000000.000123456"`) into exact nanoseconds.
pub(crate) fn parse_decimal_secs_to_ns(s: &str) -> Option<u64> {
    let s = s.trim().trim_start_matches('+');
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    if let Some((sec_part, frac_part)) = s.split_once('.') {
        let secs: u64 = if sec_part.is_empty() {
            0
        } else {
            sec_part.parse().ok()?
        };
        let mut frac_ns: u64 = 0;
        let mut scale: u64 = 100_000_000;
        for b in frac_part.bytes() {
            if !b.is_ascii_digit() {
                return None;
            }
            if scale > 0 {
                frac_ns += ((b - b'0') as u64) * scale;
                scale /= 10;
            }
        }
        secs.checked_mul(1_000_000_000)?.checked_add(frac_ns)
    } else {
        let secs: u64 = s.parse().ok()?;
        secs.checked_mul(1_000_000_000)
    }
}

/// Format nanoseconds as `secs.micros` (6 fractional digits, matching Vector ASC convention).
#[inline]
fn format_ns_as_asc_secs(ns: u64) -> String {
    let secs = ns / 1_000_000_000;
    let us = (ns % 1_000_000_000) / 1_000;
    format!("{}.{:06}", secs, us)
}

fn parse_can_id(token: &str, radix: u32) -> Option<(u32, bool)> {
    if let Some(stripped) = token.strip_suffix('x').or_else(|| token.strip_suffix('X')) {
        let id = u32::from_str_radix(stripped, radix).ok()?;
        Some((id & 0x1FFF_FFFF, true))
    } else {
        let id = u32::from_str_radix(token, radix).ok()?;
        Some((id & 0x7FF, false))
    }
}

/// Read a Vector `.asc` trace into a `TraceLog`.
pub fn read_asc(input: &str) -> FbResult<TraceLog> {
    let mut frames = Vec::new();
    let mut radix: u32 = 16;
    let mut relative_timestamps = false;
    let mut accum_ns: u64 = 0;
    let mut notes = Vec::new();

    for (line_idx, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("date ") {
            notes.push(line.to_string());
            continue;
        }
        if lower.starts_with("base ") {
            let parts: Vec<&str> = lower.split_whitespace().collect();
            if parts.len() >= 2 {
                if parts[1] == "dec" {
                    radix = 10;
                } else if parts[1] == "hex" {
                    radix = 16;
                }
            }
            if parts.contains(&"relative") {
                relative_timestamps = true;
            } else if parts.contains(&"absolute") {
                relative_timestamps = false;
            }
            continue;
        }
        if lower.starts_with("internal events")
            || lower.starts_with("no internal events")
            || lower.starts_with("begin triggerblock")
            || lower.starts_with("end triggerblock")
            || lower.starts_with("version ")
        {
            continue;
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }
        let Some(raw_ts_ns) = parse_decimal_secs_to_ns(tokens[0]) else {
            continue;
        };
        let ts_ns = if relative_timestamps {
            accum_ns = accum_ns.saturating_add(raw_ts_ns);
            accum_ns
        } else {
            raw_ts_ns
        };

        // Skip non-frame status events
        if tokens[1].eq_ignore_ascii_case("Start")
            || tokens[1].eq_ignore_ascii_case("Statistic:")
            || tokens[1].eq_ignore_ascii_case("TriggerEvent")
        {
            continue;
        }

        if tokens[1].eq_ignore_ascii_case("CANFD") {
            // Format: <ts> CANFD <ch> <dir> <id>[x] [sym_name] <brs> <esi> <dlc_hex> <data_len_dec> <d0> <d1> ...
            if tokens.len() < 4 {
                continue;
            }
            let Ok(ch_1based) = tokens[2].parse::<u16>() else {
                continue;
            };
            let channel = ch_1based.saturating_sub(1) as u8;
            let dir = if tokens[3].eq_ignore_ascii_case("Tx") {
                FrameDir::Tx
            } else {
                FrameDir::Rx
            };

            if tokens.len() >= 5 && tokens[4].eq_ignore_ascii_case("ErrorFrame") {
                let mut f = BusFrame::can_fd(ts_ns, channel, 0, false, false, &[]);
                f.error_frame = true;
                f.dir = dir;
                frames.push(f);
                continue;
            }

            if tokens.len() < 9 {
                return Err(FbError::Parse {
                    format: "asc".into(),
                    line: line_idx + 1,
                    message: "truncated CANFD frame line".into(),
                });
            }
            let Some((id, extended)) = parse_can_id(tokens[4], radix) else {
                continue;
            };
            // Optional symbolic name before <brs>: if tokens[5] is "0" or "1", no symbolic name
            let idx = if tokens[5] == "0" || tokens[5] == "1" {
                5
            } else {
                6
            };
            if tokens.len() < idx + 4 {
                continue;
            }
            let brs = tokens[idx] == "1";
            let esi = tokens[idx + 1] == "1";
            let _dlc_code = u8::from_str_radix(tokens[idx + 2], radix).unwrap_or(0);
            let data_len = tokens[idx + 3].parse::<usize>().unwrap_or(0).min(64);
            let data_start = idx + 4;
            let mut payload = Vec::with_capacity(data_len);
            for tok in tokens.iter().skip(data_start).take(data_len) {
                if let Ok(b) = u8::from_str_radix(tok, radix) {
                    payload.push(b);
                } else {
                    break;
                }
            }
            let mut f = BusFrame::can_fd(ts_ns, channel, id, extended, brs, &payload);
            f.esi = esi;
            f.dir = dir;
            if data_len == 0 && _dlc_code > 0 {
                f.rtr = true;
                f.len = _dlc_code.min(8);
            }
            frames.push(f);
            continue;
        }

        // Classic CAN line: <ts> <ch> <id>[x] <Rx|Tx> <d|r> <dlc> [bytes...]
        // Or error frame:   <ts> <ch> ErrorFrame
        let Ok(ch_1based) = tokens[1].parse::<u16>() else {
            continue;
        };
        let channel = ch_1based.saturating_sub(1) as u8;

        if tokens[2].eq_ignore_ascii_case("ErrorFrame") {
            let mut f = BusFrame::can(ts_ns, channel, 0, &[]);
            f.error_frame = true;
            frames.push(f);
            continue;
        }

        if tokens.len() < 5 {
            continue;
        }
        let Some((id, extended)) = parse_can_id(tokens[2], radix) else {
            continue;
        };
        let dir = if tokens[3].eq_ignore_ascii_case("Tx") {
            FrameDir::Tx
        } else if tokens[3].eq_ignore_ascii_case("Rx") {
            FrameDir::Rx
        } else {
            continue;
        };

        let kind = tokens[4];
        if kind.eq_ignore_ascii_case("r") {
            let dlc = tokens
                .get(5)
                .and_then(|t| u8::from_str_radix(t, radix).ok())
                .unwrap_or(0)
                .min(8);
            let mut f = if extended {
                BusFrame::can_ext(ts_ns, channel, id, &[])
            } else {
                BusFrame::can(ts_ns, channel, id, &[])
            };
            f.rtr = true;
            f.len = dlc;
            f.dir = dir;
            frames.push(f);
        } else if kind.eq_ignore_ascii_case("d") {
            let dlc = tokens
                .get(5)
                .and_then(|t| u8::from_str_radix(t, radix).ok())
                .unwrap_or(0)
                .min(8) as usize;
            let mut payload = Vec::with_capacity(dlc);
            for tok in tokens.iter().skip(6).take(dlc) {
                if let Ok(b) = u8::from_str_radix(tok, radix) {
                    payload.push(b);
                } else {
                    break;
                }
            }
            let mut f = if extended {
                BusFrame::can_ext(ts_ns, channel, id, &payload)
            } else {
                BusFrame::can(ts_ns, channel, id, &payload)
            };
            f.dir = dir;
            frames.push(f);
        }
    }

    let mut log = TraceLog::from_frames("asc", frames);
    log.metadata.notes = notes;
    Ok(log)
}

/// Write CAN / CAN-FD frames to Vector `.asc` format (100% readable by Vector CANoe and `python-can`).
pub fn write_asc(frames: &[BusFrame]) -> String {
    let mut out = String::with_capacity(frames.len() * 64 + 160);
    out.push_str("date Thu Jan 01 00:00:00.000 1970\n");
    out.push_str("base hex  timestamps absolute\n");
    out.push_str("internal events logged\n");
    out.push_str("Begin Triggerblock Thu Jan 01 00:00:00.000 1970\n");

    for f in frames {
        let ts = format_ns_as_asc_secs(f.timestamp_ns);
        let ch = (f.channel as u16) + 1;
        let dir = match f.dir {
            FrameDir::Tx => "Tx",
            FrameDir::Rx | FrameDir::Sim => "Rx",
        };

        if f.error_frame {
            let _ = writeln!(out, "{:>10} {}  ErrorFrame", ts, ch);
            continue;
        }

        let id_str = if f.extended {
            format!("{:X}x", f.id & 0x1FFF_FFFF)
        } else {
            format!("{:X}", f.id & 0x7FF)
        };

        if f.fd {
            let mut fd_flags: u32 = 1 << 12; // EDL
            if f.brs {
                fd_flags |= 1 << 13;
            }
            if f.esi {
                fd_flags |= 1 << 14;
            }
            let dlc_code = BusFrame::dlc_from_len(f.len);
            let mut data_hex = String::with_capacity((f.len as usize) * 3);
            for (i, &b) in f.payload().iter().enumerate() {
                if i > 0 {
                    data_hex.push(' ');
                }
                let _ = write!(data_hex, "{:02X}", b);
            }
            let _ = writeln!(
                out,
                "{:>10} CANFD {:>3} {:<4} {:>8}  {} {} {:x} {:>2} {} 0 0 {:X} 0 0 0 0 0",
                ts,
                ch,
                dir,
                id_str,
                u8::from(f.brs),
                u8::from(f.esi),
                dlc_code,
                f.len,
                data_hex,
                fd_flags
            );
        } else if f.rtr {
            let _ = writeln!(
                out,
                "{:>10} {}  {:<15} {:<4} r {:x}",
                ts,
                ch,
                id_str,
                dir,
                f.len.min(8)
            );
        } else {
            let mut data_hex = String::with_capacity((f.len as usize) * 3);
            for (i, &b) in f.payload().iter().enumerate() {
                if i > 0 {
                    data_hex.push(' ');
                }
                let _ = write!(data_hex, "{:02X}", b);
            }
            if data_hex.is_empty() {
                let _ = writeln!(out, "{:>10} {}  {:<15} {:<4} d 0", ts, ch, id_str, dir);
            } else {
                let _ = writeln!(
                    out,
                    "{:>10} {}  {:<15} {:<4} d {:x} {}",
                    ts,
                    ch,
                    id_str,
                    dir,
                    f.len.min(8),
                    data_hex
                );
            }
        }
    }

    out.push_str("End TriggerBlock\n");
    out
}

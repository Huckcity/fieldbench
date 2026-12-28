//! Raw CAN Frame CSV, Decoded Wide-Table Signal CSV, and JSONL Trace Codecs.

use crate::bits::CompiledDatabase;
use fb_core::{BusDatabase, BusFrame, FbError, FbResult, FrameDir, TraceLog};
use std::collections::BTreeMap;
use std::fmt::Write;

/// Write raw CAN / CAN-FD frames to CSV.
pub fn write_frames_csv(frames: &[BusFrame]) -> String {
    let mut out = String::with_capacity(frames.len() * 64 + 96);
    out.push_str(
        "timestamp_ns,timestamp_s,channel,id_hex,extended,fd,brs,esi,rtr,error,dir,len,data_hex\n",
    );
    for f in frames {
        let ts_s = (f.timestamp_ns as f64) * 1e-9;
        let dir = match f.dir {
            FrameDir::Rx => "rx",
            FrameDir::Tx => "tx",
            FrameDir::Sim => "sim",
        };
        let mut hex = String::with_capacity((f.len as usize) * 2);
        for &b in f.payload() {
            let _ = write!(hex, "{:02X}", b);
        }
        let _ = writeln!(
            out,
            "{},{:.9},{},{:X},{},{},{},{},{},{},{},{},{}",
            f.timestamp_ns,
            ts_s,
            f.channel,
            f.id,
            u8::from(f.extended),
            u8::from(f.fd),
            u8::from(f.brs),
            u8::from(f.esi),
            u8::from(f.rtr),
            u8::from(f.error_frame),
            dir,
            f.len,
            hex
        );
    }
    out
}

/// Column positions of a raw-frame CSV, resolved from its header row.
struct FrameColumns {
    time: usize,
    /// Nanoseconds per unit of the time column.
    time_scale: TimeUnit,
    id: usize,
    channel: Option<usize>,
    extended: Option<usize>,
    fd: Option<usize>,
    brs: Option<usize>,
    esi: Option<usize>,
    rtr: Option<usize>,
    error: Option<usize>,
    dir: Option<usize>,
    len: Option<usize>,
    payload: Payload,
}

#[derive(Clone, Copy)]
enum TimeUnit {
    Nanoseconds,
    Microseconds,
    Seconds,
}

#[derive(Clone, Copy)]
enum Payload {
    /// One column of hex pairs.
    Hex(usize),
    /// One column of base64 (python-can's `can.CSVWriter`).
    Base64(usize),
    /// One column per byte, D1 onwards (SavvyCAN).
    PerByte(usize),
}

impl FrameColumns {
    /// Recognize Fieldbench, python-can and SavvyCAN headers.
    fn from_header(line: &str) -> Option<Self> {
        let names: Vec<String> = line
            .trim_start_matches('\u{feff}')
            .split(',')
            .map(|c| c.trim().to_ascii_lowercase())
            .collect();
        let at = |name: &str| names.iter().position(|n| n == name);
        if let (Some(time), Some(id), Some(data)) =
            (at("timestamp_ns"), at("id_hex"), at("data_hex"))
        {
            return Some(Self {
                time,
                time_scale: TimeUnit::Nanoseconds,
                id,
                channel: at("channel"),
                extended: at("extended"),
                fd: at("fd"),
                brs: at("brs"),
                esi: at("esi"),
                rtr: at("rtr"),
                error: at("error"),
                dir: at("dir"),
                len: at("len"),
                payload: Payload::Hex(data),
            });
        }
        if let (Some(time), Some(id), Some(data)) =
            (at("timestamp"), at("arbitration_id"), at("data"))
        {
            return Some(Self {
                time,
                time_scale: TimeUnit::Seconds,
                id,
                channel: at("channel"),
                extended: at("extended"),
                fd: None,
                brs: None,
                esi: None,
                rtr: at("remote"),
                error: at("error"),
                dir: None,
                len: at("dlc"),
                payload: Payload::Base64(data),
            });
        }
        if let (Some(time), Some(id), Some(len), Some(data)) =
            (at("time stamp"), at("id"), at("len"), at("d1"))
        {
            return Some(Self {
                time,
                time_scale: TimeUnit::Microseconds,
                id,
                channel: at("bus"),
                extended: at("extended"),
                fd: None,
                brs: None,
                esi: None,
                rtr: None,
                error: None,
                dir: at("dir"),
                len: Some(len),
                payload: Payload::PerByte(data),
            });
        }
        None
    }
}

/// Parse decimal seconds without going through `f64`, which can't hold epoch nanoseconds.
fn parse_seconds_ns(text: &str) -> Option<u64> {
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Some((text.parse::<f64>().ok()?.max(0.0) * 1e9).round() as u64);
    }
    let digits: String = frac.chars().chain("000000000".chars()).take(9).collect();
    whole
        .parse::<u64>()
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(digits.parse().ok()?)
}

fn parse_hex_pairs(hex: &str) -> Option<Vec<u8>> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

fn parse_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Read raw CAN / CAN-FD frames from a CSV written by Fieldbench, python-can or SavvyCAN.
///
/// A header none of them writes, or a row that can't be read, is an error with its line number.
pub fn read_frames_csv(input: &str) -> FbResult<TraceLog> {
    let err = |line: usize, message: String| FbError::Parse {
        format: "csv".into(),
        line,
        message,
    };
    let mut columns: Option<FrameColumns> = None;
    let mut frames = Vec::new();
    for (line_idx, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(cols) = &columns else {
            columns = Some(FrameColumns::from_header(line).ok_or_else(|| {
                err(
                    line_idx + 1,
                    "unrecognized CSV header. Raw frame CSVs from Fieldbench, python-can and SavvyCAN can be read".into(),
                )
            })?);
            continue;
        };
        let cells: Vec<&str> = line.split(',').map(str::trim).collect();
        let bad = |what: &str| err(line_idx + 1, format!("can't read the {what} in '{line}'"));
        let cell = |i: usize| cells.get(i).copied().unwrap_or("");
        let flag = |i: Option<usize>| {
            i.is_some_and(|i| matches!(cell(i).to_ascii_lowercase().as_str(), "1" | "true"))
        };

        let time = cell(cols.time);
        let ts_ns = match cols.time_scale {
            TimeUnit::Nanoseconds => time.parse::<u64>().ok(),
            TimeUnit::Microseconds => time.parse::<u64>().ok().and_then(|t| t.checked_mul(1000)),
            TimeUnit::Seconds => parse_seconds_ns(time),
        }
        .ok_or_else(|| bad("timestamp"))?;
        let id_text = cell(cols.id).to_ascii_lowercase();
        let id =
            u32::from_str_radix(id_text.trim_start_matches("0x"), 16).map_err(|_| bad("CAN id"))?;
        let len = cols
            .len
            .and_then(|i| cell(i).parse::<u8>().ok())
            .map(|l| l.min(64));
        let mut payload = match cols.payload {
            Payload::Hex(i) => parse_hex_pairs(cell(i)),
            Payload::Base64(i) => parse_base64(cell(i)),
            Payload::PerByte(first) => (first..first + usize::from(len.unwrap_or(0)))
                .map(|i| u8::from_str_radix(cell(i), 16).ok())
                .collect(),
        }
        .ok_or_else(|| bad("data bytes"))?;
        payload.truncate(64);

        let extended = flag(cols.extended);
        // Only Fieldbench's own CSV says so; elsewhere more than 8 bytes means CAN FD.
        let fd = flag(cols.fd) || payload.len() > 8;
        let channel = cols.channel.and_then(|i| cell(i).parse().ok()).unwrap_or(0);
        let mut f = if fd {
            BusFrame::can_fd(ts_ns, channel, id, extended, flag(cols.brs), &payload)
        } else if extended {
            BusFrame::can_ext(ts_ns, channel, id, &payload)
        } else {
            BusFrame::can(ts_ns, channel, id, &payload)
        };
        f.esi = flag(cols.esi);
        f.rtr = flag(cols.rtr);
        f.error_frame = flag(cols.error);
        f.dir = match cols.dir.map(|i| cell(i).to_ascii_lowercase()).as_deref() {
            Some("tx") => FrameDir::Tx,
            Some("sim") => FrameDir::Sim,
            _ => FrameDir::Rx,
        };
        if f.rtr {
            f.len = len.unwrap_or(0).min(8);
        }
        frames.push(f);
    }
    if columns.is_none() {
        return Err(err(0, "the CSV is empty".into()));
    }
    Ok(TraceLog::from_frames("csv", frames))
}

/// Export decoded physical signal values as a wide-table CSV (columns: `timestamp_ns,timestamp_s,<Msg.Sig>...`).
///
/// Uses zero-order hold (or sparse empty cells when `zoh == false`) across all unique frame timestamps.
pub fn write_decoded_csv(db: &BusDatabase, frames: &[BusFrame], zoh: bool) -> String {
    let compiled = CompiledDatabase::compile(db);
    let series_map = compiled.extract_signal_series(frames);
    let paths: Vec<String> = series_map.keys().cloned().collect();

    let mut out = String::new();
    out.push_str("timestamp_ns,timestamp_s");
    for p in &paths {
        out.push(',');
        out.push_str(p);
    }
    out.push('\n');

    if paths.is_empty() {
        return out;
    }

    // Collect sorted map of timestamp_ns -> (col_idx -> value)
    let mut rows: BTreeMap<u64, Vec<(usize, f64)>> = BTreeMap::new();
    for (col_idx, path) in paths.iter().enumerate() {
        let s = &series_map[path];
        for (&ts, &val) in s.timestamps_ns.iter().zip(s.values.iter()) {
            rows.entry(ts).or_default().push((col_idx, val));
        }
    }

    let mut state: Vec<Option<f64>> = vec![None; paths.len()];
    for (ts, updates) in rows {
        if !zoh {
            state.fill(None);
        }
        for (col_idx, val) in updates {
            state[col_idx] = Some(val);
        }
        let _ = write!(out, "{},{:.9}", ts, (ts as f64) * 1e-9);
        for val in &state {
            out.push(',');
            if let Some(v) = val {
                let _ = write!(out, "{}", v);
            }
        }
        out.push('\n');
    }

    out
}

/// Write `BusFrame` records as newline-delimited JSON (JSONL).
pub fn write_jsonl(frames: &[BusFrame]) -> FbResult<String> {
    let mut out = String::with_capacity(frames.len() * 128);
    for f in frames {
        let line = serde_json::to_string(f).map_err(|e| FbError::Serde(e.to_string()))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// Read newline-delimited JSON (`BusFrame` per line) into a `TraceLog`.
pub fn read_jsonl(input: &str) -> FbResult<TraceLog> {
    let mut frames = Vec::new();
    for (idx, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let frame: BusFrame = serde_json::from_str(line).map_err(|e| FbError::Parse {
            format: "jsonl".into(),
            line: idx + 1,
            message: e.to_string(),
        })?;
        frames.push(frame);
    }
    Ok(TraceLog::from_frames("jsonl", frames))
}

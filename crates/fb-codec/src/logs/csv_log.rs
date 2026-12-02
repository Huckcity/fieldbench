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

/// Read raw CAN / CAN-FD frames from Fieldbench frame CSV format.
pub fn read_frames_csv(input: &str) -> FbResult<TraceLog> {
    let mut frames = Vec::new();
    for (line_idx, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line_idx == 0 && line.starts_with("timestamp_ns,") {
            continue;
        }
        let cols: Vec<&str> = line.split(',').collect();
        if cols.len() < 13 {
            continue;
        }
        let Ok(ts_ns) = cols[0].trim().parse::<u64>() else {
            continue;
        };
        let channel = cols[2].trim().parse::<u8>().unwrap_or(0);
        let id_str = cols[3]
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X");
        let Ok(id) = u32::from_str_radix(id_str, 16) else {
            continue;
        };
        let extended = matches!(cols[4].trim(), "1" | "true" | "TRUE");
        let fd = matches!(cols[5].trim(), "1" | "true" | "TRUE");
        let brs = matches!(cols[6].trim(), "1" | "true" | "TRUE");
        let esi = matches!(cols[7].trim(), "1" | "true" | "TRUE");
        let rtr = matches!(cols[8].trim(), "1" | "true" | "TRUE");
        let error_frame = matches!(cols[9].trim(), "1" | "true" | "TRUE");
        let dir = match cols[10].trim().to_ascii_lowercase().as_str() {
            "tx" => FrameDir::Tx,
            "sim" => FrameDir::Sim,
            _ => FrameDir::Rx,
        };
        let len = cols[11].trim().parse::<u8>().unwrap_or(0).min(64);
        let hex = cols[12].trim();
        let mut payload = Vec::with_capacity(hex.len() / 2);
        let hbytes = hex.as_bytes();
        let mut i = 0;
        while i + 1 < hbytes.len() && payload.len() < 64 {
            if let Ok(s) = std::str::from_utf8(&hbytes[i..i + 2])
                && let Ok(b) = u8::from_str_radix(s, 16)
            {
                payload.push(b);
            }
            i += 2;
        }
        let mut f = if fd {
            BusFrame::can_fd(ts_ns, channel, id, extended, brs, &payload)
        } else if extended {
            BusFrame::can_ext(ts_ns, channel, id, &payload)
        } else {
            BusFrame::can(ts_ns, channel, id, &payload)
        };
        f.esi = esi;
        f.rtr = rtr;
        f.error_frame = error_frame;
        f.dir = dir;
        if rtr {
            f.len = len.min(8);
        }
        frames.push(f);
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

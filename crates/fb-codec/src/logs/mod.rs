//! Native binary and ASCII automotive trace & measurement log codecs (100% WASM32-safe).
//!
//! Supported formats:
//! - Vector ASCII (`.asc`) — reader & writer
//! - Linux SocketCAN `candump -L` (`.log`) — reader & writer
//! - PEAK PCAN-View (`.trc` v1.0–v2.1) — reader & writer
//! - Vector Binary Logging Format (`.blf`) — reader & writer
//! - ASAM MDF 4.10 (`.mf4`) — raw CAN & decoded physical signals reader & writer
//! - PCAPNG (`LINKTYPE_CAN_SOCKETCAN = 227`) — reader & writer
//! - Raw frame CSV, decoded wide-table CSV, and JSONL — reader & writer

pub mod asc;
pub mod blf;
pub mod candump;
pub mod csv_log;
pub mod mf4;
pub mod pcapng;
pub mod trc;

pub use asc::{read_asc, write_asc};
pub use blf::{BlfWriteOptions, read_blf, write_blf, write_blf_with_options};
pub use candump::{read_candump, write_candump};
pub use csv_log::{read_frames_csv, read_jsonl, write_decoded_csv, write_frames_csv, write_jsonl};
pub use mf4::{
    Mf4WriteOptions, read_mf4_can, read_mf4_signals, write_mf4_can, write_mf4_can_with_options,
    write_mf4_signals, write_mf4_signals_with_options,
};
pub use pcapng::{LINKTYPE_CAN_SOCKETCAN, read_pcapng, write_pcapng};
pub use trc::{read_trc, write_trc, write_trc_v1_1};

use fb_core::{FbError, FbResult, TraceLog};
use serde::{Deserialize, Serialize};

/// Supported trace/log file formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    Asc,
    Candump,
    Trc,
    Blf,
    Mf4,
    Pcapng,
    Csv,
    Jsonl,
}

/// Detect the trace format from magic bytes first, then content sniffing, then filename extension.
pub fn detect_log_format(filename_hint: Option<&str>, bytes: &[u8]) -> Option<LogFormat> {
    // 1. Binary magic headers
    if bytes.len() >= 4 && &bytes[0..4] == b"LOGG" {
        return Some(LogFormat::Blf);
    }
    if bytes.starts_with(b"MDF     ") || bytes.starts_with(b"UnFinMF ") {
        return Some(LogFormat::Mf4);
    }
    if bytes.len() >= 12
        && u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) == pcapng::PCAPNG_SHB_TYPE
    {
        return Some(LogFormat::Pcapng);
    }

    // 2. Text content sniffing (first 1 KiB)
    if let Ok(head) = std::str::from_utf8(&bytes[..bytes.len().min(1024)]) {
        for line in head.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if t.starts_with(";$FILEVERSION") || t.starts_with(";$STARTTIME") {
                return Some(LogFormat::Trc);
            }
            let lower = t.to_ascii_lowercase();
            if lower.starts_with("date ")
                || lower.starts_with("base hex")
                || lower.starts_with("base dec")
                || lower.starts_with("begin triggerblock")
            {
                return Some(LogFormat::Asc);
            }
            if t.starts_with('(') && t.contains('#') {
                return Some(LogFormat::Candump);
            }
            if t.starts_with('{') && t.contains("\"timestamp_ns\"") {
                return Some(LogFormat::Jsonl);
            }
            if t.starts_with("timestamp_ns,") {
                return Some(LogFormat::Csv);
            }
            // First non-comment line check
            if !t.starts_with("//") && !t.starts_with(';') && !t.starts_with('#') {
                break;
            }
        }
    }

    // 3. Filename extension fallback
    if let Some(name) = filename_hint {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".blf") {
            return Some(LogFormat::Blf);
        } else if lower.ends_with(".mf4") || lower.ends_with(".mdf") {
            return Some(LogFormat::Mf4);
        } else if lower.ends_with(".pcapng") {
            return Some(LogFormat::Pcapng);
        } else if lower.ends_with(".asc") {
            return Some(LogFormat::Asc);
        } else if lower.ends_with(".trc") {
            return Some(LogFormat::Trc);
        } else if lower.ends_with(".log") || lower.ends_with(".candump") {
            return Some(LogFormat::Candump);
        } else if lower.ends_with(".csv") {
            return Some(LogFormat::Csv);
        } else if lower.ends_with(".jsonl") || lower.ends_with(".ndjson") {
            return Some(LogFormat::Jsonl);
        }
    }

    None
}

/// Automatically detect format and read any supported binary or ASCII trace log into a `TraceLog`.
pub fn detect_and_read_log(filename_hint: Option<&str>, bytes: &[u8]) -> FbResult<TraceLog> {
    let fmt = detect_log_format(filename_hint, bytes).ok_or_else(|| FbError::Parse {
        format: "auto".into(),
        line: 0,
        message: "unable to detect trace log format from magic bytes, content, or filename".into(),
    })?;

    match fmt {
        LogFormat::Blf => read_blf(bytes),
        LogFormat::Mf4 => read_mf4_can(bytes),
        LogFormat::Pcapng => read_pcapng(bytes),
        LogFormat::Asc => {
            let text = std::str::from_utf8(bytes).map_err(|e| FbError::Parse {
                format: "asc".into(),
                line: 0,
                message: format!("invalid UTF-8: {}", e),
            })?;
            read_asc(text)
        }
        LogFormat::Candump => {
            let text = std::str::from_utf8(bytes).map_err(|e| FbError::Parse {
                format: "candump".into(),
                line: 0,
                message: format!("invalid UTF-8: {}", e),
            })?;
            read_candump(text)
        }
        LogFormat::Trc => {
            let text = std::str::from_utf8(bytes).map_err(|e| FbError::Parse {
                format: "trc".into(),
                line: 0,
                message: format!("invalid UTF-8: {}", e),
            })?;
            read_trc(text)
        }
        LogFormat::Csv => {
            let text = std::str::from_utf8(bytes).map_err(|e| FbError::Parse {
                format: "csv".into(),
                line: 0,
                message: format!("invalid UTF-8: {}", e),
            })?;
            read_frames_csv(text)
        }
        LogFormat::Jsonl => {
            let text = std::str::from_utf8(bytes).map_err(|e| FbError::Parse {
                format: "jsonl".into(),
                line: 0,
                message: format!("invalid UTF-8: {}", e),
            })?;
            read_jsonl(text)
        }
    }
}

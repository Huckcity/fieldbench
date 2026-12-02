pub mod arxml;
pub mod dbc;
pub mod j1939_registry;
pub mod kcd;
pub mod ldf;
pub mod lint;
pub mod odx;
pub mod reference;
pub mod sym;

pub use arxml::{parse_arxml, write_arxml};
pub use dbc::{parse_dbc, write_dbc};
pub use j1939_registry::{
    J1939_PGN_REGISTRY, J1939PgnSpec, J1939SpnSpec, build_j1939_can_id, build_j1939_pdu1_can_id,
    extract_destination_address, extract_pgn, extract_priority, extract_source_address,
    j1939_all_pgns, j1939_standard_database, lookup_pgn, lookup_pgn_by_can_id, lookup_spn,
};
pub use kcd::{parse_kcd, write_kcd};
pub use ldf::{parse_ldf, write_ldf};
pub use lint::{
    analyze_schedulability, diff_databases, frame_air_time_us, lint_database, message_bit_layout,
    message_bit_layout_for_def,
};
pub use odx::{parse_cdd_json, parse_odx, write_cdd_json, write_odx};
pub use reference::{ev600_diagnostic_database, ev600_reference_database};
pub use sym::{parse_sym, write_sym};

use fb_core::{BusDatabase, FbError, FbResult};
use serde::{Deserialize, Serialize};

/// Supported bus/diagnostic database serialization formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaFormat {
    Dbc,
    Kcd,
    Sym,
    Arxml,
    Ldf,
    Odx,
    CddJson,
    Json,
}

impl SchemaFormat {
    pub fn from_extension(hint: &str) -> Option<Self> {
        let lower = hint.trim().to_ascii_lowercase();
        let ext = lower.rsplit('.').next().unwrap_or(lower.as_str());
        match ext {
            "dbc" => Some(Self::Dbc),
            "kcd" => Some(Self::Kcd),
            "sym" => Some(Self::Sym),
            "arxml" => Some(Self::Arxml),
            "ldf" => Some(Self::Ldf),
            "odx" | "odx-d" | "pdx" => Some(Self::Odx),
            "cdd" => Some(Self::CddJson),
            "json" => Some(Self::Json),
            _ => None,
        }
    }
}

/// Detects the schema format from a filename/extension hint and/or content sniffing.
pub fn detect_format(filename_or_hint: &str, content: &str) -> Option<SchemaFormat> {
    if let Some(fmt) = SchemaFormat::from_extension(filename_or_hint) {
        if fmt == SchemaFormat::Json {
            // Distinguish full BusDatabase JSON from standalone CDD-JSON diagnostic spec
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(content)
                && v.get("messages").is_none()
                && (v.get("dids").is_some()
                    || v.get("dtcs").is_some()
                    || v.get("routines").is_some())
            {
                return Some(SchemaFormat::CddJson);
            }
        }
        return Some(fmt);
    }

    let trimmed = content.trim_start();
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if v.get("messages").is_some() {
                return Some(SchemaFormat::Json);
            }
            if v.get("dids").is_some() || v.get("dtcs").is_some() || v.get("routines").is_some() {
                return Some(SchemaFormat::CddJson);
            }
        }
        return Some(SchemaFormat::Json);
    }
    if trimmed.starts_with('<') {
        if trimmed.contains("<AUTOSAR") || trimmed.contains("CAN-FRAME-TRIGGERING") {
            return Some(SchemaFormat::Arxml);
        }
        if trimmed.contains("<NetworkDefinition") {
            return Some(SchemaFormat::Kcd);
        }
        if trimmed.contains("<ODX") || trimmed.contains("<DIAG-LAYER-CONTAINER") {
            return Some(SchemaFormat::Odx);
        }
    }
    if trimmed.contains("FormatVersion=")
        || trimmed.contains("{SENDRECEIVE}")
        || trimmed.contains("{SEND}")
    {
        return Some(SchemaFormat::Sym);
    }
    if trimmed.contains("LIN_description_file")
        || trimmed.contains("LIN_protocol_version")
        || trimmed.contains("LIN_speed")
    {
        return Some(SchemaFormat::Ldf);
    }
    if trimmed.contains("BO_") || trimmed.contains("BU_:") || trimmed.contains("VERSION ") {
        return Some(SchemaFormat::Dbc);
    }
    None
}

/// Automatically detects the schema format from `filename_or_hint` + `content` and parses it
/// into a unified `BusDatabase`. For diagnostic-only formats (`ODX`, `CDD-JSON`), the parsed
/// `DiagnosticDatabase` is attached to `db.diag`.
pub fn parse_auto(filename_or_hint: &str, content: &str) -> FbResult<BusDatabase> {
    let fmt = detect_format(filename_or_hint, content).ok_or_else(|| FbError::Parse {
        format: "auto".to_string(),
        line: 1,
        message: format!("unable to detect schema format for '{filename_or_hint}'"),
    })?;

    match fmt {
        SchemaFormat::Dbc => parse_dbc(content),
        SchemaFormat::Kcd => parse_kcd(content),
        SchemaFormat::Sym => parse_sym(content),
        SchemaFormat::Arxml => parse_arxml(content),
        SchemaFormat::Ldf => parse_ldf(content),
        SchemaFormat::Odx => {
            let diag = parse_odx(content)?;
            let mut db = BusDatabase {
                name: diag.ecu_name.clone(),
                ..Default::default()
            };
            db.diag = diag;
            Ok(db)
        }
        SchemaFormat::CddJson => {
            let diag = parse_cdd_json(content)?;
            let mut db = BusDatabase {
                name: diag.ecu_name.clone(),
                ..Default::default()
            };
            db.diag = diag;
            Ok(db)
        }
        SchemaFormat::Json => {
            serde_json::from_str::<BusDatabase>(content).map_err(|e| FbError::Serde(e.to_string()))
        }
    }
}

/// UTF-8 byte-slice wrapper around `parse_auto` (useful for WASM / HTTP upload buffers).
pub fn parse_auto_bytes(filename_or_hint: &str, bytes: &[u8]) -> FbResult<BusDatabase> {
    // Strip optional UTF-8 BOM
    let clean = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text = String::from_utf8_lossy(clean);
    parse_auto(filename_or_hint, &text)
}

/// Exports a `BusDatabase` to any supported text format.
pub fn export_format(db: &BusDatabase, format: SchemaFormat) -> FbResult<String> {
    match format {
        SchemaFormat::Dbc => Ok(write_dbc(db)),
        SchemaFormat::Kcd => Ok(write_kcd(db)),
        SchemaFormat::Sym => Ok(write_sym(db)),
        SchemaFormat::Arxml => Ok(write_arxml(db)),
        SchemaFormat::Ldf => Ok(write_ldf(db)),
        SchemaFormat::Odx => Ok(write_odx(&db.diag)),
        SchemaFormat::CddJson => write_cdd_json(&db.diag),
        SchemaFormat::Json => {
            serde_json::to_string_pretty(db).map_err(|e| FbError::Serde(e.to_string()))
        }
    }
}

/// Native filesystem convenience wrapper (not compiled on `wasm32`).
#[cfg(not(target_arch = "wasm32"))]
pub fn parse_file(path: impl AsRef<std::path::Path>) -> FbResult<BusDatabase> {
    let p = path.as_ref();
    let bytes = std::fs::read(p)?;
    let hint = p.to_string_lossy();
    parse_auto_bytes(&hint, &bytes)
}

use crate::dbc::format_num;
use fb_core::{
    AttrValue, BusDatabase, BusProtocol, ByteOrder, EcuNode, FbError, FbResult, LinScheduleEntry,
    LinScheduleTable, MessageDef, SignalDef, ValueType,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;

#[derive(Debug, Clone)]
struct LdfSignalDecl {
    bit_length: u16,
    initial_raw: i64,
    receivers: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct LdfEncoding {
    factor: Option<f64>,
    offset: Option<f64>,
    min_phys: Option<f64>,
    max_phys: Option<f64>,
    unit: Option<String>,
    logical_values: BTreeMap<i64, String>,
}

/// Strips `//` and `/* ... */` comments outside quoted strings.
fn strip_ldf_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_str = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_str {
            out.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                i += 1;
                out.push(chars[i]);
            } else if ch == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            i += 1;
        } else if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                if chars[i] == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if i + 1 < chars.len() {
                i += 2;
            } else {
                break;
            }
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

fn parse_int_auto(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<i64>().ok()
    }
}

fn parse_u32_auto(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].replace("\\\"", "\"")
    } else {
        t.to_string()
    }
}

/// Splits a comma-separated list respecting `{...}` and `"..."`.
fn split_top_commas(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    let mut brace_depth = 0usize;
    for ch in s.chars() {
        match ch {
            '"' => {
                in_str = !in_str;
                cur.push(ch);
            }
            '{' if !in_str => {
                brace_depth += 1;
                cur.push(ch);
            }
            '}' if !in_str => {
                brace_depth = brace_depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if !in_str && brace_depth == 0 => {
                parts.push(std::mem::take(&mut cur).trim().to_string());
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_string());
    }
    parts
}

/// Finds the balanced `{ ... }` block starting at the first `{` in `src[from..]`.
/// Returns `(inner_slice, index_after_closing_brace)`.
fn extract_brace_block(src: &str, from: usize) -> Option<(&str, usize)> {
    let rel_open = src[from..].find('{')?;
    let open_idx = from + rel_open;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (rel_i, ch) in src[open_idx..].char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let close_idx = open_idx + rel_i;
                    return Some((&src[open_idx + 1..close_idx], close_idx + 1));
                }
            }
            _ => {}
        }
    }
    None
}

/// Finds a top-level section by keyword (case-insensitive) followed by `{ ... }`.
fn find_section<'a>(src: &'a str, name: &str) -> Option<&'a str> {
    let lower = src.to_ascii_lowercase();
    let needle = name.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(&needle) {
        let pos = search_from + rel;
        let before_ok = pos == 0
            || !src[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let after_pos = pos + needle.len();
        let after_rest = src[after_pos..].trim_start();
        if before_ok
            && after_rest.starts_with('{')
            && let Some((inner, _)) = extract_brace_block(src, after_pos)
        {
            return Some(inner);
        }
        search_from = after_pos;
    }
    None
}

/// Parses a LIN Description File (LDF 2.1 / 2.2) into a `BusDatabase`.
pub fn parse_ldf(input: &str) -> FbResult<BusDatabase> {
    let clean = strip_ldf_comments(input);
    let mut db = BusDatabase {
        name: "ldf".to_string(),
        version: "2.2".to_string(),
        protocol: BusProtocol::Lin,
        nominal_bitrate: 19_200,
        ..Default::default()
    };

    let mut saw_ldf_marker = clean.contains("LIN_description_file")
        || clean.contains("LIN_protocol_version")
        || clean.contains("LIN_speed");

    // Parse header key = value; lines
    for stmt in clean.split(';') {
        let s = stmt.trim();
        if let Some(rest) = s.strip_prefix("LIN_protocol_version")
            && let Some((_, val)) = rest.split_once('=')
        {
            db.version = unquote(val);
            saw_ldf_marker = true;
        } else if let Some(rest) = s.strip_prefix("LIN_speed")
            && let Some((_, val)) = rest.split_once('=')
        {
            saw_ldf_marker = true;
            let tokens: Vec<&str> = val.split_whitespace().collect();
            if let Some(num_s) = tokens.first()
                && let Ok(num) = num_s.parse::<f64>()
                && num > 0.0
            {
                let unit = tokens
                    .get(1)
                    .copied()
                    .unwrap_or("kbps")
                    .to_ascii_lowercase();
                let bps = if unit.starts_with("kbps") {
                    (num * 1000.0).round() as u32
                } else {
                    num.round() as u32
                };
                if bps > 0 {
                    db.nominal_bitrate = bps;
                }
            }
        } else if let Some(rest) = s.strip_prefix("Channel_name")
            && let Some((_, val)) = rest.split_once('=')
        {
            let name = unquote(val);
            if !name.is_empty() {
                db.name = name;
            }
        }
    }

    // 1. Nodes { Master: ...; Slaves: ...; }
    if let Some(nodes_body) = find_section(&clean, "Nodes") {
        saw_ldf_marker = true;
        for stmt in nodes_body.split(';') {
            let s = stmt.trim();
            if let Some((key, val)) = s.split_once(':') {
                let k = key.trim().to_ascii_lowercase();
                if k == "master" {
                    let parts = split_top_commas(val);
                    if let Some(master_name) = parts.first()
                        && !master_name.is_empty()
                    {
                        let mut node = EcuNode {
                            name: master_name.clone(),
                            ..Default::default()
                        };
                        node.attributes.insert(
                            "lin_role".to_string(),
                            AttrValue::String("Master".to_string()),
                        );
                        db.nodes.insert(master_name.clone(), node);
                    }
                } else if k == "slaves" {
                    for slave in split_top_commas(val) {
                        if !slave.is_empty() {
                            let mut node = EcuNode {
                                name: slave.clone(),
                                ..Default::default()
                            };
                            node.attributes.insert(
                                "lin_role".to_string(),
                                AttrValue::String("Slave".to_string()),
                            );
                            db.nodes.insert(slave, node);
                        }
                    }
                }
            }
        }
    }

    // 2. Signals { name: bit_len, init_val, publisher, sub1, sub2; }
    let mut signal_decls: BTreeMap<String, LdfSignalDecl> = BTreeMap::new();
    if let Some(sigs_body) = find_section(&clean, "Signals") {
        saw_ldf_marker = true;
        for stmt in sigs_body.split(';') {
            let s = stmt.trim();
            if s.is_empty() {
                continue;
            }
            if let Some((name_part, rhs)) = s.split_once(':') {
                let name = name_part.trim().to_string();
                let fields = split_top_commas(rhs);
                if fields.len() >= 3 {
                    let bit_length = fields[0].parse::<u16>().unwrap_or(8);
                    let initial_raw = if fields[1].starts_with('{') {
                        0
                    } else {
                        parse_int_auto(&fields[1]).unwrap_or(0)
                    };
                    let receivers: Vec<String> = fields
                        .iter()
                        .skip(3)
                        .filter(|r| !r.is_empty())
                        .cloned()
                        .collect();
                    signal_decls.insert(
                        name,
                        LdfSignalDecl {
                            bit_length,
                            initial_raw,
                            receivers,
                        },
                    );
                }
            }
        }
    }

    // 3. Frames { FrameName: id, publisher, size { sig, offset; ... } }
    if let Some(frames_body) = find_section(&clean, "Frames") {
        saw_ldf_marker = true;
        let mut cursor = 0usize;
        while cursor < frames_body.len() {
            let rest = &frames_body[cursor..];
            let Some(brace_rel) = rest.find('{') else {
                break;
            };
            let header = rest[..brace_rel].trim();
            let Some((inner, next_pos)) = extract_brace_block(frames_body, cursor + brace_rel)
            else {
                break;
            };
            cursor = next_pos;

            if let Some((fname_raw, rhs)) = header.split_once(':') {
                let fname = fname_raw.trim().to_string();
                let fields = split_top_commas(rhs);
                if fields.len() >= 3 {
                    let id = parse_u32_auto(&fields[0]).unwrap_or(0);
                    let publisher = fields[1].trim().to_string();
                    let size = fields[2].trim().parse::<u8>().unwrap_or(8);
                    let mut msg = MessageDef::new(id, fname, size);
                    msg.extended = false;
                    msg.is_fd = false;
                    if !publisher.is_empty() {
                        msg.transmitter = Some(publisher);
                    }

                    for entry in inner.split(';') {
                        let e = entry.trim();
                        if e.is_empty() {
                            continue;
                        }
                        let parts = split_top_commas(e);
                        if parts.len() >= 2 {
                            let sname = parts[0].trim().to_string();
                            let start_bit = parts[1].trim().parse::<u16>().unwrap_or(0);
                            let decl = signal_decls.get(&sname);
                            let mut sig = SignalDef::new(
                                sname,
                                start_bit,
                                decl.map(|d| d.bit_length).unwrap_or(8),
                            );
                            sig.byte_order = ByteOrder::LittleEndian;
                            sig.value_type = ValueType::Unsigned;
                            if let Some(d) = decl {
                                sig.initial_raw = d.initial_raw;
                                sig.receivers = d.receivers.clone();
                            }
                            msg.signals.push(sig);
                        }
                    }
                    db.messages.push(msg);
                }
            }
        }
    }

    // 4. Schedule_tables { TableName { FrameName delay 10 ms; ... } }
    if let Some(sched_body) = find_section(&clean, "Schedule_tables") {
        saw_ldf_marker = true;
        let mut cursor = 0usize;
        while cursor < sched_body.len() {
            let rest = &sched_body[cursor..];
            let Some(brace_rel) = rest.find('{') else {
                break;
            };
            let table_name = rest[..brace_rel].trim().to_string();
            let Some((inner, next_pos)) = extract_brace_block(sched_body, cursor + brace_rel)
            else {
                break;
            };
            cursor = next_pos;

            let mut entries = Vec::new();
            for stmt in inner.split(';') {
                let s = stmt.trim();
                if s.is_empty() {
                    continue;
                }
                let tokens: Vec<&str> = s.split_whitespace().collect();
                if let Some(delay_idx) = tokens.iter().position(|t| t.eq_ignore_ascii_case("delay"))
                    && delay_idx > 0
                    && delay_idx + 1 < tokens.len()
                {
                    let frame_name = tokens[..delay_idx].join(" ");
                    if let Ok(delay_ms) = tokens[delay_idx + 1].parse::<f64>() {
                        entries.push(LinScheduleEntry {
                            frame_name,
                            delay_ms,
                        });
                    }
                }
            }
            if !table_name.is_empty() {
                db.lin_schedules.push(LinScheduleTable {
                    name: table_name,
                    entries,
                });
            }
        }
    }

    // 5. Signal_encoding_types { EncName { physical_value, ...; logical_value, ...; } }
    let mut encodings: BTreeMap<String, LdfEncoding> = BTreeMap::new();
    if let Some(enc_body) = find_section(&clean, "Signal_encoding_types") {
        let mut cursor = 0usize;
        while cursor < enc_body.len() {
            let rest = &enc_body[cursor..];
            let Some(brace_rel) = rest.find('{') else {
                break;
            };
            let enc_name = rest[..brace_rel].trim().to_string();
            let Some((inner, next_pos)) = extract_brace_block(enc_body, cursor + brace_rel) else {
                break;
            };
            cursor = next_pos;

            let mut enc = LdfEncoding::default();
            for stmt in inner.split(';') {
                let s = stmt.trim();
                if s.is_empty() {
                    continue;
                }
                let fields = split_top_commas(s);
                if fields.is_empty() {
                    continue;
                }
                match fields[0].to_ascii_lowercase().as_str() {
                    "physical_value" if fields.len() >= 5 => {
                        let min_raw = fields[1].parse::<f64>().ok();
                        let max_raw = fields[2].parse::<f64>().ok();
                        let scale = fields[3].parse::<f64>().unwrap_or(1.0);
                        let offset = fields[4].parse::<f64>().unwrap_or(0.0);
                        enc.factor = Some(scale);
                        enc.offset = Some(offset);
                        if let Some(lo) = min_raw {
                            enc.min_phys = Some(lo * scale + offset);
                        }
                        if let Some(hi) = max_raw {
                            enc.max_phys = Some(hi * scale + offset);
                        }
                        if fields.len() >= 6 {
                            let u = unquote(&fields[5]);
                            if !u.is_empty() {
                                enc.unit = Some(u);
                            }
                        }
                    }
                    "logical_value" if fields.len() >= 2 => {
                        if let Some(val) = parse_int_auto(&fields[1]) {
                            let desc = if fields.len() >= 3 {
                                unquote(&fields[2])
                            } else {
                                val.to_string()
                            };
                            enc.logical_values.insert(val, desc);
                        }
                    }
                    _ => {}
                }
            }
            if !enc_name.is_empty() {
                encodings.insert(enc_name, enc);
            }
        }
    }

    // 6. Signal_representation { EncName: Sig1, Sig2; }
    if let Some(rep_body) = find_section(&clean, "Signal_representation") {
        for stmt in rep_body.split(';') {
            let s = stmt.trim();
            if let Some((enc_name, sig_list)) = s.split_once(':')
                && let Some(enc) = encodings.get(enc_name.trim())
            {
                for sig_name in split_top_commas(sig_list) {
                    for msg in &mut db.messages {
                        for sig in &mut msg.signals {
                            if sig.name == sig_name {
                                if let Some(f) = enc.factor {
                                    sig.factor = f;
                                }
                                if let Some(o) = enc.offset {
                                    sig.offset = o;
                                }
                                if enc.min_phys.is_some() {
                                    sig.min = enc.min_phys;
                                }
                                if enc.max_phys.is_some() {
                                    sig.max = enc.max_phys;
                                }
                                if let Some(ref u) = enc.unit {
                                    sig.unit = u.clone();
                                }
                                if !enc.logical_values.is_empty() {
                                    sig.value_table = enc.logical_values.clone();
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if !saw_ldf_marker && db.messages.is_empty() && db.lin_schedules.is_empty() {
        return Err(FbError::Parse {
            format: "ldf".to_string(),
            line: 1,
            message: "not a valid LIN Description File (LDF)".to_string(),
        });
    }

    // Populate cycle_time_ms from first schedule table total duration for frames appearing in it
    if let Some(first_table) = db.lin_schedules.first() {
        let total_ms: f64 = first_table.entries.iter().map(|e| e.delay_ms).sum();
        if total_ms > 0.0 {
            let period = total_ms.round() as u32;
            for entry in &first_table.entries {
                if let Some(msg) = db
                    .messages
                    .iter_mut()
                    .find(|m| m.name == entry.frame_name && m.cycle_time_ms.is_none())
                {
                    msg.cycle_time_ms = Some(period);
                }
            }
        }
    }

    db.rebuild_node_links();
    Ok(db)
}

/// Emits a LIN Description File (LDF 2.2) from a `BusDatabase`.
pub fn write_ldf(db: &BusDatabase) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("LIN_description_file;\n");
    let ver = if db.version.is_empty() {
        "2.2"
    } else {
        db.version.as_str()
    };
    let _ = writeln!(out, "LIN_protocol_version = \"{ver}\";");
    let _ = writeln!(out, "LIN_language_version = \"{ver}\";");
    let kbps = db.nominal_bitrate as f64 / 1000.0;
    let _ = writeln!(out, "LIN_speed = {} kbps;\n", format_num(kbps));

    // Nodes
    let master = db
        .nodes
        .values()
        .find(
            |n| matches!(n.attributes.get("lin_role"), Some(AttrValue::String(r)) if r == "Master"),
        )
        .or_else(|| db.nodes.values().next())
        .map(|n| n.name.as_str())
        .unwrap_or("MasterECU");
    let slaves: Vec<&str> = db
        .nodes
        .keys()
        .map(String::as_str)
        .filter(|&n| n != master)
        .collect();
    out.push_str("Nodes {\n");
    let _ = writeln!(out, "  Master: {master}, 5 ms, 0.1 ms;");
    if !slaves.is_empty() {
        let _ = writeln!(out, "  Slaves: {};", slaves.join(", "));
    }
    out.push_str("}\n\n");

    // Signals
    out.push_str("Signals {\n");
    for msg in &db.messages {
        let pub_node = msg.transmitter.as_deref().unwrap_or(master);
        for sig in &msg.signals {
            let subs = if sig.receivers.is_empty() {
                String::new()
            } else {
                format!(", {}", sig.receivers.join(", "))
            };
            let _ = writeln!(
                out,
                "  {}: {}, {}, {pub_node}{subs};",
                sig.name, sig.bit_length, sig.initial_raw
            );
        }
    }
    out.push_str("}\n\n");

    // Frames
    out.push_str("Frames {\n");
    for msg in &db.messages {
        let pub_node = msg.transmitter.as_deref().unwrap_or(master);
        let _ = writeln!(
            out,
            "  {}: {}, {pub_node}, {} {{",
            msg.name, msg.id, msg.dlc
        );
        for sig in &msg.signals {
            let _ = writeln!(out, "    {}, {};", sig.name, sig.start_bit);
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n\n");

    // Schedule_tables
    if !db.lin_schedules.is_empty() {
        out.push_str("Schedule_tables {\n");
        for table in &db.lin_schedules {
            let _ = writeln!(out, "  {} {{", table.name);
            for entry in &table.entries {
                let _ = writeln!(
                    out,
                    "    {} delay {} ms;",
                    entry.frame_name,
                    format_num(entry.delay_ms)
                );
            }
            out.push_str("  }\n");
        }
        out.push_str("}\n\n");
    }

    // Signal_encoding_types & Signal_representation
    let mut enc_bindings: Vec<(String, String)> = Vec::new();
    let mut enc_block = String::new();
    for msg in &db.messages {
        for sig in &msg.signals {
            let needs_enc = (sig.factor - 1.0).abs() > f64::EPSILON
                || sig.offset.abs() > f64::EPSILON
                || !sig.unit.is_empty()
                || !sig.value_table.is_empty()
                || sig.min.is_some()
                || sig.max.is_some();
            if needs_enc {
                let ename = format!("{}_Enc", sig.name);
                let _ = writeln!(enc_block, "  {ename} {{");
                let (raw_lo, raw_hi) = sig.raw_bounds();
                let lo_r = sig
                    .min
                    .filter(|_| sig.factor != 0.0)
                    .map(|m| ((m - sig.offset) / sig.factor).round() as i64)
                    .unwrap_or(raw_lo);
                let hi_r = sig
                    .max
                    .filter(|_| sig.factor != 0.0)
                    .map(|m| ((m - sig.offset) / sig.factor).round() as i64)
                    .unwrap_or(raw_hi);
                let _ = writeln!(
                    enc_block,
                    "    physical_value, {lo_r}, {hi_r}, {}, {}, \"{}\";",
                    format_num(sig.factor),
                    format_num(sig.offset),
                    sig.unit
                );
                for (k, v) in &sig.value_table {
                    let _ = writeln!(enc_block, "    logical_value, {k}, \"{v}\";");
                }
                enc_block.push_str("  }\n");
                enc_bindings.push((ename, sig.name.clone()));
            }
        }
    }
    if !enc_bindings.is_empty() {
        out.push_str("Signal_encoding_types {\n");
        out.push_str(&enc_block);
        out.push_str("}\n\nSignal_representation {\n");
        for (ename, sname) in enc_bindings {
            let _ = writeln!(out, "  {ename}: {sname};");
        }
        out.push_str("}\n");
    }

    out
}

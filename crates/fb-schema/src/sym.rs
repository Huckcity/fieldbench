use crate::dbc::format_num;
use crate::kcd::kcd_convert_start_bit;
use fb_core::{
    BusDatabase, BusProtocol, ByteOrder, FbError, FbResult, MessageDef, MuxRole, SignalDef,
    ValueType,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SymSection {
    Header,
    Enums,
    Signals,
    Send,
    Receive,
    SendReceive,
}

#[derive(Debug, Clone)]
struct GlobalSigTemplate {
    value_type: ValueType,
    bit_length: u16,
    byte_order: ByteOrder,
    factor: f64,
    offset: f64,
    min: Option<f64>,
    max: Option<f64>,
    unit: String,
    initial_raw: i64,
    value_table: BTreeMap<i64, String>,
    comment: Option<String>,
}

/// Splits a line into `(code_part, optional_comment)` respecting double quotes.
fn split_sym_comment(line: &str) -> (&str, Option<&str>) {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let comment = line[i + 2..].trim();
            return (
                line[..i].trim(),
                if comment.is_empty() {
                    None
                } else {
                    Some(comment)
                },
            );
        }
        i += 1;
    }
    (line.trim(), None)
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].replace("\\\"", "\"")
    } else {
        t.to_string()
    }
}

fn parse_sym_hex_or_dec_u32(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_suffix('h').or_else(|| t.strip_suffix('H')) {
        u32::from_str_radix(hex.trim(), 16).ok()
    } else if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex.trim(), 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn parse_sym_hex_or_dec_u64(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_suffix('h').or_else(|| t.strip_suffix('H')) {
        u64::from_str_radix(hex.trim(), 16).ok()
    } else if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex.trim(), 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

/// Tokenizes a SYM RHS preserving quoted substrings (including flags like `/u:"m/s"`).
fn tokenize_sym_fields(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in s.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
        } else if ch.is_whitespace() && !in_quotes {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_sym_value_type(tok: &str) -> Option<ValueType> {
    match tok.to_ascii_lowercase().as_str() {
        "unsigned" | "bit" | "raw" | "char" | "string" => Some(ValueType::Unsigned),
        "signed" => Some(ValueType::Signed),
        "float" => Some(ValueType::Float32),
        "double" => Some(ValueType::Float64),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_sym_flags(
    tokens: &[String],
    enums: &BTreeMap<String, BTreeMap<i64, String>>,
    byte_order: &mut ByteOrder,
    factor: &mut f64,
    offset: &mut f64,
    min: &mut Option<f64>,
    max: &mut Option<f64>,
    unit: &mut String,
    initial_raw: &mut i64,
    value_table: &mut BTreeMap<i64, String>,
) {
    for tok in tokens {
        if tok == "-m" || tok == "-M" {
            *byte_order = ByteOrder::BigEndian;
        } else if tok == "-i" || tok == "-I" {
            *byte_order = ByteOrder::LittleEndian;
        } else if let Some(rest) = tok.strip_prefix("/u:") {
            *unit = unquote(rest);
        } else if let Some(rest) = tok.strip_prefix("/f:") {
            if let Ok(v) = rest.parse::<f64>() {
                *factor = v;
            }
        } else if let Some(rest) = tok.strip_prefix("/o:") {
            if let Ok(v) = rest.parse::<f64>() {
                *offset = v;
            }
        } else if let Some(rest) = tok.strip_prefix("/min:") {
            if let Ok(v) = rest.parse::<f64>() {
                *min = Some(v);
            }
        } else if let Some(rest) = tok.strip_prefix("/max:") {
            if let Ok(v) = rest.parse::<f64>() {
                *max = Some(v);
            }
        } else if let Some(rest) = tok.strip_prefix("/d:") {
            if let Ok(v) = rest.parse::<i64>() {
                *initial_raw = v;
            } else if let Ok(v) = rest.parse::<f64>() {
                *initial_raw = v.round() as i64;
            }
        } else if let Some(rest) = tok.strip_prefix("/e:") {
            let ename = unquote(rest);
            if let Some(tbl) = enums.get(&ename) {
                *value_table = tbl.clone();
            }
        }
    }
}

fn parse_enum_entries(inside: &str, out: &mut BTreeMap<i64, String>) {
    // Entries like: `0="Off", 1="On", -1="Err"`
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut items = Vec::new();
    for ch in inside.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
        } else if ch == ',' && !in_quotes {
            if !cur.trim().is_empty() {
                items.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        items.push(cur);
    }
    for item in items {
        if let Some((k_str, v_str)) = item.split_once('=')
            && let Ok(k) = k_str.trim().parse::<i64>()
        {
            out.insert(k, unquote(v_str));
        }
    }
}

/// Parses a PEAK PCAN-Symbol (`.sym` v5/v6) document into a `BusDatabase`.
pub fn parse_sym(input: &str) -> FbResult<BusDatabase> {
    let mut db = BusDatabase {
        name: "sym".to_string(),
        protocol: BusProtocol::Can20,
        nominal_bitrate: 500_000,
        ..Default::default()
    };

    let mut section = SymSection::Header;
    let mut enums: BTreeMap<String, BTreeMap<i64, String>> = BTreeMap::new();
    let mut global_sigs: BTreeMap<String, GlobalSigTemplate> = BTreeMap::new();

    // Pending multi-line enum accumulator: (name, body_so_far)
    let mut pending_enum: Option<(String, String)> = None;

    // Active message block state
    let mut msg_name_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    let mut current_msg_idx: Option<usize> = None;
    let mut current_block_mux_name: Option<String> = None;
    let mut current_block_mux_val: Option<u64> = None;
    let mut saw_format_version = false;

    for (zero_idx, raw_line) in input.lines().enumerate() {
        let line_no = zero_idx + 1;
        let (code, comment) = split_sym_comment(raw_line);
        if code.is_empty() {
            continue;
        }

        // Handle multi-line Enum continuation
        if let Some((ename, mut buf)) = pending_enum.take() {
            if let Some(close_pos) = code.find(')') {
                buf.push(' ');
                buf.push_str(&code[..close_pos]);
                let mut tbl = BTreeMap::new();
                parse_enum_entries(&buf, &mut tbl);
                enums.insert(ename, tbl);
            } else {
                buf.push(' ');
                buf.push_str(code);
                pending_enum = Some((ename, buf));
            }
            continue;
        }

        // Section headers
        if code.starts_with('{') && code.ends_with('}') {
            let sec = code[1..code.len() - 1].trim().to_ascii_uppercase();
            current_msg_idx = None;
            current_block_mux_name = None;
            current_block_mux_val = None;
            section = match sec.as_str() {
                "ENUMS" => SymSection::Enums,
                "SIGNALS" => SymSection::Signals,
                "SEND" => SymSection::Send,
                "RECEIVE" => SymSection::Receive,
                "SENDRECEIVE" => SymSection::SendReceive,
                _ => section,
            };
            continue;
        }

        // Header directives
        if let Some(val) = code.strip_prefix("FormatVersion=") {
            saw_format_version = true;
            db.version = val.trim().to_string();
            continue;
        }
        if let Some(val) = code.strip_prefix("Title=") {
            let title = unquote(val);
            if !title.is_empty() {
                db.name = title;
            }
            continue;
        }

        match section {
            SymSection::Header => {}
            SymSection::Enums => {
                if let Some(rest) = code
                    .strip_prefix("Enum=")
                    .or_else(|| code.strip_prefix("enum="))
                    && let Some(open_p) = rest.find('(')
                {
                    let ename = unquote(&rest[..open_p]);
                    let after = &rest[open_p + 1..];
                    if let Some(close_p) = after.find(')') {
                        let mut tbl = BTreeMap::new();
                        parse_enum_entries(&after[..close_p], &mut tbl);
                        enums.insert(ename, tbl);
                    } else {
                        pending_enum = Some((ename, after.to_string()));
                    }
                }
            }
            SymSection::Signals => {
                if let Some(rest) = code
                    .strip_prefix("Sig=")
                    .or_else(|| code.strip_prefix("sig="))
                {
                    let tokens = tokenize_sym_fields(rest);
                    if tokens.len() >= 3 {
                        let name = unquote(&tokens[0]);
                        let mut value_type =
                            parse_sym_value_type(&tokens[1]).unwrap_or(ValueType::Unsigned);
                        let mut value_table = BTreeMap::new();
                        if parse_sym_value_type(&tokens[1]).is_none()
                            && let Some(tbl) = enums.get(&unquote(&tokens[1]))
                        {
                            value_type = ValueType::Unsigned;
                            value_table = tbl.clone();
                        }
                        let bit_length = tokens[2].parse::<u16>().unwrap_or(8);
                        let mut byte_order = ByteOrder::LittleEndian;
                        let mut factor = 1.0;
                        let mut offset = 0.0;
                        let mut min = None;
                        let mut max = None;
                        let mut unit = String::new();
                        let mut initial_raw = 0i64;
                        apply_sym_flags(
                            &tokens[3..],
                            &enums,
                            &mut byte_order,
                            &mut factor,
                            &mut offset,
                            &mut min,
                            &mut max,
                            &mut unit,
                            &mut initial_raw,
                            &mut value_table,
                        );
                        global_sigs.insert(
                            name,
                            GlobalSigTemplate {
                                value_type,
                                bit_length,
                                byte_order,
                                factor,
                                offset,
                                min,
                                max,
                                unit,
                                initial_raw,
                                value_table,
                                comment: comment.map(str::to_string),
                            },
                        );
                    }
                }
            }
            SymSection::Send | SymSection::Receive | SymSection::SendReceive => {
                // Message block header: `[MsgName]` or `["MsgName"]`
                if code.starts_with('[') && code.ends_with(']') {
                    let mname = unquote(&code[1..code.len() - 1]);
                    current_block_mux_name = None;
                    current_block_mux_val = None;
                    if let Some(&existing_idx) = msg_name_to_idx.get(&mname) {
                        current_msg_idx = Some(existing_idx);
                    } else {
                        let idx = db.messages.len();
                        db.messages.push(MessageDef::new(0, mname.clone(), 8));
                        msg_name_to_idx.insert(mname, idx);
                        current_msg_idx = Some(idx);
                    }
                    continue;
                }

                let Some(idx) = current_msg_idx else {
                    continue;
                };

                if let Some(rest) = code.strip_prefix("ID=") {
                    // Handle optional range `100h-10Fh` -> take primary ID
                    let primary = rest.split('-').next().unwrap_or(rest).trim();
                    let id = parse_sym_hex_or_dec_u32(primary).ok_or_else(|| FbError::Parse {
                        format: "sym".to_string(),
                        line: line_no,
                        message: format!("invalid SYM ID '{rest}'"),
                    })?;
                    let msg = &mut db.messages[idx];
                    msg.id = id;
                    if id > 0x7FF {
                        msg.extended = true;
                    }
                    if let Some(c) = comment {
                        msg.comment = Some(c.to_string());
                    }
                } else if let Some(rest) = code.strip_prefix("Type=") {
                    let msg = &mut db.messages[idx];
                    for part in rest.split([',', ' ', '|']) {
                        match part.trim().to_ascii_lowercase().as_str() {
                            "extended" => msg.extended = true,
                            "fd" => msg.is_fd = true,
                            "extendedfd" | "fdextended" => {
                                msg.extended = true;
                                msg.is_fd = true;
                            }
                            "standard" => msg.extended = false,
                            _ => {}
                        }
                    }
                } else if let Some(rest) = code
                    .strip_prefix("Len=")
                    .or_else(|| code.strip_prefix("DLC="))
                {
                    if let Ok(dlc) = rest.trim().parse::<u8>() {
                        let msg = &mut db.messages[idx];
                        msg.dlc = dlc;
                        if dlc > 8 {
                            msg.is_fd = true;
                        }
                    }
                } else if let Some(rest) = code.strip_prefix("CycleTime=") {
                    if let Ok(ms) = rest.trim().parse::<u32>()
                        && ms > 0
                    {
                        db.messages[idx].cycle_time_ms = Some(ms);
                    }
                } else if let Some(rest) = code.strip_prefix("Mux=") {
                    // Format: `Mux="Name" start,len val [-m]`
                    let tokens = tokenize_sym_fields(rest);
                    if tokens.len() >= 3 {
                        let mux_name = unquote(&tokens[0]);
                        let (start_raw, len) = parse_start_len(&tokens[1]).unwrap_or((0, 8));
                        let mux_val = parse_sym_hex_or_dec_u64(&tokens[2]).unwrap_or(0);
                        let is_be = tokens[3..].iter().any(|t| t == "-m" || t == "-M");
                        let byte_order = if is_be {
                            ByteOrder::BigEndian
                        } else {
                            ByteOrder::LittleEndian
                        };
                        let start_bit = kcd_convert_start_bit(start_raw, byte_order);

                        let msg = &mut db.messages[idx];
                        if !msg.signals.iter().any(|s| s.name == mux_name) {
                            let mut mux_sig = SignalDef::new(mux_name.clone(), start_bit, len);
                            mux_sig.byte_order = byte_order;
                            mux_sig.mux = MuxRole::Multiplexor;
                            mux_sig.comment = comment.map(str::to_string);
                            msg.signals.push(mux_sig);
                        }
                        current_block_mux_name = Some(mux_name);
                        current_block_mux_val = Some(mux_val);
                    }
                } else if let Some(rest) = code
                    .strip_prefix("Sig=")
                    .or_else(|| code.strip_prefix("sig="))
                {
                    // Format: `Sig="Name" start`
                    let tokens = tokenize_sym_fields(rest);
                    if tokens.len() >= 2 {
                        let sname = unquote(&tokens[0]);
                        let start_raw = tokens[1].parse::<u16>().unwrap_or(0);
                        if let Some(tpl) = global_sigs.get(&sname) {
                            let start_bit = kcd_convert_start_bit(start_raw, tpl.byte_order);
                            let mut sig = SignalDef::new(sname, start_bit, tpl.bit_length);
                            sig.byte_order = tpl.byte_order;
                            sig.value_type = tpl.value_type;
                            sig.factor = tpl.factor;
                            sig.offset = tpl.offset;
                            sig.min = tpl.min;
                            sig.max = tpl.max;
                            sig.unit = tpl.unit.clone();
                            sig.initial_raw = tpl.initial_raw;
                            sig.value_table = tpl.value_table.clone();
                            sig.comment =
                                tpl.comment.clone().or_else(|| comment.map(str::to_string));
                            attach_sym_signal(
                                &mut db.messages[idx],
                                sig,
                                current_block_mux_name.as_deref(),
                                current_block_mux_val,
                            );
                        }
                    }
                } else if let Some(rest) = code
                    .strip_prefix("Var=")
                    .or_else(|| code.strip_prefix("var="))
                {
                    // Format: `Var="Name" type start,len [-m] [/u:...] [/f:...] [/o:...] [/min:...] [/max:...] [/e:...]`
                    let tokens = tokenize_sym_fields(rest);
                    if tokens.len() >= 3 {
                        let sname = unquote(&tokens[0]);
                        let mut value_type =
                            parse_sym_value_type(&tokens[1]).unwrap_or(ValueType::Unsigned);
                        let mut value_table = BTreeMap::new();
                        if parse_sym_value_type(&tokens[1]).is_none()
                            && let Some(tbl) = enums.get(&unquote(&tokens[1]))
                        {
                            value_type = ValueType::Unsigned;
                            value_table = tbl.clone();
                        }
                        let (start_raw, bit_length) = parse_start_len(&tokens[2]).unwrap_or((0, 8));
                        let mut byte_order = ByteOrder::LittleEndian;
                        let mut factor = 1.0;
                        let mut offset = 0.0;
                        let mut min = None;
                        let mut max = None;
                        let mut unit = String::new();
                        let mut initial_raw = 0i64;
                        apply_sym_flags(
                            &tokens[3..],
                            &enums,
                            &mut byte_order,
                            &mut factor,
                            &mut offset,
                            &mut min,
                            &mut max,
                            &mut unit,
                            &mut initial_raw,
                            &mut value_table,
                        );
                        let start_bit = kcd_convert_start_bit(start_raw, byte_order);
                        let mut sig = SignalDef::new(sname, start_bit, bit_length);
                        sig.byte_order = byte_order;
                        sig.value_type = value_type;
                        sig.factor = factor;
                        sig.offset = offset;
                        sig.min = min;
                        sig.max = max;
                        sig.unit = unit;
                        sig.initial_raw = initial_raw;
                        sig.value_table = value_table;
                        sig.comment = comment.map(str::to_string);
                        attach_sym_signal(
                            &mut db.messages[idx],
                            sig,
                            current_block_mux_name.as_deref(),
                            current_block_mux_val,
                        );
                    }
                }
            }
        }
    }

    if !saw_format_version && db.messages.is_empty() {
        return Err(FbError::Parse {
            format: "sym".to_string(),
            line: 1,
            message: "missing FormatVersion header and no SYM messages found".to_string(),
        });
    }

    if db.protocol == BusProtocol::Can20 && db.messages.iter().any(|m| m.is_fd) {
        db.protocol = BusProtocol::CanFd;
    }

    Ok(db)
}

fn parse_start_len(tok: &str) -> Option<(u16, u16)> {
    let (a, b) = tok.split_once(',')?;
    Some((a.trim().parse::<u16>().ok()?, b.trim().parse::<u16>().ok()?))
}

fn attach_sym_signal(
    msg: &mut MessageDef,
    mut sig: SignalDef,
    mux_name: Option<&str>,
    mux_val: Option<u64>,
) {
    if let (Some(mname), Some(mval)) = (mux_name, mux_val) {
        // If an identical signal already exists in this message (e.g. a common signal repeated across mux blocks),
        // merge the mux value rather than duplicating the signal.
        if let Some(existing) = msg.signals.iter_mut().find(|s| {
            s.name == sig.name && s.start_bit == sig.start_bit && s.bit_length == sig.bit_length
        }) {
            if let MuxRole::Multiplexed { mux_values, .. } = &mut existing.mux
                && !mux_values.iter().any(|&(lo, hi)| lo <= mval && mval <= hi)
            {
                mux_values.push((mval, mval));
            }
            return;
        }
        sig.mux = MuxRole::Multiplexed {
            mux_values: vec![(mval, mval)],
            parent_mux: Some(mname.to_string()),
        };
    }
    msg.signals.push(sig);
}

fn format_sym_hex_mux(val: u64) -> String {
    let hex = format!("{val:X}");
    if hex.chars().next().is_some_and(|c| !c.is_ascii_digit()) {
        format!("0{hex}h")
    } else {
        format!("{hex}h")
    }
}

/// Emits a PEAK PCAN-Symbol v6.0 (`.sym`) file compatible with `cantools`.
pub fn write_sym(db: &BusDatabase) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("FormatVersion=6.0 // Do not edit this line!\n");
    let title = if db.name.is_empty() {
        "SYM Database"
    } else {
        db.name.as_str()
    };
    let _ = writeln!(out, "Title=\"{}\"\n", title.replace('"', "'"));

    // Collect unique enums for signals that have value tables
    let mut enum_defs: Vec<(String, &BTreeMap<i64, String>)> = Vec::new();
    let mut sig_enum_names: BTreeMap<(usize, usize), String> = BTreeMap::new();
    for (mi, msg) in db.messages.iter().enumerate() {
        for (si, sig) in msg.signals.iter().enumerate() {
            if !sig.value_table.is_empty() {
                let ename = format!("{}_{}E", msg.name, sig.name);
                sig_enum_names.insert((mi, si), ename.clone());
                enum_defs.push((ename, &sig.value_table));
            }
        }
    }

    if !enum_defs.is_empty() {
        out.push_str("{ENUMS}\n");
        for (ename, table) in &enum_defs {
            let entries = table
                .iter()
                .map(|(k, v)| format!("{k}=\"{}\"", v.replace('"', "'")))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "Enum={ename}({entries})");
        }
        out.push('\n');
    }

    out.push_str("{SENDRECEIVE}\n");

    for (mi, msg) in db.messages.iter().enumerate() {
        let mux_sig = msg.multiplexor();
        if let Some(mux) = mux_sig {
            // Group multiplexed signals by mux value
            let mut mux_groups: BTreeMap<u64, Vec<(usize, &SignalDef)>> = BTreeMap::new();
            let mut plain_sigs: Vec<(usize, &SignalDef)> = Vec::new();
            for (si, sig) in msg.signals.iter().enumerate() {
                match &sig.mux {
                    MuxRole::Multiplexor => {}
                    MuxRole::Plain => plain_sigs.push((si, sig)),
                    MuxRole::Multiplexed { mux_values, .. } => {
                        for &(lo, hi) in mux_values {
                            let span = hi.saturating_sub(lo).min(63);
                            for v in lo..=(lo + span) {
                                mux_groups.entry(v).or_default().push((si, sig));
                            }
                        }
                    }
                }
            }
            if mux_groups.is_empty() {
                mux_groups.insert(0, Vec::new());
            }

            for (block_idx, (mval, sigs)) in mux_groups.into_iter().enumerate() {
                let _ = writeln!(out, "[\"{}\"]", msg.name);
                if block_idx == 0 {
                    write_sym_msg_header(&mut out, msg);
                } else {
                    let _ = writeln!(out, "Len={}", msg.dlc);
                }
                let mux_start = kcd_convert_start_bit(mux.start_bit, mux.byte_order);
                let m_flag = if mux.byte_order == ByteOrder::BigEndian {
                    " -m"
                } else {
                    ""
                };
                let _ = writeln!(
                    out,
                    "Mux=\"{}\" {},{} {}{m_flag}",
                    mux.name,
                    mux_start,
                    mux.bit_length,
                    format_sym_hex_mux(mval)
                );
                for (si, sig) in sigs.into_iter().chain(plain_sigs.iter().copied()) {
                    write_sym_var(
                        &mut out,
                        sig,
                        sig_enum_names.get(&(mi, si)).map(String::as_str),
                    );
                }
                out.push('\n');
            }
        } else {
            let _ = writeln!(out, "[\"{}\"]", msg.name);
            write_sym_msg_header(&mut out, msg);
            for (si, sig) in msg.signals.iter().enumerate() {
                write_sym_var(
                    &mut out,
                    sig,
                    sig_enum_names.get(&(mi, si)).map(String::as_str),
                );
            }
            out.push('\n');
        }
    }

    out
}

fn write_sym_msg_header(out: &mut String, msg: &MessageDef) {
    let id_str = if msg.extended {
        format!("{:08X}h", msg.id)
    } else {
        format!("{:03X}h", msg.id)
    };
    if let Some(c) = &msg.comment {
        let clean = c.replace(['\r', '\n'], " ");
        let _ = writeln!(out, "ID={id_str} // {clean}");
    } else {
        let _ = writeln!(out, "ID={id_str}");
    }
    if msg.extended {
        out.push_str("Type=Extended\n");
    } else if msg.is_fd {
        out.push_str("Type=FD\n");
    }
    let _ = writeln!(out, "Len={}", msg.dlc);
    if let Some(ms) = msg.cycle_time_ms {
        let _ = writeln!(out, "CycleTime={ms}");
    }
}

fn write_sym_var(out: &mut String, sig: &SignalDef, enum_name: Option<&str>) {
    let ty = match sig.value_type {
        ValueType::Unsigned => "unsigned",
        ValueType::Signed => "signed",
        ValueType::Float32 => "float",
        ValueType::Float64 => "double",
    };
    let start = kcd_convert_start_bit(sig.start_bit, sig.byte_order);
    let _ = write!(
        out,
        "Var=\"{}\" {ty} {},{}",
        sig.name, start, sig.bit_length
    );
    if sig.byte_order == ByteOrder::BigEndian {
        out.push_str(" -m");
    }
    if !sig.unit.is_empty() {
        let _ = write!(out, " /u:\"{}\"", sig.unit.replace('"', "'"));
    }
    if (sig.factor - 1.0).abs() > f64::EPSILON {
        let _ = write!(out, " /f:{}", format_num(sig.factor));
    }
    if sig.offset.abs() > f64::EPSILON {
        let _ = write!(out, " /o:{}", format_num(sig.offset));
    }
    if let Some(min) = sig.min {
        let _ = write!(out, " /min:{}", format_num(min));
    }
    if let Some(max) = sig.max {
        let _ = write!(out, " /max:{}", format_num(max));
    }
    if let Some(ename) = enum_name {
        let _ = write!(out, " /e:{ename}");
    }
    if let Some(c) = &sig.comment {
        let clean = c.replace(['\r', '\n'], " ");
        let _ = write!(out, " // {clean}");
    }
    out.push('\n');
}

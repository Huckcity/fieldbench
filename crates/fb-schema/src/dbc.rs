use fb_core::{
    AttrValue, BusDatabase, BusProtocol, ByteOrder, EcuNode, FbError, FbResult, MessageDef,
    MuxRole, SignalDef, ValueType,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const EXTENDED_ID_FLAG: u32 = 0x8000_0000;
const VECTOR_INDEPENDENT_MSG_ID: u32 = 0xC000_0000;

/// Helper to format a floating-point number cleanly for DBC output while keeping full precision.
pub(crate) fn format_num(v: f64) -> String {
    if !v.is_finite() {
        return "0".to_string();
    }
    if v == 0.0 {
        return "0".to_string();
    }
    if v.fract() == 0.0 && v.abs() < 1e15 {
        return format!("{}", v as i64);
    }
    // Format using shortest exact Rust representation (Ryū) which avoids binary-float artifacts
    // like 0.10000000000000001 while preserving exact round-trip value.
    let s = format!("{v}");
    if s == "-0" { "0".to_string() } else { s }
}

fn escape_dbc_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

/// Low-level character cursor over DBC text that handles multi-line quoted strings,
/// escaped quotes, whitespace, and line tracking without ever panicking on arbitrary UTF-8.
struct DbcScanner<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
}

impl<'a> DbcScanner<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            line: 1,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
        }
        Some(ch)
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() {
                self.bump();
            } else {
                break;
            }
        }
    }

    fn skip_horiz_ws(&mut self) {
        while let Some(ch) = self.peek() {
            if ch == ' ' || ch == '\t' || ch == '\r' {
                self.bump();
            } else {
                break;
            }
        }
    }

    fn skip_to_eol(&mut self) {
        while let Some(ch) = self.bump() {
            if ch == '\n' {
                break;
            }
        }
    }

    fn skip_to_semicolon(&mut self) {
        let mut in_str = false;
        let mut escaped = false;
        while let Some(ch) = self.bump() {
            if in_str {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_str = false;
                }
            } else if ch == '"' {
                in_str = true;
            } else if ch == ';' {
                break;
            }
        }
    }

    /// Reads the next whitespace/punctuation-delimited word token (stopping before whitespace or `":;(),[]|@`).
    fn read_word(&mut self) -> Option<&'a str> {
        self.skip_horiz_ws();
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() || matches!(ch, ':' | ';' | '"' | '(' | ')' | '[' | ']' | '|') {
                break;
            }
            self.bump();
        }
        if self.pos == start {
            None
        } else {
            Some(&self.src[start..self.pos])
        }
    }

    /// Reads an identifier or keyword across lines (skipping all whitespace first).
    fn read_keyword(&mut self) -> Option<&'a str> {
        self.skip_ws();
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() || matches!(ch, ':' | ';' | '"') {
                break;
            }
            self.bump();
        }
        if self.pos == start {
            None
        } else {
            Some(&self.src[start..self.pos])
        }
    }

    /// Reads a double-quoted string spanning multiple lines, handling `\"` and `\\` escapes.
    fn read_quoted_string(&mut self) -> FbResult<String> {
        self.skip_ws();
        let start_line = self.line;
        match self.bump() {
            Some('"') => {}
            other => {
                return Err(FbError::Parse {
                    format: "dbc".to_string(),
                    line: start_line,
                    message: format!("expected '\"', found {other:?}"),
                });
            }
        }
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            match ch {
                '\\' => {
                    if let Some(next) = self.bump() {
                        match next {
                            '"' => out.push('"'),
                            '\\' => out.push('\\'),
                            'n' => out.push('\n'),
                            'r' => out.push('\r'),
                            't' => out.push('\t'),
                            other => {
                                out.push('\\');
                                out.push(other);
                            }
                        }
                    } else {
                        break;
                    }
                }
                '"' => return Ok(out),
                '\r' => {}
                other => out.push(other),
            }
        }
        Err(FbError::Parse {
            format: "dbc".to_string(),
            line: start_line,
            message: "unterminated quoted string".to_string(),
        })
    }

    /// Reads until the next top-level `;` (respecting quoted strings), consuming the `;`.
    fn read_until_semicolon(&mut self) -> String {
        let mut out = String::new();
        let mut in_str = false;
        let mut escaped = false;
        while let Some(ch) = self.bump() {
            if in_str {
                out.push(ch);
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_str = false;
                }
            } else if ch == '"' {
                in_str = true;
                out.push(ch);
            } else if ch == ';' {
                break;
            } else {
                out.push(ch);
            }
        }
        out
    }

    /// Reads the rest of the current line (up to `\n`, consuming `\n`).
    fn read_rest_of_line(&mut self) -> &'a str {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch == '\n' {
                let end = self.pos;
                self.bump();
                return self.src[start..end].trim_end_matches('\r');
            }
            self.bump();
        }
        self.src[start..self.pos].trim_end_matches('\r')
    }
}

#[derive(Debug, Clone)]
enum DeferredStmt {
    CommentGlobal(String),
    CommentNode(String, String),
    CommentMsg(u32, String),
    CommentSig(u32, String, String),
    Val(u32, String, BTreeMap<i64, String>),
    SigValType(u32, String, u8),
    BoTxBu(u32, Vec<String>),
    SigGroup(u32, String, Vec<String>),
    SgMulVal(u32, String, String, Vec<(u64, u64)>),
    AttrGlobal(String, AttrValue),
    AttrNode(String, String, AttrValue),
    AttrMsg(String, u32, AttrValue),
    AttrSig(String, u32, String, AttrValue),
}

#[derive(Debug, Clone)]
enum AttrDefKind {
    Enum(Vec<String>),
    Other,
}

/// Parses a Vector DBC document into a `BusDatabase`.
///
/// Supports `VERSION`, `NS_`, `BS_`, `BU_`, `VAL_TABLE_`, `BO_`, `BO_TX_BU_`, `SG_` (including
/// plain, multiplexor `M`, multiplexed `mN`, extended mux `mNM`), `SG_MUL_VAL_`, `CM_` (global,
/// `BU_`, `BO_`, `SG_` with multi-line strings and escaped quotes), `BA_DEF_`, `BA_DEF_DEF_`,
/// `BA_`, `VAL_`, `SIG_VALTYPE_`, and `SIG_GROUP_`.
pub fn parse_dbc(input: &str) -> FbResult<BusDatabase> {
    let mut db = BusDatabase {
        name: "dbc".to_string(),
        protocol: BusProtocol::Can20,
        nominal_bitrate: 500_000,
        ..Default::default()
    };

    let mut scanner = DbcScanner::new(input);
    let mut current_msg_idx: Option<usize> = None;
    let mut in_independent_msg = false;
    let mut deferred: Vec<DeferredStmt> = Vec::new();
    let mut attr_defs: BTreeMap<String, AttrDefKind> = BTreeMap::new();
    let mut attr_defaults: BTreeMap<String, AttrValue> = BTreeMap::new();

    while !scanner.is_eof() {
        scanner.skip_ws();
        if scanner.is_eof() {
            break;
        }
        let line_no = scanner.line;
        // Skip C/C++ style comment lines if present
        if scanner.rest().starts_with("//") {
            scanner.skip_to_eol();
            continue;
        }
        let Some(kw) = scanner.read_keyword() else {
            scanner.bump();
            continue;
        };

        match kw {
            "VERSION" => {
                scanner.skip_horiz_ws();
                if scanner.peek() == Some('"') {
                    db.version = scanner.read_quoted_string()?;
                } else {
                    scanner.skip_to_eol();
                }
            }
            "NS_" => {
                // Skip colon and all indented symbol lines until blank line or next top-level section
                scanner.skip_to_eol();
                while !scanner.is_eof() {
                    let rest = scanner.rest();
                    if rest.starts_with('\n') || rest.starts_with("\r\n") {
                        scanner.skip_to_eol();
                        continue;
                    }
                    // NS_ entries are indented or standalone identifiers without ':' / quotes
                    let trimmed = rest.trim_start_matches([' ', '\t']);
                    let is_indented = rest.starts_with(' ') || rest.starts_with('\t');
                    if !is_indented
                        && (trimmed.starts_with("BS_")
                            || trimmed.starts_with("BU_")
                            || trimmed.starts_with("BO_")
                            || trimmed.starts_with("VAL_TABLE_")
                            || trimmed.starts_with("CM_")
                            || trimmed.starts_with("BA_")
                            || trimmed.starts_with("VERSION"))
                    {
                        break;
                    }
                    scanner.skip_to_eol();
                }
            }
            "BS_" => {
                let line = scanner.read_rest_of_line();
                // Optional: `BS_: 500000 : 1,2`
                if let Some(after_colon) = line
                    .strip_prefix(':')
                    .or_else(|| line.trim_start().strip_prefix(':'))
                {
                    let first = after_colon.split(':').next().unwrap_or("").trim();
                    if let Ok(baud) = first.parse::<u32>()
                        && baud > 0
                    {
                        db.nominal_bitrate = baud;
                    }
                }
            }
            "BU_" => {
                let line = scanner.read_rest_of_line();
                let body = line.trim_start().strip_prefix(':').unwrap_or(line);
                for node_name in body.split_whitespace() {
                    if node_name.is_empty() || node_name == "Vector__XXX" {
                        continue;
                    }
                    db.nodes
                        .entry(node_name.to_string())
                        .or_insert_with(|| EcuNode {
                            name: node_name.to_string(),
                            ..Default::default()
                        });
                }
            }
            "VAL_TABLE_" => {
                let body = scanner.read_until_semicolon();
                if let Some((table_name, entries)) = parse_val_table_body(&body) {
                    db.value_tables.insert(table_name, entries);
                }
            }
            "BO_" => {
                let line = scanner.read_rest_of_line();
                match parse_bo_line(line, line_no) {
                    Ok(Some(msg)) => {
                        in_independent_msg = false;
                        db.messages.push(msg);
                        current_msg_idx = Some(db.messages.len() - 1);
                    }
                    Ok(None) => {
                        // VECTOR__INDEPENDENT_SIG_MSG
                        in_independent_msg = true;
                        current_msg_idx = None;
                    }
                    Err(e) => return Err(e),
                }
            }
            "SG_" => {
                let line = scanner.read_rest_of_line();
                if in_independent_msg {
                    continue;
                }
                let Some(idx) = current_msg_idx else {
                    return Err(FbError::Parse {
                        format: "dbc".to_string(),
                        line: line_no,
                        message: "SG_ encountered before any BO_ message".to_string(),
                    });
                };
                let sig = parse_sg_line(line, line_no)?;
                db.messages[idx].signals.push(sig);
            }
            "BO_TX_BU_" => {
                let body = scanner.read_until_semicolon();
                if let Some((raw_id, txs)) = parse_bo_tx_bu(&body) {
                    deferred.push(DeferredStmt::BoTxBu(raw_id, txs));
                }
            }
            "CM_" => {
                if let Some(stmt) = parse_cm_stmt(&mut scanner)? {
                    deferred.push(stmt);
                }
            }
            "BA_DEF_" => {
                let body = scanner.read_until_semicolon();
                if let Some((name, kind)) = parse_ba_def(&body) {
                    attr_defs.insert(name, kind);
                }
            }
            "BA_DEF_DEF_" => {
                let body = scanner.read_until_semicolon();
                if let Some((name, val)) = parse_ba_def_def(&body) {
                    attr_defaults.insert(name, val);
                }
            }
            "BA_" => {
                let body = scanner.read_until_semicolon();
                if let Some(stmt) = parse_ba_body(&body) {
                    deferred.push(stmt);
                }
            }
            "VAL_" => {
                let body = scanner.read_until_semicolon();
                if let Some((raw_id, sig_name, entries)) = parse_val_body(&body) {
                    deferred.push(DeferredStmt::Val(raw_id, sig_name, entries));
                }
            }
            "SIG_VALTYPE_" => {
                let body = scanner.read_until_semicolon();
                if let Some((raw_id, sig_name, vt)) = parse_sig_valtype(&body) {
                    deferred.push(DeferredStmt::SigValType(raw_id, sig_name, vt));
                }
            }
            "SIG_GROUP_" => {
                let body = scanner.read_until_semicolon();
                if let Some((raw_id, group_name, sigs)) = parse_sig_group(&body) {
                    deferred.push(DeferredStmt::SigGroup(raw_id, group_name, sigs));
                }
            }
            "SG_MUL_VAL_" => {
                let body = scanner.read_until_semicolon();
                if let Some((raw_id, sig_name, parent_mux, ranges)) = parse_sg_mul_val(&body) {
                    deferred.push(DeferredStmt::SgMulVal(raw_id, sig_name, parent_mux, ranges));
                }
            }
            "EV_" | "ENVVAR_DATA_" | "BA_DEF_REL_" | "BA_DEF_DEF_REL_" | "BA_REL_" | "CAT_DEF_"
            | "CAT_" | "SGTYPE_" | "SIG_TYPE_REF_" | "SIGTYPE_VALTYPE_" | "BO_TX_BU" => {
                scanner.skip_to_semicolon();
            }
            _ => {
                // Unknown directive: gracefully skip to EOL without crashing
                scanner.skip_to_eol();
            }
        }
    }

    // Build fast raw_id -> message index map
    let mut raw_id_to_idx: BTreeMap<u32, usize> = BTreeMap::new();
    for (idx, msg) in db.messages.iter().enumerate() {
        raw_id_to_idx.entry(msg.dbc_raw_id()).or_insert(idx);
    }

    // Apply default BusType if specified in BA_DEF_DEF_ and not overridden
    if let Some(AttrValue::String(bt)) = attr_defaults.get("BusType") {
        apply_bus_type(&mut db, bt);
    }

    // Apply all deferred statements
    for stmt in deferred {
        match stmt {
            DeferredStmt::CommentGlobal(text) => {
                db.comment = Some(text);
            }
            DeferredStmt::CommentNode(node_name, text) => {
                let node = db
                    .nodes
                    .entry(node_name.clone())
                    .or_insert_with(|| EcuNode {
                        name: node_name,
                        ..Default::default()
                    });
                node.comment = Some(text);
            }
            DeferredStmt::CommentMsg(raw_id, text) => {
                if let Some(&idx) = raw_id_to_idx.get(&raw_id) {
                    db.messages[idx].comment = Some(text);
                }
            }
            DeferredStmt::CommentSig(raw_id, sig_name, text) => {
                if let Some(&idx) = raw_id_to_idx.get(&raw_id)
                    && let Some(sig) = db.messages[idx]
                        .signals
                        .iter_mut()
                        .find(|s| s.name == sig_name)
                {
                    sig.comment = Some(text);
                }
            }
            DeferredStmt::Val(raw_id, sig_name, table) => {
                if let Some(&idx) = raw_id_to_idx.get(&raw_id)
                    && let Some(sig) = db.messages[idx]
                        .signals
                        .iter_mut()
                        .find(|s| s.name == sig_name)
                {
                    sig.value_table = table;
                }
            }
            DeferredStmt::SigValType(raw_id, sig_name, vt) => {
                if let Some(&idx) = raw_id_to_idx.get(&raw_id)
                    && let Some(sig) = db.messages[idx]
                        .signals
                        .iter_mut()
                        .find(|s| s.name == sig_name)
                {
                    match vt {
                        1 => sig.value_type = ValueType::Float32,
                        2 => sig.value_type = ValueType::Float64,
                        _ => {}
                    }
                }
            }
            DeferredStmt::BoTxBu(raw_id, txs) => {
                if let Some(&idx) = raw_id_to_idx.get(&raw_id) {
                    let msg = &mut db.messages[idx];
                    for tx in txs {
                        if tx == "Vector__XXX" || tx.is_empty() {
                            continue;
                        }
                        if msg.transmitter.as_deref() != Some(tx.as_str())
                            && !msg.additional_transmitters.contains(&tx)
                        {
                            msg.additional_transmitters.push(tx);
                        }
                    }
                }
            }
            DeferredStmt::SigGroup(raw_id, group_name, sigs) => {
                if let Some(&idx) = raw_id_to_idx.get(&raw_id) {
                    db.messages[idx].signal_groups.insert(group_name, sigs);
                }
            }
            DeferredStmt::SgMulVal(raw_id, sig_name, parent_mux, ranges) => {
                if let Some(&idx) = raw_id_to_idx.get(&raw_id)
                    && let Some(sig) = db.messages[idx]
                        .signals
                        .iter_mut()
                        .find(|s| s.name == sig_name)
                {
                    sig.mux = MuxRole::Multiplexed {
                        mux_values: ranges,
                        parent_mux: Some(parent_mux),
                    };
                }
            }
            DeferredStmt::AttrGlobal(name, val) => {
                match name.as_str() {
                    "BusType" => {
                        if let AttrValue::String(ref bt) = val {
                            apply_bus_type(&mut db, bt);
                        }
                    }
                    "DBName" => {
                        if let AttrValue::String(ref n) = val
                            && !n.is_empty()
                        {
                            db.name = n.clone();
                        }
                    }
                    "Baudrate" | "BusSpeed" => {
                        if let Some(b) = attr_as_u32(&val)
                            && b > 0
                        {
                            db.nominal_bitrate = b;
                        }
                    }
                    "BaudrateCANFD" | "DataBaudrate" => {
                        if let Some(b) = attr_as_u32(&val)
                            && b > 0
                        {
                            db.data_bitrate = Some(b);
                        }
                    }
                    _ => {}
                }
                db.attributes.insert(name, val);
            }
            DeferredStmt::AttrNode(name, node_name, val) => {
                let node = db
                    .nodes
                    .entry(node_name.clone())
                    .or_insert_with(|| EcuNode {
                        name: node_name,
                        ..Default::default()
                    });
                node.attributes.insert(name, val);
            }
            DeferredStmt::AttrMsg(name, raw_id, val) => {
                if let Some(&idx) = raw_id_to_idx.get(&raw_id) {
                    let msg = &mut db.messages[idx];
                    match name.as_str() {
                        "GenMsgCycleTime" => {
                            if let Some(ms) = attr_as_u32(&val)
                                && ms > 0
                            {
                                msg.cycle_time_ms = Some(ms);
                            }
                        }
                        "VFrameFormat" => {
                            let resolved = resolve_enum_attr(&attr_defs, "VFrameFormat", &val);
                            let is_fd_str = matches!(
                                resolved.as_deref(),
                                Some("StandardCAN_FD") | Some("ExtendedCAN_FD")
                            );
                            let is_fd_num = matches!(val, AttrValue::Int(14) | AttrValue::Int(15));
                            if is_fd_str || is_fd_num {
                                msg.is_fd = true;
                                if db.protocol == BusProtocol::Can20 {
                                    db.protocol = BusProtocol::CanFd;
                                }
                            } else if matches!(resolved.as_deref(), Some("J1939PG"))
                                || matches!(val, AttrValue::Int(3))
                            {
                                db.protocol = BusProtocol::J1939;
                            }
                        }
                        _ => {}
                    }
                    msg.attributes.insert(name, val);
                }
            }
            DeferredStmt::AttrSig(name, raw_id, sig_name, val) => {
                if let Some(&idx) = raw_id_to_idx.get(&raw_id)
                    && let Some(sig) = db.messages[idx]
                        .signals
                        .iter_mut()
                        .find(|s| s.name == sig_name)
                {
                    if name == "GenSigStartValue"
                        && let Some(raw) = attr_as_i64(&val)
                    {
                        sig.initial_raw = raw;
                    }
                    sig.attributes.insert(name, val);
                }
            }
        }
    }

    // Backfill parent_mux for simple multiplexed signals if a single multiplexor exists
    for msg in &mut db.messages {
        let primary_mux = msg
            .signals
            .iter()
            .find(|s| matches!(s.mux, MuxRole::Multiplexor))
            .map(|s| s.name.clone());
        if let Some(mux_name) = primary_mux {
            for sig in &mut msg.signals {
                if let MuxRole::Multiplexed { parent_mux, .. } = &mut sig.mux
                    && parent_mux.is_none()
                {
                    *parent_mux = Some(mux_name.clone());
                }
            }
        }
    }

    // Promote protocol to CanFd if any message is FD and protocol is still Can20
    if db.protocol == BusProtocol::Can20 && db.messages.iter().any(|m| m.is_fd) {
        db.protocol = BusProtocol::CanFd;
    }

    // Populate node tx/rx links for nodes already present (without creating nodes for Vector__XXX)
    populate_existing_node_links(&mut db);

    Ok(db)
}

fn populate_existing_node_links(db: &mut BusDatabase) {
    for node in db.nodes.values_mut() {
        node.tx_messages.clear();
        node.rx_messages.clear();
    }
    for msg in &db.messages {
        if let Some(tx) = &msg.transmitter
            && let Some(node) = db.nodes.get_mut(tx)
            && !node.tx_messages.contains(&msg.id)
        {
            node.tx_messages.push(msg.id);
        }
        for tx in &msg.additional_transmitters {
            if let Some(node) = db.nodes.get_mut(tx)
                && !node.tx_messages.contains(&msg.id)
            {
                node.tx_messages.push(msg.id);
            }
        }
        for sig in &msg.signals {
            for rx in &sig.receivers {
                if let Some(node) = db.nodes.get_mut(rx)
                    && !node.rx_messages.contains(&msg.id)
                {
                    node.rx_messages.push(msg.id);
                }
            }
        }
    }
}

fn apply_bus_type(db: &mut BusDatabase, bt: &str) {
    let upper = bt.trim().to_ascii_uppercase();
    if upper.contains("FD") {
        db.protocol = BusProtocol::CanFd;
    } else if upper.contains("J1939") {
        db.protocol = BusProtocol::J1939;
    } else if upper == "LIN" {
        db.protocol = BusProtocol::Lin;
    } else if upper == "FLEXRAY" {
        db.protocol = BusProtocol::FlexRay;
    } else if upper == "CAN" {
        db.protocol = BusProtocol::Can20;
    }
}

fn attr_as_u32(v: &AttrValue) -> Option<u32> {
    match v {
        AttrValue::Int(i) if *i >= 0 && *i <= u32::MAX as i64 => Some(*i as u32),
        AttrValue::Float(f) if f.is_finite() && *f >= 0.0 && *f <= u32::MAX as f64 => {
            Some(f.round() as u32)
        }
        AttrValue::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

fn attr_as_i64(v: &AttrValue) -> Option<i64> {
    match v {
        AttrValue::Int(i) => Some(*i),
        AttrValue::Float(f) if f.is_finite() => Some(f.round() as i64),
        AttrValue::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn resolve_enum_attr(
    defs: &BTreeMap<String, AttrDefKind>,
    attr_name: &str,
    val: &AttrValue,
) -> Option<String> {
    match val {
        AttrValue::String(s) => Some(s.clone()),
        AttrValue::Int(idx) => {
            if let Some(AttrDefKind::Enum(variants)) = defs.get(attr_name)
                && *idx >= 0
                && (*idx as usize) < variants.len()
            {
                return Some(variants[*idx as usize].clone());
            }
            None
        }
        AttrValue::Float(_) => None,
    }
}

fn parse_bo_line(line: &str, line_no: usize) -> FbResult<Option<MessageDef>> {
    // Format: `<raw_id> <name>: <dlc> <transmitter>`
    let trimmed = line.trim();
    let Some(colon_pos) = trimmed.find(':') else {
        return Err(FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: format!("malformed BO_ line (missing ':'): {trimmed}"),
        });
    };
    let left = trimmed[..colon_pos].trim();
    let right = trimmed[colon_pos + 1..].trim();

    let mut left_parts = left.split_whitespace();
    let raw_id_str = left_parts.next().ok_or_else(|| FbError::Parse {
        format: "dbc".to_string(),
        line: line_no,
        message: "missing message ID in BO_".to_string(),
    })?;
    let name = left_parts.next().ok_or_else(|| FbError::Parse {
        format: "dbc".to_string(),
        line: line_no,
        message: "missing message name in BO_".to_string(),
    })?;

    let raw_id = raw_id_str.parse::<u32>().map_err(|_| FbError::Parse {
        format: "dbc".to_string(),
        line: line_no,
        message: format!("invalid message ID '{raw_id_str}'"),
    })?;

    if raw_id == VECTOR_INDEPENDENT_MSG_ID || name == "VECTOR__INDEPENDENT_SIG_MSG" {
        return Ok(None);
    }

    let mut right_parts = right.split_whitespace();
    let dlc_str = right_parts.next().ok_or_else(|| FbError::Parse {
        format: "dbc".to_string(),
        line: line_no,
        message: format!("missing DLC in BO_ {name}"),
    })?;
    let dlc = dlc_str.parse::<u8>().map_err(|_| FbError::Parse {
        format: "dbc".to_string(),
        line: line_no,
        message: format!("invalid DLC '{dlc_str}' in BO_ {name}"),
    })?;

    let transmitter = right_parts
        .next()
        .filter(|tx| !tx.is_empty() && *tx != "Vector__XXX")
        .map(str::to_string);

    let extended = (raw_id & EXTENDED_ID_FLAG) != 0;
    let id = raw_id & 0x1FFF_FFFF;

    Ok(Some(MessageDef {
        id,
        extended,
        is_fd: dlc > 8,
        name: name.to_string(),
        dlc,
        transmitter,
        additional_transmitters: Vec::new(),
        cycle_time_ms: None,
        signals: Vec::new(),
        signal_groups: BTreeMap::new(),
        e2e: None,
        comment: None,
        attributes: BTreeMap::new(),
    }))
}

fn parse_sg_line(line: &str, line_no: usize) -> FbResult<SignalDef> {
    // Format: `<name> [M | m<n> | m<n>M] : <start>|<len>@<0|1><+|-> (<factor>,<offset>) [<min>|<max>] "<unit>" <receivers>`
    let trimmed = line.trim();
    let Some(colon_pos) = trimmed.find(':') else {
        return Err(FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: format!("malformed SG_ line (missing ':'): {trimmed}"),
        });
    };

    let left = trimmed[..colon_pos].trim();
    let right = trimmed[colon_pos + 1..].trim();

    let mut left_parts = left.split_whitespace();
    let name = left_parts
        .next()
        .ok_or_else(|| FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: "missing signal name in SG_".to_string(),
        })?
        .to_string();

    let mut attributes = BTreeMap::new();
    let mux = match left_parts.next() {
        None => MuxRole::Plain,
        Some("M") => MuxRole::Multiplexor,
        Some(tok) if tok.starts_with('m') => {
            let (num_str, is_sub_mux) = if let Some(stripped) = tok.strip_suffix('M') {
                (&stripped[1..], true)
            } else {
                (&tok[1..], false)
            };
            let val = num_str.parse::<u64>().map_err(|_| FbError::Parse {
                format: "dbc".to_string(),
                line: line_no,
                message: format!("invalid multiplex selector '{tok}'"),
            })?;
            if is_sub_mux {
                attributes.insert("ext_mux_selector".to_string(), AttrValue::Int(1));
            }
            MuxRole::Multiplexed {
                mux_values: vec![(val, val)],
                parent_mux: None,
            }
        }
        Some(other) => {
            return Err(FbError::Parse {
                format: "dbc".to_string(),
                line: line_no,
                message: format!("unexpected multiplex token '{other}' in SG_ {name}"),
            });
        }
    };

    // Parse `<start>|<len>@<0|1><+|->`
    let Some(ws_pos) = right.find(char::is_whitespace) else {
        return Err(FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: format!("truncated SG_ specification for {name}"),
        });
    };
    let bit_spec = &right[..ws_pos];
    let rest = right[ws_pos..].trim_start();

    let (start_bit, bit_length, byte_order, value_type) = parse_bit_spec(bit_spec, line_no)?;

    // Parse `(<factor>,<offset>)`
    let open_paren = rest.find('(').ok_or_else(|| FbError::Parse {
        format: "dbc".to_string(),
        line: line_no,
        message: format!("missing '(' for scale/offset in SG_ {name}"),
    })?;
    let after_open_paren = &rest[open_paren + 1..];
    let close_paren = after_open_paren.find(')').ok_or_else(|| FbError::Parse {
        format: "dbc".to_string(),
        line: line_no,
        message: format!("missing ')' for scale/offset in SG_ {name}"),
    })?;
    let scale_str = &after_open_paren[..close_paren];
    let Some(comma) = scale_str.find(',') else {
        return Err(FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: format!("missing ',' in scale/offset for SG_ {name}"),
        });
    };
    let factor = scale_str[..comma]
        .trim()
        .parse::<f64>()
        .map_err(|_| FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: format!("invalid factor in SG_ {name}"),
        })?;
    let offset = scale_str[comma + 1..]
        .trim()
        .parse::<f64>()
        .map_err(|_| FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: format!("invalid offset in SG_ {name}"),
        })?;

    // Parse `[<min>|<max>]`
    let after_scale = &after_open_paren[close_paren + 1..];
    let open_bracket = after_scale.find('[').ok_or_else(|| FbError::Parse {
        format: "dbc".to_string(),
        line: line_no,
        message: format!("missing '[' for min|max in SG_ {name}"),
    })?;
    let after_open_bracket = &after_scale[open_bracket + 1..];
    let close_bracket = after_open_bracket.find(']').ok_or_else(|| FbError::Parse {
        format: "dbc".to_string(),
        line: line_no,
        message: format!("missing ']' for min|max in SG_ {name}"),
    })?;
    let range_str = &after_open_bracket[..close_bracket];
    let Some(pipe) = range_str.find('|') else {
        return Err(FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: format!("missing '|' in [min|max] for SG_ {name}"),
        });
    };
    let min_val = range_str[..pipe]
        .trim()
        .parse::<f64>()
        .map_err(|_| FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: format!("invalid min value in SG_ {name}"),
        })?;
    let max_val = range_str[pipe + 1..]
        .trim()
        .parse::<f64>()
        .map_err(|_| FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: format!("invalid max value in SG_ {name}"),
        })?;

    let (min, max) = if min_val == 0.0 && max_val == 0.0 {
        (None, None)
    } else {
        (Some(min_val), Some(max_val))
    };

    // Parse `"<unit>"` and `<receivers>`
    let after_range = after_open_bracket[close_bracket + 1..].trim_start();
    let (unit, rx_part) = parse_inline_quoted(after_range, line_no)?;

    let receivers: Vec<String> = rx_part
        .split(',')
        .map(str::trim)
        .filter(|r| !r.is_empty() && *r != "Vector__XXX")
        .map(str::to_string)
        .collect();

    Ok(SignalDef {
        name,
        start_bit,
        bit_length,
        byte_order,
        value_type,
        factor,
        offset,
        min,
        max,
        unit,
        receivers,
        mux,
        initial_raw: 0,
        value_table: BTreeMap::new(),
        comment: None,
        attributes,
    })
}

fn parse_bit_spec(spec: &str, line_no: usize) -> FbResult<(u16, u16, ByteOrder, ValueType)> {
    let Some(pipe_pos) = spec.find('|') else {
        return Err(FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: format!("invalid bit spec '{spec}' (missing '|')"),
        });
    };
    let after_pipe = &spec[pipe_pos + 1..];
    let Some(at_pos) = after_pipe.find('@') else {
        return Err(FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: format!("invalid bit spec '{spec}' (missing '@')"),
        });
    };

    let start_bit = spec[..pipe_pos]
        .parse::<u16>()
        .map_err(|_| FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: format!("invalid start_bit in '{spec}'"),
        })?;
    let bit_length = after_pipe[..at_pos]
        .parse::<u16>()
        .map_err(|_| FbError::Parse {
            format: "dbc".to_string(),
            line: line_no,
            message: format!("invalid bit_length in '{spec}'"),
        })?;

    let order_sign = &after_pipe[at_pos + 1..];
    let mut chars = order_sign.chars();
    let byte_order = match chars.next() {
        Some('1') => ByteOrder::LittleEndian,
        Some('0') => ByteOrder::BigEndian,
        _ => {
            return Err(FbError::Parse {
                format: "dbc".to_string(),
                line: line_no,
                message: format!("invalid byte order in '{spec}'"),
            });
        }
    };
    let value_type = match chars.next() {
        Some('+') => ValueType::Unsigned,
        Some('-') => ValueType::Signed,
        _ => {
            return Err(FbError::Parse {
                format: "dbc".to_string(),
                line: line_no,
                message: format!("invalid sign character in '{spec}'"),
            });
        }
    };
    Ok((start_bit, bit_length, byte_order, value_type))
}

fn parse_inline_quoted(s: &str, line_no: usize) -> FbResult<(String, &str)> {
    let mut chars = s.char_indices();
    match chars.next() {
        Some((_, '"')) => {}
        _ => {
            return Err(FbError::Parse {
                format: "dbc".to_string(),
                line: line_no,
                message: format!("expected quoted unit string, found '{s}'"),
            });
        }
    }
    let mut out = String::new();
    let mut escaped = false;
    for (idx, ch) in chars {
        if escaped {
            match ch {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Ok((out, &s[idx + 1..]));
        } else {
            out.push(ch);
        }
    }
    Err(FbError::Parse {
        format: "dbc".to_string(),
        line: line_no,
        message: "unterminated quoted string in SG_".to_string(),
    })
}

fn parse_cm_stmt(scanner: &mut DbcScanner<'_>) -> FbResult<Option<DeferredStmt>> {
    scanner.skip_ws();
    if scanner.peek() == Some('"') {
        let text = scanner.read_quoted_string()?;
        scanner.skip_to_semicolon();
        return Ok(Some(DeferredStmt::CommentGlobal(text)));
    }
    let Some(target) = scanner.read_word() else {
        scanner.skip_to_semicolon();
        return Ok(None);
    };
    match target {
        "BU_" => {
            let Some(node) = scanner.read_word().map(str::to_string) else {
                scanner.skip_to_semicolon();
                return Ok(None);
            };
            let text = scanner.read_quoted_string()?;
            scanner.skip_to_semicolon();
            Ok(Some(DeferredStmt::CommentNode(node, text)))
        }
        "BO_" => {
            let Some(id_str) = scanner.read_word() else {
                scanner.skip_to_semicolon();
                return Ok(None);
            };
            let Ok(raw_id) = id_str.parse::<u32>() else {
                scanner.skip_to_semicolon();
                return Ok(None);
            };
            let text = scanner.read_quoted_string()?;
            scanner.skip_to_semicolon();
            Ok(Some(DeferredStmt::CommentMsg(raw_id, text)))
        }
        "SG_" => {
            let Some(id_str) = scanner.read_word() else {
                scanner.skip_to_semicolon();
                return Ok(None);
            };
            let Ok(raw_id) = id_str.parse::<u32>() else {
                scanner.skip_to_semicolon();
                return Ok(None);
            };
            let Some(sig) = scanner.read_word().map(str::to_string) else {
                scanner.skip_to_semicolon();
                return Ok(None);
            };
            let text = scanner.read_quoted_string()?;
            scanner.skip_to_semicolon();
            Ok(Some(DeferredStmt::CommentSig(raw_id, sig, text)))
        }
        _ => {
            scanner.skip_to_semicolon();
            Ok(None)
        }
    }
}

fn tokenize_body(body: &str) -> Vec<(bool, String)> {
    // Returns list of `(is_quoted, text)` tokens.
    let mut tokens = Vec::new();
    let mut chars = body.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if ch == '"' {
            chars.next();
            let mut s = String::new();
            let mut esc = false;
            for c in chars.by_ref() {
                if esc {
                    match c {
                        '"' => s.push('"'),
                        '\\' => s.push('\\'),
                        'n' => s.push('\n'),
                        other => {
                            s.push('\\');
                            s.push(other);
                        }
                    }
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    break;
                } else if c != '\r' {
                    s.push(c);
                }
            }
            tokens.push((true, s));
        } else if ch == ':' || ch == ',' {
            chars.next();
            tokens.push((false, ch.to_string()));
        } else {
            let mut w = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() || c == '"' || c == ':' || c == ',' {
                    break;
                }
                w.push(c);
                chars.next();
            }
            if !w.is_empty() {
                tokens.push((false, w));
            }
        }
    }
    tokens
}

fn parse_attr_value(is_quoted: bool, raw: &str) -> AttrValue {
    if is_quoted {
        AttrValue::String(raw.to_string())
    } else if let Ok(i) = raw.parse::<i64>() {
        AttrValue::Int(i)
    } else if let Ok(f) = raw.parse::<f64>() {
        AttrValue::Float(f)
    } else {
        AttrValue::String(raw.to_string())
    }
}

fn parse_ba_def(body: &str) -> Option<(String, AttrDefKind)> {
    let tokens = tokenize_body(body);
    let mut idx = 0;
    if idx < tokens.len()
        && !tokens[idx].0
        && matches!(tokens[idx].1.as_str(), "BU_" | "BO_" | "SG_" | "EV_")
    {
        idx += 1;
    }
    let name = tokens.get(idx)?.1.clone();
    idx += 1;
    let kind_tok = tokens.get(idx)?.1.as_str();
    if kind_tok == "ENUM" {
        let mut variants = Vec::new();
        for (is_q, tok) in &tokens[idx + 1..] {
            if *is_q {
                variants.push(tok.clone());
            }
        }
        Some((name, AttrDefKind::Enum(variants)))
    } else {
        Some((name, AttrDefKind::Other))
    }
}

fn parse_ba_def_def(body: &str) -> Option<(String, AttrValue)> {
    let tokens = tokenize_body(body);
    if tokens.len() < 2 {
        return None;
    }
    let name = tokens[0].1.clone();
    let val = parse_attr_value(tokens[1].0, &tokens[1].1);
    Some((name, val))
}

fn parse_ba_body(body: &str) -> Option<DeferredStmt> {
    let tokens = tokenize_body(body);
    if tokens.len() < 2 {
        return None;
    }
    let attr_name = tokens[0].1.clone();
    if !tokens[1].0 {
        match tokens[1].1.as_str() {
            "BU_" if tokens.len() >= 4 => {
                let node = tokens[2].1.clone();
                let val = parse_attr_value(tokens[3].0, &tokens[3].1);
                return Some(DeferredStmt::AttrNode(attr_name, node, val));
            }
            "BO_" if tokens.len() >= 4 => {
                let raw_id = tokens[2].1.parse::<u32>().ok()?;
                let val = parse_attr_value(tokens[3].0, &tokens[3].1);
                return Some(DeferredStmt::AttrMsg(attr_name, raw_id, val));
            }
            "SG_" if tokens.len() >= 5 => {
                let raw_id = tokens[2].1.parse::<u32>().ok()?;
                let sig = tokens[3].1.clone();
                let val = parse_attr_value(tokens[4].0, &tokens[4].1);
                return Some(DeferredStmt::AttrSig(attr_name, raw_id, sig, val));
            }
            "EV_" => return None,
            _ => {}
        }
    }
    let val = parse_attr_value(tokens[1].0, &tokens[1].1);
    Some(DeferredStmt::AttrGlobal(attr_name, val))
}

fn parse_val_table_body(body: &str) -> Option<(String, BTreeMap<i64, String>)> {
    let tokens = tokenize_body(body);
    if tokens.is_empty() {
        return None;
    }
    let name = tokens[0].1.clone();
    let mut map = BTreeMap::new();
    let mut i = 1;
    while i + 1 < tokens.len() {
        if let Ok(k) = tokens[i].1.parse::<i64>() {
            map.insert(k, tokens[i + 1].1.clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    Some((name, map))
}

fn parse_val_body(body: &str) -> Option<(u32, String, BTreeMap<i64, String>)> {
    let tokens = tokenize_body(body);
    if tokens.len() < 2 {
        return None;
    }
    let raw_id = tokens[0].1.parse::<u32>().ok()?;
    let sig_name = tokens[1].1.clone();
    let mut map = BTreeMap::new();
    let mut i = 2;
    while i + 1 < tokens.len() {
        if let Ok(k) = tokens[i].1.parse::<i64>() {
            map.insert(k, tokens[i + 1].1.clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    Some((raw_id, sig_name, map))
}

fn parse_sig_valtype(body: &str) -> Option<(u32, String, u8)> {
    let tokens = tokenize_body(body);
    if tokens.len() < 3 {
        return None;
    }
    let raw_id = tokens[0].1.parse::<u32>().ok()?;
    let sig_name = tokens[1].1.clone();
    let vt_tok = tokens
        .iter()
        .skip(2)
        .find(|(_, t)| t != ":")?
        .1
        .parse::<u8>()
        .ok()?;
    Some((raw_id, sig_name, vt_tok))
}

fn parse_bo_tx_bu(body: &str) -> Option<(u32, Vec<String>)> {
    let (left, right) = body.split_once(':')?;
    let raw_id = left.trim().parse::<u32>().ok()?;
    let txs: Vec<String> = right
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "Vector__XXX")
        .map(str::to_string)
        .collect();
    Some((raw_id, txs))
}

fn parse_sig_group(body: &str) -> Option<(u32, String, Vec<String>)> {
    let (left, right) = body.split_once(':')?;
    let mut lp = left.split_whitespace();
    let raw_id = lp.next()?.parse::<u32>().ok()?;
    let group_name = lp.next()?.to_string();
    let sigs: Vec<String> = right.split_whitespace().map(str::to_string).collect();
    Some((raw_id, group_name, sigs))
}

type SgMulValEntry = (u32, String, String, Vec<(u64, u64)>);

fn parse_sg_mul_val(body: &str) -> Option<SgMulValEntry> {
    let mut parts = body.split_whitespace();
    let raw_id = parts.next()?.parse::<u32>().ok()?;
    let sig_name = parts.next()?.to_string();
    let parent_mux = parts.next()?.to_string();

    let remainder: String = parts.collect::<Vec<_>>().join(" ");
    let mut ranges = Vec::new();
    for chunk in remainder.split([',', ' ']) {
        let c = chunk.trim();
        if c.is_empty() {
            continue;
        }
        if let Some((a, b)) = c.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u64>(), b.trim().parse::<u64>()) {
                ranges.push((lo.min(hi), lo.max(hi)));
            }
        } else if let Ok(v) = c.parse::<u64>() {
            ranges.push((v, v));
        }
    }
    if ranges.is_empty() {
        return None;
    }
    Some((raw_id, sig_name, parent_mux, ranges))
}

/// Emits a canonical Vector DBC string that round-trips cleanly and loads with zero errors in `cantools`.
pub fn write_dbc(db: &BusDatabase) -> String {
    let mut out = String::with_capacity(4096);

    let _ = writeln!(out, "VERSION \"{}\"\n", escape_dbc_string(&db.version));
    out.push_str(
        "NS_ :\n\
         \tNS_DESC_\n\
         \tCM_\n\
         \tBA_DEF_\n\
         \tBA_\n\
         \tVAL_\n\
         \tCAT_DEF_\n\
         \tCAT_\n\
         \tFILTER\n\
         \tBA_DEF_DEF_\n\
         \tEV_DATA_\n\
         \tENVVAR_DATA_\n\
         \tSGTYPE_\n\
         \tSGTYPE_VAL_\n\
         \tBA_DEF_SGTYPE_\n\
         \tBA_SGTYPE_\n\
         \tSIG_TYPE_REF_\n\
         \tVAL_TABLE_\n\
         \tSIG_GROUP_\n\
         \tSIG_VALTYPE_\n\
         \tSIGTYPE_VALTYPE_\n\
         \tBO_TX_BU_\n\
         \tBA_DEF_REL_\n\
         \tBA_REL_\n\
         \tBA_DEF_DEF_REL_\n\
         \tBU_SG_REL_\n\
         \tBU_EV_REL_\n\
         \tBU_BO_REL_\n\
         \tSG_MUL_VAL_\n\n",
    );
    out.push_str("BS_:\n\n");

    // Collect all nodes (declared + referenced transmitters/receivers) in deterministic order.
    let mut all_nodes: BTreeSet<String> = db.nodes.keys().cloned().collect();
    for msg in &db.messages {
        if let Some(tx) = &msg.transmitter
            && !tx.is_empty()
            && tx != "Vector__XXX"
        {
            all_nodes.insert(tx.clone());
        }
        for tx in &msg.additional_transmitters {
            if !tx.is_empty() && tx != "Vector__XXX" {
                all_nodes.insert(tx.clone());
            }
        }
        for sig in &msg.signals {
            for rx in &sig.receivers {
                if !rx.is_empty() && rx != "Vector__XXX" {
                    all_nodes.insert(rx.clone());
                }
            }
        }
    }

    if all_nodes.is_empty() {
        out.push_str("BU_:\n\n");
    } else {
        let joined = all_nodes.iter().cloned().collect::<Vec<_>>().join(" ");
        let _ = writeln!(out, "BU_: {joined}\n");
    }

    // VAL_TABLE_
    for (tname, entries) in &db.value_tables {
        let _ = write!(out, "VAL_TABLE_ {tname}");
        for (k, v) in entries.iter().rev() {
            let _ = write!(out, " {k} \"{}\"", escape_dbc_string(v));
        }
        out.push_str(" ;\n");
    }
    if !db.value_tables.is_empty() {
        out.push('\n');
    }

    // BO_ and SG_
    for msg in &db.messages {
        let raw_id = msg.dbc_raw_id();
        let tx = msg.transmitter.as_deref().unwrap_or("Vector__XXX");
        let _ = writeln!(out, "BO_ {raw_id} {}: {} {tx}", msg.name, msg.dlc);
        for sig in &msg.signals {
            let mux_indicator = match &sig.mux {
                MuxRole::Plain => String::new(),
                MuxRole::Multiplexor => " M".to_string(),
                MuxRole::Multiplexed { mux_values, .. } => {
                    let first = mux_values.first().map(|(lo, _)| *lo).unwrap_or(0);
                    let sub_mux = matches!(
                        sig.attributes.get("ext_mux_selector"),
                        Some(AttrValue::Int(1))
                    );
                    if sub_mux {
                        format!(" m{first}M")
                    } else {
                        format!(" m{first}")
                    }
                }
            };
            let order = match sig.byte_order {
                ByteOrder::LittleEndian => '1',
                ByteOrder::BigEndian => '0',
            };
            let sign = match sig.value_type {
                ValueType::Signed => '-',
                ValueType::Unsigned | ValueType::Float32 | ValueType::Float64 => '+',
            };
            let (min_s, max_s) = match (sig.min, sig.max) {
                (Some(lo), Some(hi)) => (format_num(lo), format_num(hi)),
                (Some(lo), None) => (format_num(lo), "0".to_string()),
                (None, Some(hi)) => ("0".to_string(), format_num(hi)),
                (None, None) => ("0".to_string(), "0".to_string()),
            };
            let receivers = if sig.receivers.is_empty() {
                "Vector__XXX".to_string()
            } else {
                sig.receivers.join(",")
            };
            let _ = writeln!(
                out,
                " SG_ {}{mux_indicator} : {}|{}@{order}{sign} ({},{}) [{}|{}] \"{}\" {receivers}",
                sig.name,
                sig.start_bit,
                sig.bit_length,
                format_num(sig.factor),
                format_num(sig.offset),
                min_s,
                max_s,
                escape_dbc_string(&sig.unit),
            );
        }
        out.push('\n');
    }

    // BO_TX_BU_
    for msg in &db.messages {
        if !msg.additional_transmitters.is_empty() {
            let mut all_tx = Vec::new();
            if let Some(tx) = &msg.transmitter {
                all_tx.push(tx.as_str());
            }
            for tx in &msg.additional_transmitters {
                if !all_tx.contains(&tx.as_str()) {
                    all_tx.push(tx.as_str());
                }
            }
            if !all_tx.is_empty() {
                let _ = writeln!(
                    out,
                    "BO_TX_BU_ {} : {};",
                    msg.dbc_raw_id(),
                    all_tx.join(",")
                );
            }
        }
    }

    // CM_ comments
    if let Some(c) = &db.comment {
        let _ = writeln!(out, "CM_ \"{}\";", escape_dbc_string(c));
    }
    for (name, node) in &db.nodes {
        if let Some(c) = &node.comment {
            let _ = writeln!(out, "CM_ BU_ {name} \"{}\";", escape_dbc_string(c));
        }
    }
    for msg in &db.messages {
        let raw_id = msg.dbc_raw_id();
        if let Some(c) = &msg.comment {
            let _ = writeln!(out, "CM_ BO_ {raw_id} \"{}\";", escape_dbc_string(c));
        }
        for sig in &msg.signals {
            if let Some(c) = &sig.comment {
                let _ = writeln!(
                    out,
                    "CM_ SG_ {raw_id} {} \"{}\";",
                    sig.name,
                    escape_dbc_string(c)
                );
            }
        }
    }

    // BA_DEF_ & BA_DEF_DEF_
    let has_cycle = db.messages.iter().any(|m| m.cycle_time_ms.is_some());
    let has_fd = db.protocol == BusProtocol::CanFd || db.messages.iter().any(|m| m.is_fd);
    let has_start_val = db
        .messages
        .iter()
        .any(|m| m.signals.iter().any(|s| s.initial_raw != 0));

    out.push_str("BA_DEF_  \"BusType\" STRING ;\n");
    if has_cycle {
        out.push_str("BA_DEF_ BO_  \"GenMsgCycleTime\" INT 0 65535;\n");
    }
    if has_fd {
        out.push_str(
            "BA_DEF_ BO_  \"VFrameFormat\" ENUM  \"StandardCAN\",\"ExtendedCAN\",\"reserved\",\"J1939PG\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"reserved\",\"StandardCAN_FD\",\"ExtendedCAN_FD\";\n",
        );
    }
    if has_start_val {
        out.push_str("BA_DEF_ SG_  \"GenSigStartValue\" FLOAT -1e+12 1e+12;\n");
    }

    let bus_type_str = match db.protocol {
        BusProtocol::CanFd => "CAN FD",
        BusProtocol::J1939 => "J1939",
        BusProtocol::Lin => "LIN",
        BusProtocol::FlexRay => "FlexRay",
        BusProtocol::Can20 | BusProtocol::SomeIp => "CAN",
    };
    let _ = writeln!(out, "BA_DEF_DEF_  \"BusType\" \"{bus_type_str}\";");
    if has_cycle {
        out.push_str("BA_DEF_DEF_  \"GenMsgCycleTime\" 0;\n");
    }
    if has_fd {
        out.push_str("BA_DEF_DEF_  \"VFrameFormat\" \"StandardCAN\";\n");
    }
    if has_start_val {
        out.push_str("BA_DEF_DEF_  \"GenSigStartValue\" 0;\n");
    }

    // BA_ values
    let _ = writeln!(out, "BA_ \"BusType\" \"{bus_type_str}\";");
    for msg in &db.messages {
        let raw_id = msg.dbc_raw_id();
        if let Some(cycle) = msg.cycle_time_ms {
            let _ = writeln!(out, "BA_ \"GenMsgCycleTime\" BO_ {raw_id} {cycle};");
        }
        if msg.is_fd {
            let vff = if msg.extended { 15 } else { 14 };
            let _ = writeln!(out, "BA_ \"VFrameFormat\" BO_ {raw_id} {vff};");
        }
        for sig in &msg.signals {
            if sig.initial_raw != 0 {
                let _ = writeln!(
                    out,
                    "BA_ \"GenSigStartValue\" SG_ {raw_id} {} {};",
                    sig.name, sig.initial_raw
                );
            }
        }
    }

    // VAL_
    for msg in &db.messages {
        let raw_id = msg.dbc_raw_id();
        for sig in &msg.signals {
            if !sig.value_table.is_empty() {
                let _ = write!(out, "VAL_ {raw_id} {}", sig.name);
                for (k, v) in sig.value_table.iter().rev() {
                    let _ = write!(out, " {k} \"{}\"", escape_dbc_string(v));
                }
                out.push_str(" ;\n");
            }
        }
    }

    // SIG_VALTYPE_ (IEEE float32 / float64)
    for msg in &db.messages {
        let raw_id = msg.dbc_raw_id();
        for sig in &msg.signals {
            match sig.value_type {
                ValueType::Float32 => {
                    let _ = writeln!(out, "SIG_VALTYPE_ {raw_id} {} : 1;", sig.name);
                }
                ValueType::Float64 => {
                    let _ = writeln!(out, "SIG_VALTYPE_ {raw_id} {} : 2;", sig.name);
                }
                _ => {}
            }
        }
    }

    // SIG_GROUP_
    for msg in &db.messages {
        let raw_id = msg.dbc_raw_id();
        for (group, sigs) in &msg.signal_groups {
            if !sigs.is_empty() {
                let _ = writeln!(out, "SIG_GROUP_ {raw_id} {group} 1 : {};", sigs.join(" "));
            }
        }
    }

    // SG_MUL_VAL_ (when any signal in a message uses multi-range or hierarchical multiplexing,
    // emit SG_MUL_VAL_ for all multiplexed signals in that message to match Vector / cantools rules)
    for msg in &db.messages {
        let raw_id = msg.dbc_raw_id();
        let default_mux = msg.multiplexor().map(|m| m.name.as_str());
        let msg_needs_ext = msg.signals.iter().any(|sig| {
            if let MuxRole::Multiplexed {
                mux_values,
                parent_mux,
            } = &sig.mux
            {
                mux_values.len() > 1
                    || mux_values.iter().any(|(lo, hi)| lo != hi)
                    || (parent_mux.is_some() && parent_mux.as_deref() != default_mux)
            } else {
                false
            }
        });
        if !msg_needs_ext {
            continue;
        }
        for sig in &msg.signals {
            if let MuxRole::Multiplexed {
                mux_values,
                parent_mux,
            } = &sig.mux
                && let Some(parent) = parent_mux.as_deref().or(default_mux)
            {
                let ranges = mux_values
                    .iter()
                    .map(|(lo, hi)| format!("{lo}-{hi}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(out, "SG_MUL_VAL_ {raw_id} {} {parent} {ranges};", sig.name);
            }
        }
    }

    out
}

//! Vector CAPL (`.can`) subset importer & transpiler targeting `fbs` (Fieldbench Script).
//!
//! Parses real-world CAPL files (`includes {}`, `variables {}`, `on start`, `on timer`,
//! `on message`, `on signal`, `on stopMeasurement`, user functions, C-style control flow,
//! `this.id`/`this.dlc`/`this.byte(i)`, `m.byte(i) = v`, `output(m)`, `setTimer(t, ms)`,
//! `write(...)`, signal `$Msg::Sig` access), emits executable `fbs` source code, and
//! returns a structured `CaplTranspileReport` detailing translated constructs and any
//! unsupported Vector-proprietary Win32 DLL/UI hooks.

use crate::fbs_vm::{CompiledProgram, compile_fbs};
use fb_core::{FbError, FbResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Structured warning emitted when a Vector-proprietary or unsupported CAPL construct is encountered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaplWarning {
    pub line: usize,
    pub construct: String,
    pub message: String,
}

/// Complete report returned by `transpile_capl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaplTranspileReport {
    pub fbs_source: String,
    pub handlers_translated: usize,
    pub variables_translated: usize,
    pub functions_translated: usize,
    pub timers_translated: usize,
    pub messages_translated: usize,
    pub total_constructs_translated: usize,
    pub warnings: Vec<CaplWarning>,
}

// ============================================================================
// CAPL Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum CTokenKind {
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),
    Char(char),

    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    PlusPlus,
    MinusMinus,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PercentEq,
    Eq,
    EqEq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    AndAnd,
    OrOr,
    Bang,
    Amp,
    Pipe,
    Caret,
    Tilde,
    Shl,
    Shr,

    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semicolon,
    Colon,
    ColonColon,
    Dot,
    Dollar,
    At,
    Hash,
    Question,

    Eof,
}

#[derive(Debug, Clone)]
struct CToken {
    kind: CTokenKind,
    line: usize,
}

fn lex_capl(src: &str) -> FbResult<Vec<CToken>> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            if b == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start_line = line;
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(FbError::Parse {
                    format: "capl".into(),
                    line: start_line,
                    message: "unterminated block comment".into(),
                });
            }
            continue;
        }

        // String literal
        if b == b'"' {
            let start_line = line;
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                if c == b'\n' {
                    line += 1;
                }
                if c == b'\\' {
                    i += 1;
                    if i >= bytes.len() {
                        break;
                    }
                    match bytes[i] {
                        b'n' => s.push('\n'),
                        b't' => s.push('\t'),
                        b'r' => s.push('\r'),
                        b'"' => s.push('"'),
                        b'\\' => s.push('\\'),
                        other => s.push(other as char),
                    }
                    i += 1;
                } else {
                    let ch = src[i..].chars().next().unwrap();
                    s.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err(FbError::Parse {
                    format: "capl".into(),
                    line: start_line,
                    message: "unterminated string literal".into(),
                });
            }
            out.push(CToken {
                kind: CTokenKind::Str(s),
                line: start_line,
            });
            continue;
        }

        // Char literal
        if b == b'\'' {
            let start_line = line;
            i += 1;
            let ch = if i < bytes.len() && bytes[i] == b'\\' {
                i += 1;
                let c = bytes.get(i).copied().unwrap_or(b' ') as char;
                i += 1;
                c
            } else if i < bytes.len() {
                let c = src[i..].chars().next().unwrap();
                i += c.len_utf8();
                c
            } else {
                ' '
            };
            if i < bytes.len() && bytes[i] == b'\'' {
                i += 1;
            }
            out.push(CToken {
                kind: CTokenKind::Char(ch),
                line: start_line,
            });
            continue;
        }

        // Numbers (including hex with optional CAPL extended ID suffix 'x'/'X' or C 'u'/'l' suffixes)
        if b.is_ascii_digit() {
            let start = i;
            if b == b'0' && i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                i += 2;
                let hex_start = i;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
                let raw = &src[hex_start..i];
                // Skip optional CAPL extended ID marker 'x'/'X' or C integer suffix 'u'/'l'
                while i < bytes.len() && matches!(bytes[i], b'x' | b'X' | b'u' | b'U' | b'l' | b'L')
                {
                    i += 1;
                }
                let val = i64::from_str_radix(raw, 16).map_err(|_| FbError::Parse {
                    format: "capl".into(),
                    line,
                    message: format!("invalid hex literal '0x{raw}'"),
                })?;
                out.push(CToken {
                    kind: CTokenKind::Int(val),
                    line,
                });
                continue;
            }
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let mut is_float = false;
            if i < bytes.len()
                && bytes[i] == b'.'
                && i + 1 < bytes.len()
                && bytes[i + 1].is_ascii_digit()
            {
                is_float = true;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
                is_float = true;
                i += 1;
                if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                    i += 1;
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let raw = &src[start..i];
            // Consume optional C/CAPL suffix ('f', 'u', 'l', 'x')
            while i < bytes.len()
                && matches!(
                    bytes[i],
                    b'f' | b'F' | b'u' | b'U' | b'l' | b'L' | b'x' | b'X'
                )
            {
                i += 1;
            }
            if is_float {
                let val = raw.parse::<f64>().map_err(|_| FbError::Parse {
                    format: "capl".into(),
                    line,
                    message: format!("invalid float literal '{raw}'"),
                })?;
                out.push(CToken {
                    kind: CTokenKind::Float(val),
                    line,
                });
            } else {
                let val = raw.parse::<i64>().map_err(|_| FbError::Parse {
                    format: "capl".into(),
                    line,
                    message: format!("invalid integer literal '{raw}'"),
                })?;
                out.push(CToken {
                    kind: CTokenKind::Int(val),
                    line,
                });
            }
            continue;
        }

        // Identifiers
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(CToken {
                kind: CTokenKind::Ident(src[start..i].to_string()),
                line,
            });
            continue;
        }

        // Operators
        let next = bytes.get(i + 1).copied();
        let kind = match (b, next) {
            (b'+', Some(b'+')) => {
                i += 2;
                CTokenKind::PlusPlus
            }
            (b'-', Some(b'-')) => {
                i += 2;
                CTokenKind::MinusMinus
            }
            (b'+', Some(b'=')) => {
                i += 2;
                CTokenKind::PlusEq
            }
            (b'-', Some(b'=')) => {
                i += 2;
                CTokenKind::MinusEq
            }
            (b'*', Some(b'=')) => {
                i += 2;
                CTokenKind::StarEq
            }
            (b'/', Some(b'=')) => {
                i += 2;
                CTokenKind::SlashEq
            }
            (b'%', Some(b'=')) => {
                i += 2;
                CTokenKind::PercentEq
            }
            (b'=', Some(b'=')) => {
                i += 2;
                CTokenKind::EqEq
            }
            (b'!', Some(b'=')) => {
                i += 2;
                CTokenKind::Ne
            }
            (b'<', Some(b'=')) => {
                i += 2;
                CTokenKind::Le
            }
            (b'>', Some(b'=')) => {
                i += 2;
                CTokenKind::Ge
            }
            (b'<', Some(b'<')) => {
                i += 2;
                CTokenKind::Shl
            }
            (b'>', Some(b'>')) => {
                i += 2;
                CTokenKind::Shr
            }
            (b'&', Some(b'&')) => {
                i += 2;
                CTokenKind::AndAnd
            }
            (b'|', Some(b'|')) => {
                i += 2;
                CTokenKind::OrOr
            }
            (b':', Some(b':')) => {
                i += 2;
                CTokenKind::ColonColon
            }
            (b'+', _) => {
                i += 1;
                CTokenKind::Plus
            }
            (b'-', _) => {
                i += 1;
                CTokenKind::Minus
            }
            (b'*', _) => {
                i += 1;
                CTokenKind::Star
            }
            (b'/', _) => {
                i += 1;
                CTokenKind::Slash
            }
            (b'%', _) => {
                i += 1;
                CTokenKind::Percent
            }
            (b'=', _) => {
                i += 1;
                CTokenKind::Eq
            }
            (b'<', _) => {
                i += 1;
                CTokenKind::Lt
            }
            (b'>', _) => {
                i += 1;
                CTokenKind::Gt
            }
            (b'!', _) => {
                i += 1;
                CTokenKind::Bang
            }
            (b'&', _) => {
                i += 1;
                CTokenKind::Amp
            }
            (b'|', _) => {
                i += 1;
                CTokenKind::Pipe
            }
            (b'^', _) => {
                i += 1;
                CTokenKind::Caret
            }
            (b'~', _) => {
                i += 1;
                CTokenKind::Tilde
            }
            (b'(', _) => {
                i += 1;
                CTokenKind::LParen
            }
            (b')', _) => {
                i += 1;
                CTokenKind::RParen
            }
            (b'{', _) => {
                i += 1;
                CTokenKind::LBrace
            }
            (b'}', _) => {
                i += 1;
                CTokenKind::RBrace
            }
            (b'[', _) => {
                i += 1;
                CTokenKind::LBracket
            }
            (b']', _) => {
                i += 1;
                CTokenKind::RBracket
            }
            (b',', _) => {
                i += 1;
                CTokenKind::Comma
            }
            (b';', _) => {
                i += 1;
                CTokenKind::Semicolon
            }
            (b':', _) => {
                i += 1;
                CTokenKind::Colon
            }
            (b'.', _) => {
                i += 1;
                CTokenKind::Dot
            }
            (b'$', _) => {
                i += 1;
                CTokenKind::Dollar
            }
            (b'@', _) => {
                i += 1;
                CTokenKind::At
            }
            (b'#', _) => {
                i += 1;
                CTokenKind::Hash
            }
            (b'?', _) => {
                i += 1;
                CTokenKind::Question
            }
            _ => {
                return Err(FbError::Parse {
                    format: "capl".into(),
                    line,
                    message: format!("unexpected character '{}'", b as char),
                });
            }
        };
        out.push(CToken { kind, line });
    }

    out.push(CToken {
        kind: CTokenKind::Eof,
        line,
    });
    Ok(out)
}

// ============================================================================
// CAPL -> FBS Transpiler
// ============================================================================

#[derive(Debug, Clone)]
enum MsgTargetSpec {
    Id(u32),
    Name(String),
}

impl MsgTargetSpec {
    fn fbs_arg(&self) -> String {
        match self {
            MsgTargetSpec::Id(id) => format!("0x{id:X}"),
            MsgTargetSpec::Name(name) => format!("\"{name}\""),
        }
    }

    fn fbs_msg_name(&self) -> String {
        match self {
            MsgTargetSpec::Id(id) => format!("0x{id:X}"),
            MsgTargetSpec::Name(name) => name.clone(),
        }
    }
}

struct Transpiler {
    tokens: Vec<CToken>,
    pos: usize,
    ms_timers: BTreeSet<String>,
    sec_timers: BTreeSet<String>,
    msg_vars: BTreeMap<String, MsgTargetSpec>,
    /// Optional initializers (e.g. `dlc = 8`) emitted into an implicit `on start` if needed.
    msg_init_stmts: Vec<String>,
    globals_fbs: Vec<String>,
    functions_fbs: Vec<String>,
    handlers_fbs: Vec<String>,
    warnings: Vec<CaplWarning>,
    handlers_translated: usize,
    variables_translated: usize,
    functions_translated: usize,
    timers_translated: usize,
    messages_translated: usize,
    switch_counter: usize,
}

const CAPL_SCALAR_TYPES: &[&str] = &[
    "int", "long", "int64", "dword", "word", "byte", "qword", "float", "double", "char", "void",
    "unsigned", "signed", "short",
];

const UNSUPPORTED_VECTOR_CALLS: &[&str] = &[
    "canSetChannelOutput",
    "canSetChannelMode",
    "canSetChannelBitrate",
    "TestWaitForTimeout",
    "testWaitForTimeout",
    "TestWaitForMessage",
    "testWaitForMessage",
    "sysSetVariable",
    "sysGetVariable",
    "sysSetVariableInt",
    "sysGetVariableInt",
    "sysSetVariableFloat",
    "sysGetVariableFloat",
    "putValue",
    "getValue",
    "openFileWrite",
    "filePutString",
    "fileClose",
];

impl Transpiler {
    fn new(tokens: Vec<CToken>) -> Self {
        Self {
            tokens,
            pos: 0,
            ms_timers: BTreeSet::new(),
            sec_timers: BTreeSet::new(),
            msg_vars: BTreeMap::new(),
            msg_init_stmts: Vec::new(),
            globals_fbs: Vec::new(),
            functions_fbs: Vec::new(),
            handlers_fbs: Vec::new(),
            warnings: Vec::new(),
            handlers_translated: 0,
            variables_translated: 0,
            functions_translated: 0,
            timers_translated: 0,
            messages_translated: 0,
            switch_counter: 0,
        }
    }

    fn peek(&self) -> &CToken {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_at(&self, offset: usize) -> Option<&CToken> {
        self.tokens.get(self.pos + offset)
    }

    fn bump(&mut self) -> CToken {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn err<T>(&self, msg: impl Into<String>) -> FbResult<T> {
        Err(FbError::Parse {
            format: "capl".into(),
            line: self.peek().line,
            message: msg.into(),
        })
    }

    fn expect(&mut self, expected: CTokenKind, label: &str) -> FbResult<()> {
        if self.peek().kind == expected {
            self.bump();
            Ok(())
        } else {
            self.err(format!("expected {label}, found {:?}", self.peek().kind))
        }
    }

    fn expect_ident(&mut self) -> FbResult<String> {
        match self.bump() {
            CToken {
                kind: CTokenKind::Ident(s),
                ..
            } => Ok(s),
            tok => Err(FbError::Parse {
                format: "capl".into(),
                line: tok.line,
                message: format!("expected identifier, found {:?}", tok.kind),
            }),
        }
    }

    fn is_ident(&self, s: &str) -> bool {
        matches!(&self.peek().kind, CTokenKind::Ident(id) if id == s)
    }

    fn warn(&mut self, line: usize, construct: impl Into<String>, message: impl Into<String>) {
        self.warnings.push(CaplWarning {
            line,
            construct: construct.into(),
            message: message.into(),
        });
    }

    fn transpile_all(&mut self) -> FbResult<CaplTranspileReport> {
        while self.peek().kind != CTokenKind::Eof {
            if self.is_ident("includes") {
                self.parse_includes()?;
            } else if self.is_ident("variables") {
                self.parse_variables()?;
            } else if self.is_ident("on") {
                self.parse_on_handler()?;
            } else if self.peek().kind == CTokenKind::Semicolon {
                self.bump();
            } else if matches!(&self.peek().kind, CTokenKind::Ident(t) if CAPL_SCALAR_TYPES.contains(&t.as_str()))
            {
                self.parse_function()?;
            } else {
                let tok = self.bump();
                self.warn(
                    tok.line,
                    format!("{:?}", tok.kind),
                    "skipped unexpected top-level CAPL token",
                );
            }
        }

        let mut parts = Vec::new();
        parts.push("// Transpiled from Vector CAPL to Fieldbench Script (fbs)".to_string());
        if !self.globals_fbs.is_empty() {
            parts.push(self.globals_fbs.join("\n"));
        }
        if !self.functions_fbs.is_empty() {
            parts.push(self.functions_fbs.join("\n\n"));
        }
        if !self.msg_init_stmts.is_empty() {
            let init_block = format!(
                "on start {{\n{}\n}}",
                self.msg_init_stmts
                    .iter()
                    .map(|s| format!("    {s}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            parts.push(init_block);
        }
        if !self.handlers_fbs.is_empty() {
            parts.push(self.handlers_fbs.join("\n\n"));
        }

        let total = self.handlers_translated
            + self.variables_translated
            + self.functions_translated
            + self.timers_translated
            + self.messages_translated;

        Ok(CaplTranspileReport {
            fbs_source: parts.join("\n\n") + "\n",
            handlers_translated: self.handlers_translated,
            variables_translated: self.variables_translated,
            functions_translated: self.functions_translated,
            timers_translated: self.timers_translated,
            messages_translated: self.messages_translated,
            total_constructs_translated: total,
            warnings: self.warnings.clone(),
        })
    }

    fn parse_includes(&mut self) -> FbResult<()> {
        self.bump(); // `includes`
        self.expect(CTokenKind::LBrace, "'{'")?;
        let mut depth = 1usize;
        while depth > 0 && self.peek().kind != CTokenKind::Eof {
            let tok = self.bump();
            match tok.kind {
                CTokenKind::LBrace => depth += 1,
                CTokenKind::RBrace => depth -= 1,
                CTokenKind::Hash => {
                    if let CTokenKind::Ident(dir) = self.peek().kind.clone() {
                        let line = self.peek().line;
                        self.bump();
                        if dir == "pragma" {
                            // Collect pragma tokens until ')' or ';' or newline change
                            let mut text = String::from("#pragma");
                            while self.peek().kind != CTokenKind::RBrace
                                && self.peek().kind != CTokenKind::Eof
                                && self.peek().line == line
                            {
                                let t = self.bump();
                                match t.kind {
                                    CTokenKind::Ident(s) => {
                                        text.push(' ');
                                        text.push_str(&s);
                                    }
                                    CTokenKind::Str(s) => {
                                        text.push_str(&format!(" \"{s}\""));
                                    }
                                    _ => {}
                                }
                            }
                            self.warn(
                                line,
                                text,
                                "Vector-proprietary Win32 DLL / #pragma library hook is not executable in portable WASM/FBS sandbox",
                            );
                        } else if dir == "include" {
                            let target = match self.peek().kind.clone() {
                                CTokenKind::Str(s) => {
                                    self.bump();
                                    s
                                }
                                _ => String::new(),
                            };
                            let msg = if target.to_ascii_lowercase().ends_with(".dll") {
                                "Vector Win32 DLL include is unsupported in sandboxed FBS"
                            } else {
                                "External CAPL include ignored; inline shared helpers into FBS"
                            };
                            self.warn(line, format!("#include \"{target}\""), msg);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn parse_variables(&mut self) -> FbResult<()> {
        self.bump(); // `variables`
        self.expect(CTokenKind::LBrace, "'{'")?;
        while self.peek().kind != CTokenKind::RBrace && self.peek().kind != CTokenKind::Eof {
            if self.peek().kind == CTokenKind::Semicolon {
                self.bump();
                continue;
            }
            let is_const = if self.is_ident("const") {
                self.bump();
                true
            } else {
                false
            };

            if self.is_ident("msTimer") || self.is_ident("timer") {
                let is_ms = self.is_ident("msTimer");
                self.bump();
                loop {
                    let name = self.expect_ident()?;
                    if is_ms {
                        self.ms_timers.insert(name);
                    } else {
                        self.sec_timers.insert(name);
                    }
                    self.timers_translated += 1;
                    if self.peek().kind == CTokenKind::Comma {
                        self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(CTokenKind::Semicolon, "';'")?;
                continue;
            }

            if self.is_ident("message") {
                self.parse_message_var_decl(true)?;
                continue;
            }

            // Scalar variable declaration(s)
            let ty = self.expect_ident()?;
            // Consume optional multi-word C type modifier like `unsigned long`
            if (ty == "unsigned" || ty == "signed")
                && matches!(&self.peek().kind, CTokenKind::Ident(t) if CAPL_SCALAR_TYPES.contains(&t.as_str()))
            {
                self.bump();
            }
            let is_float_type = ty == "float" || ty == "double";
            let is_char_type = ty == "char";
            loop {
                let name = self.expect_ident()?;
                let mut is_array = false;
                if self.peek().kind == CTokenKind::LBracket {
                    is_array = true;
                    self.bump();
                    while self.peek().kind != CTokenKind::RBracket
                        && self.peek().kind != CTokenKind::Eof
                    {
                        self.bump();
                    }
                    self.expect(CTokenKind::RBracket, "']'")?;
                }
                let init_expr = if self.peek().kind == CTokenKind::Eq {
                    self.bump();
                    if self.peek().kind == CTokenKind::LBrace {
                        // Array initializer `{ ... }` -> default 0 with warning
                        let line = self.peek().line;
                        self.skip_braced()?;
                        self.warn(
                            line,
                            format!("{ty} {name}[]"),
                            "C array initializer simplified to scalar default in FBS",
                        );
                        "0".to_string()
                    } else {
                        self.parse_expr()?
                    }
                } else if is_array && is_char_type {
                    "\"\"".to_string()
                } else if is_float_type {
                    "0.0".to_string()
                } else {
                    "0".to_string()
                };
                let kw = if is_const { "const" } else { "let" };
                self.globals_fbs.push(format!("{kw} {name} = {init_expr};"));
                self.variables_translated += 1;

                if self.peek().kind == CTokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
            self.expect(CTokenKind::Semicolon, "';'")?;
        }
        self.expect(CTokenKind::RBrace, "'}'")?;
        Ok(())
    }

    fn parse_message_var_decl(&mut self, is_global: bool) -> FbResult<Vec<String>> {
        self.bump(); // `message`
        // Optional channel prefix `CAN1.`
        let target = match self.peek().kind.clone() {
            CTokenKind::Int(id) => {
                self.bump();
                MsgTargetSpec::Id(id as u32)
            }
            CTokenKind::Ident(name) => {
                self.bump();
                if self.peek().kind == CTokenKind::Dot {
                    self.bump();
                    match self.peek().kind.clone() {
                        CTokenKind::Int(id) => {
                            self.bump();
                            MsgTargetSpec::Id(id as u32)
                        }
                        CTokenKind::Ident(msg_name) => {
                            self.bump();
                            MsgTargetSpec::Name(msg_name)
                        }
                        _ => MsgTargetSpec::Name(name),
                    }
                } else {
                    MsgTargetSpec::Name(name)
                }
            }
            _ => return self.err("expected message ID or name after 'message'"),
        };

        let var_name = self.expect_ident()?;
        self.msg_vars.insert(var_name.clone(), target.clone());
        self.messages_translated += 1;

        let mut init_stmts = Vec::new();
        if self.peek().kind == CTokenKind::Eq {
            self.bump();
            if self.peek().kind == CTokenKind::LBrace {
                self.bump();
                while self.peek().kind != CTokenKind::RBrace && self.peek().kind != CTokenKind::Eof
                {
                    if let CTokenKind::Ident(field) = self.peek().kind.clone() {
                        self.bump();
                        if self.peek().kind == CTokenKind::Eq {
                            self.bump();
                            let val = self.parse_expr()?;
                            if field == "dlc" || field == "DataLength" {
                                init_stmts
                                    .push(format!("set_msg_dlc({}, {val});", target.fbs_arg()));
                            }
                        }
                    } else {
                        self.bump();
                    }
                    if self.peek().kind == CTokenKind::Comma {
                        self.bump();
                    }
                }
                self.expect(CTokenKind::RBrace, "'}'")?;
            }
        }
        self.expect(CTokenKind::Semicolon, "';'")?;
        if is_global {
            self.msg_init_stmts.extend(init_stmts.clone());
        }
        Ok(init_stmts)
    }

    fn parse_function(&mut self) -> FbResult<()> {
        let ret_ty = self.expect_ident()?;
        if (ret_ty == "unsigned" || ret_ty == "signed")
            && matches!(&self.peek().kind, CTokenKind::Ident(t) if CAPL_SCALAR_TYPES.contains(&t.as_str()))
        {
            self.bump();
        }
        let name = self.expect_ident()?;
        self.expect(CTokenKind::LParen, "'('")?;
        let mut params = Vec::new();
        if self.peek().kind != CTokenKind::RParen {
            loop {
                // CAPL parameter: `<type> <name>` (or `void`)
                let p_ty = self.expect_ident()?;
                if p_ty == "void" && self.peek().kind == CTokenKind::RParen {
                    break;
                }
                if (p_ty == "unsigned" || p_ty == "signed")
                    && matches!(&self.peek().kind, CTokenKind::Ident(t) if CAPL_SCALAR_TYPES.contains(&t.as_str()))
                {
                    self.bump();
                }
                let p_name = self.expect_ident()?;
                if self.peek().kind == CTokenKind::LBracket {
                    self.bump();
                    while self.peek().kind != CTokenKind::RBracket
                        && self.peek().kind != CTokenKind::Eof
                    {
                        self.bump();
                    }
                    self.expect(CTokenKind::RBracket, "']'")?;
                }
                params.push(p_name);
                if self.peek().kind == CTokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        self.expect(CTokenKind::RParen, "')'")?;
        let body = self.parse_block(1)?;
        self.functions_fbs
            .push(format!("fn {name}({}) {{\n{body}\n}}", params.join(", ")));
        self.functions_translated += 1;
        Ok(())
    }

    fn parse_on_handler(&mut self) -> FbResult<()> {
        let line = self.bump().line; // `on`
        let event = self.expect_ident()?;
        let header = match event.as_str() {
            "start" | "preStart" => "on start".to_string(),
            "stopMeasurement" | "preStop" => "on stop".to_string(),
            "timer" => {
                let name = self.expect_ident()?;
                format!("on timer {name}")
            }
            "message" => {
                let target = match self.peek().kind.clone() {
                    CTokenKind::Star => {
                        self.bump();
                        "*".to_string()
                    }
                    CTokenKind::Int(id) => {
                        self.bump();
                        format!("0x{:X}", id as u32)
                    }
                    CTokenKind::Ident(first) => {
                        self.bump();
                        if self.peek().kind == CTokenKind::Dot {
                            self.bump();
                            match self.peek().kind.clone() {
                                CTokenKind::Int(id) => {
                                    self.bump();
                                    format!("0x{:X}", id as u32)
                                }
                                CTokenKind::Ident(n) => {
                                    self.bump();
                                    n
                                }
                                _ => first,
                            }
                        } else {
                            first
                        }
                    }
                    _ => {
                        return self
                            .err("expected CAN message ID, name, or '*' after 'on message'");
                    }
                };
                format!("on message {target}")
            }
            "signal" | "signal_update" | "signal_change" => {
                let first = self.expect_ident()?;
                let path = if self.peek().kind == CTokenKind::ColonColon
                    || self.peek().kind == CTokenKind::Dot
                {
                    self.bump();
                    let second = self.expect_ident()?;
                    format!("{first}.{second}")
                } else {
                    first
                };
                format!("on signal {path}")
            }
            "key" => {
                let key_name = match self.bump().kind {
                    CTokenKind::Char(c) => format!("{}", c as u32),
                    CTokenKind::Ident(s) => s,
                    CTokenKind::Star => "any".to_string(),
                    _ => "unknown".to_string(),
                };
                self.warn(
                    line,
                    format!("on key '{key_name}'"),
                    "Interactive keyboard trigger converted to callable FBS function",
                );
                format!("fn on_key_{key_name}()")
            }
            "envVar" | "sysvar" | "sysvar_update" => {
                let mut name = self.expect_ident()?;
                while self.peek().kind == CTokenKind::ColonColon {
                    self.bump();
                    let next = self.expect_ident()?;
                    name.push('_');
                    name.push_str(&next);
                }
                self.warn(
                    line,
                    format!("on {event} {name}"),
                    "Vector CANoe envVar/sysvar trigger converted to helper FBS function",
                );
                format!("fn on_{event}_{name}()")
            }
            other => {
                self.warn(
                    line,
                    format!("on {other}"),
                    "Unrecognized CAPL event converted to helper FBS function",
                );
                format!("fn on_{other}()")
            }
        };

        let body = self.parse_block(1)?;
        self.handlers_fbs.push(format!("{header} {{\n{body}\n}}"));
        self.handlers_translated += 1;
        Ok(())
    }

    fn parse_block(&mut self, indent: usize) -> FbResult<String> {
        self.expect(CTokenKind::LBrace, "'{'")?;
        let mut lines = Vec::new();
        while self.peek().kind != CTokenKind::RBrace && self.peek().kind != CTokenKind::Eof {
            let stmts = self.parse_stmt(indent)?;
            lines.extend(stmts);
        }
        self.expect(CTokenKind::RBrace, "'}'")?;
        Ok(lines.join("\n"))
    }

    fn parse_stmt_or_block(&mut self, indent: usize) -> FbResult<String> {
        if self.peek().kind == CTokenKind::LBrace {
            self.parse_block(indent)
        } else {
            Ok(self.parse_stmt(indent)?.join("\n"))
        }
    }

    fn parse_stmt(&mut self, indent: usize) -> FbResult<Vec<String>> {
        let pad = "    ".repeat(indent);

        if self.peek().kind == CTokenKind::Semicolon {
            self.bump();
            return Ok(Vec::new());
        }

        // Nested block
        if self.peek().kind == CTokenKind::LBrace {
            let inner = self.parse_block(indent)?;
            return Ok(vec![inner]);
        }

        // Local `message` declaration
        if self.is_ident("message") {
            let inits = self.parse_message_var_decl(false)?;
            return Ok(inits.into_iter().map(|s| format!("{pad}{s}")).collect());
        }

        // Control flow keywords
        if self.is_ident("if") {
            return Ok(vec![self.parse_if(indent)?]);
        }
        if self.is_ident("while") {
            self.bump();
            self.expect(CTokenKind::LParen, "'('")?;
            let cond = self.parse_expr()?;
            self.expect(CTokenKind::RParen, "')'")?;
            let body = self.parse_stmt_or_block(indent + 1)?;
            return Ok(vec![format!("{pad}while {cond} {{\n{body}\n{pad}}}")]);
        }
        if self.is_ident("for") {
            return self.parse_for(indent);
        }
        if self.is_ident("switch") {
            return self.parse_switch(indent);
        }
        if self.is_ident("return") {
            self.bump();
            if self.peek().kind == CTokenKind::Semicolon {
                self.bump();
                return Ok(vec![format!("{pad}return;")]);
            }
            let expr = self.parse_expr()?;
            self.expect(CTokenKind::Semicolon, "';'")?;
            return Ok(vec![format!("{pad}return {expr};")]);
        }
        if self.is_ident("break") {
            self.bump();
            self.expect(CTokenKind::Semicolon, "';'")?;
            return Ok(vec![format!("{pad}break;")]);
        }
        if self.is_ident("continue") {
            self.bump();
            self.expect(CTokenKind::Semicolon, "';'")?;
            return Ok(vec![format!("{pad}continue;")]);
        }

        // Local scalar variable declaration (`int x = 0;`)
        if self.is_local_type_decl() {
            let mut out = Vec::new();
            let ty = self.expect_ident()?;
            if (ty == "unsigned" || ty == "signed")
                && matches!(&self.peek().kind, CTokenKind::Ident(t) if CAPL_SCALAR_TYPES.contains(&t.as_str()))
            {
                self.bump();
            }
            let default_val = if ty == "float" || ty == "double" {
                "0.0"
            } else {
                "0"
            };
            loop {
                let name = self.expect_ident()?;
                if self.peek().kind == CTokenKind::LBracket {
                    self.bump();
                    while self.peek().kind != CTokenKind::RBracket
                        && self.peek().kind != CTokenKind::Eof
                    {
                        self.bump();
                    }
                    self.expect(CTokenKind::RBracket, "']'")?;
                }
                let init = if self.peek().kind == CTokenKind::Eq {
                    self.bump();
                    self.parse_expr()?
                } else {
                    default_val.to_string()
                };
                out.push(format!("{pad}let {name} = {init};"));
                if self.peek().kind == CTokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
            self.expect(CTokenKind::Semicolon, "';'")?;
            return Ok(out);
        }

        // Signal write `$Msg::Sig = expr;` or `$Sig = expr;`
        if self.peek().kind == CTokenKind::Dollar {
            let saved = self.pos;
            self.bump();
            let first = self.expect_ident()?;
            let (msg_opt, sig) = if self.peek().kind == CTokenKind::ColonColon
                || self.peek().kind == CTokenKind::Dot
            {
                self.bump();
                (Some(first), self.expect_ident()?)
            } else {
                (None, first)
            };
            if self.peek().kind == CTokenKind::Eq {
                self.bump();
                let val = self.parse_expr()?;
                self.expect(CTokenKind::Semicolon, "';'")?;
                let stmt = if let Some(msg) = msg_opt {
                    format!("{pad}set_signal(\"{msg}\", \"{sig}\", {val});")
                } else {
                    format!("{pad}set_signal(\"{sig}\", {val});")
                };
                return Ok(vec![stmt]);
            }
            self.pos = saved;
        }

        // Prefix `++x;` / `--x;`
        if matches!(
            self.peek().kind,
            CTokenKind::PlusPlus | CTokenKind::MinusMinus
        ) {
            let op = if self.bump().kind == CTokenKind::PlusPlus {
                "+="
            } else {
                "-="
            };
            let var = self.expect_ident()?;
            self.expect(CTokenKind::Semicolon, "';'")?;
            return Ok(vec![format!("{pad}{var} {op} 1;")]);
        }

        // Message field assignment: `m.byte(k) = val;`, `m.dlc = val;`, `m.Sig = val;`, `this.byte(k) = val;`
        if let CTokenKind::Ident(lhs_name) = self.peek().kind.clone()
            && self.peek_at(1).map(|t| &t.kind) == Some(&CTokenKind::Dot)
        {
            let saved = self.pos;
            self.bump(); // lhs_name
            self.bump(); // `.`
            if let Ok(field) = self.expect_ident() {
                // `m.byte(idx) = val;` or `this.byte(idx) = val;`
                if field == "byte" && self.peek().kind == CTokenKind::LParen {
                    self.bump();
                    let idx_expr = self.parse_expr()?;
                    self.expect(CTokenKind::RParen, "')'")?;
                    if self.peek().kind == CTokenKind::Eq {
                        self.bump();
                        let val = self.parse_expr()?;
                        self.expect(CTokenKind::Semicolon, "';'")?;
                        if lhs_name == "this" {
                            return Ok(vec![format!("{pad}set_byte({idx_expr}, {val});")]);
                        }
                        if let Some(target) = self.msg_vars.get(&lhs_name).cloned() {
                            return Ok(vec![format!(
                                "{pad}set_msg_byte({}, {idx_expr}, {val});",
                                target.fbs_arg()
                            )]);
                        }
                        return Ok(vec![format!(
                            "{pad}set_msg_byte(\"{lhs_name}\", {idx_expr}, {val});"
                        )]);
                    }
                } else if self.peek().kind == CTokenKind::Eq {
                    self.bump();
                    let val = self.parse_expr()?;
                    self.expect(CTokenKind::Semicolon, "';'")?;
                    if let Some(target) = self.msg_vars.get(&lhs_name).cloned() {
                        if field == "dlc" || field == "DataLength" {
                            return Ok(vec![format!(
                                "{pad}set_msg_dlc({}, {val});",
                                target.fbs_arg()
                            )]);
                        }
                        if field == "id" {
                            // Update mapping if constant int
                            if let Ok(new_id) = val
                                .strip_prefix("0x")
                                .map(|h| u32::from_str_radix(h, 16))
                                .unwrap_or_else(|| val.parse::<u32>())
                            {
                                self.msg_vars.insert(lhs_name, MsgTargetSpec::Id(new_id));
                            }
                            return Ok(Vec::new());
                        }
                        return Ok(vec![format!(
                            "{pad}set_signal(\"{}\", \"{field}\", {val});",
                            target.fbs_msg_name()
                        )]);
                    }
                    return Ok(vec![format!(
                        "{pad}set_signal(\"{lhs_name}\", \"{field}\", {val});"
                    )]);
                }
            }
            self.pos = saved;
        }

        // Variable assignment or postfix `x++;` / `x--;`
        if let CTokenKind::Ident(lhs_name) = self.peek().kind.clone() {
            match self.peek_at(1).map(|t| &t.kind) {
                Some(CTokenKind::PlusPlus) => {
                    self.bump();
                    self.bump();
                    self.expect(CTokenKind::Semicolon, "';'")?;
                    return Ok(vec![format!("{pad}{lhs_name} += 1;")]);
                }
                Some(CTokenKind::MinusMinus) => {
                    self.bump();
                    self.bump();
                    self.expect(CTokenKind::Semicolon, "';'")?;
                    return Ok(vec![format!("{pad}{lhs_name} -= 1;")]);
                }
                Some(
                    op @ (CTokenKind::Eq
                    | CTokenKind::PlusEq
                    | CTokenKind::MinusEq
                    | CTokenKind::StarEq
                    | CTokenKind::SlashEq
                    | CTokenKind::PercentEq),
                ) => {
                    let op_str = match op {
                        CTokenKind::Eq => "=",
                        CTokenKind::PlusEq => "+=",
                        CTokenKind::MinusEq => "-=",
                        CTokenKind::StarEq => "*=",
                        CTokenKind::SlashEq => "/=",
                        CTokenKind::PercentEq => "%=",
                        _ => unreachable!(),
                    };
                    self.bump();
                    self.bump();
                    let rhs = self.parse_expr()?;
                    self.expect(CTokenKind::Semicolon, "';'")?;
                    return Ok(vec![format!("{pad}{lhs_name} {op_str} {rhs};")]);
                }
                _ => {}
            }
        }

        // General expression statement
        let expr = self.parse_expr()?;
        self.expect(CTokenKind::Semicolon, "';'")?;
        Ok(vec![format!("{pad}{expr};")])
    }

    fn is_local_type_decl(&self) -> bool {
        if let CTokenKind::Ident(t) = &self.peek().kind
            && CAPL_SCALAR_TYPES.contains(&t.as_str())
        {
            return matches!(
                self.peek_at(1).map(|tk| &tk.kind),
                Some(CTokenKind::Ident(_))
            );
        }
        false
    }

    fn parse_if(&mut self, indent: usize) -> FbResult<String> {
        let pad = "    ".repeat(indent);
        self.bump(); // `if`
        self.expect(CTokenKind::LParen, "'('")?;
        let cond = self.parse_expr()?;
        self.expect(CTokenKind::RParen, "')'")?;
        let then_body = self.parse_stmt_or_block(indent + 1)?;
        let mut out = format!("{pad}if {cond} {{\n{then_body}\n{pad}}}");
        if self.is_ident("else") {
            self.bump();
            if self.is_ident("if") {
                let nested = self.parse_if(indent)?;
                out.push_str(&format!(" else {}", nested.trim_start()));
            } else {
                let else_body = self.parse_stmt_or_block(indent + 1)?;
                out.push_str(&format!(" else {{\n{else_body}\n{pad}}}"));
            }
        }
        Ok(out)
    }

    fn parse_for(&mut self, indent: usize) -> FbResult<Vec<String>> {
        let pad = "    ".repeat(indent);
        let inner_pad = "    ".repeat(indent + 1);
        self.bump(); // `for`
        self.expect(CTokenKind::LParen, "'('")?;

        // Init clause
        let mut init_stmts = Vec::new();
        if self.peek().kind != CTokenKind::Semicolon {
            if self.is_local_type_decl() {
                let _ty = self.expect_ident()?;
                let var = self.expect_ident()?;
                self.expect(CTokenKind::Eq, "'='")?;
                let val = self.parse_expr()?;
                init_stmts.push(format!("{pad}let {var} = {val};"));
            } else {
                let var = self.expect_ident()?;
                self.expect(CTokenKind::Eq, "'='")?;
                let val = self.parse_expr()?;
                init_stmts.push(format!("{pad}{var} = {val};"));
            }
        }
        self.expect(CTokenKind::Semicolon, "';'")?;

        // Condition clause
        let cond = if self.peek().kind != CTokenKind::Semicolon {
            self.parse_expr()?
        } else {
            "true".to_string()
        };
        self.expect(CTokenKind::Semicolon, "';'")?;

        // Step clause
        let step_stmt = if self.peek().kind != CTokenKind::RParen {
            if matches!(
                self.peek().kind,
                CTokenKind::PlusPlus | CTokenKind::MinusMinus
            ) {
                let op = if self.bump().kind == CTokenKind::PlusPlus {
                    "+="
                } else {
                    "-="
                };
                let var = self.expect_ident()?;
                Some(format!("{inner_pad}{var} {op} 1;"))
            } else if let CTokenKind::Ident(var) = self.peek().kind.clone() {
                self.bump();
                match self.peek().kind {
                    CTokenKind::PlusPlus => {
                        self.bump();
                        Some(format!("{inner_pad}{var} += 1;"))
                    }
                    CTokenKind::MinusMinus => {
                        self.bump();
                        Some(format!("{inner_pad}{var} -= 1;"))
                    }
                    CTokenKind::PlusEq => {
                        self.bump();
                        let rhs = self.parse_expr()?;
                        Some(format!("{inner_pad}{var} += {rhs};"))
                    }
                    CTokenKind::MinusEq => {
                        self.bump();
                        let rhs = self.parse_expr()?;
                        Some(format!("{inner_pad}{var} -= {rhs};"))
                    }
                    CTokenKind::Eq => {
                        self.bump();
                        let rhs = self.parse_expr()?;
                        Some(format!("{inner_pad}{var} = {rhs};"))
                    }
                    _ => None,
                }
            } else {
                None
            }
        } else {
            None
        };
        self.expect(CTokenKind::RParen, "')'")?;

        let body = self.parse_stmt_or_block(indent + 1)?;
        let mut full_body = body;
        if let Some(step) = step_stmt {
            if !full_body.is_empty() {
                full_body.push('\n');
            }
            full_body.push_str(&step);
        }

        let mut out = init_stmts;
        out.push(format!("{pad}while {cond} {{\n{full_body}\n{pad}}}"));
        Ok(out)
    }

    fn parse_switch(&mut self, indent: usize) -> FbResult<Vec<String>> {
        let pad = "    ".repeat(indent);
        self.bump(); // `switch`
        self.expect(CTokenKind::LParen, "'('")?;
        let disc = self.parse_expr()?;
        self.expect(CTokenKind::RParen, "')'")?;
        self.expect(CTokenKind::LBrace, "'{'")?;

        self.switch_counter += 1;
        let sw_var = format!("__sw_{}", self.switch_counter);
        let mut out = vec![format!("{pad}let {sw_var} = {disc};")];
        let mut branches: Vec<(Option<String>, Vec<String>)> = Vec::new();

        while self.peek().kind != CTokenKind::RBrace && self.peek().kind != CTokenKind::Eof {
            if self.is_ident("case") {
                self.bump();
                let val = self.parse_expr()?;
                self.expect(CTokenKind::Colon, "':'")?;
                let mut stmts = Vec::new();
                while self.peek().kind != CTokenKind::RBrace
                    && self.peek().kind != CTokenKind::Eof
                    && !self.is_ident("case")
                    && !self.is_ident("default")
                {
                    if self.is_ident("break") {
                        self.bump();
                        self.expect(CTokenKind::Semicolon, "';'")?;
                        break;
                    }
                    stmts.extend(self.parse_stmt(indent + 1)?);
                }
                branches.push((Some(val), stmts));
            } else if self.is_ident("default") {
                self.bump();
                self.expect(CTokenKind::Colon, "':'")?;
                let mut stmts = Vec::new();
                while self.peek().kind != CTokenKind::RBrace
                    && self.peek().kind != CTokenKind::Eof
                    && !self.is_ident("case")
                {
                    if self.is_ident("break") {
                        self.bump();
                        self.expect(CTokenKind::Semicolon, "';'")?;
                        break;
                    }
                    stmts.extend(self.parse_stmt(indent + 1)?);
                }
                branches.push((None, stmts));
            } else {
                self.bump();
            }
        }
        self.expect(CTokenKind::RBrace, "'}'")?;

        let mut chain = String::new();
        for (i, (case_val, stmts)) in branches.into_iter().enumerate() {
            let body = stmts.join("\n");
            match (i, case_val) {
                (0, Some(v)) => {
                    chain.push_str(&format!("{pad}if {sw_var} == {v} {{\n{body}\n{pad}}}"));
                }
                (_, Some(v)) => {
                    chain.push_str(&format!(" else if {sw_var} == {v} {{\n{body}\n{pad}}}"));
                }
                (0, None) => {
                    chain.push_str(&format!("{pad}if true {{\n{body}\n{pad}}}"));
                }
                (_, None) => {
                    chain.push_str(&format!(" else {{\n{body}\n{pad}}}"));
                }
            }
        }
        if !chain.is_empty() {
            out.push(chain);
        }
        Ok(out)
    }

    fn parse_expr(&mut self) -> FbResult<String> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> FbResult<String> {
        let mut lhs = self.parse_and()?;
        while self.peek().kind == CTokenKind::OrOr {
            self.bump();
            let rhs = self.parse_and()?;
            lhs = format!("({lhs} || {rhs})");
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> FbResult<String> {
        let mut lhs = self.parse_bitor()?;
        while self.peek().kind == CTokenKind::AndAnd {
            self.bump();
            let rhs = self.parse_bitor()?;
            lhs = format!("({lhs} && {rhs})");
        }
        Ok(lhs)
    }

    fn parse_bitor(&mut self) -> FbResult<String> {
        let mut lhs = self.parse_bitxor()?;
        while self.peek().kind == CTokenKind::Pipe {
            self.bump();
            let rhs = self.parse_bitxor()?;
            lhs = format!("({lhs} | {rhs})");
        }
        Ok(lhs)
    }

    fn parse_bitxor(&mut self) -> FbResult<String> {
        let mut lhs = self.parse_bitand()?;
        while self.peek().kind == CTokenKind::Caret {
            self.bump();
            let rhs = self.parse_bitand()?;
            lhs = format!("({lhs} ^ {rhs})");
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> FbResult<String> {
        let mut lhs = self.parse_equality()?;
        while self.peek().kind == CTokenKind::Amp {
            self.bump();
            let rhs = self.parse_equality()?;
            lhs = format!("({lhs} & {rhs})");
        }
        Ok(lhs)
    }

    fn parse_equality(&mut self) -> FbResult<String> {
        let mut lhs = self.parse_relational()?;
        loop {
            let op = match self.peek().kind {
                CTokenKind::EqEq => "==",
                CTokenKind::Ne => "!=",
                _ => break,
            };
            self.bump();
            let rhs = self.parse_relational()?;
            lhs = format!("({lhs} {op} {rhs})");
        }
        Ok(lhs)
    }

    fn parse_relational(&mut self) -> FbResult<String> {
        let mut lhs = self.parse_shift()?;
        loop {
            let op = match self.peek().kind {
                CTokenKind::Lt => "<",
                CTokenKind::Le => "<=",
                CTokenKind::Gt => ">",
                CTokenKind::Ge => ">=",
                _ => break,
            };
            self.bump();
            let rhs = self.parse_shift()?;
            lhs = format!("({lhs} {op} {rhs})");
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> FbResult<String> {
        let mut lhs = self.parse_additive()?;
        loop {
            let op = match self.peek().kind {
                CTokenKind::Shl => "<<",
                CTokenKind::Shr => ">>",
                _ => break,
            };
            self.bump();
            let rhs = self.parse_additive()?;
            lhs = format!("({lhs} {op} {rhs})");
        }
        Ok(lhs)
    }

    fn parse_additive(&mut self) -> FbResult<String> {
        let mut lhs = self.parse_multiplicative()?;
        loop {
            let op = match self.peek().kind {
                CTokenKind::Plus => "+",
                CTokenKind::Minus => "-",
                _ => break,
            };
            self.bump();
            let rhs = self.parse_multiplicative()?;
            lhs = format!("({lhs} {op} {rhs})");
        }
        Ok(lhs)
    }

    fn parse_multiplicative(&mut self) -> FbResult<String> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = match self.peek().kind {
                CTokenKind::Star => "*",
                CTokenKind::Slash => "/",
                CTokenKind::Percent => "%",
                _ => break,
            };
            self.bump();
            let rhs = self.parse_unary()?;
            lhs = format!("({lhs} {op} {rhs})");
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> FbResult<String> {
        match self.peek().kind {
            CTokenKind::Minus => {
                self.bump();
                let e = self.parse_unary()?;
                Ok(format!("(-{e})"))
            }
            CTokenKind::Bang => {
                self.bump();
                let e = self.parse_unary()?;
                Ok(format!("(!{e})"))
            }
            CTokenKind::Tilde => {
                self.bump();
                let e = self.parse_unary()?;
                Ok(format!("(~{e})"))
            }
            // C-style cast `(byte)x`, `(int)x`, `(float)x`
            CTokenKind::LParen
                if matches!(self.peek_at(1).map(|t| &t.kind), Some(CTokenKind::Ident(ty)) if CAPL_SCALAR_TYPES.contains(&ty.as_str()))
                    && self.peek_at(2).map(|t| &t.kind) == Some(&CTokenKind::RParen) =>
            {
                self.bump(); // `(`
                let ty = self.expect_ident()?;
                self.bump(); // `)`
                let inner = self.parse_unary()?;
                match ty.as_str() {
                    "float" | "double" => Ok(format!("float({inner})")),
                    "byte" => Ok(format!("(int({inner}) & 0xFF)")),
                    "word" => Ok(format!("(int({inner}) & 0xFFFF)")),
                    _ => Ok(format!("int({inner})")),
                }
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> FbResult<String> {
        let tok = self.bump();
        match tok.kind {
            CTokenKind::Int(v) => Ok(v.to_string()),
            CTokenKind::Float(v) => {
                let s = format!("{v}");
                if s.contains('.') || s.contains('e') || s.contains('E') {
                    Ok(s)
                } else {
                    Ok(format!("{s}.0"))
                }
            }
            CTokenKind::Str(s) => Ok(format!("\"{}\"", escape_fbs_string(&s))),
            CTokenKind::Char(c) => Ok((c as u32).to_string()),
            CTokenKind::LParen => {
                let inner = self.parse_expr()?;
                self.expect(CTokenKind::RParen, "')'")?;
                Ok(format!("({inner})"))
            }
            CTokenKind::Dollar => {
                let first = self.expect_ident()?;
                if self.peek().kind == CTokenKind::ColonColon || self.peek().kind == CTokenKind::Dot
                {
                    self.bump();
                    let second = self.expect_ident()?;
                    Ok(format!("get_signal(\"{first}.{second}\")"))
                } else {
                    Ok(format!("get_signal(\"{first}\")"))
                }
            }
            CTokenKind::At => {
                let mut name = self.expect_ident()?;
                while self.peek().kind == CTokenKind::ColonColon {
                    self.bump();
                    let next = self.expect_ident()?;
                    name.push_str("::");
                    name.push_str(&next);
                }
                self.warn(
                    tok.line,
                    format!("@{name}"),
                    "CANoe system variable read translated to 0.0 placeholder",
                );
                Ok("0.0".to_string())
            }
            CTokenKind::Ident(name) => self.finish_ident_expr(name, tok.line),
            other => Err(FbError::Parse {
                format: "capl".into(),
                line: tok.line,
                message: format!("unexpected token in CAPL expression: {other:?}"),
            }),
        }
    }

    fn finish_ident_expr(&mut self, name: String, line: usize) -> FbResult<String> {
        // Member access: `this.id`, `this.dlc`, `this.byte(k)`, `this.word(k)`, `m.id`
        if self.peek().kind == CTokenKind::Dot {
            self.bump();
            let member = self.expect_ident()?;
            if name == "this" {
                if self.peek().kind == CTokenKind::LParen {
                    self.bump();
                    let args = self.parse_call_args()?;
                    let idx = args.first().cloned().unwrap_or_else(|| "0".into());
                    return match member.as_str() {
                        "byte" => Ok(format!("this_byte({idx})")),
                        "word" => Ok(format!(
                            "(this_byte({idx}) | (this_byte(({idx}) + 1) << 8))"
                        )),
                        "dword" => Ok(format!(
                            "(this_byte({idx}) | (this_byte(({idx}) + 1) << 8) | (this_byte(({idx}) + 2) << 16) | (this_byte(({idx}) + 3) << 24))"
                        )),
                        other => {
                            self.warn(
                                line,
                                format!("this.{other}(...)"),
                                "unsupported CAPL message method translated to 0",
                            );
                            Ok("0".to_string())
                        }
                    };
                }
                return match member.as_str() {
                    "id" => Ok("this_id()".to_string()),
                    "dlc" | "DataLength" => Ok("this_dlc()".to_string()),
                    "can" | "msgChannel" => Ok("this_channel()".to_string()),
                    sig => Ok(format!("get_signal(\"{sig}\")")),
                };
            }
            if let Some(target) = self.msg_vars.get(&name).cloned() {
                if member == "id" {
                    return match target {
                        MsgTargetSpec::Id(id) => Ok(format!("0x{id:X}")),
                        MsgTargetSpec::Name(_) => Ok("0".to_string()),
                    };
                }
                return Ok(format!(
                    "get_signal(\"{}.{member}\")",
                    target.fbs_msg_name()
                ));
            }
            return Ok(format!("get_signal(\"{name}.{member}\")"));
        }

        // Function call
        if self.peek().kind == CTokenKind::LParen {
            self.bump();
            return self.translate_call(&name, line);
        }

        // Qualified signal path `Msg::Sig`
        if self.peek().kind == CTokenKind::ColonColon {
            self.bump();
            let second = self.expect_ident()?;
            return Ok(format!("get_signal(\"{name}.{second}\")"));
        }

        Ok(name)
    }

    fn parse_call_args(&mut self) -> FbResult<Vec<String>> {
        let mut args = Vec::new();
        if self.peek().kind != CTokenKind::RParen {
            loop {
                args.push(self.parse_expr()?);
                if self.peek().kind == CTokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        self.expect(CTokenKind::RParen, "')'")?;
        Ok(args)
    }

    fn translate_call(&mut self, name: &str, line: usize) -> FbResult<String> {
        match name {
            "output" => {
                // `output(m)` or `output(this)`
                if let CTokenKind::Ident(arg_name) = self.peek().kind.clone() {
                    self.bump();
                    self.expect(CTokenKind::RParen, "')'")?;
                    if arg_name == "this" {
                        return Ok("output()".to_string());
                    }
                    if let Some(target) = self.msg_vars.get(&arg_name) {
                        return Ok(format!("output({})", target.fbs_arg()));
                    }
                    return Ok(format!("output(\"{arg_name}\")"));
                }
                let args = self.parse_call_args()?;
                Ok(format!("output({})", args.join(", ")))
            }
            "setTimer" | "setTimerCyclic" => {
                let timer_var = self.expect_ident()?;
                self.expect(CTokenKind::Comma, "','")?;
                let first_delay = self.parse_expr()?;
                // Optional 3rd arg for `setTimerCyclic`
                if self.peek().kind == CTokenKind::Comma {
                    self.bump();
                    let _period = self.parse_expr()?;
                }
                self.expect(CTokenKind::RParen, "')'")?;
                if self.sec_timers.contains(&timer_var) {
                    Ok(format!(
                        "set_timer(\"{timer_var}\", ({first_delay}) * 1000)"
                    ))
                } else {
                    Ok(format!("set_timer(\"{timer_var}\", {first_delay})"))
                }
            }
            "cancelTimer" => {
                let timer_var = self.expect_ident()?;
                self.expect(CTokenKind::RParen, "')'")?;
                Ok(format!("cancel_timer(\"{timer_var}\")"))
            }
            "write" => {
                let args = self.parse_call_args()?;
                Ok(format!("log({})", args.join(", ")))
            }
            "writeLineEx" => {
                let args = self.parse_call_args()?;
                // Skip sink & severity args (first 2)
                let rest = if args.len() > 2 {
                    &args[2..]
                } else {
                    &args[..]
                };
                Ok(format!("log({})", rest.join(", ")))
            }
            "timeNow" | "timeNowFloat" => {
                self.expect(CTokenKind::RParen, "')'")?;
                Ok("(now_ms() * 100.0)".to_string())
            }
            "timeNowNS" => {
                self.expect(CTokenKind::RParen, "')'")?;
                Ok("now_ns()".to_string())
            }
            "testStepPass" => {
                let args = self.parse_call_args()?;
                let msg = args
                    .get(1)
                    .or_else(|| args.first())
                    .cloned()
                    .unwrap_or_else(|| "\"pass\"".into());
                Ok(format!("assert(true, {msg})"))
            }
            "testStepFail" => {
                let args = self.parse_call_args()?;
                let msg = args
                    .get(1)
                    .or_else(|| args.first())
                    .cloned()
                    .unwrap_or_else(|| "\"fail\"".into());
                Ok(format!("assert(false, {msg})"))
            }
            "getSignal" => {
                // `getSignal(Msg::Sig)` or `getSignal(Sig)`
                if let CTokenKind::Ident(first) = self.peek().kind.clone() {
                    self.bump();
                    let path = if self.peek().kind == CTokenKind::ColonColon
                        || self.peek().kind == CTokenKind::Dot
                    {
                        self.bump();
                        let second = self.expect_ident()?;
                        format!("{first}.{second}")
                    } else {
                        first
                    };
                    self.expect(CTokenKind::RParen, "')'")?;
                    return Ok(format!("get_signal(\"{path}\")"));
                }
                let args = self.parse_call_args()?;
                Ok(format!("get_signal({})", args.join(", ")))
            }
            "setSignal" => {
                if let CTokenKind::Ident(first) = self.peek().kind.clone() {
                    self.bump();
                    let (msg_opt, sig) = if self.peek().kind == CTokenKind::ColonColon
                        || self.peek().kind == CTokenKind::Dot
                    {
                        self.bump();
                        (Some(first), self.expect_ident()?)
                    } else {
                        (None, first)
                    };
                    self.expect(CTokenKind::Comma, "','")?;
                    let val = self.parse_expr()?;
                    self.expect(CTokenKind::RParen, "')'")?;
                    return if let Some(msg) = msg_opt {
                        Ok(format!("set_signal(\"{msg}\", \"{sig}\", {val})"))
                    } else {
                        Ok(format!("set_signal(\"{sig}\", {val})"))
                    };
                }
                let args = self.parse_call_args()?;
                Ok(format!("set_signal({})", args.join(", ")))
            }
            other if UNSUPPORTED_VECTOR_CALLS.contains(&other) || other.starts_with("dll") => {
                let _args = self.parse_call_args()?;
                self.warn(
                    line,
                    format!("{other}(...)"),
                    "Vector-proprietary CAPL/Win32 hook is not supported in sandboxed FBS; replaced with no-op",
                );
                Ok("0".to_string())
            }
            other => {
                let args = self.parse_call_args()?;
                Ok(format!("{other}({})", args.join(", ")))
            }
        }
    }

    fn skip_braced(&mut self) -> FbResult<()> {
        self.expect(CTokenKind::LBrace, "'{'")?;
        let mut depth = 1usize;
        while depth > 0 && self.peek().kind != CTokenKind::Eof {
            match self.bump().kind {
                CTokenKind::LBrace => depth += 1,
                CTokenKind::RBrace => depth -= 1,
                _ => {}
            }
        }
        Ok(())
    }
}

fn escape_fbs_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

/// Transpile Vector CAPL (`.can`) source into executable `fbs` source code + structured report.
pub fn transpile_capl(capl_source: &str) -> FbResult<CaplTranspileReport> {
    let tokens = lex_capl(capl_source)?;
    let mut transpiler = Transpiler::new(tokens);
    transpiler.transpile_all()
}

/// Transpile Vector CAPL (`.can`) source and compile the resulting `fbs` directly to bytecode.
pub fn compile_capl(capl_source: &str) -> FbResult<(CompiledProgram, CaplTranspileReport)> {
    let report = transpile_capl(capl_source)?;
    let program = compile_fbs(&report.fbs_source)?;
    Ok((program, report))
}

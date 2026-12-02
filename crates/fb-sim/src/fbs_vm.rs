//! Sandboxed Reactive Bus Scripting Language (`fbs` — Fieldbench Script).
//!
//! Full lexer, recursive-descent AST parser, bytecode compiler, strict fuel-bounded
//! stack VM, and reactive bus event runtime (`on start`, `on message`, `on signal`,
//! `on timer`, `on stop`). 100% deterministic and WASM32-compatible.

use crate::e2e;
use fb_core::{BusDatabase, BusFrame, FbError, FbResult, FrameDir, MessageDef};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Runtime value in the `fbs` bytecode VM.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
}

impl Value {
    pub fn is_truthy(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Int(i) => *i != 0,
            Value::Float(f) => *f != 0.0 && !f.is_nan(),
            Value::Str(s) => !s.is_empty(),
        }
    }

    pub fn as_f64(&self) -> FbResult<f64> {
        match self {
            Value::Int(i) => Ok(*i as f64),
            Value::Float(f) => Ok(*f),
            Value::Bool(b) => Ok(if *b { 1.0 } else { 0.0 }),
            Value::Str(s) => s
                .trim()
                .parse::<f64>()
                .map_err(|_| FbError::Simulation(format!("cannot convert '{s}' to float"))),
            Value::Null => Ok(0.0),
        }
    }

    pub fn as_i64(&self) -> FbResult<i64> {
        match self {
            Value::Int(i) => Ok(*i),
            Value::Float(f) => Ok(*f as i64),
            Value::Bool(b) => Ok(if *b { 1 } else { 0 }),
            Value::Str(s) => s
                .trim()
                .parse::<i64>()
                .map_err(|_| FbError::Simulation(format!("cannot convert '{s}' to int"))),
            Value::Null => Ok(0),
        }
    }

    pub fn to_display_string(&self) -> String {
        match self {
            Value::Null => "null".to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Int(i) => i.to_string(),
            Value::Float(f) => {
                if (f.fract()).abs() < 1e-12 && f.abs() < 1e15 {
                    format!("{f:.1}")
                } else {
                    format!("{f}")
                }
            }
            Value::Str(s) => s.clone(),
        }
    }
}

/// Sandbox limits protecting host and browser WASM runtimes from runaway scripts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FbsConfig {
    /// Maximum bytecode instructions executed per single event handler invocation.
    pub max_steps_per_event: u64,
    /// Maximum nested user-function call depth.
    pub max_call_depth: usize,
    /// Maximum captured log entries.
    pub max_logs: usize,
    /// Maximum frames a single event handler invocation may transmit.
    pub max_tx_per_event: usize,
    /// Automatically compute E2E CRC when `output("Msg")` targets an E2E-configured message.
    pub enable_e2e: bool,
    /// Default bus channel for emitted frames.
    pub channel: u8,
}

impl Default for FbsConfig {
    fn default() -> Self {
        Self {
            max_steps_per_event: 200_000,
            max_call_depth: 64,
            max_logs: 10_000,
            max_tx_per_event: 256,
            enable_e2e: true,
            channel: 0,
        }
    }
}

// ============================================================================
// Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum TokenKind {
    // Keywords
    Let,
    Const,
    Fn,
    On,
    Start,
    Stop,
    Message,
    Signal,
    Timer,
    Every,
    If,
    Else,
    While,
    For,
    In,
    Break,
    Continue,
    Return,
    True,
    False,
    Null,

    // Literals & Identifiers
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),

    // Operators
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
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

    // Punctuation
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Semicolon,
    Dot,
    DotDot,
    DotDotEq,

    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    line: usize,
}

fn lex_fbs(src: &str) -> FbResult<Vec<Token>> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        // Whitespace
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
                    format: "fbs".into(),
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
                        b'0' => s.push('\0'),
                        other => s.push(other as char),
                    }
                    i += 1;
                } else {
                    // Decode UTF-8 safely from source slice
                    let ch = src[i..].chars().next().unwrap();
                    s.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err(FbError::Parse {
                    format: "fbs".into(),
                    line: start_line,
                    message: "unterminated string literal".into(),
                });
            }
            tokens.push(Token {
                kind: TokenKind::Str(s),
                line: start_line,
            });
            continue;
        }

        // Number literal (hex, binary, int, float)
        if b.is_ascii_digit() {
            let start = i;
            if b == b'0' && i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                i += 2;
                let hex_start = i;
                while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                }
                let raw: String = src[hex_start..i].chars().filter(|&c| c != '_').collect();
                let val = i64::from_str_radix(&raw, 16).map_err(|_| FbError::Parse {
                    format: "fbs".into(),
                    line,
                    message: format!("invalid hex integer '0x{raw}'"),
                })?;
                tokens.push(Token {
                    kind: TokenKind::Int(val),
                    line,
                });
                continue;
            }
            if b == b'0' && i + 1 < bytes.len() && (bytes[i + 1] == b'b' || bytes[i + 1] == b'B') {
                i += 2;
                let bin_start = i;
                while i < bytes.len() && (bytes[i] == b'0' || bytes[i] == b'1' || bytes[i] == b'_')
                {
                    i += 1;
                }
                let raw: String = src[bin_start..i].chars().filter(|&c| c != '_').collect();
                let val = i64::from_str_radix(&raw, 2).map_err(|_| FbError::Parse {
                    format: "fbs".into(),
                    line,
                    message: format!("invalid binary integer '0b{raw}'"),
                })?;
                tokens.push(Token {
                    kind: TokenKind::Int(val),
                    line,
                });
                continue;
            }
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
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
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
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
            let raw: String = src[start..i].chars().filter(|&c| c != '_').collect();
            if is_float {
                let val = raw.parse::<f64>().map_err(|_| FbError::Parse {
                    format: "fbs".into(),
                    line,
                    message: format!("invalid float literal '{raw}'"),
                })?;
                tokens.push(Token {
                    kind: TokenKind::Float(val),
                    line,
                });
            } else {
                let val = raw.parse::<i64>().map_err(|_| FbError::Parse {
                    format: "fbs".into(),
                    line,
                    message: format!("invalid integer literal '{raw}'"),
                })?;
                tokens.push(Token {
                    kind: TokenKind::Int(val),
                    line,
                });
            }
            continue;
        }

        // Identifiers & keywords
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &src[start..i];
            let kind = match ident {
                "let" => TokenKind::Let,
                "const" => TokenKind::Const,
                "fn" => TokenKind::Fn,
                "on" => TokenKind::On,
                "start" => TokenKind::Start,
                "stop" => TokenKind::Stop,
                "message" => TokenKind::Message,
                "signal" => TokenKind::Signal,
                "timer" => TokenKind::Timer,
                "every" => TokenKind::Every,
                "if" => TokenKind::If,
                "else" => TokenKind::Else,
                "while" => TokenKind::While,
                "for" => TokenKind::For,
                "in" => TokenKind::In,
                "break" => TokenKind::Break,
                "continue" => TokenKind::Continue,
                "return" => TokenKind::Return,
                "true" => TokenKind::True,
                "false" => TokenKind::False,
                "null" => TokenKind::Null,
                _ => TokenKind::Ident(ident.to_string()),
            };
            tokens.push(Token { kind, line });
            continue;
        }

        // Multi-char and single-char operators
        let next = bytes.get(i + 1).copied();
        let next2 = bytes.get(i + 2).copied();
        let kind = match (b, next, next2) {
            (b'.', Some(b'.'), Some(b'=')) => {
                i += 3;
                TokenKind::DotDotEq
            }
            (b'.', Some(b'.'), _) => {
                i += 2;
                TokenKind::DotDot
            }
            (b'+', Some(b'='), _) => {
                i += 2;
                TokenKind::PlusEq
            }
            (b'-', Some(b'='), _) => {
                i += 2;
                TokenKind::MinusEq
            }
            (b'*', Some(b'='), _) => {
                i += 2;
                TokenKind::StarEq
            }
            (b'/', Some(b'='), _) => {
                i += 2;
                TokenKind::SlashEq
            }
            (b'%', Some(b'='), _) => {
                i += 2;
                TokenKind::PercentEq
            }
            (b'=', Some(b'='), _) => {
                i += 2;
                TokenKind::EqEq
            }
            (b'!', Some(b'='), _) => {
                i += 2;
                TokenKind::Ne
            }
            (b'<', Some(b'='), _) => {
                i += 2;
                TokenKind::Le
            }
            (b'>', Some(b'='), _) => {
                i += 2;
                TokenKind::Ge
            }
            (b'<', Some(b'<'), _) => {
                i += 2;
                TokenKind::Shl
            }
            (b'>', Some(b'>'), _) => {
                i += 2;
                TokenKind::Shr
            }
            (b'&', Some(b'&'), _) => {
                i += 2;
                TokenKind::AndAnd
            }
            (b'|', Some(b'|'), _) => {
                i += 2;
                TokenKind::OrOr
            }
            (b'+', _, _) => {
                i += 1;
                TokenKind::Plus
            }
            (b'-', _, _) => {
                i += 1;
                TokenKind::Minus
            }
            (b'*', _, _) => {
                i += 1;
                TokenKind::Star
            }
            (b'/', _, _) => {
                i += 1;
                TokenKind::Slash
            }
            (b'%', _, _) => {
                i += 1;
                TokenKind::Percent
            }
            (b'=', _, _) => {
                i += 1;
                TokenKind::Eq
            }
            (b'<', _, _) => {
                i += 1;
                TokenKind::Lt
            }
            (b'>', _, _) => {
                i += 1;
                TokenKind::Gt
            }
            (b'!', _, _) => {
                i += 1;
                TokenKind::Bang
            }
            (b'&', _, _) => {
                i += 1;
                TokenKind::Amp
            }
            (b'|', _, _) => {
                i += 1;
                TokenKind::Pipe
            }
            (b'^', _, _) => {
                i += 1;
                TokenKind::Caret
            }
            (b'~', _, _) => {
                i += 1;
                TokenKind::Tilde
            }
            (b'(', _, _) => {
                i += 1;
                TokenKind::LParen
            }
            (b')', _, _) => {
                i += 1;
                TokenKind::RParen
            }
            (b'{', _, _) => {
                i += 1;
                TokenKind::LBrace
            }
            (b'}', _, _) => {
                i += 1;
                TokenKind::RBrace
            }
            (b',', _, _) => {
                i += 1;
                TokenKind::Comma
            }
            (b';', _, _) => {
                i += 1;
                TokenKind::Semicolon
            }
            (b'.', _, _) => {
                i += 1;
                TokenKind::Dot
            }
            _ => {
                return Err(FbError::Parse {
                    format: "fbs".into(),
                    line,
                    message: format!("unexpected character '{}'", b as char),
                });
            }
        };
        tokens.push(Token { kind, line });
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        line,
    });
    Ok(tokens)
}

// ============================================================================
// AST & Recursive-Descent Parser
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageTarget {
    Id(u32),
    Name(String),
    Wildcard,
}

#[derive(Debug, Clone)]
enum AssignOp {
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
    ModAssign,
}

#[derive(Debug, Clone, Copy)]
enum UnaryOp {
    Neg,
    Not,
    BitNot,
}

#[derive(Debug, Clone, Copy)]
enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
}

#[derive(Debug, Clone)]
enum Expr {
    Lit(Value),
    Ident(String),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Call {
        name: String,
        args: Vec<Expr>,
    },
}

#[derive(Debug, Clone)]
enum Stmt {
    Let {
        name: String,
        expr: Expr,
    },
    Assign {
        name: String,
        op: AssignOp,
        expr: Expr,
        line: usize,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
    },
    While {
        cond: Expr,
        body: Vec<Stmt>,
    },
    ForRange {
        var: String,
        start: Expr,
        end: Expr,
        inclusive: bool,
        body: Vec<Stmt>,
    },
    Break(usize),
    Continue(usize),
    Return(Option<Expr>),
    Expr(Expr),
}

#[derive(Debug, Clone)]
struct GlobalDecl {
    name: String,
    is_const: bool,
    init: Expr,
    line: usize,
}

#[derive(Debug, Clone)]
struct FnDecl {
    name: String,
    params: Vec<String>,
    body: Vec<Stmt>,
}

#[derive(Debug, Clone)]
enum HandlerKindAst {
    Start,
    Stop,
    Message(MessageTarget),
    Signal(String),
    Timer {
        name: String,
        period_ns: Option<u64>,
    },
}

#[derive(Debug, Clone)]
struct HandlerDecl {
    kind: HandlerKindAst,
    body: Vec<Stmt>,
}

#[derive(Debug, Clone)]
struct AstProgram {
    globals: Vec<GlobalDecl>,
    functions: Vec<FnDecl>,
    handlers: Vec<HandlerDecl>,
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_next(&self) -> Option<&Token> {
        self.tokens.get(self.pos + 1)
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn err<T>(&self, msg: impl Into<String>) -> FbResult<T> {
        Err(FbError::Parse {
            format: "fbs".into(),
            line: self.peek().line,
            message: msg.into(),
        })
    }

    fn expect(&mut self, expected: TokenKind, label: &str) -> FbResult<()> {
        if self.peek().kind == expected {
            self.bump();
            Ok(())
        } else {
            self.err(format!("expected {label}, found {:?}", self.peek().kind))
        }
    }

    fn expect_ident_or_keyword_name(&mut self) -> FbResult<String> {
        let tok = self.bump();
        match tok.kind {
            TokenKind::Ident(s) => Ok(s),
            // Allow contextual handler keywords as identifier names (e.g. `let start = 0;`)
            TokenKind::Start => Ok("start".into()),
            TokenKind::Stop => Ok("stop".into()),
            TokenKind::Message => Ok("message".into()),
            TokenKind::Signal => Ok("signal".into()),
            TokenKind::Timer => Ok("timer".into()),
            TokenKind::Every => Ok("every".into()),
            other => Err(FbError::Parse {
                format: "fbs".into(),
                line: tok.line,
                message: format!("expected identifier, found {other:?}"),
            }),
        }
    }

    fn parse_program(&mut self) -> FbResult<AstProgram> {
        let mut globals = Vec::new();
        let mut functions = Vec::new();
        let mut handlers = Vec::new();

        while self.peek().kind != TokenKind::Eof {
            match self.peek().kind {
                TokenKind::Let | TokenKind::Const => {
                    let is_const = self.peek().kind == TokenKind::Const;
                    let line = self.bump().line;
                    let name = self.expect_ident_or_keyword_name()?;
                    self.expect(TokenKind::Eq, "'='")?;
                    let init = self.parse_expr()?;
                    self.expect(TokenKind::Semicolon, "';'")?;
                    globals.push(GlobalDecl {
                        name,
                        is_const,
                        init,
                        line,
                    });
                }
                TokenKind::Fn => {
                    self.bump();
                    let name = self.expect_ident_or_keyword_name()?;
                    self.expect(TokenKind::LParen, "'('")?;
                    let mut params = Vec::new();
                    if self.peek().kind != TokenKind::RParen {
                        loop {
                            params.push(self.expect_ident_or_keyword_name()?);
                            if self.peek().kind == TokenKind::Comma {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(TokenKind::RParen, "')'")?;
                    let body = self.parse_block()?;
                    functions.push(FnDecl { name, params, body });
                }
                TokenKind::On => {
                    handlers.push(self.parse_handler()?);
                }
                _ => {
                    return self.err(format!(
                        "unexpected top-level token {:?} (expected let, const, fn, or on)",
                        self.peek().kind
                    ));
                }
            }
        }

        Ok(AstProgram {
            globals,
            functions,
            handlers,
        })
    }

    fn parse_handler(&mut self) -> FbResult<HandlerDecl> {
        self.expect(TokenKind::On, "'on'")?;
        let kind = match self.peek().kind.clone() {
            TokenKind::Start => {
                self.bump();
                HandlerKindAst::Start
            }
            TokenKind::Stop => {
                self.bump();
                HandlerKindAst::Stop
            }
            TokenKind::Message => {
                self.bump();
                let target = match self.peek().kind.clone() {
                    TokenKind::Star => {
                        self.bump();
                        MessageTarget::Wildcard
                    }
                    TokenKind::Int(id) => {
                        self.bump();
                        MessageTarget::Id(id as u32)
                    }
                    TokenKind::Str(name) => {
                        self.bump();
                        MessageTarget::Name(name)
                    }
                    _ => {
                        let name = self.expect_ident_or_keyword_name()?;
                        MessageTarget::Name(name)
                    }
                };
                HandlerKindAst::Message(target)
            }
            TokenKind::Signal => {
                self.bump();
                let path = match self.peek().kind.clone() {
                    TokenKind::Str(s) => {
                        self.bump();
                        s
                    }
                    _ => {
                        let first = self.expect_ident_or_keyword_name()?;
                        if self.peek().kind == TokenKind::Dot {
                            self.bump();
                            let second = self.expect_ident_or_keyword_name()?;
                            format!("{first}.{second}")
                        } else {
                            first
                        }
                    }
                };
                HandlerKindAst::Signal(path)
            }
            TokenKind::Timer => {
                self.bump();
                let name = self.expect_ident_or_keyword_name()?;
                let period_ns = if self.peek().kind == TokenKind::Every {
                    self.bump();
                    Some(self.parse_duration_ns()?)
                } else {
                    None
                };
                HandlerKindAst::Timer { name, period_ns }
            }
            other => {
                return self.err(format!(
                    "expected handler event (start, stop, message, signal, timer), found {other:?}"
                ));
            }
        };
        let body = self.parse_block()?;
        Ok(HandlerDecl { kind, body })
    }

    fn parse_duration_ns(&mut self) -> FbResult<u64> {
        let num = match self.bump().kind {
            TokenKind::Int(v) if v >= 0 => v as f64,
            TokenKind::Float(v) if v >= 0.0 => v,
            other => {
                return self.err(format!(
                    "expected positive duration number, found {other:?}"
                ));
            }
        };
        let unit = match self.peek().kind.clone() {
            TokenKind::Ident(u) => {
                self.bump();
                u
            }
            _ => "ms".to_string(),
        };
        let mult: f64 = match unit.as_str() {
            "ns" => 1.0,
            "us" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            other => {
                return self.err(format!(
                    "unknown duration unit '{other}' (expected ns, us, ms, or s)"
                ));
            }
        };
        Ok(((num * mult).round() as u64).max(1))
    }

    fn parse_block(&mut self) -> FbResult<Vec<Stmt>> {
        self.expect(TokenKind::LBrace, "'{'")?;
        let mut stmts = Vec::new();
        while self.peek().kind != TokenKind::RBrace && self.peek().kind != TokenKind::Eof {
            stmts.push(self.parse_stmt()?);
        }
        self.expect(TokenKind::RBrace, "'}'")?;
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> FbResult<Stmt> {
        match self.peek().kind.clone() {
            TokenKind::Let => {
                self.bump();
                let name = self.expect_ident_or_keyword_name()?;
                self.expect(TokenKind::Eq, "'='")?;
                let expr = self.parse_expr()?;
                self.expect(TokenKind::Semicolon, "';'")?;
                Ok(Stmt::Let { name, expr })
            }
            TokenKind::If => self.parse_if(),
            TokenKind::While => {
                self.bump();
                let cond = self.parse_expr()?;
                let body = self.parse_block()?;
                Ok(Stmt::While { cond, body })
            }
            TokenKind::For => {
                self.bump();
                let var = self.expect_ident_or_keyword_name()?;
                self.expect(TokenKind::In, "'in'")?;
                let start = self.parse_expr()?;
                let inclusive = match self.peek().kind {
                    TokenKind::DotDot => {
                        self.bump();
                        false
                    }
                    TokenKind::DotDotEq => {
                        self.bump();
                        true
                    }
                    _ => return self.err("expected '..' or '..=' in for range"),
                };
                let end = self.parse_expr()?;
                let body = self.parse_block()?;
                Ok(Stmt::ForRange {
                    var,
                    start,
                    end,
                    inclusive,
                    body,
                })
            }
            TokenKind::Break => {
                let line = self.bump().line;
                self.expect(TokenKind::Semicolon, "';'")?;
                Ok(Stmt::Break(line))
            }
            TokenKind::Continue => {
                let line = self.bump().line;
                self.expect(TokenKind::Semicolon, "';'")?;
                Ok(Stmt::Continue(line))
            }
            TokenKind::Return => {
                self.bump();
                if self.peek().kind == TokenKind::Semicolon {
                    self.bump();
                    Ok(Stmt::Return(None))
                } else {
                    let expr = self.parse_expr()?;
                    self.expect(TokenKind::Semicolon, "';'")?;
                    Ok(Stmt::Return(Some(expr)))
                }
            }
            _ => {
                // Check for assignment: `ident (= | += | -= | *= | /= | %=) expr;`
                let is_ident_like = matches!(
                    self.peek().kind,
                    TokenKind::Ident(_)
                        | TokenKind::Start
                        | TokenKind::Stop
                        | TokenKind::Message
                        | TokenKind::Signal
                        | TokenKind::Timer
                        | TokenKind::Every
                );
                let assign_op = self.peek_next().and_then(|t| match t.kind {
                    TokenKind::Eq => Some(AssignOp::Assign),
                    TokenKind::PlusEq => Some(AssignOp::AddAssign),
                    TokenKind::MinusEq => Some(AssignOp::SubAssign),
                    TokenKind::StarEq => Some(AssignOp::MulAssign),
                    TokenKind::SlashEq => Some(AssignOp::DivAssign),
                    TokenKind::PercentEq => Some(AssignOp::ModAssign),
                    _ => None,
                });
                if is_ident_like && let Some(op) = assign_op {
                    let line = self.peek().line;
                    let name = self.expect_ident_or_keyword_name()?;
                    self.bump(); // consume op
                    let expr = self.parse_expr()?;
                    self.expect(TokenKind::Semicolon, "';'")?;
                    return Ok(Stmt::Assign {
                        name,
                        op,
                        expr,
                        line,
                    });
                }
                let expr = self.parse_expr()?;
                self.expect(TokenKind::Semicolon, "';'")?;
                Ok(Stmt::Expr(expr))
            }
        }
    }

    fn parse_if(&mut self) -> FbResult<Stmt> {
        self.expect(TokenKind::If, "'if'")?;
        let cond = self.parse_expr()?;
        let then_body = self.parse_block()?;
        let else_body = if self.peek().kind == TokenKind::Else {
            self.bump();
            if self.peek().kind == TokenKind::If {
                vec![self.parse_if()?]
            } else {
                self.parse_block()?
            }
        } else {
            Vec::new()
        };
        Ok(Stmt::If {
            cond,
            then_body,
            else_body,
        })
    }

    fn parse_expr(&mut self) -> FbResult<Expr> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> FbResult<Expr> {
        let mut lhs = self.parse_and()?;
        while self.peek().kind == TokenKind::OrOr {
            self.bump();
            let rhs = self.parse_and()?;
            lhs = Expr::Binary {
                op: BinaryOp::Or,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> FbResult<Expr> {
        let mut lhs = self.parse_bitor()?;
        while self.peek().kind == TokenKind::AndAnd {
            self.bump();
            let rhs = self.parse_bitor()?;
            lhs = Expr::Binary {
                op: BinaryOp::And,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_bitor(&mut self) -> FbResult<Expr> {
        let mut lhs = self.parse_bitxor()?;
        while self.peek().kind == TokenKind::Pipe {
            self.bump();
            let rhs = self.parse_bitxor()?;
            lhs = Expr::Binary {
                op: BinaryOp::BitOr,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_bitxor(&mut self) -> FbResult<Expr> {
        let mut lhs = self.parse_bitand()?;
        while self.peek().kind == TokenKind::Caret {
            self.bump();
            let rhs = self.parse_bitand()?;
            lhs = Expr::Binary {
                op: BinaryOp::BitXor,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> FbResult<Expr> {
        let mut lhs = self.parse_equality()?;
        while self.peek().kind == TokenKind::Amp {
            self.bump();
            let rhs = self.parse_equality()?;
            lhs = Expr::Binary {
                op: BinaryOp::BitAnd,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_equality(&mut self) -> FbResult<Expr> {
        let mut lhs = self.parse_relational()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::EqEq => BinaryOp::Eq,
                TokenKind::Ne => BinaryOp::Ne,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_relational()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_relational(&mut self) -> FbResult<Expr> {
        let mut lhs = self.parse_shift()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Lt => BinaryOp::Lt,
                TokenKind::Le => BinaryOp::Le,
                TokenKind::Gt => BinaryOp::Gt,
                TokenKind::Ge => BinaryOp::Ge,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_shift()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> FbResult<Expr> {
        let mut lhs = self.parse_additive()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Shl => BinaryOp::Shl,
                TokenKind::Shr => BinaryOp::Shr,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_additive()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_additive(&mut self) -> FbResult<Expr> {
        let mut lhs = self.parse_multiplicative()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Plus => BinaryOp::Add,
                TokenKind::Minus => BinaryOp::Sub,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_multiplicative()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_multiplicative(&mut self) -> FbResult<Expr> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Star => BinaryOp::Mul,
                TokenKind::Slash => BinaryOp::Div,
                TokenKind::Percent => BinaryOp::Mod,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_unary()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> FbResult<Expr> {
        match self.peek().kind {
            TokenKind::Minus => {
                self.bump();
                let expr = self.parse_unary()?;
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(expr),
                })
            }
            TokenKind::Bang => {
                self.bump();
                let expr = self.parse_unary()?;
                Ok(Expr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(expr),
                })
            }
            TokenKind::Tilde => {
                self.bump();
                let expr = self.parse_unary()?;
                Ok(Expr::Unary {
                    op: UnaryOp::BitNot,
                    expr: Box::new(expr),
                })
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> FbResult<Expr> {
        let tok = self.bump();
        match tok.kind {
            TokenKind::Int(v) => Ok(Expr::Lit(Value::Int(v))),
            TokenKind::Float(v) => Ok(Expr::Lit(Value::Float(v))),
            TokenKind::Str(s) => Ok(Expr::Lit(Value::Str(s))),
            TokenKind::True => Ok(Expr::Lit(Value::Bool(true))),
            TokenKind::False => Ok(Expr::Lit(Value::Bool(false))),
            TokenKind::Null => Ok(Expr::Lit(Value::Null)),
            TokenKind::LParen => {
                let expr = self.parse_expr()?;
                self.expect(TokenKind::RParen, "')'")?;
                Ok(expr)
            }
            TokenKind::Ident(name) => self.finish_ident_or_call(name),
            TokenKind::Start => self.finish_ident_or_call("start".into()),
            TokenKind::Stop => self.finish_ident_or_call("stop".into()),
            TokenKind::Message => self.finish_ident_or_call("message".into()),
            TokenKind::Signal => self.finish_ident_or_call("signal".into()),
            TokenKind::Timer => self.finish_ident_or_call("timer".into()),
            TokenKind::Every => self.finish_ident_or_call("every".into()),
            other => Err(FbError::Parse {
                format: "fbs".into(),
                line: tok.line,
                message: format!("unexpected token in expression: {other:?}"),
            }),
        }
    }

    fn finish_ident_or_call(&mut self, name: String) -> FbResult<Expr> {
        if self.peek().kind == TokenKind::LParen {
            self.bump();
            let mut args = Vec::new();
            if self.peek().kind != TokenKind::RParen {
                loop {
                    args.push(self.parse_expr()?);
                    if self.peek().kind == TokenKind::Comma {
                        self.bump();
                    } else {
                        break;
                    }
                }
            }
            self.expect(TokenKind::RParen, "')'")?;
            Ok(Expr::Call { name, args })
        } else {
            Ok(Expr::Ident(name))
        }
    }
}

// ============================================================================
// Bytecode Compiler
// ============================================================================

#[derive(Debug, Clone)]
enum Op {
    PushConst(u16),
    LoadLocal(u16),
    StoreLocal(u16),
    LoadGlobal(u16),
    StoreGlobal(u16),
    Pop,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    BitNot,
    Neg,
    Not,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Jump(usize),
    JumpIfFalse(usize),
    JumpIfFalsePeek(usize),
    JumpIfTruePeek(usize),
    CallUser { fn_idx: u16, argc: u8 },
    CallBuiltin { name: String, argc: u8 },
    Return,
}

#[derive(Debug, Clone)]
struct Chunk {
    code: Vec<Op>,
    consts: Vec<Value>,
    local_count: usize,
}

impl Chunk {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            consts: Vec::new(),
            local_count: 0,
        }
    }

    fn add_const(&mut self, v: Value) -> u16 {
        let idx = self.consts.len() as u16;
        self.consts.push(v);
        idx
    }

    fn emit(&mut self, op: Op) -> usize {
        let idx = self.code.len();
        self.code.push(op);
        idx
    }

    fn patch(&mut self, idx: usize, op: Op) {
        self.code[idx] = op;
    }
}

#[derive(Debug, Clone)]
struct CompiledFunction {
    name: String,
    chunk: Chunk,
}

#[derive(Debug, Clone)]
struct CompiledTimerHandler {
    name: String,
    period_ns: Option<u64>,
    chunk: Chunk,
}

#[derive(Debug, Clone)]
struct CompiledMessageHandler {
    target: MessageTarget,
    chunk: Chunk,
}

#[derive(Debug, Clone)]
struct CompiledSignalHandler {
    path: String,
    chunk: Chunk,
}

/// Compiled `fbs` bytecode program ready to instantiate inside `FbsRuntime`.
#[derive(Debug, Clone)]
pub struct CompiledProgram {
    global_names: Vec<String>,
    global_consts: Vec<bool>,
    init_chunk: Chunk,
    functions: Vec<CompiledFunction>,
    on_start: Vec<Chunk>,
    on_stop: Vec<Chunk>,
    on_message: Vec<CompiledMessageHandler>,
    on_signal: Vec<CompiledSignalHandler>,
    on_timer: Vec<CompiledTimerHandler>,
}

impl CompiledProgram {
    pub fn global_names(&self) -> &[String] {
        &self.global_names
    }

    pub fn function_names(&self) -> Vec<&str> {
        self.functions.iter().map(|f| f.name.as_str()).collect()
    }

    pub fn handler_count(&self) -> usize {
        self.on_start.len()
            + self.on_stop.len()
            + self.on_message.len()
            + self.on_signal.len()
            + self.on_timer.len()
    }
}

struct LoopPatch {
    continue_target: Option<usize>,
    continue_jumps: Vec<usize>,
    break_jumps: Vec<usize>,
}

struct FnCompiler<'a> {
    chunk: Chunk,
    globals: &'a BTreeMap<String, (u16, bool)>,
    fn_indices: &'a BTreeMap<String, (u16, usize)>,
    scopes: Vec<BTreeMap<String, u16>>,
    loops: Vec<LoopPatch>,
}

impl<'a> FnCompiler<'a> {
    fn new(
        globals: &'a BTreeMap<String, (u16, bool)>,
        fn_indices: &'a BTreeMap<String, (u16, usize)>,
        params: &[String],
    ) -> Self {
        let mut root = BTreeMap::new();
        for (i, p) in params.iter().enumerate() {
            root.insert(p.clone(), i as u16);
        }
        let mut chunk = Chunk::new();
        chunk.local_count = params.len();
        Self {
            chunk,
            globals,
            fn_indices,
            scopes: vec![root],
            loops: Vec::new(),
        }
    }

    fn alloc_local(&mut self, name: String) -> u16 {
        let slot = self.chunk.local_count as u16;
        self.chunk.local_count += 1;
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, slot);
        }
        slot
    }

    fn resolve_local(&self, name: &str) -> Option<u16> {
        for scope in self.scopes.iter().rev() {
            if let Some(&slot) = scope.get(name) {
                return Some(slot);
            }
        }
        None
    }

    fn compile_block(&mut self, stmts: &[Stmt]) -> FbResult<()> {
        self.scopes.push(BTreeMap::new());
        for s in stmts {
            self.compile_stmt(s)?;
        }
        self.scopes.pop();
        Ok(())
    }

    fn compile_stmt(&mut self, stmt: &Stmt) -> FbResult<()> {
        match stmt {
            Stmt::Let { name, expr, .. } => {
                self.compile_expr(expr)?;
                let slot = self.alloc_local(name.clone());
                self.chunk.emit(Op::StoreLocal(slot));
                self.chunk.emit(Op::Pop);
            }
            Stmt::Assign {
                name,
                op,
                expr,
                line,
            } => {
                let target = if let Some(slot) = self.resolve_local(name) {
                    (false, slot, false)
                } else if let Some(&(g_idx, is_const)) = self.globals.get(name) {
                    (true, g_idx, is_const)
                } else {
                    return Err(FbError::Parse {
                        format: "fbs".into(),
                        line: *line,
                        message: format!("assignment to undefined variable '{name}'"),
                    });
                };
                if target.2 {
                    return Err(FbError::Parse {
                        format: "fbs".into(),
                        line: *line,
                        message: format!("cannot assign to constant '{name}'"),
                    });
                }
                match op {
                    AssignOp::Assign => {
                        self.compile_expr(expr)?;
                    }
                    _ => {
                        if target.0 {
                            self.chunk.emit(Op::LoadGlobal(target.1));
                        } else {
                            self.chunk.emit(Op::LoadLocal(target.1));
                        }
                        self.compile_expr(expr)?;
                        let arith = match op {
                            AssignOp::AddAssign => Op::Add,
                            AssignOp::SubAssign => Op::Sub,
                            AssignOp::MulAssign => Op::Mul,
                            AssignOp::DivAssign => Op::Div,
                            AssignOp::ModAssign => Op::Mod,
                            AssignOp::Assign => unreachable!(),
                        };
                        self.chunk.emit(arith);
                    }
                }
                if target.0 {
                    self.chunk.emit(Op::StoreGlobal(target.1));
                } else {
                    self.chunk.emit(Op::StoreLocal(target.1));
                }
                self.chunk.emit(Op::Pop);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                self.compile_expr(cond)?;
                let j_false = self.chunk.emit(Op::JumpIfFalse(0));
                self.compile_block(then_body)?;
                if else_body.is_empty() {
                    let end = self.chunk.code.len();
                    self.chunk.patch(j_false, Op::JumpIfFalse(end));
                } else {
                    let j_end = self.chunk.emit(Op::Jump(0));
                    let else_start = self.chunk.code.len();
                    self.chunk.patch(j_false, Op::JumpIfFalse(else_start));
                    self.compile_block(else_body)?;
                    let end = self.chunk.code.len();
                    self.chunk.patch(j_end, Op::Jump(end));
                }
            }
            Stmt::While { cond, body } => {
                let loop_start = self.chunk.code.len();
                self.compile_expr(cond)?;
                let j_exit = self.chunk.emit(Op::JumpIfFalse(0));
                self.loops.push(LoopPatch {
                    continue_target: Some(loop_start),
                    continue_jumps: Vec::new(),
                    break_jumps: Vec::new(),
                });
                self.compile_block(body)?;
                self.chunk.emit(Op::Jump(loop_start));
                let loop_end = self.chunk.code.len();
                self.chunk.patch(j_exit, Op::JumpIfFalse(loop_end));
                let patch = self.loops.pop().unwrap();
                for bj in patch.break_jumps {
                    self.chunk.patch(bj, Op::Jump(loop_end));
                }
                for cj in patch.continue_jumps {
                    self.chunk.patch(cj, Op::Jump(loop_start));
                }
            }
            Stmt::ForRange {
                var,
                start,
                end,
                inclusive,
                body,
            } => {
                self.scopes.push(BTreeMap::new());
                self.compile_expr(start)?;
                let var_slot = self.alloc_local(var.clone());
                self.chunk.emit(Op::StoreLocal(var_slot));
                self.chunk.emit(Op::Pop);

                self.compile_expr(end)?;
                let end_slot = self.alloc_local(format!("__for_end_{var_slot}"));
                self.chunk.emit(Op::StoreLocal(end_slot));
                self.chunk.emit(Op::Pop);

                let cond_pos = self.chunk.code.len();
                self.chunk.emit(Op::LoadLocal(var_slot));
                self.chunk.emit(Op::LoadLocal(end_slot));
                self.chunk.emit(if *inclusive { Op::Le } else { Op::Lt });
                let j_exit = self.chunk.emit(Op::JumpIfFalse(0));

                self.loops.push(LoopPatch {
                    continue_target: None,
                    continue_jumps: Vec::new(),
                    break_jumps: Vec::new(),
                });
                self.compile_block(body)?;

                let step_pos = self.chunk.code.len();
                self.chunk.emit(Op::LoadLocal(var_slot));
                let one_c = self.chunk.add_const(Value::Int(1));
                self.chunk.emit(Op::PushConst(one_c));
                self.chunk.emit(Op::Add);
                self.chunk.emit(Op::StoreLocal(var_slot));
                self.chunk.emit(Op::Pop);
                self.chunk.emit(Op::Jump(cond_pos));

                let exit_pos = self.chunk.code.len();
                self.chunk.patch(j_exit, Op::JumpIfFalse(exit_pos));
                let patch = self.loops.pop().unwrap();
                for bj in patch.break_jumps {
                    self.chunk.patch(bj, Op::Jump(exit_pos));
                }
                for cj in patch.continue_jumps {
                    self.chunk.patch(cj, Op::Jump(step_pos));
                }
                self.scopes.pop();
            }
            Stmt::Break(line) => {
                if let Some(lp) = self.loops.last_mut() {
                    let j = self.chunk.emit(Op::Jump(0));
                    lp.break_jumps.push(j);
                } else {
                    return Err(FbError::Parse {
                        format: "fbs".into(),
                        line: *line,
                        message: "'break' outside loop".into(),
                    });
                }
            }
            Stmt::Continue(line) => {
                if let Some(lp) = self.loops.last_mut() {
                    if let Some(target) = lp.continue_target {
                        self.chunk.emit(Op::Jump(target));
                    } else {
                        let j = self.chunk.emit(Op::Jump(0));
                        lp.continue_jumps.push(j);
                    }
                } else {
                    return Err(FbError::Parse {
                        format: "fbs".into(),
                        line: *line,
                        message: "'continue' outside loop".into(),
                    });
                }
            }
            Stmt::Return(opt_expr) => {
                if let Some(e) = opt_expr {
                    self.compile_expr(e)?;
                } else {
                    let c = self.chunk.add_const(Value::Null);
                    self.chunk.emit(Op::PushConst(c));
                }
                self.chunk.emit(Op::Return);
            }
            Stmt::Expr(expr) => {
                self.compile_expr(expr)?;
                self.chunk.emit(Op::Pop);
            }
        }
        Ok(())
    }

    fn compile_expr(&mut self, expr: &Expr) -> FbResult<()> {
        match expr {
            Expr::Lit(v) => {
                let c = self.chunk.add_const(v.clone());
                self.chunk.emit(Op::PushConst(c));
            }
            Expr::Ident(name) => {
                if let Some(slot) = self.resolve_local(name) {
                    self.chunk.emit(Op::LoadLocal(slot));
                } else if let Some(&(g_idx, _)) = self.globals.get(name) {
                    self.chunk.emit(Op::LoadGlobal(g_idx));
                } else {
                    return Err(FbError::Parse {
                        format: "fbs".into(),
                        line: 0,
                        message: format!("undefined identifier '{name}'"),
                    });
                }
            }
            Expr::Unary { op, expr } => {
                self.compile_expr(expr)?;
                match op {
                    UnaryOp::Neg => self.chunk.emit(Op::Neg),
                    UnaryOp::Not => self.chunk.emit(Op::Not),
                    UnaryOp::BitNot => self.chunk.emit(Op::BitNot),
                };
            }
            Expr::Binary { op, lhs, rhs } => match op {
                BinaryOp::And => {
                    self.compile_expr(lhs)?;
                    let j = self.chunk.emit(Op::JumpIfFalsePeek(0));
                    self.chunk.emit(Op::Pop);
                    self.compile_expr(rhs)?;
                    let end = self.chunk.code.len();
                    self.chunk.patch(j, Op::JumpIfFalsePeek(end));
                }
                BinaryOp::Or => {
                    self.compile_expr(lhs)?;
                    let j = self.chunk.emit(Op::JumpIfTruePeek(0));
                    self.chunk.emit(Op::Pop);
                    self.compile_expr(rhs)?;
                    let end = self.chunk.code.len();
                    self.chunk.patch(j, Op::JumpIfTruePeek(end));
                }
                _ => {
                    self.compile_expr(lhs)?;
                    self.compile_expr(rhs)?;
                    let opcode = match op {
                        BinaryOp::Add => Op::Add,
                        BinaryOp::Sub => Op::Sub,
                        BinaryOp::Mul => Op::Mul,
                        BinaryOp::Div => Op::Div,
                        BinaryOp::Mod => Op::Mod,
                        BinaryOp::Eq => Op::Eq,
                        BinaryOp::Ne => Op::Ne,
                        BinaryOp::Lt => Op::Lt,
                        BinaryOp::Le => Op::Le,
                        BinaryOp::Gt => Op::Gt,
                        BinaryOp::Ge => Op::Ge,
                        BinaryOp::BitAnd => Op::BitAnd,
                        BinaryOp::BitOr => Op::BitOr,
                        BinaryOp::BitXor => Op::BitXor,
                        BinaryOp::Shl => Op::Shl,
                        BinaryOp::Shr => Op::Shr,
                        BinaryOp::And | BinaryOp::Or => unreachable!(),
                    };
                    self.chunk.emit(opcode);
                }
            },
            Expr::Call { name, args } => {
                for a in args {
                    self.compile_expr(a)?;
                }
                if let Some(&(fn_idx, arity)) = self.fn_indices.get(name) {
                    if arity != args.len() {
                        return Err(FbError::Parse {
                            format: "fbs".into(),
                            line: 0,
                            message: format!(
                                "function '{name}' expects {arity} argument(s), got {}",
                                args.len()
                            ),
                        });
                    }
                    self.chunk.emit(Op::CallUser {
                        fn_idx,
                        argc: args.len() as u8,
                    });
                } else {
                    self.chunk.emit(Op::CallBuiltin {
                        name: name.clone(),
                        argc: args.len() as u8,
                    });
                }
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Chunk {
        let c = self.chunk.add_const(Value::Null);
        self.chunk.emit(Op::PushConst(c));
        self.chunk.emit(Op::Return);
        self.chunk
    }
}

/// Compile `fbs` source code into a validated bytecode `CompiledProgram`.
pub fn compile_fbs(source: &str) -> FbResult<CompiledProgram> {
    let tokens = lex_fbs(source)?;
    let mut parser = Parser::new(tokens);
    let ast = parser.parse_program()?;

    let mut global_map: BTreeMap<String, (u16, bool)> = BTreeMap::new();
    let mut global_names = Vec::new();
    let mut global_consts = Vec::new();
    for g in &ast.globals {
        if global_map.contains_key(&g.name) {
            return Err(FbError::Parse {
                format: "fbs".into(),
                line: g.line,
                message: format!("duplicate global variable '{}'", g.name),
            });
        }
        let idx = global_names.len() as u16;
        global_names.push(g.name.clone());
        global_consts.push(g.is_const);
        global_map.insert(g.name.clone(), (idx, g.is_const));
    }

    let mut fn_indices: BTreeMap<String, (u16, usize)> = BTreeMap::new();
    for (idx, f) in ast.functions.iter().enumerate() {
        fn_indices.insert(f.name.clone(), (idx as u16, f.params.len()));
    }

    // Compile global initializers in declaration order
    let mut init_compiler = FnCompiler::new(&global_map, &fn_indices, &[]);
    for (idx, g) in ast.globals.iter().enumerate() {
        init_compiler.compile_expr(&g.init)?;
        init_compiler.chunk.emit(Op::StoreGlobal(idx as u16));
        init_compiler.chunk.emit(Op::Pop);
    }
    let init_chunk = init_compiler.finish();

    let mut functions = Vec::with_capacity(ast.functions.len());
    for f in &ast.functions {
        let mut fc = FnCompiler::new(&global_map, &fn_indices, &f.params);
        fc.compile_block(&f.body)?;
        functions.push(CompiledFunction {
            name: f.name.clone(),
            chunk: fc.finish(),
        });
    }

    let mut on_start = Vec::new();
    let mut on_stop = Vec::new();
    let mut on_message = Vec::new();
    let mut on_signal = Vec::new();
    let mut on_timer = Vec::new();

    for h in &ast.handlers {
        let mut hc = FnCompiler::new(&global_map, &fn_indices, &[]);
        hc.compile_block(&h.body)?;
        let chunk = hc.finish();
        match &h.kind {
            HandlerKindAst::Start => on_start.push(chunk),
            HandlerKindAst::Stop => on_stop.push(chunk),
            HandlerKindAst::Message(target) => on_message.push(CompiledMessageHandler {
                target: target.clone(),
                chunk,
            }),
            HandlerKindAst::Signal(path) => on_signal.push(CompiledSignalHandler {
                path: path.clone(),
                chunk,
            }),
            HandlerKindAst::Timer { name, period_ns } => on_timer.push(CompiledTimerHandler {
                name: name.clone(),
                period_ns: *period_ns,
                chunk,
            }),
        }
    }

    Ok(CompiledProgram {
        global_names,
        global_consts,
        init_chunk,
        functions,
        on_start,
        on_stop,
        on_message,
        on_signal,
        on_timer,
    })
}

// ============================================================================
// Sandboxed Stack VM & Reactive Event Runtime
// ============================================================================

#[derive(Debug, Clone)]
struct StagedMessage {
    id: u32,
    extended: bool,
    fd: bool,
    len: u8,
    data: [u8; 64],
}

impl Default for StagedMessage {
    fn default() -> Self {
        Self {
            id: 0,
            extended: false,
            fd: false,
            len: 8,
            data: [0u8; 64],
        }
    }
}

#[derive(Debug, Clone)]
struct EventContext {
    now_ns: u64,
    current_frame: Option<BusFrame>,
    current_signal_value: f64,
}

/// Live sandboxed reactive scripting runtime executing compiled `fbs` bytecode.
#[derive(Debug, Clone)]
pub struct FbsRuntime {
    program: CompiledProgram,
    db: Option<BusDatabase>,
    config: FbsConfig,
    globals: Vec<Value>,
    /// Latest decoded signal physical values keyed by `"Msg.Sig"` and `"Sig"`.
    signal_cache: BTreeMap<String, f64>,
    /// Outgoing staged byte buffers keyed by message name or `"0xID"` or `"__default__"`.
    staged_msgs: BTreeMap<String, StagedMessage>,
    /// True when `set_byte` has written bytes into `"__default__"` since the last `output(...)`.
    default_bytes_dirty: bool,
    /// Per-message alive counter for E2E frames emitted via `output()`.
    tx_counters: BTreeMap<u32, u32>,
    /// Active timer next-fire timestamp (ns) keyed by timer name.
    armed_timers: BTreeMap<String, u64>,
    /// Assertions passed/failed and captured log output.
    assertions_passed: u64,
    assertions_failed: u64,
    logs: Vec<String>,
    total_steps_executed: u64,
    /// Pending frames emitted during the current event invocation.
    emitted_buf: Vec<BusFrame>,
}

impl FbsRuntime {
    /// Instantiate a new runtime from a compiled `fbs` program and run global initializers.
    pub fn new(
        program: CompiledProgram,
        db: Option<BusDatabase>,
        config: FbsConfig,
    ) -> FbResult<Self> {
        let global_count = program.global_names.len();
        let mut rt = Self {
            program,
            db,
            config,
            globals: vec![Value::Null; global_count],
            signal_cache: BTreeMap::new(),
            staged_msgs: BTreeMap::new(),
            default_bytes_dirty: false,
            tx_counters: BTreeMap::new(),
            armed_timers: BTreeMap::new(),
            assertions_passed: 0,
            assertions_failed: 0,
            logs: Vec::new(),
            total_steps_executed: 0,
            emitted_buf: Vec::new(),
        };
        let init_chunk = rt.program.init_chunk.clone();
        let ctx = EventContext {
            now_ns: 0,
            current_frame: None,
            current_signal_value: 0.0,
        };
        rt.exec_chunk(&init_chunk, &[], &ctx, 0)?;
        Ok(rt)
    }

    /// Compile `source` and immediately instantiate a runtime.
    pub fn from_source(source: &str, db: Option<BusDatabase>, config: FbsConfig) -> FbResult<Self> {
        let prog = compile_fbs(source)?;
        Self::new(prog, db, config)
    }

    pub fn assertions_passed(&self) -> u64 {
        self.assertions_passed
    }

    pub fn assertions_failed(&self) -> u64 {
        self.assertions_failed
    }

    pub fn logs(&self) -> &[String] {
        &self.logs
    }

    pub fn total_steps_executed(&self) -> u64 {
        self.total_steps_executed
    }

    pub fn global_value(&self, name: &str) -> Option<&Value> {
        self.program
            .global_names
            .iter()
            .position(|n| n == name)
            .and_then(|i| self.globals.get(i))
    }

    pub fn is_const_global(&self, name: &str) -> bool {
        self.program
            .global_names
            .iter()
            .position(|n| n == name)
            .and_then(|i| self.program.global_consts.get(i))
            .copied()
            .unwrap_or(false)
    }

    /// Next scheduled timer wakeup timestamp in nanoseconds, if any timer is armed.
    pub fn next_timer_ns(&self) -> Option<u64> {
        self.armed_timers.values().copied().min()
    }

    /// Fire `on start` handlers and arm all periodic `on timer ... every ...` timers.
    pub fn on_start(&mut self, now_ns: u64) -> FbResult<Vec<BusFrame>> {
        self.emitted_buf.clear();
        // Arm periodic timers
        for th in &self.program.on_timer {
            if let Some(period_ns) = th.period_ns {
                self.armed_timers
                    .entry(th.name.clone())
                    .or_insert_with(|| now_ns.saturating_add(period_ns));
            }
        }
        let ctx = EventContext {
            now_ns,
            current_frame: None,
            current_signal_value: 0.0,
        };
        let chunks = self.program.on_start.clone();
        for chunk in &chunks {
            self.exec_chunk(chunk, &[], &ctx, 0)?;
        }
        Ok(std::mem::take(&mut self.emitted_buf))
    }

    /// Fire `on stop` handlers.
    pub fn on_stop(&mut self, now_ns: u64) -> FbResult<Vec<BusFrame>> {
        self.emitted_buf.clear();
        let ctx = EventContext {
            now_ns,
            current_frame: None,
            current_signal_value: 0.0,
        };
        let chunks = self.program.on_stop.clone();
        for chunk in &chunks {
            self.exec_chunk(chunk, &[], &ctx, 0)?;
        }
        Ok(std::mem::take(&mut self.emitted_buf))
    }

    /// Fire all timers whose scheduled due timestamp is `<= now_ns` in chronological order.
    pub fn poll_timers(&mut self, now_ns: u64) -> FbResult<Vec<BusFrame>> {
        let mut all_emitted = Vec::new();
        loop {
            // Find earliest due timer <= now_ns
            let due = self
                .armed_timers
                .iter()
                .filter(|&(_, &t)| t <= now_ns)
                .min_by_key(|&(name, &t)| (t, name.clone()))
                .map(|(name, &t)| (name.clone(), t));

            let Some((timer_name, fire_ns)) = due else {
                break;
            };
            self.armed_timers.remove(&timer_name);

            // Re-arm periodic timers before running handler (handler can cancel_timer if desired)
            let handlers: Vec<CompiledTimerHandler> = self
                .program
                .on_timer
                .iter()
                .filter(|h| h.name == timer_name)
                .cloned()
                .collect();

            for h in &handlers {
                if let Some(period_ns) = h.period_ns {
                    self.armed_timers
                        .insert(timer_name.clone(), fire_ns.saturating_add(period_ns));
                }
            }

            self.emitted_buf.clear();
            let ctx = EventContext {
                now_ns: fire_ns,
                current_frame: None,
                current_signal_value: 0.0,
            };
            for h in &handlers {
                self.exec_chunk(&h.chunk, &[], &ctx, 0)?;
            }
            all_emitted.append(&mut self.emitted_buf);
        }
        Ok(all_emitted)
    }

    /// Dispatch an observed `BusFrame` to matching `on message` and `on signal` handlers.
    pub fn on_frame(&mut self, frame: &BusFrame) -> FbResult<Vec<BusFrame>> {
        self.emitted_buf.clear();

        // Decode frame signals if DB is available
        let decoded = self
            .db
            .as_ref()
            .and_then(|db| fb_codec::decode_frame(db, frame).ok().flatten());

        let msg_name = decoded.as_ref().map(|d| d.message_name.clone());

        if let Some(dec) = &decoded {
            for sig in &dec.signals {
                let full = format!("{}.{}", dec.message_name, sig.name);
                self.signal_cache.insert(full, sig.physical);
                self.signal_cache.insert(sig.name.clone(), sig.physical);
            }
        }

        // Fire matching `on message` handlers
        let msg_handlers = self.program.on_message.clone();
        let msg_ctx = EventContext {
            now_ns: frame.timestamp_ns,
            current_frame: Some(frame.clone()),
            current_signal_value: 0.0,
        };
        for h in &msg_handlers {
            let matched = match &h.target {
                MessageTarget::Wildcard => true,
                MessageTarget::Id(id) => frame.id == *id,
                MessageTarget::Name(name) => msg_name.as_deref() == Some(name.as_str()),
            };
            if matched {
                self.exec_chunk(&h.chunk, &[], &msg_ctx, 0)?;
            }
        }

        // Fire matching `on signal` handlers
        if let Some(dec) = &decoded {
            let sig_handlers = self.program.on_signal.clone();
            for sig in &dec.signals {
                let full = format!("{}.{}", dec.message_name, sig.name);
                for h in &sig_handlers {
                    if h.path == full || h.path == sig.name {
                        let sig_ctx = EventContext {
                            now_ns: frame.timestamp_ns,
                            current_frame: Some(frame.clone()),
                            current_signal_value: sig.physical,
                        };
                        self.exec_chunk(&h.chunk, &[], &sig_ctx, 0)?;
                    }
                }
            }
        }

        Ok(std::mem::take(&mut self.emitted_buf))
    }

    /// Execute a full script lifecycle (`on_start`, interleaved timers + `frames`, `on_stop`)
    /// across `[0, duration_ms]` and return all frames emitted by the script.
    pub fn run_trace(&mut self, frames: &[BusFrame], duration_ms: u64) -> FbResult<Vec<BusFrame>> {
        let end_ns = duration_ms.saturating_mul(1_000_000);
        let mut emitted = self.on_start(0)?;

        for frame in frames {
            if frame.timestamp_ns > end_ns {
                break;
            }
            emitted.extend(self.poll_timers(frame.timestamp_ns)?);
            emitted.extend(self.on_frame(frame)?);
        }

        emitted.extend(self.poll_timers(end_ns)?);
        emitted.extend(self.on_stop(end_ns)?);
        Ok(emitted)
    }

    fn exec_chunk(
        &mut self,
        chunk: &Chunk,
        args: &[Value],
        ctx: &EventContext,
        depth: usize,
    ) -> FbResult<Value> {
        let mut fuel = self.config.max_steps_per_event;
        self.exec_chunk_with_fuel(chunk, args, ctx, depth, &mut fuel)
    }

    fn exec_chunk_with_fuel(
        &mut self,
        chunk: &Chunk,
        args: &[Value],
        ctx: &EventContext,
        depth: usize,
        fuel: &mut u64,
    ) -> FbResult<Value> {
        if depth > self.config.max_call_depth {
            return Err(FbError::Simulation(format!(
                "FBS VM max call depth ({}) exceeded",
                self.config.max_call_depth
            )));
        }

        let mut locals = vec![Value::Null; chunk.local_count.max(args.len())];
        for (i, a) in args.iter().enumerate() {
            locals[i] = a.clone();
        }
        let mut stack: Vec<Value> = Vec::with_capacity(32);
        let mut ip = 0usize;

        while ip < chunk.code.len() {
            if *fuel == 0 {
                return Err(FbError::Simulation(format!(
                    "FBS VM fuel limit ({}) exhausted (possible infinite loop)",
                    self.config.max_steps_per_event
                )));
            }
            *fuel -= 1;
            self.total_steps_executed += 1;

            let op = &chunk.code[ip];
            ip += 1;

            match op {
                Op::PushConst(idx) => {
                    stack.push(chunk.consts[*idx as usize].clone());
                }
                Op::LoadLocal(slot) => {
                    stack.push(locals[*slot as usize].clone());
                }
                Op::StoreLocal(slot) => {
                    let v = stack.last().cloned().unwrap_or(Value::Null);
                    locals[*slot as usize] = v;
                }
                Op::LoadGlobal(idx) => {
                    stack.push(self.globals[*idx as usize].clone());
                }
                Op::StoreGlobal(idx) => {
                    let v = stack.last().cloned().unwrap_or(Value::Null);
                    self.globals[*idx as usize] = v;
                }
                Op::Pop => {
                    stack.pop();
                }
                Op::Add => {
                    let b = stack.pop().unwrap_or(Value::Null);
                    let a = stack.pop().unwrap_or(Value::Null);
                    let res = match (a, b) {
                        (Value::Int(x), Value::Int(y)) => Value::Int(x.wrapping_add(y)),
                        (Value::Str(x), y) => Value::Str(format!("{x}{}", y.to_display_string())),
                        (x, Value::Str(y)) => Value::Str(format!("{}{y}", x.to_display_string())),
                        (x, y) => Value::Float(x.as_f64()? + y.as_f64()?),
                    };
                    stack.push(res);
                }
                Op::Sub => {
                    let b = stack.pop().unwrap_or(Value::Null);
                    let a = stack.pop().unwrap_or(Value::Null);
                    let res = match (a, b) {
                        (Value::Int(x), Value::Int(y)) => Value::Int(x.wrapping_sub(y)),
                        (x, y) => Value::Float(x.as_f64()? - y.as_f64()?),
                    };
                    stack.push(res);
                }
                Op::Mul => {
                    let b = stack.pop().unwrap_or(Value::Null);
                    let a = stack.pop().unwrap_or(Value::Null);
                    let res = match (a, b) {
                        (Value::Int(x), Value::Int(y)) => Value::Int(x.wrapping_mul(y)),
                        (x, y) => Value::Float(x.as_f64()? * y.as_f64()?),
                    };
                    stack.push(res);
                }
                Op::Div => {
                    let b = stack.pop().unwrap_or(Value::Null);
                    let a = stack.pop().unwrap_or(Value::Null);
                    let res = match (a, b) {
                        (Value::Int(x), Value::Int(y)) => {
                            if y == 0 {
                                return Err(FbError::Simulation("FBS division by zero".into()));
                            }
                            Value::Int(x.wrapping_div(y))
                        }
                        (x, y) => {
                            let d = y.as_f64()?;
                            if d == 0.0 {
                                return Err(FbError::Simulation("FBS division by zero".into()));
                            }
                            Value::Float(x.as_f64()? / d)
                        }
                    };
                    stack.push(res);
                }
                Op::Mod => {
                    let b = stack.pop().unwrap_or(Value::Null);
                    let a = stack.pop().unwrap_or(Value::Null);
                    let res = match (a, b) {
                        (Value::Int(x), Value::Int(y)) => {
                            if y == 0 {
                                return Err(FbError::Simulation("FBS modulo by zero".into()));
                            }
                            Value::Int(x.wrapping_rem(y))
                        }
                        (x, y) => {
                            let d = y.as_f64()?;
                            if d == 0.0 {
                                return Err(FbError::Simulation("FBS modulo by zero".into()));
                            }
                            Value::Float(x.as_f64()? % d)
                        }
                    };
                    stack.push(res);
                }
                Op::BitAnd => {
                    let b = stack.pop().unwrap_or(Value::Null).as_i64()?;
                    let a = stack.pop().unwrap_or(Value::Null).as_i64()?;
                    stack.push(Value::Int(a & b));
                }
                Op::BitOr => {
                    let b = stack.pop().unwrap_or(Value::Null).as_i64()?;
                    let a = stack.pop().unwrap_or(Value::Null).as_i64()?;
                    stack.push(Value::Int(a | b));
                }
                Op::BitXor => {
                    let b = stack.pop().unwrap_or(Value::Null).as_i64()?;
                    let a = stack.pop().unwrap_or(Value::Null).as_i64()?;
                    stack.push(Value::Int(a ^ b));
                }
                Op::Shl => {
                    let b = stack.pop().unwrap_or(Value::Null).as_i64()?;
                    let a = stack.pop().unwrap_or(Value::Null).as_i64()?;
                    stack.push(Value::Int(a.wrapping_shl((b & 63) as u32)));
                }
                Op::Shr => {
                    let b = stack.pop().unwrap_or(Value::Null).as_i64()?;
                    let a = stack.pop().unwrap_or(Value::Null).as_i64()?;
                    stack.push(Value::Int(a.wrapping_shr((b & 63) as u32)));
                }
                Op::BitNot => {
                    let a = stack.pop().unwrap_or(Value::Null).as_i64()?;
                    stack.push(Value::Int(!a));
                }
                Op::Neg => {
                    let a = stack.pop().unwrap_or(Value::Null);
                    let res = match a {
                        Value::Int(x) => Value::Int(x.wrapping_neg()),
                        other => Value::Float(-other.as_f64()?),
                    };
                    stack.push(res);
                }
                Op::Not => {
                    let a = stack.pop().unwrap_or(Value::Null);
                    stack.push(Value::Bool(!a.is_truthy()));
                }
                Op::Eq => {
                    let b = stack.pop().unwrap_or(Value::Null);
                    let a = stack.pop().unwrap_or(Value::Null);
                    stack.push(Value::Bool(values_equal(&a, &b)));
                }
                Op::Ne => {
                    let b = stack.pop().unwrap_or(Value::Null);
                    let a = stack.pop().unwrap_or(Value::Null);
                    stack.push(Value::Bool(!values_equal(&a, &b)));
                }
                Op::Lt | Op::Le | Op::Gt | Op::Ge => {
                    let b = stack.pop().unwrap_or(Value::Null);
                    let a = stack.pop().unwrap_or(Value::Null);
                    let ord = compare_values(&a, &b)?;
                    let res = match op {
                        Op::Lt => ord < 0,
                        Op::Le => ord <= 0,
                        Op::Gt => ord > 0,
                        Op::Ge => ord >= 0,
                        _ => unreachable!(),
                    };
                    stack.push(Value::Bool(res));
                }
                Op::Jump(target) => {
                    ip = *target;
                }
                Op::JumpIfFalse(target) => {
                    let v = stack.pop().unwrap_or(Value::Null);
                    if !v.is_truthy() {
                        ip = *target;
                    }
                }
                Op::JumpIfFalsePeek(target) => {
                    let truthy = stack.last().map(|v| v.is_truthy()).unwrap_or(false);
                    if !truthy {
                        ip = *target;
                    }
                }
                Op::JumpIfTruePeek(target) => {
                    let truthy = stack.last().map(|v| v.is_truthy()).unwrap_or(false);
                    if truthy {
                        ip = *target;
                    }
                }
                Op::CallUser { fn_idx, argc } => {
                    let n = *argc as usize;
                    let split = stack.len().saturating_sub(n);
                    let call_args: Vec<Value> = stack.drain(split..).collect();
                    let fn_chunk = self.program.functions[*fn_idx as usize].chunk.clone();
                    let ret =
                        self.exec_chunk_with_fuel(&fn_chunk, &call_args, ctx, depth + 1, fuel)?;
                    stack.push(ret);
                }
                Op::CallBuiltin { name, argc } => {
                    let n = *argc as usize;
                    let split = stack.len().saturating_sub(n);
                    let call_args: Vec<Value> = stack.drain(split..).collect();
                    let ret = self.call_builtin(name, &call_args, ctx)?;
                    stack.push(ret);
                }
                Op::Return => {
                    return Ok(stack.pop().unwrap_or(Value::Null));
                }
            }
        }
        Ok(Value::Null)
    }

    fn call_builtin(&mut self, name: &str, args: &[Value], ctx: &EventContext) -> FbResult<Value> {
        match name {
            "now_ms" => Ok(Value::Float(ctx.now_ns as f64 / 1_000_000.0)),
            "now_ns" => Ok(Value::Int(ctx.now_ns as i64)),
            "this_id" => Ok(Value::Int(
                ctx.current_frame.as_ref().map(|f| f.id as i64).unwrap_or(0),
            )),
            "this_dlc" => Ok(Value::Int(
                ctx.current_frame
                    .as_ref()
                    .map(|f| f.len as i64)
                    .unwrap_or(0),
            )),
            "this_channel" => Ok(Value::Int(
                ctx.current_frame
                    .as_ref()
                    .map(|f| f.channel as i64)
                    .unwrap_or(0),
            )),
            "this_byte" => {
                let idx = args.first().map(|v| v.as_i64()).transpose()?.unwrap_or(0);
                let byte = if idx >= 0 {
                    ctx.current_frame
                        .as_ref()
                        .and_then(|f| f.payload().get(idx as usize).copied())
                        .unwrap_or(0)
                } else {
                    0
                };
                Ok(Value::Int(byte as i64))
            }
            "this_signal" => Ok(Value::Float(ctx.current_signal_value)),
            "set_byte" => {
                if args.len() < 2 {
                    return Err(FbError::Simulation(
                        "set_byte(idx, val) requires 2 arguments".into(),
                    ));
                }
                let idx = args[0].as_i64()? as usize;
                let val = (args[1].as_i64()? & 0xFF) as u8;
                let staged = self.staged_msgs.entry("__default__".into()).or_default();
                if idx < 64 {
                    staged.data[idx] = val;
                    if idx + 1 > staged.len as usize {
                        staged.len = (idx + 1) as u8;
                    }
                    if staged.len > 8 {
                        staged.fd = true;
                    }
                }
                self.default_bytes_dirty = true;
                Ok(Value::Null)
            }
            "set_msg_byte" => {
                if args.len() < 3 {
                    return Err(FbError::Simulation(
                        "set_msg_byte(msg, idx, val) requires 3 arguments".into(),
                    ));
                }
                let key = self.normalize_msg_key(&args[0]);
                let idx = args[1].as_i64()? as usize;
                let val = (args[2].as_i64()? & 0xFF) as u8;
                let staged = self.ensure_staged(&key, &args[0]);
                if idx < 64 {
                    staged.data[idx] = val;
                    if idx + 1 > staged.len as usize {
                        staged.len = (idx + 1) as u8;
                    }
                    if staged.len > 8 {
                        staged.fd = true;
                    }
                }
                Ok(Value::Null)
            }
            "set_msg_dlc" => {
                if args.len() < 2 {
                    return Err(FbError::Simulation(
                        "set_msg_dlc(msg, dlc) requires 2 arguments".into(),
                    ));
                }
                let key = self.normalize_msg_key(&args[0]);
                let dlc = (args[1].as_i64()?.clamp(0, 64)) as u8;
                let staged = self.ensure_staged(&key, &args[0]);
                staged.len = dlc;
                if dlc > 8 {
                    staged.fd = true;
                }
                Ok(Value::Null)
            }
            "get_signal" => {
                let path = match args.len() {
                    1 => args[0].to_display_string(),
                    2 => format!(
                        "{}.{}",
                        args[0].to_display_string(),
                        args[1].to_display_string()
                    ),
                    _ => {
                        return Err(FbError::Simulation(
                            "get_signal expects (\"Msg.Sig\") or (\"Msg\", \"Sig\")".into(),
                        ));
                    }
                };
                Ok(Value::Float(
                    self.signal_cache.get(&path).copied().unwrap_or(0.0),
                ))
            }
            "set_signal" => {
                let (msg_name, sig_name, val) = match args.len() {
                    2 => {
                        let path = args[0].to_display_string();
                        let (m, s) = path.split_once('.').ok_or_else(|| {
                            FbError::Simulation(format!(
                                "set_signal path '{path}' must be 'Msg.Sig'"
                            ))
                        })?;
                        (m.to_string(), s.to_string(), args[1].as_f64()?)
                    }
                    3 => (
                        args[0].to_display_string(),
                        args[1].to_display_string(),
                        args[2].as_f64()?,
                    ),
                    _ => {
                        return Err(FbError::Simulation(
                            "set_signal expects (\"Msg\", \"Sig\", val) or (\"Msg.Sig\", val)"
                                .into(),
                        ));
                    }
                };
                self.signal_cache
                    .insert(format!("{msg_name}.{sig_name}"), val);
                self.signal_cache.insert(sig_name.clone(), val);

                let msg_def = self
                    .db
                    .as_ref()
                    .and_then(|db| db.find_message_by_name(&msg_name).cloned());
                if let Some(m) = msg_def {
                    let staged =
                        self.staged_msgs
                            .entry(msg_name.clone())
                            .or_insert_with(|| StagedMessage {
                                id: m.id,
                                extended: m.extended,
                                fd: m.is_fd || m.dlc > 8,
                                len: m.dlc.min(64),
                                data: [0u8; 64],
                            });
                    if let Some(sig) = m.signal(&sig_name) {
                        let len = (staged.len as usize).min(64);
                        fb_codec::encode_signal(&mut staged.data[..len], sig, val)?;
                    }
                }
                Ok(Value::Null)
            }
            "output" => {
                if self.emitted_buf.len() >= self.config.max_tx_per_event {
                    return Err(FbError::Simulation(format!(
                        "FBS max_tx_per_event ({}) exceeded",
                        self.config.max_tx_per_event
                    )));
                }
                let frame = if let Some(arg) = args.first() {
                    self.build_output_frame(arg, ctx.now_ns)?
                } else {
                    let staged = self
                        .staged_msgs
                        .get("__default__")
                        .cloned()
                        .unwrap_or_default();
                    let id = if staged.id != 0 {
                        staged.id
                    } else {
                        ctx.current_frame.as_ref().map(|f| f.id).unwrap_or(0)
                    };
                    let mut f = if staged.fd || staged.len > 8 {
                        BusFrame::can_fd(
                            ctx.now_ns,
                            self.config.channel,
                            id,
                            staged.extended,
                            true,
                            &staged.data[..(staged.len as usize).min(64)],
                        )
                    } else {
                        BusFrame::can(
                            ctx.now_ns,
                            self.config.channel,
                            id,
                            &staged.data[..(staged.len as usize).min(8)],
                        )
                    };
                    f.dir = FrameDir::Tx;
                    f
                };
                self.emitted_buf.push(frame);
                Ok(Value::Null)
            }
            "send_raw" | "send_raw_ext" | "send_raw_fd" => {
                if args.is_empty() {
                    return Err(FbError::Simulation(format!(
                        "{name} requires at least a CAN ID argument"
                    )));
                }
                if self.emitted_buf.len() >= self.config.max_tx_per_event {
                    return Err(FbError::Simulation(format!(
                        "FBS max_tx_per_event ({}) exceeded",
                        self.config.max_tx_per_event
                    )));
                }
                let id = args[0].as_i64()? as u32;
                let mut payload = Vec::with_capacity(args.len().saturating_sub(1).min(64));
                for b in args.iter().skip(1).take(64) {
                    payload.push((b.as_i64()? & 0xFF) as u8);
                }
                let mut frame = if name == "send_raw_fd" || payload.len() > 8 {
                    BusFrame::can_fd(
                        ctx.now_ns,
                        self.config.channel,
                        id,
                        name == "send_raw_ext" || id > 0x7FF,
                        true,
                        &payload,
                    )
                } else if name == "send_raw_ext" || id > 0x7FF {
                    BusFrame::can_ext(ctx.now_ns, self.config.channel, id, &payload)
                } else {
                    BusFrame::can(ctx.now_ns, self.config.channel, id, &payload)
                };
                frame.dir = FrameDir::Tx;
                self.emitted_buf.push(frame);
                Ok(Value::Null)
            }
            "set_timer" => {
                if args.len() < 2 {
                    return Err(FbError::Simulation(
                        "set_timer(name, delay_ms) requires 2 arguments".into(),
                    ));
                }
                let timer_name = args[0].to_display_string();
                let delay_ms = args[1].as_f64()?.max(0.0);
                let delay_ns = (delay_ms * 1_000_000.0).round() as u64;
                self.armed_timers
                    .insert(timer_name, ctx.now_ns.saturating_add(delay_ns.max(1)));
                Ok(Value::Null)
            }
            "cancel_timer" => {
                if let Some(a) = args.first() {
                    self.armed_timers.remove(&a.to_display_string());
                }
                Ok(Value::Null)
            }
            "abs" => {
                let a = args
                    .first()
                    .ok_or_else(|| FbError::Simulation("abs(x) requires 1 argument".into()))?;
                match a {
                    Value::Int(i) => Ok(Value::Int(i.wrapping_abs())),
                    other => Ok(Value::Float(other.as_f64()?.abs())),
                }
            }
            "min" => {
                if args.len() < 2 {
                    return Err(FbError::Simulation("min(a, b) requires 2 arguments".into()));
                }
                match (&args[0], &args[1]) {
                    (Value::Int(a), Value::Int(b)) => Ok(Value::Int((*a).min(*b))),
                    (a, b) => Ok(Value::Float(a.as_f64()?.min(b.as_f64()?))),
                }
            }
            "max" => {
                if args.len() < 2 {
                    return Err(FbError::Simulation("max(a, b) requires 2 arguments".into()));
                }
                match (&args[0], &args[1]) {
                    (Value::Int(a), Value::Int(b)) => Ok(Value::Int((*a).max(*b))),
                    (a, b) => Ok(Value::Float(a.as_f64()?.max(b.as_f64()?))),
                }
            }
            "clamp" => {
                if args.len() < 3 {
                    return Err(FbError::Simulation(
                        "clamp(x, lo, hi) requires 3 arguments".into(),
                    ));
                }
                let x = args[0].as_f64()?;
                let lo = args[1].as_f64()?;
                let hi = args[2].as_f64()?;
                Ok(Value::Float(x.clamp(lo, hi)))
            }
            "sin" => Ok(Value::Float(
                args.first()
                    .map(|v| v.as_f64())
                    .transpose()?
                    .unwrap_or(0.0)
                    .sin(),
            )),
            "cos" => Ok(Value::Float(
                args.first()
                    .map(|v| v.as_f64())
                    .transpose()?
                    .unwrap_or(0.0)
                    .cos(),
            )),
            "sqrt" => Ok(Value::Float(
                args.first()
                    .map(|v| v.as_f64())
                    .transpose()?
                    .unwrap_or(0.0)
                    .max(0.0)
                    .sqrt(),
            )),
            "floor" => Ok(Value::Float(
                args.first()
                    .map(|v| v.as_f64())
                    .transpose()?
                    .unwrap_or(0.0)
                    .floor(),
            )),
            "ceil" => Ok(Value::Float(
                args.first()
                    .map(|v| v.as_f64())
                    .transpose()?
                    .unwrap_or(0.0)
                    .ceil(),
            )),
            "round" => Ok(Value::Float(
                args.first()
                    .map(|v| v.as_f64())
                    .transpose()?
                    .unwrap_or(0.0)
                    .round(),
            )),
            "str" => Ok(Value::Str(
                args.first()
                    .map(|v| v.to_display_string())
                    .unwrap_or_default(),
            )),
            "int" => Ok(Value::Int(
                args.first().map(|v| v.as_i64()).transpose()?.unwrap_or(0),
            )),
            "float" => Ok(Value::Float(
                args.first().map(|v| v.as_f64()).transpose()?.unwrap_or(0.0),
            )),
            "hex" => {
                let n = args.first().map(|v| v.as_i64()).transpose()?.unwrap_or(0);
                Ok(Value::Str(format!("0x{:X}", n)))
            }
            "log" => {
                let line = format_log_args(args);
                if self.logs.len() < self.config.max_logs {
                    self.logs.push(line);
                }
                Ok(Value::Null)
            }
            "assert" => {
                if args.is_empty() {
                    return Err(FbError::Simulation(
                        "assert(cond, msg?) requires at least 1 argument".into(),
                    ));
                }
                let ok = args[0].is_truthy();
                if ok {
                    self.assertions_passed += 1;
                } else {
                    self.assertions_failed += 1;
                    let msg = args
                        .get(1)
                        .map(|v| v.to_display_string())
                        .unwrap_or_else(|| "assertion failed".to_string());
                    if self.logs.len() < self.config.max_logs {
                        self.logs.push(format!("ASSERT FAIL: {msg}"));
                    }
                }
                Ok(Value::Bool(ok))
            }
            other => Err(FbError::Simulation(format!(
                "unknown FBS function '{other}'"
            ))),
        }
    }

    fn normalize_msg_key(&self, arg: &Value) -> String {
        match arg {
            Value::Int(id) => format!("0x{:X}", *id as u32),
            Value::Str(s) => s.clone(),
            other => other.to_display_string(),
        }
    }

    fn ensure_staged(&mut self, key: &str, arg: &Value) -> &mut StagedMessage {
        let resolved: Option<MessageDef> = self.db.as_ref().and_then(|db| match arg {
            Value::Int(id) => db.find_message_by_id_any(*id as u32).cloned(),
            Value::Str(name) => db.find_message_by_name(name).cloned(),
            _ => None,
        });
        let raw_id = match arg {
            Value::Int(id) => Some(*id as u32),
            Value::Str(s) => parse_hex_or_dec_id(s),
            _ => None,
        };
        self.staged_msgs.entry(key.to_string()).or_insert_with(|| {
            if let Some(m) = resolved {
                StagedMessage {
                    id: m.id,
                    extended: m.extended,
                    fd: m.is_fd || m.dlc > 8,
                    len: m.dlc.min(64),
                    data: [0u8; 64],
                }
            } else {
                let id = raw_id.unwrap_or(0);
                StagedMessage {
                    id,
                    extended: id > 0x7FF,
                    fd: false,
                    len: 8,
                    data: [0u8; 64],
                }
            }
        })
    }

    fn build_output_frame(&mut self, arg: &Value, now_ns: u64) -> FbResult<BusFrame> {
        let key = self.normalize_msg_key(arg);
        let msg_def: Option<MessageDef> = self.db.as_ref().and_then(|db| match arg {
            Value::Int(id) => db.find_message_by_id_any(*id as u32).cloned(),
            Value::Str(name) => db.find_message_by_name(name).cloned().or_else(|| {
                parse_hex_or_dec_id(name).and_then(|id| db.find_message_by_id_any(id).cloned())
            }),
            _ => None,
        });

        let mut staged = self.ensure_staged(&key, arg).clone();
        if self.default_bytes_dirty
            && let Some(def) = self.staged_msgs.get("__default__").cloned()
        {
            staged.data = def.data;
            if msg_def.is_none() {
                staged.len = def.len;
                staged.fd = def.fd || def.len > 8;
            }
            self.default_bytes_dirty = false;
        }
        if let Some(m) = &msg_def {
            staged.id = m.id;
            staged.extended = m.extended;
            if m.is_fd || m.dlc > 8 {
                staged.fd = true;
            }
            if staged.len == 0 {
                staged.len = m.dlc.min(64);
            }
            if self.config.enable_e2e
                && let Some(e2e_cfg) = &m.e2e
            {
                let cnt = *self.tx_counters.get(&m.id).unwrap_or(&0);
                let modulo = e2e::counter_modulo(e2e_cfg.profile);
                self.tx_counters.insert(m.id, (cnt + 1) % modulo);
                let len = (staged.len as usize).min(64);
                e2e::protect_payload(&mut staged.data[..len], e2e_cfg, cnt);
            }
        }

        let len = (staged.len as usize).min(64);
        let mut frame = if staged.fd || len > 8 {
            BusFrame::can_fd(
                now_ns,
                self.config.channel,
                staged.id,
                staged.extended,
                true,
                &staged.data[..len],
            )
        } else if staged.extended {
            BusFrame::can_ext(now_ns, self.config.channel, staged.id, &staged.data[..len])
        } else {
            BusFrame::can(now_ns, self.config.channel, staged.id, &staged.data[..len])
        };
        frame.dir = FrameDir::Tx;
        Ok(frame)
    }
}

fn parse_hex_or_dec_id(s: &str) -> Option<u32> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Int(x), Value::Int(y)) => x == y,
        (Value::Float(x), Value::Float(y)) => (x - y).abs() <= 1e-12 || x == y,
        (Value::Int(x), Value::Float(y)) => ((*x as f64) - y).abs() <= 1e-12,
        (Value::Float(x), Value::Int(y)) => (x - (*y as f64)).abs() <= 1e-12,
        (Value::Str(x), Value::Str(y)) => x == y,
        _ => false,
    }
}

fn compare_values(a: &Value, b: &Value) -> FbResult<i8> {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => Ok(if x < y {
            -1
        } else if x > y {
            1
        } else {
            0
        }),
        (Value::Str(x), Value::Str(y)) => Ok(if x < y {
            -1
        } else if x > y {
            1
        } else {
            0
        }),
        _ => {
            let x = a.as_f64()?;
            let y = b.as_f64()?;
            Ok(if x < y {
                -1
            } else if x > y {
                1
            } else {
                0
            })
        }
    }
}

/// Format `log(...)` supporting both plain concatenation and printf-style `%d/%x/%X/%f/%s`
/// (ensuring Vector CAPL `write("...", ...)` calls render cleanly!).
fn format_log_args(args: &[Value]) -> String {
    if args.is_empty() {
        return String::new();
    }
    if args.len() == 1 {
        return args[0].to_display_string();
    }
    if let Value::Str(fmt) = &args[0]
        && fmt.contains('%')
    {
        let mut out = String::new();
        let bytes = fmt.as_bytes();
        let mut i = 0usize;
        let mut arg_idx = 1usize;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 1 < bytes.len() {
                if bytes[i + 1] == b'%' {
                    out.push('%');
                    i += 2;
                    continue;
                }
                let mut j = i + 1;
                let mut precision: Option<usize> = None;
                // Parse optional width/flags and `.precision`
                while j < bytes.len()
                    && (bytes[j].is_ascii_digit() || bytes[j] == b'-' || bytes[j] == b'+')
                {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'.' {
                    j += 1;
                    let p_start = j;
                    while j < bytes.len() && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                    precision = fmt[p_start..j].parse::<usize>().ok();
                }
                if j < bytes.len() {
                    let spec = bytes[j];
                    let val = args.get(arg_idx);
                    arg_idx += 1;
                    match spec {
                        b'd' | b'i' | b'u' => {
                            let n = val.and_then(|v| v.as_i64().ok()).unwrap_or(0);
                            out.push_str(&n.to_string());
                        }
                        b'x' => {
                            let n = val.and_then(|v| v.as_i64().ok()).unwrap_or(0);
                            out.push_str(&format!("{:x}", n));
                        }
                        b'X' => {
                            let n = val.and_then(|v| v.as_i64().ok()).unwrap_or(0);
                            out.push_str(&format!("{:X}", n));
                        }
                        b'f' | b'g' => {
                            let f = val.and_then(|v| v.as_f64().ok()).unwrap_or(0.0);
                            if let Some(p) = precision {
                                out.push_str(&format!("{f:.p$}"));
                            } else {
                                out.push_str(&format!("{f:.2}"));
                            }
                        }
                        b's' => {
                            if let Some(v) = val {
                                out.push_str(&v.to_display_string());
                            }
                        }
                        _ => {
                            out.push('%');
                            out.push(spec as char);
                        }
                    }
                    i = j + 1;
                    continue;
                }
            }
            let ch = fmt[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        return out;
    }
    args.iter()
        .map(|v| v.to_display_string())
        .collect::<Vec<_>>()
        .join(" ")
}

//! Recursive-descent parser and lexer for Fieldbench Signal Temporal Logic (STL / MTL).
//!
//! Features:
//! - Exact `(line, col)` error reporting for every lexical and syntax error.
//! - Zero exponential backtracking on nested parentheses.
//! - Hard recursion depth cap (`MAX_PARSE_DEPTH`) to guarantee stack safety under fuzzing.
//! - Full support for signal references, arithmetic, derivatives, comparisons, edge predicates,
//!   bus/protocol built-ins, boolean connectives, and bounded/unbounded future & past temporal ops.

use crate::stl_ast::{ArithOp, CmpOp, Expr, Formula, SignalRef, TimeInterval};
use fb_core::{FbError, FbResult};
use std::fmt;

const MAX_PARSE_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub col: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}, col {}: {}", self.line, self.col, self.message)
    }
}

impl std::error::Error for ParseError {}

impl From<ParseError> for FbError {
    fn from(e: ParseError) -> Self {
        FbError::Parse {
            format: "stl".to_string(),
            line: e.line,
            message: format!("col {}: {}", e.col, e.message),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum TokenKind {
    // Literals & identifiers
    Number(f64),
    HexInt(u64),
    DurationNs(u64),
    Str(String),
    Ident(String),

    // Keywords
    KwTrue,
    KwFalse,
    KwNot,
    KwAnd,
    KwOr,
    KwImplies,
    KwAlways,
    KwEventually,
    KwUntil,
    KwSince,
    KwHistorically,
    KwOnce,
    KwRise,
    KwFall,
    KwAbs,
    KwMin,
    KwMax,
    KwDeriv,
    KwCycleJitter,
    KwCyclePeriod,
    KwBusLoad,
    KwFramePresent,
    KwFrameCount,
    KwAliveOk,

    // Operators & punctuation
    Arrow, // ->
    AmpAmp,
    PipePipe,
    Bang,
    Le,
    Ge,
    EqEq,
    BangEq,
    Lt,
    Gt,
    Plus,
    Minus,
    Star,
    Slash,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Dot,
    Eof,
}

impl TokenKind {
    fn as_field_name(&self) -> Option<&str> {
        match self {
            Self::Ident(s) => Some(s.as_str()),
            Self::KwTrue => Some("true"),
            Self::KwFalse => Some("false"),
            Self::KwNot => Some("not"),
            Self::KwAnd => Some("and"),
            Self::KwOr => Some("or"),
            Self::KwImplies => Some("implies"),
            Self::KwAlways => Some("always"),
            Self::KwEventually => Some("eventually"),
            Self::KwUntil => Some("until"),
            Self::KwSince => Some("since"),
            Self::KwHistorically => Some("historically"),
            Self::KwOnce => Some("once"),
            Self::KwRise => Some("rise"),
            Self::KwFall => Some("fall"),
            Self::KwAbs => Some("abs"),
            Self::KwMin => Some("min"),
            Self::KwMax => Some("max"),
            Self::KwDeriv => Some("deriv"),
            Self::KwCycleJitter => Some("cycle_jitter"),
            Self::KwCyclePeriod => Some("cycle_period"),
            Self::KwBusLoad => Some("bus_load"),
            Self::KwFramePresent => Some("frame_present"),
            Self::KwFrameCount => Some("frame_count"),
            Self::KwAliveOk => Some("alive_ok"),
            _ => None,
        }
    }

    fn is_expr_continuation(&self) -> bool {
        matches!(
            self,
            Self::Plus
                | Self::Minus
                | Self::Star
                | Self::Slash
                | Self::Lt
                | Self::Le
                | Self::Gt
                | Self::Ge
                | Self::EqEq
                | Self::BangEq
        )
    }
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    span: Span,
}

struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> Lexer<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.src.get(self.pos + offset).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.src.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn span(&self) -> Span {
        Span {
            line: self.line,
            col: self.col,
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), ParseError> {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            match (self.peek(), self.peek_at(1)) {
                (Some(b'/'), Some(b'/')) | (Some(b'#'), _) => {
                    while let Some(b) = self.bump() {
                        if b == b'\n' {
                            break;
                        }
                    }
                }
                (Some(b'/'), Some(b'*')) => {
                    let start = self.span();
                    self.bump();
                    self.bump();
                    let mut closed = false;
                    while let Some(b) = self.bump() {
                        if b == b'*' && self.peek() == Some(b'/') {
                            self.bump();
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return Err(ParseError {
                            line: start.line,
                            col: start.col,
                            message: "unterminated block comment".to_string(),
                        });
                    }
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn tokenize(mut self) -> Result<Vec<Token>, ParseError> {
        let mut tokens = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            let span = self.span();
            let Some(b) = self.peek() else {
                tokens.push(Token {
                    kind: TokenKind::Eof,
                    span,
                });
                break;
            };

            if b.is_ascii_digit() {
                tokens.push(self.lex_number_or_duration()?);
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                tokens.push(self.lex_ident_or_keyword());
                continue;
            }
            if b == b'"' {
                tokens.push(self.lex_string()?);
                continue;
            }

            let kind = match (b, self.peek_at(1)) {
                (b'-', Some(b'>')) => {
                    self.bump();
                    self.bump();
                    TokenKind::Arrow
                }
                (b'&', Some(b'&')) => {
                    self.bump();
                    self.bump();
                    TokenKind::AmpAmp
                }
                (b'|', Some(b'|')) => {
                    self.bump();
                    self.bump();
                    TokenKind::PipePipe
                }
                (b'<', Some(b'=')) => {
                    self.bump();
                    self.bump();
                    TokenKind::Le
                }
                (b'>', Some(b'=')) => {
                    self.bump();
                    self.bump();
                    TokenKind::Ge
                }
                (b'=', Some(b'=')) => {
                    self.bump();
                    self.bump();
                    TokenKind::EqEq
                }
                (b'!', Some(b'=')) => {
                    self.bump();
                    self.bump();
                    TokenKind::BangEq
                }
                (b'!', _) => {
                    self.bump();
                    TokenKind::Bang
                }
                (b'<', _) => {
                    self.bump();
                    TokenKind::Lt
                }
                (b'>', _) => {
                    self.bump();
                    TokenKind::Gt
                }
                (b'+', _) => {
                    self.bump();
                    TokenKind::Plus
                }
                (b'-', _) => {
                    self.bump();
                    TokenKind::Minus
                }
                (b'*', _) => {
                    self.bump();
                    TokenKind::Star
                }
                (b'/', _) => {
                    self.bump();
                    TokenKind::Slash
                }
                (b'(', _) => {
                    self.bump();
                    TokenKind::LParen
                }
                (b')', _) => {
                    self.bump();
                    TokenKind::RParen
                }
                (b'[', _) => {
                    self.bump();
                    TokenKind::LBracket
                }
                (b']', _) => {
                    self.bump();
                    TokenKind::RBracket
                }
                (b',', _) => {
                    self.bump();
                    TokenKind::Comma
                }
                (b'.', _) => {
                    self.bump();
                    TokenKind::Dot
                }
                _ => {
                    let ch = std::str::from_utf8(&self.src[self.pos..])
                        .ok()
                        .and_then(|s| s.chars().next())
                        .map(|c| format!("'{c}'"))
                        .unwrap_or_else(|| format!("byte 0x{b:02X}"));
                    return Err(ParseError {
                        line: span.line,
                        col: span.col,
                        message: format!("unexpected character {ch}"),
                    });
                }
            };
            tokens.push(Token { kind, span });
        }
        Ok(tokens)
    }

    fn lex_number_or_duration(&mut self) -> Result<Token, ParseError> {
        let span = self.span();
        // Hex integer literal: 0x... / 0X...
        if self.peek() == Some(b'0') && matches!(self.peek_at(1), Some(b'x' | b'X')) {
            self.bump();
            self.bump();
            let start = self.pos;
            while let Some(c) = self.peek() {
                if c.is_ascii_hexdigit() {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.pos == start {
                return Err(ParseError {
                    line: span.line,
                    col: span.col,
                    message: "expected hex digits after '0x'".to_string(),
                });
            }
            let digits = std::str::from_utf8(&self.src[start..self.pos]).unwrap_or("");
            let val = u64::from_str_radix(digits, 16).map_err(|_| ParseError {
                line: span.line,
                col: span.col,
                message: format!("hex integer overflow: 0x{digits}"),
            })?;
            return Ok(Token {
                kind: TokenKind::HexInt(val),
                span,
            });
        }

        let start = self.pos;
        while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
            self.bump();
        }
        if self.peek() == Some(b'.') && matches!(self.peek_at(1), Some(c) if c.is_ascii_digit()) {
            self.bump();
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.bump();
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let exp_valid = match self.peek_at(1) {
                Some(c) if c.is_ascii_digit() => true,
                Some(b'+' | b'-') => matches!(self.peek_at(2), Some(c) if c.is_ascii_digit()),
                _ => false,
            };
            if exp_valid {
                self.bump();
                if matches!(self.peek(), Some(b'+' | b'-')) {
                    self.bump();
                }
                while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                    self.bump();
                }
            }
        }

        let num_str = std::str::from_utf8(&self.src[start..self.pos]).unwrap_or("");
        let val: f64 = num_str.parse().map_err(|_| ParseError {
            line: span.line,
            col: span.col,
            message: format!("invalid numeric literal '{num_str}'"),
        })?;
        if !val.is_finite() {
            return Err(ParseError {
                line: span.line,
                col: span.col,
                message: format!("non-finite numeric literal '{num_str}'"),
            });
        }

        // Check for optional time unit suffix (ns, us, ms, s)
        if matches!(self.peek(), Some(c) if c.is_ascii_alphabetic()) {
            let u_start = self.pos;
            while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == b'_') {
                self.bump();
            }
            let unit = std::str::from_utf8(&self.src[u_start..self.pos]).unwrap_or("");
            let scale: f64 = match unit {
                "ns" => 1.0,
                "us" => 1_000.0,
                "ms" => 1_000_000.0,
                "s" => 1_000_000_000.0,
                _ => {
                    return Err(ParseError {
                        line: span.line,
                        col: span.col,
                        message: format!(
                            "unknown duration suffix '{unit}' (expected ns, us, ms, or s)"
                        ),
                    });
                }
            };
            let ns_f = val * scale;
            if !ns_f.is_finite() || ns_f < 0.0 || ns_f > (u64::MAX as f64) * 0.5 {
                return Err(ParseError {
                    line: span.line,
                    col: span.col,
                    message: format!("duration literal '{num_str}{unit}' out of range"),
                });
            }
            return Ok(Token {
                kind: TokenKind::DurationNs(ns_f.round() as u64),
                span,
            });
        }

        Ok(Token {
            kind: TokenKind::Number(val),
            span,
        })
    }

    fn lex_ident_or_keyword(&mut self) -> Token {
        let span = self.span();
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || c == b'_' {
                self.bump();
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.src[start..self.pos]).unwrap_or("");
        let kind = match s {
            "true" => TokenKind::KwTrue,
            "false" => TokenKind::KwFalse,
            "not" => TokenKind::KwNot,
            "and" => TokenKind::KwAnd,
            "or" => TokenKind::KwOr,
            "implies" => TokenKind::KwImplies,
            "always" => TokenKind::KwAlways,
            "eventually" => TokenKind::KwEventually,
            "until" => TokenKind::KwUntil,
            "since" => TokenKind::KwSince,
            "historically" => TokenKind::KwHistorically,
            "once" => TokenKind::KwOnce,
            "rise" => TokenKind::KwRise,
            "fall" => TokenKind::KwFall,
            "abs" => TokenKind::KwAbs,
            "min" => TokenKind::KwMin,
            "max" => TokenKind::KwMax,
            "deriv" => TokenKind::KwDeriv,
            "cycle_jitter" => TokenKind::KwCycleJitter,
            "cycle_period" => TokenKind::KwCyclePeriod,
            "bus_load" => TokenKind::KwBusLoad,
            "frame_present" => TokenKind::KwFramePresent,
            "frame_count" => TokenKind::KwFrameCount,
            "alive_ok" => TokenKind::KwAliveOk,
            _ => TokenKind::Ident(s.to_string()),
        };
        Token { kind, span }
    }

    fn lex_string(&mut self) -> Result<Token, ParseError> {
        let span = self.span();
        self.bump(); // opening "
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => {
                    return Ok(Token {
                        kind: TokenKind::Str(out),
                        span,
                    });
                }
                b'\\' => {
                    let Some(esc) = self.bump() else {
                        return Err(ParseError {
                            line: span.line,
                            col: span.col,
                            message: "unterminated string escape".to_string(),
                        });
                    };
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        other => {
                            return Err(ParseError {
                                line: self.line,
                                col: self.col,
                                message: format!("invalid escape sequence '\\{}'", other as char),
                            });
                        }
                    }
                }
                b'\n' | b'\r' => {
                    return Err(ParseError {
                        line: span.line,
                        col: span.col,
                        message: "unterminated string literal".to_string(),
                    });
                }
                _ => {
                    // Preserve UTF-8 characters safely
                    let start = self.pos - 1;
                    if b < 0x80 {
                        out.push(b as char);
                    } else {
                        // Consume remaining UTF-8 continuation bytes
                        while let Some(next) = self.peek() {
                            if (next & 0xC0) == 0x80 {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                        let chunk =
                            std::str::from_utf8(&self.src[start..self.pos]).map_err(|_| {
                                ParseError {
                                    line: span.line,
                                    col: span.col,
                                    message: "invalid UTF-8 inside string literal".to_string(),
                                }
                            })?;
                        out.push_str(chunk);
                    }
                }
            }
        }
        Err(ParseError {
            line: span.line,
            col: span.col,
            message: "unterminated string literal".to_string(),
        })
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("tokens always has Eof"))
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn err_here(&self, msg: impl Into<String>) -> ParseError {
        let sp = self.peek().span;
        ParseError {
            line: sp.line,
            col: sp.col,
            message: msg.into(),
        }
    }

    fn enter(&mut self) -> Result<(), ParseError> {
        if self.depth >= MAX_PARSE_DEPTH {
            return Err(self.err_here("maximum formula nesting depth exceeded"));
        }
        self.depth += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn expect(&mut self, expected: &TokenKind, label: &str) -> Result<Token, ParseError> {
        if &self.peek().kind == expected {
            Ok(self.bump())
        } else {
            Err(self.err_here(format!("expected {label}")))
        }
    }

    /// Look ahead from an `LParen` at `self.pos` to determine whether the parenthesized
    /// group is immediately followed by an arithmetic or comparison operator (i.e. `(expr) < ...`).
    fn lparen_starts_expr_comparison(&self) -> bool {
        if self.peek().kind != TokenKind::LParen {
            return false;
        }
        let mut depth = 0usize;
        let mut idx = self.pos;
        while idx < self.tokens.len() {
            match self.tokens[idx].kind {
                TokenKind::LParen => depth += 1,
                TokenKind::RParen => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let next_idx = idx + 1;
                        return self
                            .tokens
                            .get(next_idx)
                            .map(|t| t.kind.is_expr_continuation())
                            .unwrap_or(false);
                    }
                }
                TokenKind::Eof => return false,
                _ => {}
            }
            idx += 1;
        }
        false
    }

    fn parse_formula(&mut self) -> Result<Formula, ParseError> {
        self.enter()?;
        let res = self.parse_implies();
        self.leave();
        res
    }

    fn parse_implies(&mut self) -> Result<Formula, ParseError> {
        let lhs = self.parse_or()?;
        if matches!(self.peek().kind, TokenKind::KwImplies | TokenKind::Arrow) {
            self.bump();
            self.enter()?;
            let rhs = self.parse_implies();
            self.leave();
            let rhs = rhs?;
            Ok(Formula::Implies(Box::new(lhs), Box::new(rhs)))
        } else {
            Ok(lhs)
        }
    }

    fn parse_or(&mut self) -> Result<Formula, ParseError> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek().kind, TokenKind::KwOr | TokenKind::PipePipe) {
            self.bump();
            let rhs = self.parse_and()?;
            lhs = Formula::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Formula, ParseError> {
        let mut lhs = self.parse_unary_formula()?;
        while matches!(self.peek().kind, TokenKind::KwAnd | TokenKind::AmpAmp) {
            self.bump();
            let rhs = self.parse_unary_formula()?;
            lhs = Formula::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary_formula(&mut self) -> Result<Formula, ParseError> {
        self.enter()?;
        let res = self.parse_unary_formula_inner();
        self.leave();
        res
    }

    fn parse_unary_formula_inner(&mut self) -> Result<Formula, ParseError> {
        match self.peek().kind {
            TokenKind::KwNot | TokenKind::Bang => {
                self.bump();
                let inner = self.parse_unary_formula()?;
                Ok(Formula::Not(Box::new(inner)))
            }
            TokenKind::KwTrue => {
                self.bump();
                Ok(Formula::BoolLit(true))
            }
            TokenKind::KwFalse => {
                self.bump();
                Ok(Formula::BoolLit(false))
            }
            TokenKind::KwAlways => {
                self.bump();
                let interval = self.parse_optional_interval()?;
                let body = self.parse_temporal_body()?;
                Ok(Formula::Always {
                    interval,
                    body: Box::new(body),
                })
            }
            TokenKind::KwEventually => {
                self.bump();
                let interval = self.parse_optional_interval()?;
                let body = self.parse_temporal_body()?;
                Ok(Formula::Eventually {
                    interval,
                    body: Box::new(body),
                })
            }
            TokenKind::KwHistorically => {
                self.bump();
                let interval = self.parse_optional_interval()?;
                let body = self.parse_temporal_body()?;
                Ok(Formula::Historically {
                    interval,
                    body: Box::new(body),
                })
            }
            TokenKind::KwOnce => {
                self.bump();
                let interval = self.parse_optional_interval()?;
                let body = self.parse_temporal_body()?;
                Ok(Formula::Once {
                    interval,
                    body: Box::new(body),
                })
            }
            TokenKind::KwUntil => {
                self.bump();
                let interval = self.parse_optional_interval()?;
                self.expect(&TokenKind::LParen, "'(' after until")?;
                let lhs = self.parse_formula()?;
                self.expect(&TokenKind::Comma, "',' between until operands")?;
                let rhs = self.parse_formula()?;
                self.expect(&TokenKind::RParen, "')' after until operands")?;
                Ok(Formula::Until {
                    interval,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                })
            }
            TokenKind::KwSince => {
                self.bump();
                let interval = self.parse_optional_interval()?;
                self.expect(&TokenKind::LParen, "'(' after since")?;
                let lhs = self.parse_formula()?;
                self.expect(&TokenKind::Comma, "',' between since operands")?;
                let rhs = self.parse_formula()?;
                self.expect(&TokenKind::RParen, "')' after since operands")?;
                Ok(Formula::Since {
                    interval,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                })
            }
            TokenKind::KwRise => {
                self.bump();
                self.expect(&TokenKind::LParen, "'(' after rise")?;
                let inner = self.parse_formula()?;
                self.expect(&TokenKind::RParen, "')' after rise argument")?;
                Ok(Formula::Rise(Box::new(inner)))
            }
            TokenKind::KwFall => {
                self.bump();
                self.expect(&TokenKind::LParen, "'(' after fall")?;
                let inner = self.parse_formula()?;
                self.expect(&TokenKind::RParen, "')' after fall argument")?;
                Ok(Formula::Fall(Box::new(inner)))
            }
            TokenKind::KwFramePresent => {
                self.bump();
                self.expect(&TokenKind::LParen, "'(' after frame_present")?;
                let id = self.parse_frame_id()?;
                self.expect(&TokenKind::RParen, "')' after frame_present ID")?;
                Ok(Formula::FramePresent(id))
            }
            TokenKind::KwAliveOk => {
                self.bump();
                self.expect(&TokenKind::LParen, "'(' after alive_ok")?;
                let id = self.parse_frame_id()?;
                self.expect(&TokenKind::Comma, "',' after CAN ID in alive_ok")?;
                let sig = match self.peek().kind.clone() {
                    TokenKind::Str(s) => {
                        self.bump();
                        if s.is_empty() {
                            return Err(self.err_here("signal name in alive_ok cannot be empty"));
                        }
                        s
                    }
                    _ => {
                        return Err(
                            self.err_here("expected quoted signal name as second arg to alive_ok")
                        );
                    }
                };
                self.expect(&TokenKind::RParen, "')' after alive_ok arguments")?;
                Ok(Formula::AliveOk { id, signal: sig })
            }
            TokenKind::LParen if !self.lparen_starts_expr_comparison() => {
                self.bump();
                let inner = self.parse_formula()?;
                self.expect(&TokenKind::RParen, "')'")?;
                Ok(inner)
            }
            _ => self.parse_comparison(),
        }
    }

    fn parse_temporal_body(&mut self) -> Result<Formula, ParseError> {
        if self.peek().kind == TokenKind::LParen && !self.lparen_starts_expr_comparison() {
            self.bump();
            let inner = self.parse_formula()?;
            self.expect(&TokenKind::RParen, "')'")?;
            Ok(inner)
        } else {
            self.parse_unary_formula()
        }
    }

    fn parse_optional_interval(&mut self) -> Result<Option<TimeInterval>, ParseError> {
        if self.peek().kind != TokenKind::LBracket {
            return Ok(None);
        }
        let open_span = self.bump().span;
        let start_ns = self.parse_duration_ns()?;
        self.expect(&TokenKind::Comma, "',' in time interval [a, b]")?;
        let end_ns = self.parse_duration_ns()?;
        self.expect(&TokenKind::RBracket, "']' closing time interval")?;
        if start_ns > end_ns {
            return Err(ParseError {
                line: open_span.line,
                col: open_span.col,
                message: format!(
                    "invalid time interval: start ({start_ns}ns) exceeds end ({end_ns}ns)"
                ),
            });
        }
        Ok(Some(TimeInterval::from_ns(start_ns, end_ns)))
    }

    fn parse_duration_ns(&mut self) -> Result<u64, ParseError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::DurationNs(ns) => {
                self.bump();
                Ok(ns)
            }
            TokenKind::Number(v) => {
                self.bump();
                if v < 0.0 || !v.is_finite() {
                    return Err(ParseError {
                        line: tok.span.line,
                        col: tok.span.col,
                        message: "time bound must be a non-negative finite duration".to_string(),
                    });
                }
                // Bare numbers in `[a, b]` default to milliseconds (`0` == `0ns`).
                let ns_f = v * 1_000_000.0;
                if ns_f > (u64::MAX as f64) * 0.5 {
                    return Err(ParseError {
                        line: tok.span.line,
                        col: tok.span.col,
                        message: "time bound exceeds maximum representable duration".to_string(),
                    });
                }
                Ok(ns_f.round() as u64)
            }
            _ => Err(self.err_here("expected duration literal (e.g. 0, 100us, 50ms, 2.5s)")),
        }
    }

    fn parse_frame_id(&mut self) -> Result<u32, ParseError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::HexInt(v) => {
                self.bump();
                u32::try_from(v).map_err(|_| ParseError {
                    line: tok.span.line,
                    col: tok.span.col,
                    message: format!("CAN ID 0x{v:X} exceeds 32-bit range"),
                })
            }
            TokenKind::Number(v) if v >= 0.0 && v.fract() == 0.0 && v <= u32::MAX as f64 => {
                self.bump();
                Ok(v as u32)
            }
            _ => Err(self.err_here("expected CAN frame ID (hex 0x... or unsigned integer)")),
        }
    }

    fn parse_channel_id(&mut self) -> Result<u8, ParseError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::HexInt(v) => {
                self.bump();
                u8::try_from(v).map_err(|_| ParseError {
                    line: tok.span.line,
                    col: tok.span.col,
                    message: format!("bus channel {v} exceeds u8 range"),
                })
            }
            TokenKind::Number(v) if v >= 0.0 && v.fract() == 0.0 && v <= u8::MAX as f64 => {
                self.bump();
                Ok(v as u8)
            }
            _ => Err(self.err_here("expected bus channel integer (0..255)")),
        }
    }

    fn parse_comparison(&mut self) -> Result<Formula, ParseError> {
        let lhs = self.parse_expr()?;
        let op = match self.peek().kind {
            TokenKind::Lt => CmpOp::Lt,
            TokenKind::Le => CmpOp::Le,
            TokenKind::Gt => CmpOp::Gt,
            TokenKind::Ge => CmpOp::Ge,
            TokenKind::EqEq => CmpOp::Eq,
            TokenKind::BangEq => CmpOp::Ne,
            _ => {
                return Err(self.err_here(
                    "expected comparison operator (<, <=, >, >=, ==, !=) after expression",
                ));
            }
        };
        self.bump();
        let rhs = self.parse_expr()?;
        Ok(Formula::Cmp { lhs, op, rhs })
    }

    fn parse_expr(&mut self) -> Result<Expr, ParseError> {
        self.enter()?;
        let res = self.parse_add();
        self.leave();
        res
    }

    fn parse_add(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Plus => ArithOp::Add,
                TokenKind::Minus => ArithOp::Sub,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_mul()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_unary_expr()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Star => ArithOp::Mul,
                TokenKind::Slash => ArithOp::Div,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_unary_expr()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_unary_expr(&mut self) -> Result<Expr, ParseError> {
        self.enter()?;
        let res = match self.peek().kind {
            TokenKind::Minus => {
                self.bump();
                let inner = self.parse_unary_expr()?;
                Ok(Expr::Neg(Box::new(inner)))
            }
            TokenKind::Plus => {
                self.bump();
                self.parse_unary_expr()
            }
            _ => self.parse_primary_expr(),
        };
        self.leave();
        res
    }

    fn parse_primary_expr(&mut self) -> Result<Expr, ParseError> {
        match self.peek().kind.clone() {
            TokenKind::Number(v) => {
                self.bump();
                Ok(Expr::Number(v))
            }
            TokenKind::HexInt(v) => {
                self.bump();
                Ok(Expr::Number(v as f64))
            }
            TokenKind::DurationNs(ns) => {
                self.bump();
                Ok(Expr::DurationNs(ns))
            }
            TokenKind::KwAbs => {
                self.bump();
                self.expect(&TokenKind::LParen, "'(' after abs")?;
                let inner = self.parse_expr()?;
                self.expect(&TokenKind::RParen, "')' after abs argument")?;
                Ok(Expr::Abs(Box::new(inner)))
            }
            TokenKind::KwMin => {
                self.bump();
                self.expect(&TokenKind::LParen, "'(' after min")?;
                let a = self.parse_expr()?;
                self.expect(&TokenKind::Comma, "',' in min(a, b)")?;
                let b = self.parse_expr()?;
                self.expect(&TokenKind::RParen, "')' after min arguments")?;
                Ok(Expr::Min(Box::new(a), Box::new(b)))
            }
            TokenKind::KwMax => {
                self.bump();
                self.expect(&TokenKind::LParen, "'(' after max")?;
                let a = self.parse_expr()?;
                self.expect(&TokenKind::Comma, "',' in max(a, b)")?;
                let b = self.parse_expr()?;
                self.expect(&TokenKind::RParen, "')' after max arguments")?;
                Ok(Expr::Max(Box::new(a), Box::new(b)))
            }
            TokenKind::KwDeriv => {
                self.bump();
                self.expect(&TokenKind::LParen, "'(' after deriv")?;
                let inner = self.parse_expr()?;
                self.expect(&TokenKind::RParen, "')' after deriv argument")?;
                Ok(Expr::Deriv(Box::new(inner)))
            }
            TokenKind::KwCycleJitter => {
                self.bump();
                self.expect(&TokenKind::LParen, "'(' after cycle_jitter")?;
                let id = self.parse_frame_id()?;
                self.expect(&TokenKind::RParen, "')' after cycle_jitter ID")?;
                Ok(Expr::CycleJitter(id))
            }
            TokenKind::KwCyclePeriod => {
                self.bump();
                self.expect(&TokenKind::LParen, "'(' after cycle_period")?;
                let id = self.parse_frame_id()?;
                self.expect(&TokenKind::RParen, "')' after cycle_period ID")?;
                Ok(Expr::CyclePeriod(id))
            }
            TokenKind::KwBusLoad => {
                self.bump();
                self.expect(&TokenKind::LParen, "'(' after bus_load")?;
                let ch = self.parse_channel_id()?;
                self.expect(&TokenKind::RParen, "')' after bus_load channel")?;
                Ok(Expr::BusLoad(ch))
            }
            TokenKind::KwFrameCount => {
                self.bump();
                self.expect(&TokenKind::LParen, "'(' after frame_count")?;
                let id = self.parse_frame_id()?;
                self.expect(&TokenKind::RParen, "')' after frame_count ID")?;
                Ok(Expr::FrameCount(id))
            }
            TokenKind::Ident(first) => {
                self.bump();
                if self.peek().kind == TokenKind::Dot {
                    self.bump();
                    let sig = self
                        .peek()
                        .kind
                        .as_field_name()
                        .map(|s| s.to_string())
                        .ok_or_else(|| self.err_here("expected signal name after '.'"))?;
                    self.bump();
                    Ok(Expr::Signal(SignalRef::qualified(first, sig)))
                } else {
                    Ok(Expr::Signal(SignalRef::short(first)))
                }
            }
            TokenKind::LParen => {
                self.bump();
                let inner = self.parse_expr()?;
                self.expect(&TokenKind::RParen, "')'")?;
                Ok(inner)
            }
            _ => Err(self.err_here("expected expression (signal, literal, or built-in function)")),
        }
    }
}

/// Parse an STL/MTL formula string, returning detailed `(line, col)` error metadata on failure.
pub fn parse_stl_detailed(input: &str) -> Result<Formula, ParseError> {
    let tokens = Lexer::new(input).tokenize()?;
    let mut parser = Parser::new(tokens);
    if parser.peek().kind == TokenKind::Eof {
        return Err(parser.err_here("empty STL formula"));
    }
    let formula = parser.parse_formula()?;
    if parser.peek().kind != TokenKind::Eof {
        return Err(parser.err_here("unexpected trailing token after formula"));
    }
    Ok(formula)
}

/// Parse an STL/MTL formula string into a [`Formula`] AST.
pub fn parse_stl(input: &str) -> FbResult<Formula> {
    parse_stl_detailed(input).map_err(Into::into)
}

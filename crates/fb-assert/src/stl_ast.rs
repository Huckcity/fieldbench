//! Abstract Syntax Tree (AST) and round-trippable pretty-printer for
//! Fieldbench Signal Temporal Logic (STL / MTL) formulas.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Inclusive temporal bound `[start_ns, end_ns]` in nanoseconds (`start_ns <= end_ns`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TimeInterval {
    pub start_ns: u64,
    pub end_ns: u64,
}

impl TimeInterval {
    pub const fn from_ns(start_ns: u64, end_ns: u64) -> Self {
        Self { start_ns, end_ns }
    }

    pub fn from_ms(start_ms: f64, end_ms: f64) -> Self {
        let s = (start_ms.max(0.0) * 1_000_000.0).round() as u64;
        let e = (end_ms.max(0.0) * 1_000_000.0).round() as u64;
        Self {
            start_ns: s,
            end_ns: e.max(s),
        }
    }

    pub fn from_secs(start_s: f64, end_s: f64) -> Self {
        let s = (start_s.max(0.0) * 1_000_000_000.0).round() as u64;
        let e = (end_s.max(0.0) * 1_000_000_000.0).round() as u64;
        Self {
            start_ns: s,
            end_ns: e.max(s),
        }
    }
}

/// Format a nanosecond duration into an exact, human-readable duration literal
/// that parses back losslessly to the same nanosecond count.
pub fn format_duration_ns(ns: u64) -> String {
    if ns == 0 {
        return "0ms".to_string();
    }
    if ns.is_multiple_of(1_000_000_000) {
        format!("{}s", ns / 1_000_000_000)
    } else if ns.is_multiple_of(1_000_000) {
        format!("{}ms", ns / 1_000_000)
    } else if ns.is_multiple_of(1_000) {
        format!("{}us", ns / 1_000)
    } else {
        format!("{ns}ns")
    }
}

impl fmt::Display for TimeInterval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}, {}]",
            format_duration_ns(self.start_ns),
            format_duration_ns(self.end_ns)
        )
    }
}

/// Reference to a decoded bus signal, either qualified (`Msg.Signal`) or short (`Signal`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SignalRef {
    pub message: Option<String>,
    pub signal: String,
}

impl SignalRef {
    pub fn qualified(message: impl Into<String>, signal: impl Into<String>) -> Self {
        Self {
            message: Some(message.into()),
            signal: signal.into(),
        }
    }

    pub fn short(signal: impl Into<String>) -> Self {
        Self {
            message: None,
            signal: signal.into(),
        }
    }

    pub fn full_path(&self) -> String {
        match &self.message {
            Some(m) => format!("{m}.{}", self.signal),
            None => self.signal.clone(),
        }
    }
}

impl fmt::Display for SignalRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.message {
            Some(m) => write!(f, "{m}.{}", self.signal),
            None => write!(f, "{}", self.signal),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArithOp {
    Add,
    Sub,
    Mul,
    Div,
}

impl ArithOp {
    fn precedence(self) -> u8 {
        match self {
            Self::Add | Self::Sub => 1,
            Self::Mul | Self::Div => 2,
        }
    }
}

impl fmt::Display for ArithOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Add => f.write_str("+"),
            Self::Sub => f.write_str("-"),
            Self::Mul => f.write_str("*"),
            Self::Div => f.write_str("/"),
        }
    }
}

/// Real-valued expression over signals, literals, durations, derivatives, and bus metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Expr {
    Number(f64),
    /// Duration literal stored in exact nanoseconds; evaluates to milliseconds (`f64`) in arithmetic/comparison.
    DurationNs(u64),
    Signal(SignalRef),
    Neg(Box<Expr>),
    Binary {
        op: ArithOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Abs(Box<Expr>),
    Min(Box<Expr>, Box<Expr>),
    Max(Box<Expr>, Box<Expr>),
    /// Numerical time derivative in `units / second`.
    Deriv(Box<Expr>),
    /// Instantaneous inter-frame cycle jitter (ms) for a CAN message ID.
    CycleJitter(u32),
    /// Instantaneous inter-frame cycle period (ms) for a CAN message ID.
    CyclePeriod(u32),
    /// 100 ms sliding-window bus load percentage (`0..100+`) on a CAN channel.
    BusLoad(u8),
    /// Total observed frame count for a CAN message ID in the trace.
    FrameCount(u32),
}

impl Expr {
    fn precedence(&self) -> u8 {
        match self {
            Self::Binary { op, .. } => op.precedence(),
            Self::Neg(_) => 3,
            _ => 4,
        }
    }

    pub fn collect_signals(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::Signal(s) => {
                out.insert(s.full_path());
            }
            Self::Neg(inner) | Self::Abs(inner) | Self::Deriv(inner) => {
                inner.collect_signals(out);
            }
            Self::Binary { lhs, rhs, .. } | Self::Min(lhs, rhs) | Self::Max(lhs, rhs) => {
                lhs.collect_signals(out);
                rhs.collect_signals(out);
            }
            Self::Number(_)
            | Self::DurationNs(_)
            | Self::CycleJitter(_)
            | Self::CyclePeriod(_)
            | Self::BusLoad(_)
            | Self::FrameCount(_) => {}
        }
    }

    pub fn is_literal(&self) -> bool {
        matches!(self, Self::Number(_) | Self::DurationNs(_))
    }

    fn fmt_with_prec(&self, f: &mut fmt::Formatter<'_>, parent_prec: u8) -> fmt::Result {
        let my_prec = self.precedence();
        let need_parens = my_prec < parent_prec;
        if need_parens {
            f.write_str("(")?;
        }
        match self {
            Self::Number(v) => {
                if *v == 0.0 {
                    f.write_str("0")?;
                } else {
                    write!(f, "{v}")?;
                }
            }
            Self::DurationNs(ns) => write!(f, "{}", format_duration_ns(*ns))?,
            Self::Signal(sig) => write!(f, "{sig}")?,
            Self::Neg(inner) => {
                f.write_str("-")?;
                // Wrap inner Neg or lower-precedence binary expression to prevent `--x` ambiguities.
                if matches!(inner.as_ref(), Self::Neg(_) | Self::Binary { .. }) {
                    f.write_str("(")?;
                    inner.fmt_with_prec(f, 0)?;
                    f.write_str(")")?;
                } else {
                    inner.fmt_with_prec(f, 3)?;
                }
            }
            Self::Binary { op, lhs, rhs } => {
                let p = op.precedence();
                lhs.fmt_with_prec(f, p)?;
                write!(f, " {op} ")?;
                // Right operand needs parens if equal precedence for non-associative / left-assoc ops.
                rhs.fmt_with_prec(f, p + 1)?;
            }
            Self::Abs(inner) => {
                f.write_str("abs(")?;
                inner.fmt_with_prec(f, 0)?;
                f.write_str(")")?;
            }
            Self::Min(a, b) => {
                f.write_str("min(")?;
                a.fmt_with_prec(f, 0)?;
                f.write_str(", ")?;
                b.fmt_with_prec(f, 0)?;
                f.write_str(")")?;
            }
            Self::Max(a, b) => {
                f.write_str("max(")?;
                a.fmt_with_prec(f, 0)?;
                f.write_str(", ")?;
                b.fmt_with_prec(f, 0)?;
                f.write_str(")")?;
            }
            Self::Deriv(inner) => {
                f.write_str("deriv(")?;
                inner.fmt_with_prec(f, 0)?;
                f.write_str(")")?;
            }
            Self::CycleJitter(id) => write!(f, "cycle_jitter(0x{id:X})")?,
            Self::CyclePeriod(id) => write!(f, "cycle_period(0x{id:X})")?,
            Self::BusLoad(ch) => write!(f, "bus_load({ch})")?,
            Self::FrameCount(id) => write!(f, "frame_count(0x{id:X})")?,
        }
        if need_parens {
            f.write_str(")")?;
        }
        Ok(())
    }
}

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_with_prec(f, 0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CmpOp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

impl fmt::Display for CmpOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lt => f.write_str("<"),
            Self::Le => f.write_str("<="),
            Self::Gt => f.write_str(">"),
            Self::Ge => f.write_str(">="),
            Self::Eq => f.write_str("=="),
            Self::Ne => f.write_str("!="),
        }
    }
}

/// Signal Temporal Logic / Metric Temporal Logic formula AST.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Formula {
    BoolLit(bool),
    Cmp {
        lhs: Expr,
        op: CmpOp,
        rhs: Expr,
    },
    /// Bus predicate: true iff at least one frame with CAN ID `id` is present in the trace.
    FramePresent(u32),
    /// Bus predicate: monotonic mod-16 alive counter continuity on CAN message `id` signal `signal`.
    AliveOk {
        id: u32,
        signal: String,
    },
    /// Rising edge transition (`false -> true`).
    Rise(Box<Formula>),
    /// Falling edge transition (`true -> false`).
    Fall(Box<Formula>),
    Not(Box<Formula>),
    And(Box<Formula>, Box<Formula>),
    Or(Box<Formula>, Box<Formula>),
    Implies(Box<Formula>, Box<Formula>),
    /// Future globally (`G` / `always` / `always[a, b]`).
    Always {
        interval: Option<TimeInterval>,
        body: Box<Formula>,
    },
    /// Future finally (`F` / `eventually` / `eventually[a, b]`).
    Eventually {
        interval: Option<TimeInterval>,
        body: Box<Formula>,
    },
    /// Future until (`U` / `until` / `until[a, b]`).
    Until {
        interval: Option<TimeInterval>,
        lhs: Box<Formula>,
        rhs: Box<Formula>,
    },
    /// Past since (`S` / `since` / `since[a, b]`).
    Since {
        interval: Option<TimeInterval>,
        lhs: Box<Formula>,
        rhs: Box<Formula>,
    },
    /// Past globally (`H` / `historically` / `historically[a, b]`).
    Historically {
        interval: Option<TimeInterval>,
        body: Box<Formula>,
    },
    /// Past finally (`O` / `once` / `once[a, b]`).
    Once {
        interval: Option<TimeInterval>,
        body: Box<Formula>,
    },
}

fn escape_string_lit(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

impl Formula {
    /// Collect all signal paths referenced anywhere inside this formula.
    pub fn referenced_signals(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        self.collect_signals(&mut set);
        set.into_iter().collect()
    }

    pub fn collect_signals(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::BoolLit(_) | Self::FramePresent(_) => {}
            Self::AliveOk { signal, .. } => {
                out.insert(signal.clone());
            }
            Self::Cmp { lhs, rhs, .. } => {
                lhs.collect_signals(out);
                rhs.collect_signals(out);
            }
            Self::Rise(b)
            | Self::Fall(b)
            | Self::Not(b)
            | Self::Always { body: b, .. }
            | Self::Eventually { body: b, .. }
            | Self::Historically { body: b, .. }
            | Self::Once { body: b, .. } => b.collect_signals(out),
            Self::And(a, b)
            | Self::Or(a, b)
            | Self::Implies(a, b)
            | Self::Until { lhs: a, rhs: b, .. }
            | Self::Since { lhs: a, rhs: b, .. } => {
                a.collect_signals(out);
                b.collect_signals(out);
            }
        }
    }

    fn precedence(&self) -> u8 {
        match self {
            Self::Implies(_, _) => 1,
            Self::Or(_, _) => 2,
            Self::And(_, _) => 3,
            Self::Not(_) => 4,
            _ => 5,
        }
    }

    fn fmt_with_prec(&self, f: &mut fmt::Formatter<'_>, parent_prec: u8) -> fmt::Result {
        let my_prec = self.precedence();
        let need_parens = my_prec < parent_prec;
        if need_parens {
            f.write_str("(")?;
        }
        match self {
            Self::BoolLit(b) => f.write_str(if *b { "true" } else { "false" })?,
            Self::Cmp { lhs, op, rhs } => write!(f, "{lhs} {op} {rhs}")?,
            Self::FramePresent(id) => write!(f, "frame_present(0x{id:X})")?,
            Self::AliveOk { id, signal } => {
                write!(f, "alive_ok(0x{id:X}, \"{}\")", escape_string_lit(signal))?
            }
            Self::Rise(inner) => {
                f.write_str("rise(")?;
                inner.fmt_with_prec(f, 0)?;
                f.write_str(")")?;
            }
            Self::Fall(inner) => {
                f.write_str("fall(")?;
                inner.fmt_with_prec(f, 0)?;
                f.write_str(")")?;
            }
            Self::Not(inner) => {
                f.write_str("not ")?;
                inner.fmt_with_prec(f, 4)?;
            }
            Self::And(a, b) => {
                a.fmt_with_prec(f, 3)?;
                f.write_str(" and ")?;
                b.fmt_with_prec(f, 4)?;
            }
            Self::Or(a, b) => {
                a.fmt_with_prec(f, 2)?;
                f.write_str(" or ")?;
                b.fmt_with_prec(f, 3)?;
            }
            Self::Implies(a, b) => {
                a.fmt_with_prec(f, 2)?;
                f.write_str(" -> ")?;
                b.fmt_with_prec(f, 1)?;
            }
            Self::Always { interval, body } => fmt_unary_temporal(f, "always", *interval, body)?,
            Self::Eventually { interval, body } => {
                fmt_unary_temporal(f, "eventually", *interval, body)?
            }
            Self::Historically { interval, body } => {
                fmt_unary_temporal(f, "historically", *interval, body)?
            }
            Self::Once { interval, body } => fmt_unary_temporal(f, "once", *interval, body)?,
            Self::Until { interval, lhs, rhs } => {
                fmt_binary_temporal(f, "until", *interval, lhs, rhs)?
            }
            Self::Since { interval, lhs, rhs } => {
                fmt_binary_temporal(f, "since", *interval, lhs, rhs)?
            }
        }
        if need_parens {
            f.write_str(")")?;
        }
        Ok(())
    }
}

fn fmt_unary_temporal(
    f: &mut fmt::Formatter<'_>,
    kw: &str,
    interval: Option<TimeInterval>,
    body: &Formula,
) -> fmt::Result {
    f.write_str(kw)?;
    if let Some(iv) = interval {
        write!(f, "{iv}")?;
    }
    f.write_str(" (")?;
    body.fmt_with_prec(f, 0)?;
    f.write_str(")")
}

fn fmt_binary_temporal(
    f: &mut fmt::Formatter<'_>,
    kw: &str,
    interval: Option<TimeInterval>,
    lhs: &Formula,
    rhs: &Formula,
) -> fmt::Result {
    f.write_str(kw)?;
    if let Some(iv) = interval {
        write!(f, "{iv}")?;
    }
    f.write_str(" (")?;
    lhs.fmt_with_prec(f, 0)?;
    f.write_str(", ")?;
    rhs.fmt_with_prec(f, 0)?;
    f.write_str(")")
}

impl fmt::Display for Formula {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_with_prec(f, 0)
    }
}

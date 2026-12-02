//! Fast bit-exact CAN / CAN-FD wire codec with Intel (little-endian) and Motorola
//! (big-endian sawtooth) word-level extraction/insertion, extended multiplexing chains,
//! encoding modes, physical range checking, E2E verification, and compiled batch decoding.

use crate::e2e::{E2eChecker, check_e2e_stateless};
use fb_core::{
    BusDatabase, BusFrame, ByteOrder, DecodedFrame, DecodedSignalValue, FbError, FbResult,
    MessageDef, MuxRole, SignalDef, SignalSeries, ValueType,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

#[inline]
const fn bit_mask_u64(bit_length: u16) -> u64 {
    if bit_length >= 64 {
        u64::MAX
    } else if bit_length == 0 {
        0
    } else {
        (1u64 << bit_length) - 1
    }
}

#[inline]
const fn bit_mask_u128(bit_length: u16) -> u128 {
    if bit_length >= 64 {
        u64::MAX as u128
    } else if bit_length == 0 {
        0
    } else {
        (1u128 << bit_length) - 1
    }
}

/// Encoding overflow/range behavior for `encode_signal_with_mode` and `encode_frame_with_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EncodeMode {
    /// Clamp raw integer values to the signal's representable bit range (default, frozen spine behavior).
    #[default]
    Clamp,
    /// Reject NaN/Inf, physical values outside `[min, max]` (when configured), and raw bit overflows.
    Strict,
    /// Truncate/wrap raw integer values modulo `2^bit_length`.
    Wrap,
}

/// Extract an unsigned raw bitfield from `data` according to DBC Intel/Motorola bit numbering.
///
/// Uses a word-level `u128` fast path covering all 1..=64 bit widths and up to 9 spanned bytes
/// without bit-by-bit loops.
#[inline]
pub fn unpack_raw_u64(data: &[u8], sig: &SignalDef) -> FbResult<u64> {
    if sig.bit_length == 0 || sig.bit_length > 64 {
        return Err(FbError::Codec(format!(
            "invalid bit_length {} for signal {}",
            sig.bit_length, sig.name
        )));
    }
    unpack_raw_bits(data, sig.start_bit, sig.bit_length, sig.byte_order).ok_or_else(|| {
        FbError::Codec(format!(
            "signal {} overflows frame length {}",
            sig.name,
            data.len()
        ))
    })
}

/// Low-level branchless word-level bit extraction returning `None` if out of bounds.
#[inline]
pub fn unpack_raw_bits(
    data: &[u8],
    start_bit: u16,
    bit_length: u16,
    byte_order: ByteOrder,
) -> Option<u64> {
    if bit_length == 0 || bit_length > 64 {
        return None;
    }
    match byte_order {
        ByteOrder::LittleEndian => {
            let start = start_bit as usize;
            let end_bit = start + bit_length as usize - 1;
            let start_byte = start >> 3;
            let end_byte = end_bit >> 3;
            if end_byte >= data.len() {
                return None;
            }
            let span = end_byte - start_byte + 1;
            let bit_off = (start & 7) as u32;
            let mut buf = [0u8; 16];
            buf[..span].copy_from_slice(&data[start_byte..=end_byte]);
            let word = u128::from_le_bytes(buf) >> bit_off;
            Some((word as u64) & bit_mask_u64(bit_length))
        }
        ByteOrder::BigEndian => {
            let start_byte = (start_bit >> 3) as usize;
            let msb_bit = (start_bit & 7) as usize;
            let leading = 7 - msb_bit;
            let total_from_top = leading + bit_length as usize;
            let span = total_from_top.div_ceil(8);
            let end_byte = start_byte + span - 1;
            if end_byte >= data.len() {
                return None;
            }
            let trailing = (span * 8 - total_from_top) as u32;
            let mut buf = [0u8; 16];
            buf[16 - span..16].copy_from_slice(&data[start_byte..=end_byte]);
            let word = u128::from_be_bytes(buf) >> trailing;
            Some((word as u64) & bit_mask_u64(bit_length))
        }
    }
}

/// Pack an unsigned raw bitfield into `data` according to DBC Intel/Motorola bit numbering.
///
/// Only the exact bits belonging to `sig` are modified; all surrounding bits remain untouched.
#[inline]
pub fn pack_raw_u64(data: &mut [u8], sig: &SignalDef, raw: u64) -> FbResult<()> {
    if sig.bit_length == 0 || sig.bit_length > 64 {
        return Err(FbError::Codec(format!(
            "invalid bit_length {} for signal {}",
            sig.bit_length, sig.name
        )));
    }
    if pack_raw_bits(data, sig.start_bit, sig.bit_length, sig.byte_order, raw) {
        Ok(())
    } else {
        Err(FbError::Codec(format!(
            "signal {} overflows frame length {}",
            sig.name,
            data.len()
        )))
    }
}

/// Low-level word-level bit insertion returning `false` if out of bounds.
#[inline]
pub fn pack_raw_bits(
    data: &mut [u8],
    start_bit: u16,
    bit_length: u16,
    byte_order: ByteOrder,
    raw: u64,
) -> bool {
    if bit_length == 0 || bit_length > 64 {
        return false;
    }
    let masked = (raw & bit_mask_u64(bit_length)) as u128;
    let mask = bit_mask_u128(bit_length);
    match byte_order {
        ByteOrder::LittleEndian => {
            let start = start_bit as usize;
            let end_bit = start + bit_length as usize - 1;
            let start_byte = start >> 3;
            let end_byte = end_bit >> 3;
            if end_byte >= data.len() {
                return false;
            }
            let span = end_byte - start_byte + 1;
            let bit_off = (start & 7) as u32;
            let mut buf = [0u8; 16];
            buf[..span].copy_from_slice(&data[start_byte..=end_byte]);
            let mut word = u128::from_le_bytes(buf);
            word = (word & !(mask << bit_off)) | (masked << bit_off);
            let out = word.to_le_bytes();
            data[start_byte..=end_byte].copy_from_slice(&out[..span]);
            true
        }
        ByteOrder::BigEndian => {
            let start_byte = (start_bit >> 3) as usize;
            let msb_bit = (start_bit & 7) as usize;
            let leading = 7 - msb_bit;
            let total_from_top = leading + bit_length as usize;
            let span = total_from_top.div_ceil(8);
            let end_byte = start_byte + span - 1;
            if end_byte >= data.len() {
                return false;
            }
            let trailing = (span * 8 - total_from_top) as u32;
            let mut buf = [0u8; 16];
            buf[16 - span..16].copy_from_slice(&data[start_byte..=end_byte]);
            let mut word = u128::from_be_bytes(buf);
            word = (word & !(mask << trailing)) | (masked << trailing);
            let out = word.to_be_bytes();
            data[start_byte..=end_byte].copy_from_slice(&out[16 - span..16]);
            true
        }
    }
}

/// Sign-extend a `bit_length`-bit two's-complement integer stored in the LSBs of `raw`.
#[inline]
pub fn sign_extend(raw: u64, bit_length: u16) -> i64 {
    if bit_length == 0 {
        0
    } else if bit_length >= 64 {
        raw as i64
    } else {
        let shift = 64 - bit_length;
        ((raw << shift) as i64) >> shift
    }
}

/// Convert raw bits into `(signed_or_raw_i64, physical_f64)` according to signal value type, factor, offset.
#[inline]
pub fn raw_to_physical(
    raw_u64: u64,
    bit_length: u16,
    value_type: ValueType,
    factor: f64,
    offset: f64,
) -> (i64, f64) {
    match value_type {
        ValueType::Unsigned => (raw_u64 as i64, (raw_u64 as f64) * factor + offset),
        ValueType::Signed => {
            let s = sign_extend(raw_u64, bit_length);
            (s, (s as f64) * factor + offset)
        }
        ValueType::Float32 => {
            let f = f32::from_bits(raw_u64 as u32) as f64;
            (raw_u64 as i64, f * factor + offset)
        }
        ValueType::Float64 => {
            let f = f64::from_bits(raw_u64);
            (raw_u64 as i64, f * factor + offset)
        }
    }
}

/// Check whether a physical value satisfies a signal's optional `[min, max]` range.
///
/// Note: in DBC files, `min == 0.0 && max == 0.0` denotes "unspecified" and always returns `true`.
#[inline]
pub fn check_signal_range(sig: &SignalDef, physical: f64) -> bool {
    if !physical.is_finite() {
        return false;
    }
    if let (Some(lo), Some(hi)) = (sig.min, sig.max) {
        if lo == 0.0 && hi == 0.0 {
            return true;
        }
        if hi >= lo {
            return physical >= lo && physical <= hi;
        }
    }
    if let Some(lo) = sig.min
        && sig.max.is_none()
        && physical < lo
    {
        return false;
    }
    if let Some(hi) = sig.max
        && sig.min.is_none()
        && physical > hi
    {
        return false;
    }
    true
}

/// Decode a single signal from `data`.
pub fn decode_signal(data: &[u8], sig: &SignalDef) -> FbResult<DecodedSignalValue> {
    let raw_u64 = unpack_raw_u64(data, sig)?;
    let (raw, physical) = raw_to_physical(
        raw_u64,
        sig.bit_length,
        sig.value_type,
        sig.factor,
        sig.offset,
    );
    let enum_label = sig.value_table.get(&raw).cloned();
    Ok(DecodedSignalValue {
        name: sig.name.clone(),
        raw,
        raw_u64,
        physical,
        unit: sig.unit.clone(),
        enum_label,
    })
}

/// Encode a physical value into `data` with configurable range/overflow handling.
pub fn encode_signal_with_mode(
    data: &mut [u8],
    sig: &SignalDef,
    physical: f64,
    mode: EncodeMode,
) -> FbResult<()> {
    if sig.bit_length == 0 || sig.bit_length > 64 {
        return Err(FbError::Codec(format!(
            "invalid bit_length {} for signal {}",
            sig.bit_length, sig.name
        )));
    }
    if mode == EncodeMode::Strict {
        if !physical.is_finite() {
            return Err(FbError::Codec(format!(
                "non-finite physical value {} for signal {}",
                physical, sig.name
            )));
        }
        if !check_signal_range(sig, physical) {
            return Err(FbError::Codec(format!(
                "physical value {} out of range [{:?}, {:?}] for signal {}",
                physical, sig.min, sig.max, sig.name
            )));
        }
        if sig.factor == 0.0 {
            return Err(FbError::Codec(format!(
                "zero factor for signal {}",
                sig.name
            )));
        }
    }

    let factor = if sig.factor == 0.0 { 1.0 } else { sig.factor };
    let unscaled = (physical - sig.offset) / factor;

    let raw_u64 = match sig.value_type {
        ValueType::Unsigned => {
            let max_u = bit_mask_u64(sig.bit_length);
            if !unscaled.is_finite() {
                if mode == EncodeMode::Strict {
                    return Err(FbError::Codec(format!(
                        "non-finite unscaled value for signal {}",
                        sig.name
                    )));
                }
                0
            } else {
                let rounded = unscaled.round();
                match mode {
                    EncodeMode::Clamp => rounded.clamp(0.0, max_u as f64) as u64,
                    EncodeMode::Strict => {
                        if rounded < 0.0 || rounded > max_u as f64 {
                            return Err(FbError::Codec(format!(
                                "raw value {} out of unsigned {}-bit bounds [0, {}] for signal {}",
                                rounded, sig.bit_length, max_u, sig.name
                            )));
                        }
                        rounded as u64
                    }
                    EncodeMode::Wrap => (rounded as i128 as u64) & max_u,
                }
            }
        }
        ValueType::Signed => {
            let (min_s, max_s) = sig.raw_bounds();
            let mask = bit_mask_u64(sig.bit_length);
            if !unscaled.is_finite() {
                if mode == EncodeMode::Strict {
                    return Err(FbError::Codec(format!(
                        "non-finite unscaled value for signal {}",
                        sig.name
                    )));
                }
                0
            } else {
                let rounded = unscaled.round();
                match mode {
                    EncodeMode::Clamp => {
                        let clamped = rounded.clamp(min_s as f64, max_s as f64) as i64;
                        (clamped as u64) & mask
                    }
                    EncodeMode::Strict => {
                        if rounded < min_s as f64 || rounded > max_s as f64 {
                            return Err(FbError::Codec(format!(
                                "raw value {} out of signed {}-bit bounds [{}, {}] for signal {}",
                                rounded, sig.bit_length, min_s, max_s, sig.name
                            )));
                        }
                        ((rounded as i64) as u64) & mask
                    }
                    EncodeMode::Wrap => ((rounded as i128 as i64) as u64) & mask,
                }
            }
        }
        ValueType::Float32 => {
            if mode == EncodeMode::Strict && sig.bit_length != 32 {
                return Err(FbError::Codec(format!(
                    "Float32 signal {} must have bit_length 32, got {}",
                    sig.name, sig.bit_length
                )));
            }
            (unscaled as f32).to_bits() as u64
        }
        ValueType::Float64 => {
            if mode == EncodeMode::Strict && sig.bit_length != 64 {
                return Err(FbError::Codec(format!(
                    "Float64 signal {} must have bit_length 64, got {}",
                    sig.name, sig.bit_length
                )));
            }
            unscaled.to_bits()
        }
    };
    pack_raw_u64(data, sig, raw_u64)
}

/// Encode a physical value into `data` (clamping to raw bit bounds, frozen spine signature).
pub fn encode_signal(data: &mut [u8], sig: &SignalDef, physical: f64) -> FbResult<()> {
    encode_signal_with_mode(data, sig, physical, EncodeMode::Clamp)
}

/// Resolve active signal indices for a message, supporting arbitrarily deep extended multiplexing
/// chains (`SG_MUL_VAL_` cascading multiplexors).
fn resolve_active_signals(payload: &[u8], msg: &MessageDef) -> Vec<bool> {
    let n = msg.signals.len();
    let mut active = vec![false; n];
    let mut mux_values: HashMap<&str, u64> = HashMap::new();
    let default_mux_name = msg.multiplexor().map(|m| m.name.as_str());

    // Pass 1: plain signals and root multiplexors are unconditionally active
    for (idx, sig) in msg.signals.iter().enumerate() {
        match &sig.mux {
            MuxRole::Plain => {
                active[idx] = true;
            }
            MuxRole::Multiplexor => {
                active[idx] = true;
                if let Ok(v) = unpack_raw_u64(payload, sig) {
                    mux_values.insert(sig.name.as_str(), v);
                }
            }
            MuxRole::Multiplexed { .. } => {}
        }
    }

    // Pass 2..: fixpoint resolution for extended multiplexing chains (a Multiplexed signal
    // may itself serve as `parent_mux` for deeper signals!)
    let mut changed = true;
    while changed {
        changed = false;
        for (idx, sig) in msg.signals.iter().enumerate() {
            if active[idx] {
                continue;
            }
            if let MuxRole::Multiplexed {
                mux_values: ranges,
                parent_mux,
            } = &sig.mux
            {
                let parent_name = parent_mux.as_deref().or(default_mux_name);
                if let Some(p_val) = parent_name.and_then(|p| mux_values.get(p).copied())
                    && ranges.iter().any(|&(lo, hi)| p_val >= lo && p_val <= hi)
                {
                    active[idx] = true;
                    changed = true;
                    if let Ok(v) = unpack_raw_u64(payload, sig) {
                        mux_values.insert(sig.name.as_str(), v);
                    }
                }
            }
        }
    }

    active
}

/// Decode a `BusFrame` using a known `MessageDef` (frozen spine signature).
pub fn decode_frame_with_msg(frame: &BusFrame, msg: &MessageDef) -> FbResult<DecodedFrame> {
    decode_frame_with_e2e(frame, msg, None)
}

/// Decode a `BusFrame` using a known `MessageDef` and optional stateful `E2eChecker`.
///
/// If `msg.e2e` is `Some(cfg)`:
/// - If `checker` is `Some(c)`, runs stateful alive-counter + CRC verification via `c.check(payload)`.
/// - If `checker` is `None`, leaves `e2e_ok`/`e2e_status` as `None` unless you call
///   `decode_frame_with_e2e_stateless`.
pub fn decode_frame_with_e2e(
    frame: &BusFrame,
    msg: &MessageDef,
    checker: Option<&mut E2eChecker>,
) -> FbResult<DecodedFrame> {
    let payload = frame.payload();
    let active = resolve_active_signals(payload, msg);

    let mut signals = Vec::with_capacity(msg.signals.len());
    for (idx, sig) in msg.signals.iter().enumerate() {
        if active[idx]
            && let Ok(decoded) = decode_signal(payload, sig)
        {
            signals.push(decoded);
        }
    }

    let (e2e_ok, e2e_status) = if let Some(c) = checker {
        let res = c.check(payload);
        (Some(res.status.is_ok()), Some(res.status.to_string()))
    } else {
        (None, None)
    };

    Ok(DecodedFrame {
        timestamp_ns: frame.timestamp_ns,
        channel: frame.channel,
        id: frame.id,
        extended: frame.extended,
        message_name: msg.name.clone(),
        signals,
        e2e_ok,
        e2e_status,
    })
}

/// Decode a `BusFrame` and run stateless E2E CRC check automatically if `msg.e2e` is configured.
pub fn decode_frame_with_e2e_stateless(
    frame: &BusFrame,
    msg: &MessageDef,
) -> FbResult<DecodedFrame> {
    let mut decoded = decode_frame_with_msg(frame, msg)?;
    if let Some(cfg) = &msg.e2e {
        let res = check_e2e_stateless(cfg, frame.payload());
        decoded.e2e_ok = Some(res.status.is_ok());
        decoded.e2e_status = Some(res.status.to_string());
    }
    Ok(decoded)
}

/// Decode a `BusFrame` by looking up its message in `db` (frozen spine signature).
pub fn decode_frame(db: &BusDatabase, frame: &BusFrame) -> FbResult<Option<DecodedFrame>> {
    let Some(msg) = db.find_message(frame.id, frame.extended) else {
        return Ok(None);
    };
    decode_frame_with_msg(frame, msg).map(Some)
}

/// Encode a `BusFrame` from physical signal values using default clamping mode (frozen spine signature).
pub fn encode_frame(
    msg: &MessageDef,
    values: &BTreeMap<String, f64>,
    timestamp_ns: u64,
    channel: u8,
) -> FbResult<BusFrame> {
    encode_frame_with_mode(msg, values, timestamp_ns, channel, EncodeMode::Clamp)
}

/// Encode a `BusFrame` from physical signal values with configurable `EncodeMode`.
pub fn encode_frame_with_mode(
    msg: &MessageDef,
    values: &BTreeMap<String, f64>,
    timestamp_ns: u64,
    channel: u8,
    mode: EncodeMode,
) -> FbResult<BusFrame> {
    let len = (msg.dlc as usize).min(64);
    let mut data = vec![0u8; len];
    for sig in &msg.signals {
        if let Some(&val) = values.get(&sig.name) {
            encode_signal_with_mode(&mut data, sig, val, mode)?;
        }
    }
    let frame = if msg.is_fd || len > 8 {
        BusFrame::can_fd(timestamp_ns, channel, msg.id, msg.extended, true, &data)
    } else if msg.extended {
        BusFrame::can_ext(timestamp_ns, channel, msg.id, &data)
    } else {
        BusFrame::can(timestamp_ns, channel, msg.id, &data)
    };
    Ok(frame)
}

/// Extract per-signal time-series across a slice of frames (frozen spine signature).
///
/// Internally uses `CompiledDatabase` for O(1) message lookup and zero-overhead signal extraction.
pub fn extract_signal_series(
    db: &BusDatabase,
    frames: &[BusFrame],
) -> BTreeMap<String, SignalSeries> {
    let compiled = CompiledDatabase::compile(db);
    compiled.extract_signal_series(frames)
}

// ============================================================================
// High-throughput Compiled Batch Decoder (>500k frames/sec)
// ============================================================================

#[derive(Debug, Clone)]
struct CompiledSignal {
    name: String,
    unit: String,
    start_bit: u16,
    bit_length: u16,
    byte_order: ByteOrder,
    value_type: ValueType,
    factor: f64,
    offset: f64,
    value_table: BTreeMap<i64, String>,
    /// `None` for Plain/Multiplexor; `Some((parent_signal_idx, ranges))` for Multiplexed.
    mux_parent: Option<(usize, Vec<(u64, u64)>)>,
    /// Global signal index across the entire `CompiledDatabase`.
    global_idx: usize,
}

#[derive(Debug, Clone)]
struct CompiledMessage {
    name: String,
    has_mux: bool,
    signals: Vec<CompiledSignal>,
    e2e: Option<fb_core::E2eConfig>,
}

/// Pre-indexed, allocation-minimized batch decoder compiled from a `BusDatabase`.
#[derive(Debug, Clone)]
pub struct CompiledDatabase {
    /// `(can_id, extended)` -> index into `messages`.
    lookup: HashMap<(u32, bool), usize>,
    messages: Vec<CompiledMessage>,
    signal_paths: Vec<(String, String)>,
}

impl CompiledDatabase {
    /// Compile a `BusDatabase` into an indexed representation for fast batch decoding.
    pub fn compile(db: &BusDatabase) -> Self {
        let mut lookup = HashMap::with_capacity(db.messages.len());
        let mut messages = Vec::with_capacity(db.messages.len());
        let mut signal_paths = Vec::new();

        for msg in &db.messages {
            let msg_idx = messages.len();
            lookup.insert((msg.id, msg.extended), msg_idx);

            let name_to_idx: HashMap<&str, usize> = msg
                .signals
                .iter()
                .enumerate()
                .map(|(i, s)| (s.name.as_str(), i))
                .collect();
            let default_mux_idx = msg
                .signals
                .iter()
                .position(|s| matches!(s.mux, MuxRole::Multiplexor));

            let mut has_mux = false;
            let mut compiled_sigs = Vec::with_capacity(msg.signals.len());
            for sig in &msg.signals {
                let global_idx = signal_paths.len();
                let full_path = format!("{}.{}", msg.name, sig.name);
                signal_paths.push((full_path.clone(), sig.unit.clone()));

                let mux_parent = match &sig.mux {
                    MuxRole::Plain | MuxRole::Multiplexor => None,
                    MuxRole::Multiplexed {
                        mux_values,
                        parent_mux,
                    } => {
                        has_mux = true;
                        let p_idx = parent_mux
                            .as_deref()
                            .and_then(|p| name_to_idx.get(p).copied())
                            .or(default_mux_idx);
                        p_idx.map(|pi| (pi, mux_values.clone()))
                    }
                };

                compiled_sigs.push(CompiledSignal {
                    name: sig.name.clone(),
                    unit: sig.unit.clone(),
                    start_bit: sig.start_bit,
                    bit_length: sig.bit_length,
                    byte_order: sig.byte_order,
                    value_type: sig.value_type,
                    factor: sig.factor,
                    offset: sig.offset,
                    value_table: sig.value_table.clone(),
                    mux_parent,
                    global_idx,
                });
            }

            messages.push(CompiledMessage {
                name: msg.name.clone(),
                has_mux,
                signals: compiled_sigs,
                e2e: msg.e2e.clone(),
            });
        }

        Self {
            lookup,
            messages,
            signal_paths,
        }
    }

    pub fn signal_count(&self) -> usize {
        self.signal_paths.len()
    }

    pub fn message_count(&self) -> usize {
        self.messages.len()
    }

    /// Resolve the message name for `(id, extended)` in O(1).
    #[inline]
    pub fn message_name(&self, id: u32, extended: bool) -> Option<&str> {
        self.lookup
            .get(&(id, extended))
            .map(|&idx| self.messages[idx].name.as_str())
    }

    /// Look up optional `E2eConfig` for `(id, extended)` in O(1).
    #[inline]
    pub fn message_e2e(&self, id: u32, extended: bool) -> Option<&fb_core::E2eConfig> {
        self.lookup
            .get(&(id, extended))
            .and_then(|&idx| self.messages[idx].e2e.as_ref())
    }

    /// Fast callback-based batch decode: invokes `on_sample(global_sig_idx, timestamp_ns, physical, raw)`
    /// with ZERO heap allocation in the inner loop!
    pub fn decode_frames_streaming<F>(&self, frames: &[BusFrame], mut on_sample: F) -> usize
    where
        F: FnMut(usize, u64, f64, i64),
    {
        let mut decoded_frames = 0usize;
        let mut raw_cache: Vec<Option<u64>> = Vec::new();
        let mut active_buf: Vec<bool> = Vec::new();

        for frame in frames {
            let Some(&msg_idx) = self.lookup.get(&(frame.id, frame.extended)) else {
                continue;
            };
            let msg = &self.messages[msg_idx];
            let payload = frame.payload();
            decoded_frames += 1;

            if !msg.has_mux {
                for sig in &msg.signals {
                    if let Some(raw_u64) =
                        unpack_raw_bits(payload, sig.start_bit, sig.bit_length, sig.byte_order)
                    {
                        let (raw, physical) = raw_to_physical(
                            raw_u64,
                            sig.bit_length,
                            sig.value_type,
                            sig.factor,
                            sig.offset,
                        );
                        on_sample(sig.global_idx, frame.timestamp_ns, physical, raw);
                    }
                }
            } else {
                let n = msg.signals.len();
                raw_cache.clear();
                raw_cache.resize(n, None);
                active_buf.clear();
                active_buf.resize(n, false);

                for (i, sig) in msg.signals.iter().enumerate() {
                    if sig.mux_parent.is_none() {
                        active_buf[i] = true;
                        raw_cache[i] =
                            unpack_raw_bits(payload, sig.start_bit, sig.bit_length, sig.byte_order);
                    }
                }

                let mut changed = true;
                while changed {
                    changed = false;
                    for (i, sig) in msg.signals.iter().enumerate() {
                        if active_buf[i] {
                            continue;
                        }
                        if let Some((p_idx, ref ranges)) = sig.mux_parent
                            && active_buf[p_idx]
                            && let Some(pv) = raw_cache[p_idx]
                            && ranges.iter().any(|&(lo, hi)| pv >= lo && pv <= hi)
                        {
                            active_buf[i] = true;
                            changed = true;
                            raw_cache[i] = unpack_raw_bits(
                                payload,
                                sig.start_bit,
                                sig.bit_length,
                                sig.byte_order,
                            );
                        }
                    }
                }

                for (i, sig) in msg.signals.iter().enumerate() {
                    if active_buf[i]
                        && let Some(raw_u64) = raw_cache[i]
                    {
                        let (raw, physical) = raw_to_physical(
                            raw_u64,
                            sig.bit_length,
                            sig.value_type,
                            sig.factor,
                            sig.offset,
                        );
                        on_sample(sig.global_idx, frame.timestamp_ns, physical, raw);
                    }
                }
            }
        }
        decoded_frames
    }

    /// Decode a batch of frames into `Vec<DecodedFrame>`.
    pub fn decode_batch(&self, frames: &[BusFrame]) -> Vec<DecodedFrame> {
        let mut out = Vec::with_capacity(frames.len());
        let mut raw_cache: Vec<Option<u64>> = Vec::new();
        let mut active_buf: Vec<bool> = Vec::new();

        for frame in frames {
            let Some(&msg_idx) = self.lookup.get(&(frame.id, frame.extended)) else {
                continue;
            };
            let msg = &self.messages[msg_idx];
            let payload = frame.payload();
            let mut signals = Vec::with_capacity(msg.signals.len());

            if !msg.has_mux {
                for sig in &msg.signals {
                    if let Some(raw_u64) =
                        unpack_raw_bits(payload, sig.start_bit, sig.bit_length, sig.byte_order)
                    {
                        let (raw, physical) = raw_to_physical(
                            raw_u64,
                            sig.bit_length,
                            sig.value_type,
                            sig.factor,
                            sig.offset,
                        );
                        signals.push(DecodedSignalValue {
                            name: sig.name.clone(),
                            raw,
                            raw_u64,
                            physical,
                            unit: sig.unit.clone(),
                            enum_label: sig.value_table.get(&raw).cloned(),
                        });
                    }
                }
            } else {
                let n = msg.signals.len();
                raw_cache.clear();
                raw_cache.resize(n, None);
                active_buf.clear();
                active_buf.resize(n, false);

                for (i, sig) in msg.signals.iter().enumerate() {
                    if sig.mux_parent.is_none() {
                        active_buf[i] = true;
                        raw_cache[i] =
                            unpack_raw_bits(payload, sig.start_bit, sig.bit_length, sig.byte_order);
                    }
                }
                let mut changed = true;
                while changed {
                    changed = false;
                    for (i, sig) in msg.signals.iter().enumerate() {
                        if active_buf[i] {
                            continue;
                        }
                        if let Some((p_idx, ref ranges)) = sig.mux_parent
                            && active_buf[p_idx]
                            && let Some(pv) = raw_cache[p_idx]
                            && ranges.iter().any(|&(lo, hi)| pv >= lo && pv <= hi)
                        {
                            active_buf[i] = true;
                            changed = true;
                            raw_cache[i] = unpack_raw_bits(
                                payload,
                                sig.start_bit,
                                sig.bit_length,
                                sig.byte_order,
                            );
                        }
                    }
                }
                for (i, sig) in msg.signals.iter().enumerate() {
                    if active_buf[i]
                        && let Some(raw_u64) = raw_cache[i]
                    {
                        let (raw, physical) = raw_to_physical(
                            raw_u64,
                            sig.bit_length,
                            sig.value_type,
                            sig.factor,
                            sig.offset,
                        );
                        signals.push(DecodedSignalValue {
                            name: sig.name.clone(),
                            raw,
                            raw_u64,
                            physical,
                            unit: sig.unit.clone(),
                            enum_label: sig.value_table.get(&raw).cloned(),
                        });
                    }
                }
            }

            out.push(DecodedFrame {
                timestamp_ns: frame.timestamp_ns,
                channel: frame.channel,
                id: frame.id,
                extended: frame.extended,
                message_name: msg.name.clone(),
                signals,
                e2e_ok: None,
                e2e_status: None,
            });
        }
        out
    }

    /// Fast extraction into `BTreeMap<String, SignalSeries>` using dense Vec indexing during decode.
    pub fn extract_signal_series(&self, frames: &[BusFrame]) -> BTreeMap<String, SignalSeries> {
        let mut dense: Vec<SignalSeries> = self
            .signal_paths
            .iter()
            .map(|(path, unit)| SignalSeries::new(path.clone(), unit.clone()))
            .collect();

        self.decode_frames_streaming(frames, |sig_idx, ts, phys, raw| {
            dense[sig_idx].push(ts, phys, raw);
        });

        let mut map = BTreeMap::new();
        for s in dense {
            if !s.is_empty() {
                map.insert(s.path.clone(), s);
            }
        }
        map
    }

    /// Signal path and unit metadata for a `global_sig_idx` emitted by `decode_frames_streaming`.
    pub fn signal_meta(&self, global_idx: usize) -> Option<(&str, &str)> {
        self.signal_paths
            .get(global_idx)
            .map(|(p, u)| (p.as_str(), u.as_str()))
    }
}

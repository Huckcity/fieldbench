//! AUTOSAR R22-11 End-to-End (E2E) Protection Profiles & Exact Spec CRCs.
//!
//! Implements lookup-table accelerated AUTOSAR CRC algorithms:
//! - CRC-8 SAE J1850 (`0x1D`, init `0xFF`, xorout `0xFF`, check `0x4B`)
//! - CRC-8 H2F (`0x2F`, init `0xFF`, xorout `0xFF`, check `0xDF`)
//! - CRC-16 CCITT-FALSE (`0x1021`, init `0xFFFF`, xorout `0x0000`, check `0x29B1`)
//! - CRC-32 P4 (`0xF4ACFB13`, reflected, init `0xFFFFFFFF`, xorout `0xFFFFFFFF`, check `0x1697D06A`)
//! - CRC-64 ECMA (`0x42F0E1EBA9EA3693`, reflected, init `0xFFFFFFFFFFFFFFFF`, xorout `0xFFFFFFFFFFFFFFFF`, check `0x995DC9BBDF1939FA`)
//!
//! Supports stateful protection (`E2eProtector`) and verification (`E2eChecker`) for
//! AUTOSAR Profiles P01, P02, P04, P05, P06, P07, and P11.

use fb_core::{E2eConfig, E2eProfile, FbError, FbResult};
use serde::{Deserialize, Serialize};
use std::fmt;

// ============================================================================
// Compile-time CRC lookup tables
// ============================================================================

const fn make_crc8_table(poly: u8) -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u8;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ poly;
            } else {
                crc <<= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const fn make_crc16_table(poly: u16) -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = (i as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ poly;
            } else {
                crc <<= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const fn make_crc32_reflected_table(poly: u32) -> [u32; 256] {
    let rev_poly = poly.reverse_bits();
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ rev_poly;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const fn make_crc64_reflected_table(poly: u64) -> [u64; 256] {
    let rev_poly = poly.reverse_bits();
    let mut table = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u64;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ rev_poly;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC8_SAE_J1850_TABLE: [u8; 256] = make_crc8_table(0x1D);
const CRC8_H2F_TABLE: [u8; 256] = make_crc8_table(0x2F);
const CRC16_CCITT_FALSE_TABLE: [u16; 256] = make_crc16_table(0x1021);
const CRC32_P4_TABLE: [u32; 256] = make_crc32_reflected_table(0xF4AC_FB13);
const CRC64_ECMA_TABLE: [u64; 256] = make_crc64_reflected_table(0x42F0_E1EB_A9EA_3693);

/// CRC-8 SAE J1850 (poly `0x1D`, init `0xFF`, xorout `0xFF`).
/// Check value on `"123456789"` is `0x4B`.
pub fn crc8_sae_j1850(data: &[u8]) -> u8 {
    crc8_sae_j1850_update(0xFF, data) ^ 0xFF
}

/// Streaming register update for CRC-8 SAE J1850 (operates directly on the un-XORed shift register).
#[inline]
pub fn crc8_sae_j1850_update(mut reg: u8, data: &[u8]) -> u8 {
    for &b in data {
        reg = CRC8_SAE_J1850_TABLE[(reg ^ b) as usize];
    }
    reg
}

/// AUTOSAR `Crc_CalculateCRC8` semantics: `is_first_call` selects initial `0xFF`,
/// otherwise continues from `start_value ^ 0xFF`, returning `reg ^ 0xFF`.
#[inline]
pub fn autosar_crc8(data: &[u8], start_value: u8, is_first_call: bool) -> u8 {
    let init = if is_first_call {
        0xFF
    } else {
        start_value ^ 0xFF
    };
    crc8_sae_j1850_update(init, data) ^ 0xFF
}

/// CRC-8 H2F / AUTOSAR Profile 2 (poly `0x2F`, init `0xFF`, xorout `0xFF`).
/// Check value on `"123456789"` is `0xDF`.
pub fn crc8_h2f(data: &[u8]) -> u8 {
    crc8_h2f_update(0xFF, data) ^ 0xFF
}

/// Streaming register update for CRC-8 H2F.
#[inline]
pub fn crc8_h2f_update(mut reg: u8, data: &[u8]) -> u8 {
    for &b in data {
        reg = CRC8_H2F_TABLE[(reg ^ b) as usize];
    }
    reg
}

/// CRC-16 CCITT-FALSE / AUTOSAR Profiles 5 & 6 (poly `0x1021`, init `0xFFFF`, xorout `0x0000`).
/// Check value on `"123456789"` is `0x29B1`.
pub fn crc16_ccitt_false(data: &[u8]) -> u16 {
    crc16_ccitt_false_update(0xFFFF, data)
}

/// Streaming register update for CRC-16 CCITT-FALSE.
#[inline]
pub fn crc16_ccitt_false_update(mut reg: u16, data: &[u8]) -> u16 {
    for &b in data {
        let idx = ((reg >> 8) as u8) ^ b;
        reg = (reg << 8) ^ CRC16_CCITT_FALSE_TABLE[idx as usize];
    }
    reg
}

/// CRC-32 P4 / AUTOSAR Profile 4 (poly `0xF4ACFB13`, reflected, init `0xFFFFFFFF`, xorout `0xFFFFFFFF`).
/// Check value on `"123456789"` is `0x1697D06A`.
pub fn crc32_p4(data: &[u8]) -> u32 {
    crc32_p4_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

/// Streaming register update for CRC-32 P4 (un-XORed shift register).
#[inline]
pub fn crc32_p4_update(mut reg: u32, data: &[u8]) -> u32 {
    for &b in data {
        let idx = ((reg as u8) ^ b) as usize;
        reg = (reg >> 8) ^ CRC32_P4_TABLE[idx];
    }
    reg
}

/// CRC-64 ECMA / AUTOSAR Profile 7 (poly `0x42F0E1EBA9EA3693`, reflected, init `0xFFFFFFFFFFFFFFFF`, xorout `0xFFFFFFFFFFFFFFFF`).
/// Check value on `"123456789"` is `0x995DC9BBDF1939FA`.
pub fn crc64_ecma(data: &[u8]) -> u64 {
    crc64_ecma_update(0xFFFF_FFFF_FFFF_FFFF, data) ^ 0xFFFF_FFFF_FFFF_FFFF
}

/// Streaming register update for CRC-64 ECMA (un-XORed shift register).
#[inline]
pub fn crc64_ecma_update(mut reg: u64, data: &[u8]) -> u64 {
    for &b in data {
        let idx = ((reg as u8) ^ b) as usize;
        reg = (reg >> 8) ^ CRC64_ECMA_TABLE[idx];
    }
    reg
}

// ============================================================================
// E2E Status, Result, Protector & Checker (Profiles P01, P02, P04, P05, P06, P07, P11)
// ============================================================================

/// Result status of checking an AUTOSAR E2E protected frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E2eCheckStatus {
    /// CRC valid and alive counter advanced within `1..=max_delta_counter`.
    Ok,
    /// First valid frame received on this channel/message; counter baseline initialized.
    Initial,
    /// CRC valid, but counter equals the previous counter (`delta == 0`).
    Repeated,
    /// CRC valid, but counter jumped past `max_delta_counter`.
    WrongSequence,
    /// Computed CRC does not match the CRC stored in the frame (or embedded DataID/Length mismatch).
    CrcError,
    /// Frame payload is too short for the configured E2E profile and offsets.
    InvalidLength,
}

impl E2eCheckStatus {
    #[inline]
    pub fn is_ok(self) -> bool {
        matches!(self, Self::Ok | Self::Initial)
    }
}

impl fmt::Display for E2eCheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Ok => "ok",
            Self::Initial => "initial",
            Self::Repeated => "repeated",
            Self::WrongSequence => "wrong_sequence",
            Self::CrcError => "crc_error",
            Self::InvalidLength => "invalid_length",
        };
        f.write_str(s)
    }
}

/// Detailed outcome of a single E2E check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eCheckResult {
    pub status: E2eCheckStatus,
    pub counter: u32,
    pub expected_crc: u64,
    pub received_crc: u64,
    pub delta: u32,
}

/// Data ID inclusion mode for Profiles 01 and 11.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum E2eDataIdMode {
    /// Both bytes of 16-bit DataID included in CRC (`[lo, hi]`).
    #[default]
    Both,
    /// Alternating low/high byte depending on counter parity.
    Alt,
    /// Only low byte of DataID included in CRC.
    Low,
    /// Low byte of DataID included in CRC, low nibble of high byte transmitted in payload.
    Nibble,
}

/// Counter modulus (number of distinct valid counter values) per AUTOSAR E2E profile.
pub fn profile_counter_modulus(profile: E2eProfile) -> u64 {
    match profile {
        // P01 and P11 use 4-bit counter 0..=14 (15 is reserved as invalid)
        E2eProfile::Profile01 | E2eProfile::Profile11 => 15,
        // P02 uses 4-bit counter 0..=15
        E2eProfile::Profile02 => 16,
        // P05 and P06 use 8-bit counter 0..=255
        E2eProfile::Profile05 | E2eProfile::Profile06 => 256,
        // P04 uses 16-bit counter 0..=65535
        E2eProfile::Profile04 => 65_536,
        // P07 uses 32-bit counter 0..=u32::MAX
        E2eProfile::Profile07 => 1u64 << 32,
    }
}

/// Calculate modular counter delta `(received - previous) mod modulus`.
#[inline]
pub fn counter_delta(prev: u32, curr: u32, profile: E2eProfile) -> u32 {
    let m = profile_counter_modulus(profile);
    let p = (prev as u64) % m;
    let c = (curr as u64) % m;
    if c >= p {
        (c - p) as u32
    } else {
        (m - p + c) as u32
    }
}

/// Stateful AUTOSAR E2E protector that stamps alive counter, header fields, and CRC into payloads.
#[derive(Debug, Clone)]
pub struct E2eProtector {
    config: E2eConfig,
    data_id_mode: E2eDataIdMode,
    data_id_nibble_offset_bits: u16,
    counter: u32,
}

impl E2eProtector {
    pub fn new(config: E2eConfig) -> Self {
        Self {
            config,
            data_id_mode: E2eDataIdMode::Both,
            data_id_nibble_offset_bits: 12,
            counter: 0,
        }
    }

    pub fn with_data_id_mode(mut self, mode: E2eDataIdMode, nibble_offset_bits: u16) -> Self {
        self.data_id_mode = mode;
        self.data_id_nibble_offset_bits = nibble_offset_bits;
        self
    }

    pub fn config(&self) -> &E2eConfig {
        &self.config
    }

    /// Current counter value that will be stamped into the next protected frame.
    pub fn next_counter(&self) -> u32 {
        self.counter
    }

    /// Set the counter explicitly (useful for negative testing / fault injection).
    pub fn set_counter(&mut self, counter: u32) {
        let m = profile_counter_modulus(self.config.profile);
        self.counter = ((counter as u64) % m) as u32;
    }

    /// Stamp E2E header (counter, optional length/data_id, and CRC) onto `payload` in place,
    /// then advance the internal alive counter. Returns the counter value stamped.
    pub fn protect(&mut self, payload: &mut [u8]) -> FbResult<u32> {
        let stamped = self.counter;
        protect_with_counter(
            &self.config,
            self.data_id_mode,
            self.data_id_nibble_offset_bits,
            stamped,
            payload,
        )?;
        let m = profile_counter_modulus(self.config.profile);
        self.counter = (((stamped as u64) + 1) % m) as u32;
        Ok(stamped)
    }
}

/// Stateful AUTOSAR E2E checker validating CRC, header fields, and alive counter progression.
#[derive(Debug, Clone)]
pub struct E2eChecker {
    config: E2eConfig,
    data_id_mode: E2eDataIdMode,
    data_id_nibble_offset_bits: u16,
    last_counter: Option<u32>,
}

impl E2eChecker {
    pub fn new(config: E2eConfig) -> Self {
        Self {
            config,
            data_id_mode: E2eDataIdMode::Both,
            data_id_nibble_offset_bits: 12,
            last_counter: None,
        }
    }

    pub fn with_data_id_mode(mut self, mode: E2eDataIdMode, nibble_offset_bits: u16) -> Self {
        self.data_id_mode = mode;
        self.data_id_nibble_offset_bits = nibble_offset_bits;
        self
    }

    pub fn config(&self) -> &E2eConfig {
        &self.config
    }

    pub fn last_counter(&self) -> Option<u32> {
        self.last_counter
    }

    pub fn reset(&mut self) {
        self.last_counter = None;
    }

    /// Verify `payload` against the configured E2E profile and update sequence state.
    pub fn check(&mut self, payload: &[u8]) -> E2eCheckResult {
        let parsed = match parse_and_compute_crc(
            &self.config,
            self.data_id_mode,
            self.data_id_nibble_offset_bits,
            payload,
        ) {
            Ok(p) => p,
            Err(status) => {
                return E2eCheckResult {
                    status,
                    counter: 0,
                    expected_crc: 0,
                    received_crc: 0,
                    delta: 0,
                };
            }
        };

        if !parsed.header_ok || parsed.received_crc != parsed.expected_crc {
            return E2eCheckResult {
                status: E2eCheckStatus::CrcError,
                counter: parsed.counter,
                expected_crc: parsed.expected_crc,
                received_crc: parsed.received_crc,
                delta: 0,
            };
        }

        // Reject reserved counter value 15 for Profiles 01 and 11
        if matches!(
            self.config.profile,
            E2eProfile::Profile01 | E2eProfile::Profile11
        ) && parsed.counter >= 15
        {
            return E2eCheckResult {
                status: E2eCheckStatus::WrongSequence,
                counter: parsed.counter,
                expected_crc: parsed.expected_crc,
                received_crc: parsed.received_crc,
                delta: 0,
            };
        }

        match self.last_counter {
            None => {
                self.last_counter = Some(parsed.counter);
                E2eCheckResult {
                    status: E2eCheckStatus::Initial,
                    counter: parsed.counter,
                    expected_crc: parsed.expected_crc,
                    received_crc: parsed.received_crc,
                    delta: 0,
                }
            }
            Some(prev) => {
                let delta = counter_delta(prev, parsed.counter, self.config.profile);
                self.last_counter = Some(parsed.counter);
                let status = if delta == 0 {
                    E2eCheckStatus::Repeated
                } else if delta <= self.config.max_delta_counter.max(1) as u32 {
                    E2eCheckStatus::Ok
                } else {
                    E2eCheckStatus::WrongSequence
                };
                E2eCheckResult {
                    status,
                    counter: parsed.counter,
                    expected_crc: parsed.expected_crc,
                    received_crc: parsed.received_crc,
                    delta,
                }
            }
        }
    }
}

/// Stateless one-shot CRC + structural verification without counter tracking.
pub fn check_e2e_stateless(config: &E2eConfig, payload: &[u8]) -> E2eCheckResult {
    let mut checker = E2eChecker::new(config.clone());
    checker.check(payload)
}

// ============================================================================
// Internal per-profile wire encoding & verification
// ============================================================================

struct ParsedE2e {
    counter: u32,
    expected_crc: u64,
    received_crc: u64,
    header_ok: bool,
}

#[inline]
fn read_nibble(payload: &[u8], bit_offset: u16) -> Result<u8, E2eCheckStatus> {
    let byte_idx = (bit_offset / 8) as usize;
    let shift = (bit_offset % 8) as u8;
    if byte_idx >= payload.len() || shift > 4 {
        return Err(E2eCheckStatus::InvalidLength);
    }
    Ok((payload[byte_idx] >> shift) & 0x0F)
}

#[inline]
fn write_nibble(payload: &mut [u8], bit_offset: u16, val: u8) -> FbResult<()> {
    let byte_idx = (bit_offset / 8) as usize;
    let shift = (bit_offset % 8) as u8;
    if byte_idx >= payload.len() || shift > 4 {
        return Err(FbError::Codec(format!(
            "E2E nibble offset {} out of bounds for payload len {}",
            bit_offset,
            payload.len()
        )));
    }
    let mask = 0x0Fu8 << shift;
    payload[byte_idx] = (payload[byte_idx] & !mask) | ((val & 0x0F) << shift);
    Ok(())
}

/// Effective protected length in bytes (`config.data_length_bytes` if set, else `payload.len()`).
fn effective_len(config: &E2eConfig, payload: &[u8]) -> Result<usize, E2eCheckStatus> {
    let len = config
        .data_length_bytes
        .map(|l| l as usize)
        .unwrap_or(payload.len());
    if len == 0 || len > payload.len() {
        return Err(E2eCheckStatus::InvalidLength);
    }
    Ok(len)
}

fn compute_p01_p11_crc(
    data_id: u32,
    mode: E2eDataIdMode,
    counter: u8,
    crc_byte: usize,
    data: &[u8],
) -> u8 {
    // AUTOSAR E2E Profile 01 & 11 CRC calculation:
    // Crc_CalculateCRC8(..., start=0x00, isFirstCall=FALSE) starts internal register at 0x00 ^ 0xFF = 0xFF.
    // Final step XORs the result of Crc_CalculateCRC8 (reg ^ 0xFF) with 0xFF, yielding `reg` directly.
    let lo = (data_id & 0xFF) as u8;
    let hi = ((data_id >> 8) & 0xFF) as u8;
    let mut reg: u8 = 0xFF;
    match mode {
        E2eDataIdMode::Both => {
            reg = crc8_sae_j1850_update(reg, &[lo, hi]);
        }
        E2eDataIdMode::Alt => {
            if counter.is_multiple_of(2) {
                reg = crc8_sae_j1850_update(reg, &[lo]);
            } else {
                reg = crc8_sae_j1850_update(reg, &[hi]);
            }
        }
        E2eDataIdMode::Low => {
            reg = crc8_sae_j1850_update(reg, &[lo]);
        }
        E2eDataIdMode::Nibble => {
            reg = crc8_sae_j1850_update(reg, &[lo, 0x00]);
        }
    }
    if crc_byte > 0 {
        reg = crc8_sae_j1850_update(reg, &data[..crc_byte]);
    }
    if crc_byte + 1 < data.len() {
        reg = crc8_sae_j1850_update(reg, &data[crc_byte + 1..]);
    }
    reg
}

fn compute_p02_crc(config: &E2eConfig, counter: u8, crc_byte: usize, data: &[u8]) -> u8 {
    // AUTOSAR E2E Profile 02: CRC-8 H2F over payload (excluding CRC byte) followed by DataIDList[counter & 0x0F]
    let id_byte = match &config.data_id_list {
        Some(list) if !list.is_empty() => list[(counter as usize) % list.len()],
        _ => (config.data_id & 0xFF) as u8,
    };
    let mut reg: u8 = 0xFF;
    if crc_byte > 0 {
        reg = crc8_h2f_update(reg, &data[..crc_byte]);
    }
    if crc_byte + 1 < data.len() {
        reg = crc8_h2f_update(reg, &data[crc_byte + 1..]);
    }
    reg = crc8_h2f_update(reg, &[id_byte]);
    reg ^ 0xFF
}

/// Checks whether a Profile 04 config uses the canonical 12-byte AUTOSAR header layout:
/// `[Length:2 BE][Counter:2 BE][DataID:4 BE][CRC:4 BE]`.
#[inline]
fn is_standard_p04_header(config: &E2eConfig) -> Option<usize> {
    let crc_byte = (config.crc_offset_bits / 8) as usize;
    let cnt_byte = (config.counter_offset_bits / 8) as usize;
    if crc_byte >= 8 && cnt_byte + 6 == crc_byte {
        Some(crc_byte - 8)
    } else {
        None
    }
}

/// Checks whether a Profile 06 config uses the canonical 5-byte AUTOSAR header layout:
/// `[CRC:2 BE][Length:2 BE][Counter:1]`.
#[inline]
fn is_standard_p06_header(config: &E2eConfig) -> Option<usize> {
    let crc_byte = (config.crc_offset_bits / 8) as usize;
    let cnt_byte = (config.counter_offset_bits / 8) as usize;
    if cnt_byte == crc_byte + 4 {
        Some(crc_byte)
    } else {
        None
    }
}

/// Checks whether a Profile 07 config uses the canonical 20-byte AUTOSAR header layout:
/// `[CRC:8 BE][Length:4 BE][Counter:4 BE][DataID:4 BE]`.
#[inline]
fn is_standard_p07_header(config: &E2eConfig) -> Option<usize> {
    let crc_byte = (config.crc_offset_bits / 8) as usize;
    let cnt_byte = (config.counter_offset_bits / 8) as usize;
    if cnt_byte == crc_byte + 12 {
        Some(crc_byte)
    } else {
        None
    }
}

fn protect_with_counter(
    config: &E2eConfig,
    data_id_mode: E2eDataIdMode,
    nibble_offset_bits: u16,
    counter: u32,
    payload: &mut [u8],
) -> FbResult<()> {
    let len = effective_len(config, payload)
        .map_err(|_| FbError::Codec("E2E payload length invalid".into()))?;
    let crc_byte = (config.crc_offset_bits / 8) as usize;
    let cnt_byte = (config.counter_offset_bits / 8) as usize;

    match config.profile {
        E2eProfile::Profile01 | E2eProfile::Profile11 => {
            if crc_byte >= len {
                return Err(FbError::Codec(
                    "E2E P01/P11 CRC offset out of bounds".into(),
                ));
            }
            let cnt4 = (counter % 15) as u8;
            write_nibble(&mut payload[..len], config.counter_offset_bits, cnt4)?;
            if data_id_mode == E2eDataIdMode::Nibble {
                let id_nibble = ((config.data_id >> 8) & 0x0F) as u8;
                write_nibble(&mut payload[..len], nibble_offset_bits, id_nibble)?;
            }
            let crc = compute_p01_p11_crc(
                config.data_id,
                data_id_mode,
                cnt4,
                crc_byte,
                &payload[..len],
            );
            payload[crc_byte] = crc;
        }
        E2eProfile::Profile02 => {
            if crc_byte >= len {
                return Err(FbError::Codec("E2E P02 CRC offset out of bounds".into()));
            }
            let cnt4 = (counter & 0x0F) as u8;
            write_nibble(&mut payload[..len], config.counter_offset_bits, cnt4)?;
            let crc = compute_p02_crc(config, cnt4, crc_byte, &payload[..len]);
            payload[crc_byte] = crc;
        }
        E2eProfile::Profile04 => {
            if crc_byte + 4 > len || cnt_byte + 2 > len {
                return Err(FbError::Codec("E2E P04 header out of bounds".into()));
            }
            if let Some(hdr) = is_standard_p04_header(config) {
                if hdr + 12 > len {
                    return Err(FbError::Codec(
                        "E2E P04 12-byte header out of bounds".into(),
                    ));
                }
                payload[hdr..hdr + 2].copy_from_slice(&(len as u16).to_be_bytes());
                payload[hdr + 2..hdr + 4].copy_from_slice(&(counter as u16).to_be_bytes());
                payload[hdr + 4..hdr + 8].copy_from_slice(&config.data_id.to_be_bytes());
                let mut reg = 0xFFFF_FFFFu32;
                reg = crc32_p4_update(reg, &payload[..crc_byte]);
                if crc_byte + 4 < len {
                    reg = crc32_p4_update(reg, &payload[crc_byte + 4..len]);
                }
                let crc = reg ^ 0xFFFF_FFFF;
                payload[crc_byte..crc_byte + 4].copy_from_slice(&crc.to_be_bytes());
            } else {
                payload[cnt_byte..cnt_byte + 2].copy_from_slice(&(counter as u16).to_be_bytes());
                let mut reg = 0xFFFF_FFFFu32;
                reg = crc32_p4_update(reg, &payload[..crc_byte]);
                if crc_byte + 4 < len {
                    reg = crc32_p4_update(reg, &payload[crc_byte + 4..len]);
                }
                reg = crc32_p4_update(reg, &config.data_id.to_be_bytes());
                reg = crc32_p4_update(reg, &(len as u16).to_be_bytes());
                let crc = reg ^ 0xFFFF_FFFF;
                payload[crc_byte..crc_byte + 4].copy_from_slice(&crc.to_be_bytes());
            }
        }
        E2eProfile::Profile05 => {
            if crc_byte + 2 > len || cnt_byte >= len {
                return Err(FbError::Codec("E2E P05 header out of bounds".into()));
            }
            payload[cnt_byte] = counter as u8;
            let mut reg = 0xFFFFu16;
            if crc_byte > 0 {
                reg = crc16_ccitt_false_update(reg, &payload[..crc_byte]);
            }
            if crc_byte + 2 < len {
                reg = crc16_ccitt_false_update(reg, &payload[crc_byte + 2..len]);
            }
            let id_le = (config.data_id as u16).to_le_bytes();
            let crc = crc16_ccitt_false_update(reg, &id_le);
            payload[crc_byte..crc_byte + 2].copy_from_slice(&crc.to_le_bytes());
        }
        E2eProfile::Profile06 => {
            if crc_byte + 2 > len || cnt_byte >= len {
                return Err(FbError::Codec("E2E P06 header out of bounds".into()));
            }
            if let Some(hdr) = is_standard_p06_header(config) {
                if hdr + 5 > len {
                    return Err(FbError::Codec("E2E P06 5-byte header out of bounds".into()));
                }
                payload[hdr + 2..hdr + 4].copy_from_slice(&(len as u16).to_be_bytes());
            }
            payload[cnt_byte] = counter as u8;
            let mut reg = 0xFFFFu16;
            if crc_byte > 0 {
                reg = crc16_ccitt_false_update(reg, &payload[..crc_byte]);
            }
            if crc_byte + 2 < len {
                reg = crc16_ccitt_false_update(reg, &payload[crc_byte + 2..len]);
            }
            let id_be = (config.data_id as u16).to_be_bytes();
            let crc = crc16_ccitt_false_update(reg, &id_be);
            payload[crc_byte..crc_byte + 2].copy_from_slice(&crc.to_be_bytes());
        }
        E2eProfile::Profile07 => {
            if crc_byte + 8 > len || cnt_byte + 4 > len {
                return Err(FbError::Codec("E2E P07 header out of bounds".into()));
            }
            if let Some(hdr) = is_standard_p07_header(config) {
                if hdr + 20 > len {
                    return Err(FbError::Codec(
                        "E2E P07 20-byte header out of bounds".into(),
                    ));
                }
                payload[hdr + 8..hdr + 12].copy_from_slice(&(len as u32).to_be_bytes());
                payload[hdr + 12..hdr + 16].copy_from_slice(&counter.to_be_bytes());
                payload[hdr + 16..hdr + 20].copy_from_slice(&config.data_id.to_be_bytes());
                let mut reg = 0xFFFF_FFFF_FFFF_FFFFu64;
                if crc_byte > 0 {
                    reg = crc64_ecma_update(reg, &payload[..crc_byte]);
                }
                if crc_byte + 8 < len {
                    reg = crc64_ecma_update(reg, &payload[crc_byte + 8..len]);
                }
                let crc = reg ^ 0xFFFF_FFFF_FFFF_FFFF;
                payload[crc_byte..crc_byte + 8].copy_from_slice(&crc.to_be_bytes());
            } else {
                payload[cnt_byte..cnt_byte + 4].copy_from_slice(&counter.to_be_bytes());
                let mut reg = 0xFFFF_FFFF_FFFF_FFFFu64;
                if crc_byte > 0 {
                    reg = crc64_ecma_update(reg, &payload[..crc_byte]);
                }
                if crc_byte + 8 < len {
                    reg = crc64_ecma_update(reg, &payload[crc_byte + 8..len]);
                }
                reg = crc64_ecma_update(reg, &config.data_id.to_be_bytes());
                reg = crc64_ecma_update(reg, &(len as u32).to_be_bytes());
                let crc = reg ^ 0xFFFF_FFFF_FFFF_FFFF;
                payload[crc_byte..crc_byte + 8].copy_from_slice(&crc.to_be_bytes());
            }
        }
    }
    Ok(())
}

fn parse_and_compute_crc(
    config: &E2eConfig,
    data_id_mode: E2eDataIdMode,
    nibble_offset_bits: u16,
    payload: &[u8],
) -> Result<ParsedE2e, E2eCheckStatus> {
    let len = effective_len(config, payload)?;
    let data = &payload[..len];
    let crc_byte = (config.crc_offset_bits / 8) as usize;
    let cnt_byte = (config.counter_offset_bits / 8) as usize;

    match config.profile {
        E2eProfile::Profile01 | E2eProfile::Profile11 => {
            if crc_byte >= len {
                return Err(E2eCheckStatus::InvalidLength);
            }
            let counter = read_nibble(data, config.counter_offset_bits)?;
            let mut header_ok = true;
            if data_id_mode == E2eDataIdMode::Nibble {
                let rx_nibble = read_nibble(data, nibble_offset_bits)?;
                if rx_nibble != ((config.data_id >> 8) & 0x0F) as u8 {
                    header_ok = false;
                }
            }
            let received_crc = data[crc_byte] as u64;
            let expected_crc =
                compute_p01_p11_crc(config.data_id, data_id_mode, counter, crc_byte, data) as u64;
            Ok(ParsedE2e {
                counter: counter as u32,
                expected_crc,
                received_crc,
                header_ok,
            })
        }
        E2eProfile::Profile02 => {
            if crc_byte >= len {
                return Err(E2eCheckStatus::InvalidLength);
            }
            let counter = read_nibble(data, config.counter_offset_bits)?;
            let received_crc = data[crc_byte] as u64;
            let expected_crc = compute_p02_crc(config, counter, crc_byte, data) as u64;
            Ok(ParsedE2e {
                counter: counter as u32,
                expected_crc,
                received_crc,
                header_ok: true,
            })
        }
        E2eProfile::Profile04 => {
            if crc_byte + 4 > len || cnt_byte + 2 > len {
                return Err(E2eCheckStatus::InvalidLength);
            }
            let received_crc = u32::from_be_bytes([
                data[crc_byte],
                data[crc_byte + 1],
                data[crc_byte + 2],
                data[crc_byte + 3],
            ]) as u64;
            if let Some(hdr) = is_standard_p04_header(config) {
                if hdr + 12 > len {
                    return Err(E2eCheckStatus::InvalidLength);
                }
                let rx_len = u16::from_be_bytes([data[hdr], data[hdr + 1]]) as usize;
                let counter = u16::from_be_bytes([data[hdr + 2], data[hdr + 3]]) as u32;
                let rx_data_id = u32::from_be_bytes([
                    data[hdr + 4],
                    data[hdr + 5],
                    data[hdr + 6],
                    data[hdr + 7],
                ]);
                let mut reg = 0xFFFF_FFFFu32;
                reg = crc32_p4_update(reg, &data[..crc_byte]);
                if crc_byte + 4 < len {
                    reg = crc32_p4_update(reg, &data[crc_byte + 4..len]);
                }
                let expected_crc = (reg ^ 0xFFFF_FFFF) as u64;
                let header_ok = rx_len == len && rx_data_id == config.data_id;
                Ok(ParsedE2e {
                    counter,
                    expected_crc,
                    received_crc,
                    header_ok,
                })
            } else {
                let counter = u16::from_be_bytes([data[cnt_byte], data[cnt_byte + 1]]) as u32;
                let mut reg = 0xFFFF_FFFFu32;
                reg = crc32_p4_update(reg, &data[..crc_byte]);
                if crc_byte + 4 < len {
                    reg = crc32_p4_update(reg, &data[crc_byte + 4..len]);
                }
                reg = crc32_p4_update(reg, &config.data_id.to_be_bytes());
                reg = crc32_p4_update(reg, &(len as u16).to_be_bytes());
                let expected_crc = (reg ^ 0xFFFF_FFFF) as u64;
                Ok(ParsedE2e {
                    counter,
                    expected_crc,
                    received_crc,
                    header_ok: true,
                })
            }
        }
        E2eProfile::Profile05 => {
            if crc_byte + 2 > len || cnt_byte >= len {
                return Err(E2eCheckStatus::InvalidLength);
            }
            let counter = data[cnt_byte] as u32;
            let received_crc = u16::from_le_bytes([data[crc_byte], data[crc_byte + 1]]) as u64;
            let mut reg = 0xFFFFu16;
            if crc_byte > 0 {
                reg = crc16_ccitt_false_update(reg, &data[..crc_byte]);
            }
            if crc_byte + 2 < len {
                reg = crc16_ccitt_false_update(reg, &data[crc_byte + 2..len]);
            }
            let id_le = (config.data_id as u16).to_le_bytes();
            let expected_crc = crc16_ccitt_false_update(reg, &id_le) as u64;
            Ok(ParsedE2e {
                counter,
                expected_crc,
                received_crc,
                header_ok: true,
            })
        }
        E2eProfile::Profile06 => {
            if crc_byte + 2 > len || cnt_byte >= len {
                return Err(E2eCheckStatus::InvalidLength);
            }
            let mut header_ok = true;
            if let Some(hdr) = is_standard_p06_header(config) {
                if hdr + 5 > len {
                    return Err(E2eCheckStatus::InvalidLength);
                }
                let rx_len = u16::from_be_bytes([data[hdr + 2], data[hdr + 3]]) as usize;
                if rx_len != len {
                    header_ok = false;
                }
            }
            let counter = data[cnt_byte] as u32;
            let received_crc = u16::from_be_bytes([data[crc_byte], data[crc_byte + 1]]) as u64;
            let mut reg = 0xFFFFu16;
            if crc_byte > 0 {
                reg = crc16_ccitt_false_update(reg, &data[..crc_byte]);
            }
            if crc_byte + 2 < len {
                reg = crc16_ccitt_false_update(reg, &data[crc_byte + 2..len]);
            }
            let id_be = (config.data_id as u16).to_be_bytes();
            let expected_crc = crc16_ccitt_false_update(reg, &id_be) as u64;
            Ok(ParsedE2e {
                counter,
                expected_crc,
                received_crc,
                header_ok,
            })
        }
        E2eProfile::Profile07 => {
            if crc_byte + 8 > len || cnt_byte + 4 > len {
                return Err(E2eCheckStatus::InvalidLength);
            }
            let received_crc = u64::from_be_bytes([
                data[crc_byte],
                data[crc_byte + 1],
                data[crc_byte + 2],
                data[crc_byte + 3],
                data[crc_byte + 4],
                data[crc_byte + 5],
                data[crc_byte + 6],
                data[crc_byte + 7],
            ]);
            if let Some(hdr) = is_standard_p07_header(config) {
                if hdr + 20 > len {
                    return Err(E2eCheckStatus::InvalidLength);
                }
                let rx_len = u32::from_be_bytes([
                    data[hdr + 8],
                    data[hdr + 9],
                    data[hdr + 10],
                    data[hdr + 11],
                ]) as usize;
                let counter = u32::from_be_bytes([
                    data[hdr + 12],
                    data[hdr + 13],
                    data[hdr + 14],
                    data[hdr + 15],
                ]);
                let rx_data_id = u32::from_be_bytes([
                    data[hdr + 16],
                    data[hdr + 17],
                    data[hdr + 18],
                    data[hdr + 19],
                ]);
                let mut reg = 0xFFFF_FFFF_FFFF_FFFFu64;
                if crc_byte > 0 {
                    reg = crc64_ecma_update(reg, &data[..crc_byte]);
                }
                if crc_byte + 8 < len {
                    reg = crc64_ecma_update(reg, &data[crc_byte + 8..len]);
                }
                let expected_crc = reg ^ 0xFFFF_FFFF_FFFF_FFFF;
                let header_ok = rx_len == len && rx_data_id == config.data_id;
                Ok(ParsedE2e {
                    counter,
                    expected_crc,
                    received_crc,
                    header_ok,
                })
            } else {
                let counter = u32::from_be_bytes([
                    data[cnt_byte],
                    data[cnt_byte + 1],
                    data[cnt_byte + 2],
                    data[cnt_byte + 3],
                ]);
                let mut reg = 0xFFFF_FFFF_FFFF_FFFFu64;
                if crc_byte > 0 {
                    reg = crc64_ecma_update(reg, &data[..crc_byte]);
                }
                if crc_byte + 8 < len {
                    reg = crc64_ecma_update(reg, &data[crc_byte + 8..len]);
                }
                reg = crc64_ecma_update(reg, &config.data_id.to_be_bytes());
                reg = crc64_ecma_update(reg, &(len as u32).to_be_bytes());
                let expected_crc = reg ^ 0xFFFF_FFFF_FFFF_FFFF;
                Ok(ParsedE2e {
                    counter,
                    expected_crc,
                    received_crc,
                    header_ok: true,
                })
            }
        }
    }
}

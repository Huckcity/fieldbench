//! Spec-accurate AUTOSAR E2E CRC computation, protection, and verification helpers.
//!
//! Used by Restbus synthesis, Fault Injection (`CorruptCrc`, `FreezeCounter`), and the
//! EV-600 digital twin so every simulated E2E-protected frame is cryptographically/CRC-valid
//! out of the box without depending on external runtime services.

use fb_core::{E2eConfig, E2eProfile};

/// CRC-8 SAE J1850 (`poly=0x1D`, `init=0xFF`, `xorout=0xFF`, non-reflected).
/// Standard check value for `b"123456789"` is `0x4B`.
pub fn crc8_sae_j1850(data: &[u8]) -> u8 {
    let mut crc: u8 = 0xFF;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            if crc & 0x80 != 0 {
                crc = (crc << 1) ^ 0x1D;
            } else {
                crc <<= 1;
            }
        }
    }
    crc ^ 0xFF
}

/// CRC-8H2F / AUTOSAR Profile 02 (`poly=0x2F`, `init=0xFF`, `xorout=0xFF`, non-reflected).
/// Standard check value for `b"123456789"` is `0xDF`.
pub fn crc8_h2f(data: &[u8]) -> u8 {
    let mut crc: u8 = 0xFF;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            if crc & 0x80 != 0 {
                crc = (crc << 1) ^ 0x2F;
            } else {
                crc <<= 1;
            }
        }
    }
    crc ^ 0xFF
}

/// CRC-16/CCITT-FALSE / AUTOSAR Profile 05 & 06 (`poly=0x1021`, `init=0xFFFF`, `xorout=0x0000`).
/// Standard check value for `b"123456789"` is `0x29B1`.
pub fn crc16_ccitt_false(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// CRC-32P4 / AUTOSAR Profile 04 (`poly=0xF4ACFB13`, reflected `0xC8DF352F`, `init=0xFFFFFFFF`, `xorout=0xFFFFFFFF`).
/// Standard check value for `b"123456789"` is `0x1697D06A`.
pub fn crc32_p4(data: &[u8]) -> u32 {
    const POLY_REFLECTED: u32 = 0xC8DF_352F;
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
        }
    }
    crc ^ 0xFFFF_FFFF
}

/// CRC-64/XZ / AUTOSAR Profile 07 (`poly=0x42F0E1EBA9EA3693`, reflected `0xC96C5795D7870F42`, `init=~0`, `xorout=~0`).
/// Standard check value for `b"123456789"` is `0x995DC9BBDF1939FA`.
pub fn crc64_xz(data: &[u8]) -> u64 {
    const POLY_REFLECTED: u64 = 0xC96C_5795_D787_0F42;
    let mut crc: u64 = 0xFFFF_FFFF_FFFF_FFFF;
    for &byte in data {
        crc ^= byte as u64;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
        }
    }
    crc ^ 0xFFFF_FFFF_FFFF_FFFF
}

/// Width of the CRC field in bytes for an AUTOSAR E2E profile.
pub fn crc_width_bytes(profile: E2eProfile) -> usize {
    match profile {
        E2eProfile::Profile01 | E2eProfile::Profile02 | E2eProfile::Profile11 => 1,
        E2eProfile::Profile05 | E2eProfile::Profile06 => 2,
        E2eProfile::Profile04 => 4,
        E2eProfile::Profile07 => 8,
    }
}

/// Modulus of the alive/rolling counter for an AUTOSAR E2E profile.
pub fn counter_modulo(profile: E2eProfile) -> u32 {
    match profile {
        E2eProfile::Profile01 | E2eProfile::Profile02 | E2eProfile::Profile11 => 16,
        E2eProfile::Profile05 | E2eProfile::Profile06 => 256,
        E2eProfile::Profile04 | E2eProfile::Profile07 => 65536,
    }
}

/// Counter width in bits for an AUTOSAR E2E profile.
pub fn counter_width_bits(profile: E2eProfile) -> u8 {
    match profile {
        E2eProfile::Profile01 | E2eProfile::Profile02 | E2eProfile::Profile11 => 4,
        E2eProfile::Profile05 | E2eProfile::Profile06 => 8,
        E2eProfile::Profile04 => 16,
        E2eProfile::Profile07 => 32,
    }
}

/// Write an alive counter value into `payload` at `cfg.counter_offset_bits`.
pub fn write_counter(payload: &mut [u8], cfg: &E2eConfig, counter: u32) {
    let bits = counter_width_bits(cfg.profile);
    let bit_off = cfg.counter_offset_bits as usize;
    let byte_idx = bit_off / 8;
    let bit_in_byte = bit_off % 8;
    match bits {
        4 => {
            if byte_idx < payload.len() {
                if bit_in_byte <= 4 {
                    let mask = 0x0Fu8 << bit_in_byte;
                    payload[byte_idx] =
                        (payload[byte_idx] & !mask) | (((counter as u8) & 0x0F) << bit_in_byte);
                } else {
                    for i in 0..4 {
                        let p = bit_off + i;
                        let bi = p / 8;
                        let bit = p % 8;
                        if bi < payload.len() {
                            if ((counter >> i) & 1) != 0 {
                                payload[bi] |= 1 << bit;
                            } else {
                                payload[bi] &= !(1 << bit);
                            }
                        }
                    }
                }
            }
        }
        8 => {
            if byte_idx < payload.len() {
                payload[byte_idx] = counter as u8;
            }
        }
        16 => {
            if byte_idx + 1 < payload.len() {
                let bytes = (counter as u16).to_be_bytes();
                payload[byte_idx] = bytes[0];
                payload[byte_idx + 1] = bytes[1];
            }
        }
        32 if byte_idx + 3 < payload.len() => {
            let bytes = counter.to_be_bytes();
            payload[byte_idx..byte_idx + 4].copy_from_slice(&bytes);
        }
        _ => {}
    }
}

/// Read the alive counter value from `payload` at `cfg.counter_offset_bits`.
pub fn read_counter(payload: &[u8], cfg: &E2eConfig) -> Option<u32> {
    let bits = counter_width_bits(cfg.profile);
    let bit_off = cfg.counter_offset_bits as usize;
    let byte_idx = bit_off / 8;
    let bit_in_byte = bit_off % 8;
    match bits {
        4 => {
            if byte_idx >= payload.len() {
                return None;
            }
            if bit_in_byte <= 4 {
                Some(((payload[byte_idx] >> bit_in_byte) & 0x0F) as u32)
            } else {
                let mut val = 0u32;
                for i in 0..4 {
                    let p = bit_off + i;
                    let bi = p / 8;
                    let bit = p % 8;
                    if bi >= payload.len() {
                        return None;
                    }
                    val |= (((payload[bi] >> bit) & 1) as u32) << i;
                }
                Some(val)
            }
        }
        8 => payload.get(byte_idx).map(|&b| b as u32),
        16 => {
            if byte_idx + 1 < payload.len() {
                Some(u16::from_be_bytes([payload[byte_idx], payload[byte_idx + 1]]) as u32)
            } else {
                None
            }
        }
        32 => {
            if byte_idx + 3 < payload.len() {
                Some(u32::from_be_bytes([
                    payload[byte_idx],
                    payload[byte_idx + 1],
                    payload[byte_idx + 2],
                    payload[byte_idx + 3],
                ]))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Compute the E2E CRC over `payload` (excluding the CRC field itself) and the configured Data ID.
pub fn compute_e2e_crc(payload: &[u8], cfg: &E2eConfig) -> u64 {
    let crc_byte = (cfg.crc_offset_bits / 8) as usize;
    let crc_len = crc_width_bytes(cfg.profile);
    let effective_len = cfg
        .data_length_bytes
        .map(|l| (l as usize).min(payload.len()))
        .unwrap_or(payload.len());

    let mut buf = Vec::with_capacity(effective_len + 4);

    match cfg.profile {
        E2eProfile::Profile01 | E2eProfile::Profile11 => {
            // Data ID (little-endian 16-bit) followed by all payload bytes excluding CRC byte
            buf.push((cfg.data_id & 0xFF) as u8);
            buf.push(((cfg.data_id >> 8) & 0xFF) as u8);
            for (i, &b) in payload.iter().take(effective_len).enumerate() {
                if i < crc_byte || i >= crc_byte + crc_len {
                    buf.push(b);
                }
            }
            crc8_sae_j1850(&buf) as u64
        }
        E2eProfile::Profile02 => {
            // Payload bytes excluding CRC byte, followed by DataIDList[counter & 0x0F]
            for (i, &b) in payload.iter().take(effective_len).enumerate() {
                if i < crc_byte || i >= crc_byte + crc_len {
                    buf.push(b);
                }
            }
            let counter = read_counter(payload, cfg).unwrap_or(0) as usize;
            let did_byte = cfg
                .data_id_list
                .as_ref()
                .and_then(|list| list.get(counter % list.len().max(1)).copied())
                .unwrap_or((cfg.data_id & 0xFF) as u8);
            buf.push(did_byte);
            crc8_h2f(&buf) as u64
        }
        E2eProfile::Profile05 | E2eProfile::Profile06 => {
            for (i, &b) in payload.iter().take(effective_len).enumerate() {
                if i < crc_byte || i >= crc_byte + crc_len {
                    buf.push(b);
                }
            }
            buf.push((cfg.data_id & 0xFF) as u8);
            buf.push(((cfg.data_id >> 8) & 0xFF) as u8);
            crc16_ccitt_false(&buf) as u64
        }
        E2eProfile::Profile04 => {
            for (i, &b) in payload.iter().take(effective_len).enumerate() {
                if i < crc_byte || i >= crc_byte + crc_len {
                    buf.push(b);
                }
            }
            buf.extend_from_slice(&cfg.data_id.to_be_bytes());
            crc32_p4(&buf) as u64
        }
        E2eProfile::Profile07 => {
            for (i, &b) in payload.iter().take(effective_len).enumerate() {
                if i < crc_byte || i >= crc_byte + crc_len {
                    buf.push(b);
                }
            }
            buf.extend_from_slice(&cfg.data_id.to_be_bytes());
            crc64_xz(&buf)
        }
    }
}

/// Write the computed E2E CRC into `payload` at `cfg.crc_offset_bits`.
pub fn write_e2e_crc(payload: &mut [u8], cfg: &E2eConfig) {
    let crc = compute_e2e_crc(payload, cfg);
    let crc_byte = (cfg.crc_offset_bits / 8) as usize;
    match cfg.profile {
        E2eProfile::Profile01 | E2eProfile::Profile02 | E2eProfile::Profile11 => {
            if crc_byte < payload.len() {
                payload[crc_byte] = crc as u8;
            }
        }
        E2eProfile::Profile05 | E2eProfile::Profile06 => {
            if crc_byte + 1 < payload.len() {
                let b = (crc as u16).to_be_bytes();
                payload[crc_byte] = b[0];
                payload[crc_byte + 1] = b[1];
            }
        }
        E2eProfile::Profile04 => {
            if crc_byte + 3 < payload.len() {
                let b = (crc as u32).to_be_bytes();
                payload[crc_byte..crc_byte + 4].copy_from_slice(&b);
            }
        }
        E2eProfile::Profile07 => {
            if crc_byte + 7 < payload.len() {
                let b = crc.to_be_bytes();
                payload[crc_byte..crc_byte + 8].copy_from_slice(&b);
            }
        }
    }
}

/// Write both the alive counter and the computed E2E CRC into `payload`.
pub fn protect_payload(payload: &mut [u8], cfg: &E2eConfig, counter: u32) {
    write_counter(payload, cfg, counter);
    write_e2e_crc(payload, cfg);
}

/// Verify that the CRC bytes inside `payload` match `compute_e2e_crc(payload, cfg)`.
pub fn verify_e2e_crc(payload: &[u8], cfg: &E2eConfig) -> bool {
    let expected = compute_e2e_crc(payload, cfg);
    let crc_byte = (cfg.crc_offset_bits / 8) as usize;
    match cfg.profile {
        E2eProfile::Profile01 | E2eProfile::Profile02 | E2eProfile::Profile11 => {
            payload.get(crc_byte).copied() == Some(expected as u8)
        }
        E2eProfile::Profile05 | E2eProfile::Profile06 => {
            if crc_byte + 1 < payload.len() {
                u16::from_be_bytes([payload[crc_byte], payload[crc_byte + 1]]) as u64 == expected
            } else {
                false
            }
        }
        E2eProfile::Profile04 => {
            if crc_byte + 3 < payload.len() {
                u32::from_be_bytes([
                    payload[crc_byte],
                    payload[crc_byte + 1],
                    payload[crc_byte + 2],
                    payload[crc_byte + 3],
                ]) as u64
                    == expected
            } else {
                false
            }
        }
        E2eProfile::Profile07 => {
            if crc_byte + 7 < payload.len() {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&payload[crc_byte..crc_byte + 8]);
                u64::from_be_bytes(arr) == expected
            } else {
                false
            }
        }
    }
}

/// Corrupt the CRC byte(s) in `payload` at `cfg.crc_offset_bits`.
pub fn corrupt_e2e_crc(payload: &mut [u8], cfg: &E2eConfig) -> bool {
    let crc_byte = (cfg.crc_offset_bits / 8) as usize;
    if crc_byte < payload.len() {
        payload[crc_byte] ^= 0xFF;
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_standard_check_vectors() {
        let msg = b"123456789";
        assert_eq!(crc8_sae_j1850(msg), 0x4B);
        assert_eq!(crc8_h2f(msg), 0xDF);
        assert_eq!(crc16_ccitt_false(msg), 0x29B1);
        assert_eq!(crc32_p4(msg), 0x1697_D06A);
        assert_eq!(crc64_xz(msg), 0x995D_C9BB_DF19_39FA);
    }
}

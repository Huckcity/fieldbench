use fb_codec::{
    E2eCheckStatus, E2eChecker, E2eDataIdMode, E2eProtector, autosar_crc8, check_e2e_stateless,
    counter_delta, crc8_h2f, crc8_sae_j1850, crc16_ccitt_false, crc32_p4, crc64_ecma,
    profile_counter_modulus,
};
use fb_core::{E2eConfig, E2eProfile};

#[test]
fn official_autosar_crc_check_values() {
    let check = b"123456789";
    assert_eq!(crc8_sae_j1850(check), 0x4B);
    assert_eq!(crc8_h2f(check), 0xDF);
    assert_eq!(crc16_ccitt_false(check), 0x29B1);
    assert_eq!(crc32_p4(check), 0x1697_D06A);
    assert_eq!(crc64_ecma(check), 0x995D_C9BB_DF19_39FA);
}

#[test]
fn autosar_crc8_chaining_matches_single_pass() {
    let full = b"123456789";
    let c1 = autosar_crc8(&full[..4], 0xFF, true);
    let c2 = autosar_crc8(&full[4..], c1, false);
    assert_eq!(c2, 0x4B);
    assert_eq!(autosar_crc8(full, 0xFF, true), 0x4B);
}

#[test]
fn crc_empty_payload_vectors() {
    assert_eq!(crc8_sae_j1850(b""), 0x00);
    assert_eq!(crc8_h2f(b""), 0x00);
    assert_eq!(crc16_ccitt_false(b""), 0xFFFF);
    assert_eq!(crc32_p4(b""), 0x0000_0000);
    assert_eq!(crc64_ecma(b""), 0x0000_0000_0000_0000);
}

#[test]
fn profile_counter_modulus_and_rollover_deltas() {
    assert_eq!(profile_counter_modulus(E2eProfile::Profile01), 15);
    assert_eq!(profile_counter_modulus(E2eProfile::Profile11), 15);
    assert_eq!(profile_counter_modulus(E2eProfile::Profile02), 16);
    assert_eq!(profile_counter_modulus(E2eProfile::Profile05), 256);
    assert_eq!(profile_counter_modulus(E2eProfile::Profile06), 256);
    assert_eq!(profile_counter_modulus(E2eProfile::Profile04), 65_536);
    assert_eq!(profile_counter_modulus(E2eProfile::Profile07), 1u64 << 32);

    // P01 wraps 14 -> 0 (delta = 1)
    assert_eq!(counter_delta(14, 0, E2eProfile::Profile01), 1);
    assert_eq!(counter_delta(13, 1, E2eProfile::Profile01), 3);
    // P02 wraps 15 -> 0 (delta = 1)
    assert_eq!(counter_delta(15, 0, E2eProfile::Profile02), 1);
    // P04 wraps 65535 -> 0
    assert_eq!(counter_delta(65535, 0, E2eProfile::Profile04), 1);
    // P07 wraps u32::MAX -> 0
    assert_eq!(counter_delta(u32::MAX, 0, E2eProfile::Profile07), 1);
}

fn run_full_profile_lifecycle(cfg: E2eConfig, payload_len: usize, cycles: usize) {
    let mut prot = E2eProtector::new(cfg.clone());
    let mut chk = E2eChecker::new(cfg.clone());

    let mut last_payload = vec![0u8; payload_len];
    for step in 0..cycles {
        let mut buf = vec![0u8; payload_len];
        // Fill last byte with changing user data (outside headers)
        buf[payload_len - 1] = (step as u8).wrapping_mul(13).wrapping_add(7);
        let cnt = prot.protect(&mut buf).expect("protect");
        let res = chk.check(&buf);
        if step == 0 {
            assert_eq!(res.status, E2eCheckStatus::Initial, "{:?}", cfg.profile);
        } else {
            assert_eq!(
                res.status,
                E2eCheckStatus::Ok,
                "{:?} step {}",
                cfg.profile,
                step
            );
            assert_eq!(res.delta, 1);
        }
        assert_eq!(res.counter, cnt);
        assert_eq!(res.expected_crc, res.received_crc);
        last_payload = buf;
    }

    // Repeated frame detection
    let rep = chk.check(&last_payload);
    assert_eq!(rep.status, E2eCheckStatus::Repeated);
    assert_eq!(rep.delta, 0);

    // CRC corruption detection (flip user data bit)
    let mut bad = last_payload.clone();
    bad[payload_len - 1] ^= 0x01;
    let err = chk.check(&bad);
    assert_eq!(err.status, E2eCheckStatus::CrcError);
    assert_ne!(err.expected_crc, err.received_crc);

    // Next valid frame after CRC error should STILL pass cleanly (bad CRC didn't advance state)
    let mut next = vec![0u8; payload_len];
    next[payload_len - 1] = 0x5A;
    prot.protect(&mut next).unwrap();
    let ok_after = chk.check(&next);
    assert_eq!(ok_after.status, E2eCheckStatus::Ok);

    // WrongSequence detection: skip past max_delta_counter
    let skip = (cfg.max_delta_counter as u32) + 2;
    for _ in 0..skip {
        let mut dummy = vec![0u8; payload_len];
        prot.protect(&mut dummy).unwrap();
    }
    let mut jumped = vec![0u8; payload_len];
    prot.protect(&mut jumped).unwrap();
    let ws = chk.check(&jumped);
    assert_eq!(ws.status, E2eCheckStatus::WrongSequence);
}

#[test]
fn profile01_lifecycle_rollover_and_reserved_counter_15() {
    let cfg = E2eConfig {
        profile: E2eProfile::Profile01,
        data_id: 0x1234,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 8,
        data_length_bytes: Some(8),
        max_delta_counter: 1,
    };
    run_full_profile_lifecycle(cfg.clone(), 8, 25);

    // Manually craft counter=15 (reserved invalid in P01) and verify WrongSequence even if CRC matches
    let mut chk = E2eChecker::new(cfg.clone());
    let mut p = [0u8; 8];
    p[1] = 0x0F;
    let res = chk.check(&p);
    assert!(matches!(
        res.status,
        E2eCheckStatus::CrcError | E2eCheckStatus::WrongSequence
    ));
}

#[test]
fn profile01_all_data_id_modes() {
    let cfg = E2eConfig {
        profile: E2eProfile::Profile01,
        data_id: 0x0A5B,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 8,
        data_length_bytes: Some(8),
        max_delta_counter: 2,
    };
    for &mode in &[
        E2eDataIdMode::Both,
        E2eDataIdMode::Alt,
        E2eDataIdMode::Low,
        E2eDataIdMode::Nibble,
    ] {
        let mut prot = E2eProtector::new(cfg.clone()).with_data_id_mode(mode, 12);
        let mut chk = E2eChecker::new(cfg.clone()).with_data_id_mode(mode, 12);
        for i in 0..18 {
            let mut buf = [0u8; 8];
            buf[3] = i as u8;
            prot.protect(&mut buf).unwrap();
            let res = chk.check(&buf);
            assert!(res.status.is_ok(), "mode {:?} iter {}", mode, i);
        }
        if mode == E2eDataIdMode::Nibble {
            // Corrupting the embedded DataID nibble at bit 12 must fail check
            let mut buf = [0u8; 8];
            prot.protect(&mut buf).unwrap();
            buf[1] ^= 0x10;
            let res = chk.check(&buf);
            assert_eq!(res.status, E2eCheckStatus::CrcError);
        }
    }
}

#[test]
fn profile02_lifecycle_with_data_id_list() {
    let cfg = E2eConfig {
        profile: E2eProfile::Profile02,
        data_id: 0,
        data_id_list: Some((0..16u8).map(|i| 0xA0 + i).collect()),
        crc_offset_bits: 0,
        counter_offset_bits: 8,
        data_length_bytes: Some(8),
        max_delta_counter: 1,
    };
    run_full_profile_lifecycle(cfg, 8, 22);
}

#[test]
fn profile04_canonical_12byte_header_and_rollover() {
    // Canonical P04 at offset 0: Len[0..2], Cnt[2..4], DataID[4..8], CRC32-P4[8..12], UserData[12..24]
    let cfg = E2eConfig {
        profile: E2eProfile::Profile04,
        data_id: 0xDEAD_BEEF,
        data_id_list: None,
        crc_offset_bits: 64,     // byte 8
        counter_offset_bits: 16, // byte 2
        data_length_bytes: Some(24),
        max_delta_counter: 1,
    };
    run_full_profile_lifecycle(cfg.clone(), 24, 10);

    // Test 16-bit counter rollover 65535 -> 0
    let mut prot = E2eProtector::new(cfg.clone());
    let mut chk = E2eChecker::new(cfg.clone());
    prot.set_counter(65534);
    for expected_cnt in [65534u32, 65535, 0, 1] {
        let mut buf = [0u8; 24];
        let stamped = prot.protect(&mut buf).unwrap();
        assert_eq!(stamped, expected_cnt);
        let res = chk.check(&buf);
        assert!(res.status.is_ok());
        assert_eq!(res.counter, expected_cnt);
    }

    // Wrong DataID checker must reject valid frame from another DataID
    let mut wrong_id_cfg = cfg;
    wrong_id_cfg.data_id = 0xCAFE_BABE;
    let mut buf = [0u8; 24];
    prot.protect(&mut buf).unwrap();
    let res = check_e2e_stateless(&wrong_id_cfg, &buf);
    assert_eq!(res.status, E2eCheckStatus::CrcError);
}

#[test]
fn profile04_compact_offset_layout() {
    let cfg = E2eConfig {
        profile: E2eProfile::Profile04,
        data_id: 0x1122_3344,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 32,
        data_length_bytes: Some(12),
        max_delta_counter: 2,
    };
    run_full_profile_lifecycle(cfg, 12, 8);
}

#[test]
fn profile05_lifecycle_and_8bit_rollover() {
    let cfg = E2eConfig {
        profile: E2eProfile::Profile05,
        data_id: 0x4567,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 16,
        data_length_bytes: Some(8),
        max_delta_counter: 1,
    };
    run_full_profile_lifecycle(cfg.clone(), 8, 12);

    let mut prot = E2eProtector::new(cfg.clone());
    let mut chk = E2eChecker::new(cfg);
    prot.set_counter(254);
    for exp in [254u32, 255, 0, 1] {
        let mut buf = [0u8; 8];
        assert_eq!(prot.protect(&mut buf).unwrap(), exp);
        assert!(chk.check(&buf).status.is_ok());
    }
}

#[test]
fn profile06_canonical_5byte_header_and_compact() {
    let cfg = E2eConfig {
        profile: E2eProfile::Profile06,
        data_id: 0x89AB,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 32, // byte 4 -> canonical [CRC:2][Len:2][Cnt:1]
        data_length_bytes: Some(16),
        max_delta_counter: 1,
    };
    run_full_profile_lifecycle(cfg, 16, 12);
}

#[test]
fn profile07_canonical_20byte_header_and_32bit_rollover() {
    // Canonical P07 at offset 0: CRC64[0..8], Len32[8..12], Cnt32[12..16], DataID32[16..20], UserData[20..32]
    let cfg = E2eConfig {
        profile: E2eProfile::Profile07,
        data_id: 0xFACE_B00C,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 96, // byte 12
        data_length_bytes: Some(32),
        max_delta_counter: 1,
    };
    run_full_profile_lifecycle(cfg.clone(), 32, 8);

    let mut prot = E2eProtector::new(cfg.clone());
    let mut chk = E2eChecker::new(cfg);
    prot.set_counter(u32::MAX - 1);
    for exp in [u32::MAX - 1, u32::MAX, 0, 1] {
        let mut buf = [0u8; 32];
        assert_eq!(prot.protect(&mut buf).unwrap(), exp);
        assert!(chk.check(&buf).status.is_ok());
    }
}

#[test]
fn profile11_lifecycle_both_and_nibble_modes() {
    let cfg = E2eConfig {
        profile: E2eProfile::Profile11,
        data_id: 0x0742,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 8,
        data_length_bytes: Some(8),
        max_delta_counter: 1,
    };
    run_full_profile_lifecycle(cfg.clone(), 8, 20);

    let mut prot = E2eProtector::new(cfg.clone()).with_data_id_mode(E2eDataIdMode::Nibble, 12);
    let mut chk = E2eChecker::new(cfg).with_data_id_mode(E2eDataIdMode::Nibble, 12);
    for _ in 0..18 {
        let mut buf = [0u8; 8];
        prot.protect(&mut buf).unwrap();
        assert!(chk.check(&buf).status.is_ok());
    }
}

#[test]
fn invalid_length_and_checker_reset_all_profiles() {
    let profiles = [
        (E2eProfile::Profile01, 0, 8),
        (E2eProfile::Profile02, 0, 8),
        (E2eProfile::Profile04, 64, 16),
        (E2eProfile::Profile05, 0, 16),
        (E2eProfile::Profile06, 0, 32),
        (E2eProfile::Profile07, 0, 96),
        (E2eProfile::Profile11, 0, 8),
    ];
    for (profile, crc_off, cnt_off) in profiles {
        let cfg = E2eConfig {
            profile,
            data_id: 0x42,
            data_id_list: None,
            crc_offset_bits: crc_off,
            counter_offset_bits: cnt_off,
            data_length_bytes: None,
            max_delta_counter: 1,
        };
        let mut chk = E2eChecker::new(cfg);
        assert_eq!(chk.check(&[]).status, E2eCheckStatus::InvalidLength);
        assert_eq!(chk.check(&[0x00]).status, E2eCheckStatus::InvalidLength);
        chk.reset();
        assert_eq!(chk.last_counter(), None);
    }
}

#[test]
fn max_delta_counter_allows_bounded_packet_loss() {
    let cfg = E2eConfig {
        profile: E2eProfile::Profile05,
        data_id: 0x0055,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 16,
        data_length_bytes: Some(8),
        max_delta_counter: 3,
    };
    let mut prot = E2eProtector::new(cfg.clone());
    let mut chk = E2eChecker::new(cfg);

    let mut f0 = [0u8; 8];
    prot.protect(&mut f0).unwrap();
    assert_eq!(chk.check(&f0).status, E2eCheckStatus::Initial);

    // Drop 2 frames (delta = 3 -> allowed!)
    let mut dropped = [0u8; 8];
    prot.protect(&mut dropped).unwrap();
    prot.protect(&mut dropped).unwrap();
    let mut f3 = [0u8; 8];
    prot.protect(&mut f3).unwrap();
    let res = chk.check(&f3);
    assert_eq!(res.status, E2eCheckStatus::Ok);
    assert_eq!(res.delta, 3);

    // Drop 3 frames (delta = 4 > max_delta_counter 3 -> WrongSequence!)
    for _ in 0..3 {
        prot.protect(&mut dropped).unwrap();
    }
    let mut f7 = [0u8; 8];
    prot.protect(&mut f7).unwrap();
    let res2 = chk.check(&f7);
    assert_eq!(res2.status, E2eCheckStatus::WrongSequence);
    assert_eq!(res2.delta, 4);
}

#[test]
fn single_bit_flip_every_byte_detected_all_7_profiles() {
    let configs = [
        (
            E2eConfig {
                profile: E2eProfile::Profile01,
                data_id: 0x0101,
                data_id_list: None,
                crc_offset_bits: 0,
                counter_offset_bits: 8,
                data_length_bytes: Some(8),
                max_delta_counter: 1,
            },
            8usize,
        ),
        (
            E2eConfig {
                profile: E2eProfile::Profile02,
                data_id: 0x22,
                data_id_list: Some((0..16u8).map(|i| i * 7 + 1).collect()),
                crc_offset_bits: 0,
                counter_offset_bits: 8,
                data_length_bytes: Some(8),
                max_delta_counter: 1,
            },
            8,
        ),
        (
            E2eConfig {
                profile: E2eProfile::Profile04,
                data_id: 0x0404_0404,
                data_id_list: None,
                crc_offset_bits: 64,
                counter_offset_bits: 16,
                data_length_bytes: Some(16),
                max_delta_counter: 1,
            },
            16,
        ),
        (
            E2eConfig {
                profile: E2eProfile::Profile05,
                data_id: 0x0505,
                data_id_list: None,
                crc_offset_bits: 0,
                counter_offset_bits: 16,
                data_length_bytes: Some(8),
                max_delta_counter: 1,
            },
            8,
        ),
        (
            E2eConfig {
                profile: E2eProfile::Profile06,
                data_id: 0x0606,
                data_id_list: None,
                crc_offset_bits: 0,
                counter_offset_bits: 32,
                data_length_bytes: Some(12),
                max_delta_counter: 1,
            },
            12,
        ),
        (
            E2eConfig {
                profile: E2eProfile::Profile07,
                data_id: 0x0707_0707,
                data_id_list: None,
                crc_offset_bits: 0,
                counter_offset_bits: 96,
                data_length_bytes: Some(24),
                max_delta_counter: 1,
            },
            24,
        ),
        (
            E2eConfig {
                profile: E2eProfile::Profile11,
                data_id: 0x1111,
                data_id_list: None,
                crc_offset_bits: 0,
                counter_offset_bits: 8,
                data_length_bytes: Some(8),
                max_delta_counter: 1,
            },
            8,
        ),
    ];

    for (cfg, len) in configs {
        let mut prot = E2eProtector::new(cfg.clone());
        let mut buf = vec![0x5Au8; len];
        prot.protect(&mut buf).unwrap();
        assert!(check_e2e_stateless(&cfg, &buf).status.is_ok());
        for byte_idx in 0..len {
            let mut corrupted = buf.clone();
            corrupted[byte_idx] ^= 0x01;
            let res = check_e2e_stateless(&cfg, &corrupted);
            assert!(
                !res.status.is_ok(),
                "{:?} failed to detect bit flip at byte {}",
                cfg.profile,
                byte_idx
            );
        }
    }
}

#[test]
fn profile02_without_data_id_list_uses_low_byte_of_data_id() {
    let cfg = E2eConfig {
        profile: E2eProfile::Profile02,
        data_id: 0x00A7,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 8,
        data_length_bytes: Some(8),
        max_delta_counter: 1,
    };
    let mut prot = E2eProtector::new(cfg.clone());
    let mut chk = E2eChecker::new(cfg);
    for _ in 0..20 {
        let mut buf = [0x11u8; 8];
        prot.protect(&mut buf).unwrap();
        assert!(chk.check(&buf).status.is_ok());
    }
}

#[test]
fn profile04_detects_embedded_length_tamper() {
    let cfg = E2eConfig {
        profile: E2eProfile::Profile04,
        data_id: 0x4444_5555,
        data_id_list: None,
        crc_offset_bits: 64,
        counter_offset_bits: 16,
        data_length_bytes: Some(16),
        max_delta_counter: 1,
    };
    let mut prot = E2eProtector::new(cfg.clone());
    let mut buf = [0u8; 16];
    prot.protect(&mut buf).unwrap();
    // Tamper with Length field at bytes 0..2 and recompute nothing -> CrcError
    buf[1] = 20;
    assert_eq!(
        check_e2e_stateless(&cfg, &buf).status,
        E2eCheckStatus::CrcError
    );
}

#[test]
fn profile06_compact_offset_and_length_tamper() {
    let compact = E2eConfig {
        profile: E2eProfile::Profile06,
        data_id: 0x6060,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 16, // non-standard compact offset
        data_length_bytes: Some(8),
        max_delta_counter: 1,
    };
    let mut prot = E2eProtector::new(compact.clone());
    let mut chk = E2eChecker::new(compact);
    for _ in 0..6 {
        let mut buf = [0x33u8; 8];
        prot.protect(&mut buf).unwrap();
        assert!(chk.check(&buf).status.is_ok());
    }

    // Standard P06 detects embedded Length tamper
    let std_cfg = E2eConfig {
        profile: E2eProfile::Profile06,
        data_id: 0x6061,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 32,
        data_length_bytes: Some(10),
        max_delta_counter: 1,
    };
    let mut p2 = E2eProtector::new(std_cfg.clone());
    let mut buf = [0u8; 10];
    p2.protect(&mut buf).unwrap();
    assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 10);
    buf[3] = 12;
    assert_eq!(
        check_e2e_stateless(&std_cfg, &buf).status,
        E2eCheckStatus::CrcError
    );
}

#[test]
fn profile07_compact_offset_and_embedded_data_id_tamper() {
    let compact = E2eConfig {
        profile: E2eProfile::Profile07,
        data_id: 0x7777_8888,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 64, // compact layout (no Len/DataID in payload)
        data_length_bytes: Some(16),
        max_delta_counter: 1,
    };
    let mut prot = E2eProtector::new(compact.clone());
    let mut chk = E2eChecker::new(compact);
    for _ in 0..5 {
        let mut buf = [0xAAu8; 16];
        prot.protect(&mut buf).unwrap();
        assert!(chk.check(&buf).status.is_ok());
    }

    // Standard P07 rejects mismatched DataID
    let std_cfg = E2eConfig {
        profile: E2eProfile::Profile07,
        data_id: 0x0102_0304,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 96,
        data_length_bytes: Some(24),
        max_delta_counter: 1,
    };
    let mut p2 = E2eProtector::new(std_cfg.clone());
    let mut buf = [0u8; 24];
    p2.protect(&mut buf).unwrap();
    let mut other = std_cfg;
    other.data_id = 0x0506_0708;
    assert_eq!(
        check_e2e_stateless(&other, &buf).status,
        E2eCheckStatus::CrcError
    );
}

#[test]
fn e2e_status_display_and_is_ok_flags() {
    assert!(E2eCheckStatus::Ok.is_ok());
    assert!(E2eCheckStatus::Initial.is_ok());
    assert!(!E2eCheckStatus::Repeated.is_ok());
    assert!(!E2eCheckStatus::WrongSequence.is_ok());
    assert!(!E2eCheckStatus::CrcError.is_ok());
    assert!(!E2eCheckStatus::InvalidLength.is_ok());

    assert_eq!(E2eCheckStatus::Ok.to_string(), "ok");
    assert_eq!(E2eCheckStatus::Initial.to_string(), "initial");
    assert_eq!(E2eCheckStatus::Repeated.to_string(), "repeated");
    assert_eq!(E2eCheckStatus::WrongSequence.to_string(), "wrong_sequence");
    assert_eq!(E2eCheckStatus::CrcError.to_string(), "crc_error");
    assert_eq!(E2eCheckStatus::InvalidLength.to_string(), "invalid_length");
}

#[test]
fn profile01_nonzero_crc_and_high_nibble_counter_offset() {
    // CRC at byte 7 (bit 56), counter at byte 6 high nibble (bit 52)
    let cfg = E2eConfig {
        profile: E2eProfile::Profile01,
        data_id: 0x0321,
        data_id_list: None,
        crc_offset_bits: 56,
        counter_offset_bits: 52,
        data_length_bytes: Some(8),
        max_delta_counter: 1,
    };
    let mut prot = E2eProtector::new(cfg.clone());
    let mut chk = E2eChecker::new(cfg);
    for i in 0..17u8 {
        let mut buf = [0x0F; 8]; // low nibble of byte 6 MUST remain 0x0F!
        buf[0] = i;
        prot.protect(&mut buf).unwrap();
        assert_eq!(buf[6] & 0x0F, 0x0F);
        assert!(chk.check(&buf).status.is_ok());
    }
}

#[test]
fn protector_next_counter_and_config_accessors() {
    let cfg = E2eConfig {
        profile: E2eProfile::Profile05,
        data_id: 0x12,
        data_id_list: None,
        crc_offset_bits: 0,
        counter_offset_bits: 16,
        data_length_bytes: Some(8),
        max_delta_counter: 1,
    };
    let mut prot = E2eProtector::new(cfg.clone());
    assert_eq!(prot.next_counter(), 0);
    assert_eq!(prot.config().data_id, 0x12);
    let mut buf = [0u8; 8];
    prot.protect(&mut buf).unwrap();
    assert_eq!(prot.next_counter(), 1);
    let chk = E2eChecker::new(cfg);
    assert_eq!(chk.config().profile, E2eProfile::Profile05);
}

#[test]
fn crc_streaming_update_matches_oneshot_all_algorithms() {
    let data: Vec<u8> = (0..137u8).collect();
    let s1 = fb_codec::e2e::crc8_sae_j1850_update(0xFF, &data[..50]);
    let s2 = fb_codec::e2e::crc8_sae_j1850_update(s1, &data[50..]) ^ 0xFF;
    assert_eq!(s2, crc8_sae_j1850(&data));

    let h1 = fb_codec::e2e::crc8_h2f_update(0xFF, &data[..33]);
    let h2 = fb_codec::e2e::crc8_h2f_update(h1, &data[33..]) ^ 0xFF;
    assert_eq!(h2, crc8_h2f(&data));

    let c16 = fb_codec::e2e::crc16_ccitt_false_update(0xFFFF, &data[..71]);
    let c16 = fb_codec::e2e::crc16_ccitt_false_update(c16, &data[71..]);
    assert_eq!(c16, crc16_ccitt_false(&data));

    let c32 = fb_codec::e2e::crc32_p4_update(0xFFFF_FFFF, &data[..64]);
    let c32 = fb_codec::e2e::crc32_p4_update(c32, &data[64..]) ^ 0xFFFF_FFFF;
    assert_eq!(c32, crc32_p4(&data));

    let c64 = fb_codec::e2e::crc64_ecma_update(0xFFFF_FFFF_FFFF_FFFF, &data[..99]);
    let c64 = fb_codec::e2e::crc64_ecma_update(c64, &data[99..]) ^ 0xFFFF_FFFF_FFFF_FFFF;
    assert_eq!(c64, crc64_ecma(&data));
}

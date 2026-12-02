use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::Signer;
use fb_license::{
    ENV_LICENSE_KEY, ENV_SIGNING_KEY_B64, ENV_VERIFYING_KEY_B64, FREE_TIER_MAX_TRACE_FRAMES,
    KeyPair, LICENSE_KEY_PREFIX, LIVE_STRIPE_KEY_PREFIXES, LicenseClaims, LicenseFeature,
    LicenseStatus, LicenseTier, MAX_CLOCK_SKEW_SECS, StripeKeyKind, TierGate, active_signing_key,
    assert_not_live_stripe_key, classify_stripe_key, decode_signing_key_b64,
    decode_verifying_key_b64, default_license_path, default_verifying_key, encode_signing_key_b64,
    encode_verifying_key_b64, is_live_stripe_key, load_active_license, load_license_from_path,
    load_license_from_path_with_pubkey, mint_license_key, sandbox_keypair, sandbox_signing_key,
    save_license_key, save_license_key_with_pubkey, signing_key_from_env, verify_license_key,
    verify_license_key_with_pubkey,
};
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn sample_claims(tier: LicenseTier, issued_at: u64, expires_at: Option<u64>) -> LicenseClaims {
    LicenseClaims {
        key_id: "lic_2026_ev600_001".to_string(),
        tier,
        email: "bench-eng@fieldbench.dev".to_string(),
        org: Some("Slipway Automotive".to_string()),
        seats: 5,
        issued_at,
        expires_at,
    }
}

fn temp_test_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "fb-license-test-{}-{}-{}",
        tag,
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// ============================================================================
// 1. KeyPair, Sandbox Determinism, and Base64url Encoding
// ============================================================================

#[test]
fn sandbox_keys_are_deterministic_and_match_default_verifying_key() {
    let kp1 = sandbox_keypair();
    let kp2 = sandbox_keypair();
    assert_eq!(kp1.signing_seed_bytes(), kp2.signing_seed_bytes());
    assert_eq!(kp1.verifying_key_bytes(), kp2.verifying_key_bytes());
    assert_eq!(
        kp1.signing_key().to_bytes(),
        sandbox_signing_key().to_bytes()
    );
    assert_eq!(*kp1.verifying_key(), default_verifying_key());
}

#[test]
fn keypair_base64url_import_export_roundtrip() {
    let kp = KeyPair::generate();
    let sk_b64 = kp.signing_key_b64();
    let vk_b64 = kp.verifying_key_b64();
    assert!(!sk_b64.contains('='));
    assert!(!vk_b64.contains('='));

    let restored = KeyPair::from_signing_key_b64(&sk_b64).expect("decode keypair");
    assert_eq!(restored.verifying_key_bytes(), kp.verifying_key_bytes());

    let sk_only = decode_signing_key_b64(&encode_signing_key_b64(kp.signing_key())).unwrap();
    let vk_only = decode_verifying_key_b64(&encode_verifying_key_b64(kp.verifying_key())).unwrap();
    assert_eq!(sk_only.verifying_key(), vk_only);
}

#[test]
fn keypair_debug_redacts_secret_material() {
    let kp = KeyPair::from_seed([0xAB; 32]);
    let dbg = format!("{kp:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains(&kp.signing_key_b64()));
    assert!(dbg.contains(&kp.verifying_key_b64()));
}

#[test]
fn key_b64_decoders_reject_malformed_and_wrong_length_inputs() {
    assert!(decode_signing_key_b64("not!!valid!!b64").is_err());
    assert!(decode_signing_key_b64(&URL_SAFE_NO_PAD.encode([1u8; 16])).is_err());
    assert!(decode_signing_key_b64(&URL_SAFE_NO_PAD.encode([1u8; 33])).is_err());

    assert!(decode_verifying_key_b64("%%%").is_err());
    assert!(decode_verifying_key_b64(&URL_SAFE_NO_PAD.encode([2u8; 31])).is_err());
    assert!(decode_verifying_key_b64(&URL_SAFE_NO_PAD.encode([2u8; 64])).is_err());
}

// ============================================================================
// 2. Ed25519 Mint & Verify Happy Paths
// ============================================================================

#[test]
fn mint_and_verify_with_default_sandbox_key() {
    let claims = sample_claims(LicenseTier::Pro, 1_700_000_000, Some(1_800_000_000));
    let key = mint_license_key(&sandbox_signing_key(), &claims).expect("mint");
    assert!(key.starts_with(LICENSE_KEY_PREFIX));
    assert_eq!(key.matches('.').count(), 1);

    let status = verify_license_key(&key, 1_750_000_000);
    assert!(status.valid, "reason: {}", status.reason);
    assert_eq!(status.tier, LicenseTier::Pro);
    assert_eq!(status.claims.as_ref(), Some(&claims));
    assert!(status.reason.contains("bench-eng@fieldbench.dev"));
    assert!(status.reason.contains("5 seats"));
}

#[test]
fn mint_and_verify_perpetual_site_license_with_custom_keypair() {
    let kp = KeyPair::generate();
    let claims = LicenseClaims {
        key_id: "site_corp_99".to_string(),
        tier: LicenseTier::Site,
        email: "ops@oem.example".to_string(),
        org: None,
        seats: 1,
        issued_at: 1_700_000_000,
        expires_at: None,
    };
    let key = mint_license_key(kp.signing_key(), &claims).unwrap();
    let status = verify_license_key_with_pubkey(&key, kp.verifying_key(), 4_000_000_000);
    assert!(status.valid);
    assert_eq!(status.tier, LicenseTier::Site);
    assert!(status.reason.contains("perpetual"));
    assert!(status.reason.contains("1 seat"));
}

#[test]
fn verify_trims_surrounding_whitespace_and_newlines() {
    let claims = sample_claims(LicenseTier::Team, 1_700_000_000, None);
    let key = mint_license_key(&sandbox_signing_key(), &claims).unwrap();
    let padded = format!("  \t\n{key}\r\n  ");
    let status = verify_license_key(&padded, 1_700_000_100);
    assert!(status.valid);
    assert_eq!(status.tier, LicenseTier::Team);
}

// ============================================================================
// 3. Cryptographic Integrity & Tampering Checks
// ============================================================================

#[test]
fn wrong_public_key_fails_verification() {
    let kp_mint = KeyPair::from_seed([0x11; 32]);
    let kp_other = KeyPair::from_seed([0x22; 32]);
    let claims = sample_claims(LicenseTier::Pro, 1_700_000_000, None);
    let key = mint_license_key(kp_mint.signing_key(), &claims).unwrap();

    // Default verifying key also differs from kp_mint
    let st_default = verify_license_key(&key, 1_700_000_010);
    assert!(!st_default.valid);
    assert_eq!(st_default.tier, LicenseTier::Free);
    assert!(st_default.claims.is_none());

    // Another explicit key fails too
    let st_other = verify_license_key_with_pubkey(&key, kp_other.verifying_key(), 1_700_000_010);
    assert!(!st_other.valid);
    assert_eq!(st_other.tier, LicenseTier::Free);
    assert!(st_other.reason.contains("signature verification failed"));
}

#[test]
fn bit_flip_in_decoded_payload_bytes_rejected() {
    let kp = KeyPair::from_seed([0x33; 32]);
    let claims = sample_claims(LicenseTier::Pro, 1_700_000_000, None);
    let key = mint_license_key(kp.signing_key(), &claims).unwrap();
    let body = key.strip_prefix(LICENSE_KEY_PREFIX).unwrap();
    let (payload_b64, sig_b64) = body.split_once('.').unwrap();

    let mut payload = URL_SAFE_NO_PAD.decode(payload_b64).unwrap();
    // Flip a single bit inside the JSON payload bytes (e.g. changing a character)
    let mid = payload.len() / 2;
    payload[mid] ^= 0x01;
    let tampered = format!(
        "{LICENSE_KEY_PREFIX}{}.{sig_b64}",
        URL_SAFE_NO_PAD.encode(&payload)
    );

    let status = verify_license_key_with_pubkey(&tampered, kp.verifying_key(), 1_700_000_010);
    assert!(!status.valid);
    assert_eq!(status.tier, LicenseTier::Free);
    assert!(status.claims.is_none());
}

#[test]
fn privilege_escalation_payload_swap_pro_to_site_rejected() {
    let kp = KeyPair::from_seed([0x44; 32]);
    let pro_claims = sample_claims(LicenseTier::Pro, 1_700_000_000, None);
    let pro_key = mint_license_key(kp.signing_key(), &pro_claims).unwrap();
    let sig_b64 = pro_key.split_once('.').unwrap().1;

    let site_claims = sample_claims(LicenseTier::Site, 1_700_000_000, None);
    let forged_payload = URL_SAFE_NO_PAD.encode(serde_json::to_string(&site_claims).unwrap());
    let forged_key = format!("{LICENSE_KEY_PREFIX}{forged_payload}.{sig_b64}");

    let status = verify_license_key_with_pubkey(&forged_key, kp.verifying_key(), 1_700_000_010);
    assert!(!status.valid);
    assert_eq!(status.tier, LicenseTier::Free);
    assert!(status.claims.is_none());
}

#[test]
fn bit_flip_in_every_byte_of_signature_rejected() {
    let kp = KeyPair::from_seed([0x55; 32]);
    let claims = sample_claims(LicenseTier::Team, 1_700_000_000, None);
    let key = mint_license_key(kp.signing_key(), &claims).unwrap();
    let body = key.strip_prefix(LICENSE_KEY_PREFIX).unwrap();
    let (payload_b64, sig_b64) = body.split_once('.').unwrap();
    let orig_sig = URL_SAFE_NO_PAD.decode(sig_b64).unwrap();
    assert_eq!(orig_sig.len(), 64);

    // Flip a bit across multiple bytes spanning the full 64-byte Ed25519 signature
    for idx in [0usize, 1, 15, 31, 32, 47, 63] {
        let mut bad_sig = orig_sig.clone();
        bad_sig[idx] ^= 0x80;
        let bad_key = format!(
            "{LICENSE_KEY_PREFIX}{payload_b64}.{}",
            URL_SAFE_NO_PAD.encode(&bad_sig)
        );
        let status = verify_license_key_with_pubkey(&bad_key, kp.verifying_key(), 1_700_000_010);
        assert!(
            !status.valid,
            "signature bit flip at byte {idx} was accepted!"
        );
        assert_eq!(status.tier, LicenseTier::Free);
    }
}

#[test]
fn truncated_and_oversized_signatures_rejected() {
    let kp = KeyPair::from_seed([0x66; 32]);
    let claims = sample_claims(LicenseTier::Pro, 1_700_000_000, None);
    let key = mint_license_key(kp.signing_key(), &claims).unwrap();
    let body = key.strip_prefix(LICENSE_KEY_PREFIX).unwrap();
    let (payload_b64, sig_b64) = body.split_once('.').unwrap();
    let orig_sig = URL_SAFE_NO_PAD.decode(sig_b64).unwrap();

    let short_sig = URL_SAFE_NO_PAD.encode(&orig_sig[..63]);
    let st_short = verify_license_key_with_pubkey(
        &format!("{LICENSE_KEY_PREFIX}{payload_b64}.{short_sig}"),
        kp.verifying_key(),
        1_700_000_010,
    );
    assert!(!st_short.valid);
    assert!(st_short.reason.contains("64 bytes"));

    let mut long_bytes = orig_sig;
    long_bytes.push(0x42);
    let long_sig = URL_SAFE_NO_PAD.encode(&long_bytes);
    let st_long = verify_license_key_with_pubkey(
        &format!("{LICENSE_KEY_PREFIX}{payload_b64}.{long_sig}"),
        kp.verifying_key(),
        1_700_000_010,
    );
    assert!(!st_long.valid);
    assert!(st_long.reason.contains("64 bytes"));
}

// ============================================================================
// 4. Expiration, Perpetual, and Clock Skew Boundaries
// ============================================================================

#[test]
fn expiry_exact_boundary_valid_and_one_second_past_rejected() {
    let exp = 1_800_000_000;
    let claims = sample_claims(LicenseTier::Pro, 1_700_000_000, Some(exp));
    let key = mint_license_key(&sandbox_signing_key(), &claims).unwrap();

    let at_boundary = verify_license_key(&key, exp);
    assert!(at_boundary.valid, "exact expires_at should still be valid");
    assert_eq!(at_boundary.tier, LicenseTier::Pro);

    let expired = verify_license_key(&key, exp + 1);
    assert!(!expired.valid);
    assert_eq!(expired.tier, LicenseTier::Free);
    assert!(expired.reason.contains("expired"));
    assert_eq!(expired.claims.as_ref(), Some(&claims));
}

#[test]
fn clock_skew_tolerance_exact_300s_boundary() {
    let now = 1_700_000_000;
    let claims_ok = sample_claims(LicenseTier::Team, now + MAX_CLOCK_SKEW_SECS, None);
    let key_ok = mint_license_key(&sandbox_signing_key(), &claims_ok).unwrap();
    assert!(verify_license_key(&key_ok, now).valid);

    let claims_future = sample_claims(LicenseTier::Team, now + MAX_CLOCK_SKEW_SECS + 1, None);
    let key_future = mint_license_key(&sandbox_signing_key(), &claims_future).unwrap();
    let status = verify_license_key(&key_future, now);
    assert!(!status.valid);
    assert_eq!(status.tier, LicenseTier::Free);
    assert!(status.reason.contains("not yet valid"));
}

#[test]
fn mint_rejects_expiry_before_issued_at() {
    let claims = sample_claims(LicenseTier::Pro, 1_700_000_500, Some(1_700_000_499));
    let err = mint_license_key(&sandbox_signing_key(), &claims).unwrap_err();
    assert!(err.to_string().contains("expires_at"));
}

// ============================================================================
// 5. Malformed Keys & Claim Validation
// ============================================================================

#[test]
fn empty_and_whitespace_keys_return_free_status() {
    for raw in ["", "   ", "\t\n"] {
        let st = verify_license_key(raw, 1_700_000_000);
        assert!(!st.valid);
        assert_eq!(st.tier, LicenseTier::Free);
        assert!(st.claims.is_none());
    }
}

#[test]
fn malformed_prefix_and_segment_structures_rejected() {
    let cases = [
        "FB2-abc.def",
        "no-prefix.here",
        "FB1-onlyonepart",
        "FB1-.sigonly",
        "FB1-payloadonly.",
        "FB1-a.b.c",
        "FB1-***invalid***.sig",
        "FB1-e30.***invalid***",
        "FB1-e30=.AAAA", // padded base64 rejected
    ];
    for raw in cases {
        let st = verify_license_key(raw, 1_700_000_000);
        assert!(!st.valid, "malformed key '{raw}' should be rejected");
        assert_eq!(st.tier, LicenseTier::Free);
        assert!(st.claims.is_none());
    }
}

#[test]
fn mint_rejects_empty_key_id_empty_email_and_zero_seats() {
    let sk = sandbox_signing_key();

    let mut bad_id = sample_claims(LicenseTier::Pro, 1_700_000_000, None);
    bad_id.key_id = "   ".to_string();
    assert!(mint_license_key(&sk, &bad_id).is_err());

    let mut bad_email = sample_claims(LicenseTier::Pro, 1_700_000_000, None);
    bad_email.email = String::new();
    assert!(mint_license_key(&sk, &bad_email).is_err());

    let mut bad_seats = sample_claims(LicenseTier::Pro, 1_700_000_000, None);
    bad_seats.seats = 0;
    assert!(mint_license_key(&sk, &bad_seats).is_err());
}

#[test]
fn verify_rejects_signed_invalid_claims_and_non_json_payloads() {
    let kp = KeyPair::from_seed([0x77; 32]);
    let sign_raw = |payload: &[u8]| -> String {
        let sig = kp.signing_key().sign(payload);
        format!(
            "{LICENSE_KEY_PREFIX}{}.{}",
            URL_SAFE_NO_PAD.encode(payload),
            URL_SAFE_NO_PAD.encode(sig.to_bytes())
        )
    };

    // Valid signature over non-JSON garbage
    let st_garbage = verify_license_key_with_pubkey(
        &sign_raw(b"not json at all"),
        kp.verifying_key(),
        1_700_000_000,
    );
    assert!(!st_garbage.valid);
    assert!(st_garbage.reason.contains("invalid JSON"));

    // Valid signature over non-UTF-8 bytes
    let st_utf8 = verify_license_key_with_pubkey(
        &sign_raw(&[0xFF, 0xFE, 0xFD]),
        kp.verifying_key(),
        1_700_000_000,
    );
    assert!(!st_utf8.valid);
    assert!(st_utf8.reason.contains("UTF-8"));

    // Valid signature over zero-seat claims
    let zero_seats = LicenseClaims {
        seats: 0,
        ..sample_claims(LicenseTier::Pro, 1_700_000_000, None)
    };
    let st_seats = verify_license_key_with_pubkey(
        &sign_raw(serde_json::to_string(&zero_seats).unwrap().as_bytes()),
        kp.verifying_key(),
        1_700_000_000,
    );
    assert!(!st_seats.valid);
    assert!(st_seats.reason.contains("seat"));

    // Valid signature over empty email claims
    let empty_email = LicenseClaims {
        email: " ".to_string(),
        ..sample_claims(LicenseTier::Pro, 1_700_000_000, None)
    };
    let st_email = verify_license_key_with_pubkey(
        &sign_raw(serde_json::to_string(&empty_email).unwrap().as_bytes()),
        kp.verifying_key(),
        1_700_000_000,
    );
    assert!(!st_email.valid);
    assert!(st_email.reason.contains("email"));

    // Valid signature over empty key_id claims
    let empty_id = LicenseClaims {
        key_id: "".to_string(),
        ..sample_claims(LicenseTier::Pro, 1_700_000_000, None)
    };
    let st_id = verify_license_key_with_pubkey(
        &sign_raw(serde_json::to_string(&empty_id).unwrap().as_bytes()),
        kp.verifying_key(),
        1_700_000_000,
    );
    assert!(!st_id.valid);
    assert!(st_id.reason.contains("key_id"));
}

// ============================================================================
// 6. TierGate Feature Matrix & 100k Frame Limit Gate
// ============================================================================

#[test]
fn tier_gate_full_feature_matrix_across_all_tiers() {
    let all_features = [
        LicenseFeature::UnlimitedTrace,
        LicenseFeature::Mf4BlfExport,
        LicenseFeature::RestbusSim,
        LicenseFeature::CaplTranspile,
        LicenseFeature::UdsFlash,
        LicenseFeature::StlAssertions,
        LicenseFeature::CiReports,
        LicenseFeature::TeamHub,
        LicenseFeature::FleetHil,
    ];

    let sk = sandbox_signing_key();
    let now = 1_750_000_000;

    let free_status = verify_license_key("", now);
    for feat in all_features {
        assert!(
            TierGate::check_feature(&free_status, feat).is_err(),
            "Free should block {feat:?}"
        );
    }

    let pro_status = verify_license_key(
        &mint_license_key(&sk, &sample_claims(LicenseTier::Pro, now - 10, None)).unwrap(),
        now,
    );
    for feat in all_features {
        let allowed = TierGate::check_feature(&pro_status, feat).is_ok();
        let expected = !matches!(feat, LicenseFeature::TeamHub | LicenseFeature::FleetHil);
        assert_eq!(allowed, expected, "Pro mismatch on {feat:?}");
    }

    let team_status = verify_license_key(
        &mint_license_key(&sk, &sample_claims(LicenseTier::Team, now - 10, None)).unwrap(),
        now,
    );
    for feat in all_features {
        let allowed = TierGate::check_feature(&team_status, feat).is_ok();
        let expected = !matches!(feat, LicenseFeature::FleetHil);
        assert_eq!(allowed, expected, "Team mismatch on {feat:?}");
    }

    let site_status = verify_license_key(
        &mint_license_key(&sk, &sample_claims(LicenseTier::Site, now - 10, None)).unwrap(),
        now,
    );
    for feat in all_features {
        assert!(
            TierGate::check_feature(&site_status, feat).is_ok(),
            "Site should permit {feat:?}"
        );
    }
}

#[test]
fn tier_gate_treats_invalid_status_as_free_even_if_tier_spoofed() {
    let spoofed = LicenseStatus {
        valid: false,
        tier: LicenseTier::Site,
        claims: None,
        reason: "spoofed invalid status".to_string(),
    };
    assert_eq!(TierGate::effective_tier(&spoofed), LicenseTier::Free);
    assert!(TierGate::check_feature(&spoofed, LicenseFeature::RestbusSim).is_err());
    assert!(TierGate::check_trace_frame_limit(&spoofed, FREE_TIER_MAX_TRACE_FRAMES + 1).is_err());
}

#[test]
fn tier_gate_required_tier_and_feature_names() {
    assert_eq!(
        TierGate::required_tier_for(LicenseFeature::RestbusSim),
        LicenseTier::Pro
    );
    assert_eq!(
        TierGate::required_tier_for(LicenseFeature::CiReports),
        LicenseTier::Pro
    );
    assert_eq!(
        TierGate::required_tier_for(LicenseFeature::TeamHub),
        LicenseTier::Team
    );
    assert_eq!(
        TierGate::required_tier_for(LicenseFeature::FleetHil),
        LicenseTier::Site
    );
    assert!(!TierGate::feature_name(LicenseFeature::UdsFlash).is_empty());
}

#[test]
fn trace_frame_limit_gate_enforces_100k_cap_on_free_and_unlimited_on_paid() {
    assert_eq!(FREE_TIER_MAX_TRACE_FRAMES, 100_000);
    let free = verify_license_key("", 1_750_000_000);
    assert!(TierGate::check_trace_frame_limit(&free, 0).is_ok());
    assert!(TierGate::check_trace_frame_limit(&free, 99_999).is_ok());
    assert!(TierGate::check_trace_frame_limit(&free, 100_000).is_ok());
    let err = TierGate::check_trace_frame_limit(&free, 100_001).unwrap_err();
    assert!(err.to_string().contains("100000"));

    let sk = sandbox_signing_key();
    for tier in [LicenseTier::Pro, LicenseTier::Team, LicenseTier::Site] {
        let key = mint_license_key(&sk, &sample_claims(tier, 1_700_000_000, None)).unwrap();
        let st = verify_license_key(&key, 1_750_000_000);
        assert!(TierGate::check_trace_frame_limit(&st, 100_001).is_ok());
        assert!(TierGate::check_trace_frame_limit(&st, 25_000_000).is_ok());
    }
}

// ============================================================================
// 7. Stripe Live-Key Family Guard
// ============================================================================

#[test]
fn detects_all_four_live_stripe_key_families() {
    assert_eq!(LIVE_STRIPE_KEY_PREFIXES.len(), 4);
    assert!(is_live_stripe_key(concat!(
        "sk_",
        "live_",
        "51Nabc1234567890"
    )));
    assert!(is_live_stripe_key(concat!(
        "rk_",
        "live_",
        "51Nabc1234567890"
    )));
    assert!(is_live_stripe_key(concat!(
        "pk_",
        "live_",
        "51Nabc1234567890"
    )));
    assert!(is_live_stripe_key(concat!(
        "sk_org_",
        "live_",
        "51Nabc1234567890"
    )));

    assert_eq!(
        classify_stripe_key("sk_live_abc"),
        StripeKeyKind::LiveSecret
    );
    assert_eq!(
        classify_stripe_key("rk_live_abc"),
        StripeKeyKind::LiveRestricted
    );
    assert_eq!(
        classify_stripe_key("pk_live_abc"),
        StripeKeyKind::LivePublishable
    );
    assert_eq!(
        classify_stripe_key("sk_org_live_abc"),
        StripeKeyKind::LiveOrg
    );
}

#[test]
fn live_stripe_key_detection_is_case_insensitive_and_trims_whitespace() {
    let variants = [
        "  SK_LIVE_UPPERCASE_KEY\n",
        "\tRk_LiVe_MixedCase_Key ",
        "  PK_LIVE_PUBKEY  ",
        "\n  SK_ORG_LIVE_ORGKEY\r\n",
    ];
    for v in variants {
        assert!(is_live_stripe_key(v), "missed live variant: {v:?}");
    }
}

#[test]
fn test_and_sandbox_stripe_keys_are_allowed() {
    let allowed = [
        "sk_test_51Ntest123456",
        "rk_test_51Ntest123456",
        "pk_test_51Ntest123456",
        "sk_org_test_51Ntest123456",
        "  SK_TEST_UPPER  ",
        "whsec_test_signing_secret",
        "",
    ];
    for key in allowed {
        assert!(!is_live_stripe_key(key), "false positive on {key:?}");
        assert!(assert_not_live_stripe_key(key, false).is_ok());
        assert!(assert_not_live_stripe_key(key, true).is_ok());
    }
    assert_eq!(
        classify_stripe_key("sk_test_123"),
        StripeKeyKind::TestOrSandbox
    );
    assert_eq!(classify_stripe_key("whsec_123"), StripeKeyKind::Unknown);
}

#[test]
fn assert_not_live_stripe_key_blocks_without_leaking_secret_and_respects_allow_live() {
    let secret = concat!("sk_", "live_", "SUPER_SECRET_DO_NOT_ECHO_98765");
    let err = assert_not_live_stripe_key(secret, false).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("sk_live_***"));
    assert!(!msg.contains("SUPER_SECRET_DO_NOT_ECHO_98765"));

    // All four live families blocked when allow_live=false and permitted when allow_live=true
    for prefix in LIVE_STRIPE_KEY_PREFIXES {
        let candidate = format!("{prefix}payload_token_xyz");
        assert!(assert_not_live_stripe_key(&candidate, false).is_err());
        assert!(assert_not_live_stripe_key(&candidate, true).is_ok());
    }
}

// ============================================================================
// 8. Native Persistence & Environment Overrides
// ============================================================================

#[test]
fn default_license_path_ends_with_expected_config_subpath() {
    let path = default_license_path();
    let s = path.to_string_lossy();
    assert!(
        s.ends_with(".config/fieldbench/license.key")
            || s.ends_with(".config\\fieldbench\\license.key"),
        "unexpected default path: {s}"
    );
}

#[test]
fn save_and_load_license_key_file_roundtrip() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = temp_test_dir("roundtrip");
    let path = dir.join("nested").join("dir").join("license.key");
    let now = 1_750_000_000;
    let claims = sample_claims(LicenseTier::Pro, now - 60, Some(now + 86_400));
    let key = mint_license_key(&sandbox_signing_key(), &claims).unwrap();

    let saved = save_license_key(&path, &key, now).expect("save valid key");
    assert!(saved.valid);
    assert_eq!(saved.tier, LicenseTier::Pro);
    assert!(path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let loaded = load_license_from_path(&path, now);
    assert!(loaded.valid);
    assert_eq!(loaded.claims.as_ref(), Some(&claims));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn save_license_key_refuses_invalid_or_expired_key_without_touching_disk() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = temp_test_dir("refuse");
    let path = dir.join("should-not-exist").join("license.key");
    let now = 1_750_000_000;

    // Garbage key refused
    assert!(save_license_key(&path, "FB1-bad.key", now).is_err());
    assert!(!path.exists());

    // Expired key refused
    let expired_claims = sample_claims(LicenseTier::Pro, now - 200, Some(now - 10));
    let expired_key = mint_license_key(&sandbox_signing_key(), &expired_claims).unwrap();
    assert!(save_license_key(&path, &expired_key, now).is_err());
    assert!(!path.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn load_license_from_missing_path_returns_free_status() {
    let dir = temp_test_dir("missing");
    let path = dir.join("nonexistent.key");
    let st = load_license_from_path(&path, 1_750_000_000);
    assert!(!st.valid);
    assert_eq!(st.tier, LicenseTier::Free);
    assert!(st.reason.contains("no license key found"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn save_and_load_with_custom_pubkey_roundtrip() {
    let dir = temp_test_dir("custom-pk");
    let path = dir.join("license.key");
    let kp = KeyPair::generate();
    let now = 1_750_000_000;
    let claims = sample_claims(LicenseTier::Site, now - 10, None);
    let key = mint_license_key(kp.signing_key(), &claims).unwrap();

    // Default pubkey rejects it
    assert!(save_license_key_with_pubkey(&path, &key, &default_verifying_key(), now).is_err());
    assert!(!path.exists());

    // Matching pubkey accepts & saves it
    let st = save_license_key_with_pubkey(&path, &key, kp.verifying_key(), now).unwrap();
    assert!(st.valid);
    assert_eq!(st.tier, LicenseTier::Site);

    let loaded = load_license_from_path_with_pubkey(&path, kp.verifying_key(), now);
    assert!(loaded.valid);
    assert_eq!(loaded.tier, LicenseTier::Site);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn load_active_license_honors_env_license_and_verifying_key_override() {
    let _guard = ENV_LOCK.lock().unwrap();
    let kp = KeyPair::from_seed([0x99; 32]);
    let now = 1_750_000_000;
    let claims = sample_claims(LicenseTier::Team, now - 10, None);
    let key = mint_license_key(kp.signing_key(), &claims).unwrap();

    // SAFETY: Serialized by ENV_LOCK across all env-touching tests in this binary.
    unsafe {
        std::env::set_var(ENV_LICENSE_KEY, &key);
        std::env::set_var(ENV_VERIFYING_KEY_B64, kp.verifying_key_b64());
    }
    let st_ok = load_active_license(now);
    assert!(st_ok.valid, "reason: {}", st_ok.reason);
    assert_eq!(st_ok.tier, LicenseTier::Team);

    // Invalid verifying key env var surfaces a clean invalid status instead of panicking
    unsafe {
        std::env::set_var(ENV_VERIFYING_KEY_B64, "!!!bad-key!!!");
    }
    let st_bad_vk = load_active_license(now);
    assert!(!st_bad_vk.valid);
    assert_eq!(st_bad_vk.tier, LicenseTier::Free);
    assert!(st_bad_vk.reason.contains(ENV_VERIFYING_KEY_B64));

    unsafe {
        std::env::remove_var(ENV_LICENSE_KEY);
        std::env::remove_var(ENV_VERIFYING_KEY_B64);
    }
}

#[test]
fn canonical_json_signing_is_deterministic_across_mint_calls() {
    let kp = KeyPair::from_seed([0xA5; 32]);
    let claims = sample_claims(LicenseTier::Pro, 1_700_000_000, Some(1_900_000_000));
    let k1 = mint_license_key(kp.signing_key(), &claims).unwrap();
    let k2 = mint_license_key(kp.signing_key(), &claims).unwrap();
    assert_eq!(k1, k2);
}

#[test]
fn character_mutation_in_base64_payload_segment_rejected() {
    let kp = KeyPair::from_seed([0xB1; 32]);
    let claims = sample_claims(LicenseTier::Pro, 1_700_000_000, None);
    let key = mint_license_key(kp.signing_key(), &claims).unwrap();
    let body = key.strip_prefix(LICENSE_KEY_PREFIX).unwrap();
    let (payload_b64, sig_b64) = body.split_once('.').unwrap();

    let mut chars: Vec<char> = payload_b64.chars().collect();
    chars[5] = if chars[5] == 'A' { 'B' } else { 'A' };
    let mutated_payload: String = chars.into_iter().collect();
    let mutated = format!("{LICENSE_KEY_PREFIX}{mutated_payload}.{sig_b64}");

    let st = verify_license_key_with_pubkey(&mutated, kp.verifying_key(), 1_700_000_010);
    assert!(!st.valid);
    assert_eq!(st.tier, LicenseTier::Free);
}

#[test]
fn character_mutation_in_base64_signature_segment_rejected() {
    let kp = KeyPair::from_seed([0xB2; 32]);
    let claims = sample_claims(LicenseTier::Site, 1_700_000_000, None);
    let key = mint_license_key(kp.signing_key(), &claims).unwrap();
    let body = key.strip_prefix(LICENSE_KEY_PREFIX).unwrap();
    let (payload_b64, sig_b64) = body.split_once('.').unwrap();

    let mut chars: Vec<char> = sig_b64.chars().collect();
    chars[10] = if chars[10] == 'A' { 'B' } else { 'A' };
    let mutated_sig: String = chars.into_iter().collect();
    let mutated = format!("{LICENSE_KEY_PREFIX}{payload_b64}.{mutated_sig}");

    let st = verify_license_key_with_pubkey(&mutated, kp.verifying_key(), 1_700_000_010);
    assert!(!st.valid);
    assert_eq!(st.tier, LicenseTier::Free);
}

#[test]
fn free_tier_signed_key_verifies_valid_but_stays_subject_to_free_gates() {
    let claims = sample_claims(LicenseTier::Free, 1_700_000_000, None);
    let key = mint_license_key(&sandbox_signing_key(), &claims).unwrap();
    let st = verify_license_key(&key, 1_700_000_100);
    assert!(st.valid);
    assert_eq!(st.tier, LicenseTier::Free);
    assert!(TierGate::check_feature(&st, LicenseFeature::RestbusSim).is_err());
    assert!(TierGate::check_trace_frame_limit(&st, FREE_TIER_MAX_TRACE_FRAMES).is_ok());
    assert!(TierGate::check_trace_frame_limit(&st, FREE_TIER_MAX_TRACE_FRAMES + 1).is_err());
}

#[test]
fn unicode_org_and_email_claims_roundtrip_cleanly() {
    let claims = LicenseClaims {
        key_id: "lic_de_0042".to_string(),
        tier: LicenseTier::Team,
        email: "prüfstand@müller-antrieb.de".to_string(),
        org: Some("Müller Prüfstand GmbH — Werk Süd".to_string()),
        seats: 12,
        issued_at: 1_700_000_000,
        expires_at: Some(1_850_000_000),
    };
    let key = mint_license_key(&sandbox_signing_key(), &claims).unwrap();
    let st = verify_license_key(&key, 1_750_000_000);
    assert!(st.valid);
    assert_eq!(st.claims.as_ref(), Some(&claims));
    assert!(st.reason.contains("Müller Prüfstand GmbH"));
}

#[test]
fn signing_key_env_override_and_sandbox_fallback() {
    let _guard = ENV_LOCK.lock().unwrap();
    let kp = KeyPair::from_seed([0xC3; 32]);

    unsafe {
        std::env::remove_var(ENV_SIGNING_KEY_B64);
    }
    assert!(signing_key_from_env().unwrap().is_none());
    assert_eq!(
        active_signing_key().unwrap().to_bytes(),
        sandbox_signing_key().to_bytes()
    );

    unsafe {
        std::env::set_var(ENV_SIGNING_KEY_B64, kp.signing_key_b64());
    }
    assert_eq!(
        active_signing_key().unwrap().to_bytes(),
        kp.signing_seed_bytes()
    );

    unsafe {
        std::env::remove_var(ENV_SIGNING_KEY_B64);
    }
}

#[test]
fn load_active_license_falls_back_to_home_config_when_env_blank() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fake_home = temp_test_dir("fake-home");
    let prev_home = std::env::var_os("HOME");
    let now = 1_750_000_000;
    let claims = sample_claims(LicenseTier::Pro, now - 10, None);
    let key = mint_license_key(&sandbox_signing_key(), &claims).unwrap();
    let target = fake_home
        .join(".config")
        .join("fieldbench")
        .join("license.key");
    save_license_key(&target, &key, now).unwrap();

    unsafe {
        std::env::set_var("HOME", &fake_home);
        std::env::set_var(ENV_LICENSE_KEY, "   ");
        std::env::remove_var(ENV_VERIFYING_KEY_B64);
    }

    let st = load_active_license(now);
    assert!(st.valid, "reason: {}", st.reason);
    assert_eq!(st.tier, LicenseTier::Pro);
    assert_eq!(st.claims.as_ref(), Some(&claims));

    unsafe {
        std::env::remove_var(ENV_LICENSE_KEY);
        if let Some(h) = prev_home {
            std::env::set_var("HOME", h);
        } else {
            std::env::remove_var("HOME");
        }
    }
    let _ = std::fs::remove_dir_all(&fake_home);
}

//! **Fieldbench Licensing & Billing Safety (`fb-license`)**
//!
//! - Offline Ed25519 signed licence keys (`FB1-<base64url-payload>.<base64url-sig>`)
//! - Tier feature matrix & 100,000-frame Community trace cap (`TierGate`)
//! - Stripe live-key family guard (`sk_live_`, `rk_live_`, `pk_live_`, `sk_org_live_`)
//! - Native licence file persistence & environment override (`storage`, non-WASM32)
//!
//! 100% compatible with `wasm32-unknown-unknown`.

pub mod gate;
pub mod keys;
#[cfg(not(target_arch = "wasm32"))]
pub mod storage;
pub mod stripe_guard;

pub use ed25519_dalek::{SigningKey, VerifyingKey};
pub use fb_core::{FbError, FbResult, LicenseClaims, LicenseFeature, LicenseStatus, LicenseTier};

pub use gate::{FREE_TIER_MAX_TRACE_FRAMES, TierGate};
pub use keys::{
    ENV_LICENSE_KEY, ENV_SIGNING_KEY_B64, ENV_VERIFYING_KEY_B64, KeyPair, LICENSE_KEY_PREFIX,
    MAX_CLOCK_SKEW_SECS, PRODUCTION_VERIFYING_KEY_B64, SANDBOX_KEY_LABEL, decode_signing_key_b64,
    decode_verifying_key_b64, default_verifying_key, encode_signing_key_b64,
    encode_verifying_key_b64, mint_license_key, production_verifying_key, sandbox_keypair,
    sandbox_signing_key, verify_license_key, verify_license_key_with_pubkey,
};
#[cfg(not(target_arch = "wasm32"))]
pub use storage::{
    active_signing_key, active_verifying_key, default_license_path, load_active_license,
    load_license_from_path, load_license_from_path_with_pubkey, save_license_key,
    save_license_key_with_pubkey, signing_key_from_env, verifying_key_from_env,
};
pub use stripe_guard::{
    LIVE_STRIPE_KEY_PREFIXES, StripeKeyKind, assert_not_live_stripe_key, classify_stripe_key,
    is_live_stripe_key,
};

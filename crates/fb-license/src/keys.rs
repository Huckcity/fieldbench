//! Offline Ed25519 signed licence keys (`FB1-<base64url-payload>.<base64url-sig>`).
//!
//! Works identically on native Linux/macOS/Windows and `wasm32-unknown-unknown`.
//! Out-of-the-box sandbox builds share a deterministic labeled sandbox keypair so
//! Hub sandbox checkout and CLI/WASM offline verification interoperate seamlessly;
//! production deployments override via `FIELDBENCH_SIGNING_KEY_B64` and
//! `FIELDBENCH_VERIFYING_KEY_B64`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fb_core::{FbError, FbResult, LicenseClaims, LicenseStatus, LicenseTier};
use std::fmt;

/// Required format prefix for Fieldbench v1 offline Ed25519 licence keys.
pub const LICENSE_KEY_PREFIX: &str = "FB1-";

/// Maximum forward clock-skew tolerance in seconds when validating `issued_at`.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Environment variable checked first for an active licence key on native hosts.
pub const ENV_LICENSE_KEY: &str = "FIELDBENCH_LICENSE";

/// Environment variable overriding the Ed25519 signing key (32-byte seed, base64url no-pad).
pub const ENV_SIGNING_KEY_B64: &str = "FIELDBENCH_SIGNING_KEY_B64";

/// Environment variable overriding the Ed25519 verifying key (32-byte point, base64url no-pad).
pub const ENV_VERIFYING_KEY_B64: &str = "FIELDBENCH_VERIFYING_KEY_B64";

/// Human-readable label for the deterministic sandbox Ed25519 seed (32 ASCII bytes).
pub const SANDBOX_KEY_LABEL: &str = "fieldbench-v1-sandbox-ed25519key";

/// Production Ed25519 verifying (public) key for live Fieldbench offline licence keys
/// (the corresponding private seed lives solely in the operator's encrypted secret store).
pub const PRODUCTION_VERIFYING_KEY_B64: &str = "pJPt4_mv3p6axZPw49dyn9rl6atrlF3TfQHSJ51gJX8";

/// Fixed 32-byte labeled seed used for sandbox keypair derivation.
const SANDBOX_KEY_SEED: [u8; 32] = *b"fieldbench-v1-sandbox-ed25519key";

/// Ed25519 signing + verifying keypair wrapper with base64url import/export.
#[derive(Clone)]
pub struct KeyPair {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("signing_key", &"<redacted>")
            .field("verifying_key_b64", &self.verifying_key_b64())
            .finish()
    }
}

impl KeyPair {
    /// Construct a deterministic keypair from a 32-byte Ed25519 seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }

    /// Wrap an existing `SigningKey`.
    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }

    /// Generate a cryptographically random Ed25519 keypair from OS entropy (native targets).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Self {
        let mut rng = rand::rngs::OsRng;
        let signing_key = SigningKey::generate(&mut rng);
        Self::from_signing_key(signing_key)
    }

    /// Decode a keypair from a base64url (no-pad) 32-byte Ed25519 signing seed.
    pub fn from_signing_key_b64(b64: &str) -> FbResult<Self> {
        let signing_key = decode_signing_key_b64(b64)?;
        Ok(Self::from_signing_key(signing_key))
    }

    /// Access the Ed25519 signing key.
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Access the Ed25519 verifying (public) key.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    /// Export the 32-byte signing seed as base64url (no padding).
    pub fn signing_key_b64(&self) -> String {
        encode_signing_key_b64(&self.signing_key)
    }

    /// Export the 32-byte verifying (public) key as base64url (no padding).
    pub fn verifying_key_b64(&self) -> String {
        encode_verifying_key_b64(&self.verifying_key)
    }

    /// Export raw 32-byte signing seed.
    pub fn signing_seed_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Export raw 32-byte verifying key bytes.
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }
}

/// Encode a 32-byte Ed25519 `SigningKey` seed as base64url (no padding).
pub fn encode_signing_key_b64(key: &SigningKey) -> String {
    URL_SAFE_NO_PAD.encode(key.to_bytes())
}

/// Decode a 32-byte Ed25519 `SigningKey` seed from base64url (no padding).
pub fn decode_signing_key_b64(b64: &str) -> FbResult<SigningKey> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64.trim())
        .map_err(|e| FbError::License(format!("invalid base64url signing key: {e}")))?;
    let bytes: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
        FbError::License(format!(
            "Ed25519 signing key seed must be 32 bytes, got {}",
            v.len()
        ))
    })?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Encode a 32-byte Ed25519 `VerifyingKey` as base64url (no padding).
pub fn encode_verifying_key_b64(key: &VerifyingKey) -> String {
    URL_SAFE_NO_PAD.encode(key.to_bytes())
}

/// Decode a 32-byte Ed25519 `VerifyingKey` from base64url (no padding).
pub fn decode_verifying_key_b64(b64: &str) -> FbResult<VerifyingKey> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64.trim())
        .map_err(|e| FbError::License(format!("invalid base64url verifying key: {e}")))?;
    let bytes: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
        FbError::License(format!(
            "Ed25519 verifying key must be 32 bytes, got {}",
            v.len()
        ))
    })?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| FbError::License(format!("invalid Ed25519 verifying key point: {e}")))
}

/// Return the deterministic sandbox Ed25519 keypair derived from [`SANDBOX_KEY_LABEL`].
pub fn sandbox_keypair() -> KeyPair {
    KeyPair::from_seed(SANDBOX_KEY_SEED)
}

/// Return the deterministic sandbox Ed25519 signing key.
///
/// Used by Hub sandbox checkout and local tests; production deployments override
/// with `FIELDBENCH_SIGNING_KEY_B64`.
pub fn sandbox_signing_key() -> SigningKey {
    SigningKey::from_bytes(&SANDBOX_KEY_SEED)
}

/// Return the embedded production Ed25519 verifying (public) key.
pub fn production_verifying_key() -> VerifyingKey {
    decode_verifying_key_b64(PRODUCTION_VERIFYING_KEY_B64)
        .expect("embedded PRODUCTION_VERIFYING_KEY_B64 is a valid 32-byte Ed25519 point")
}

/// Return the default Ed25519 verifying (public) key used by offline verification.
///
/// Release builds verify against [`production_verifying_key`] so public sandbox seeds
/// cannot forge commercial licences; debug/test builds default to [`sandbox_signing_key`]'s
/// public key so local tests interoperate seamlessly.
pub fn default_verifying_key() -> VerifyingKey {
    #[cfg(debug_assertions)]
    {
        sandbox_signing_key().verifying_key()
    }
    #[cfg(not(debug_assertions))]
    {
        production_verifying_key()
    }
}

/// Validate claim invariants before minting a licence key.
fn validate_claims_for_mint(claims: &LicenseClaims) -> FbResult<()> {
    if claims.key_id.trim().is_empty() {
        return Err(FbError::License(
            "cannot mint license key: key_id must not be empty".to_string(),
        ));
    }
    if claims.email.trim().is_empty() {
        return Err(FbError::License(
            "cannot mint license key: licensee email must not be empty".to_string(),
        ));
    }
    if claims.seats < 1 {
        return Err(FbError::License(
            "cannot mint license key: seats must be at least 1".to_string(),
        ));
    }
    if let Some(exp) = claims.expires_at
        && exp < claims.issued_at
    {
        return Err(FbError::License(format!(
            "cannot mint license key: expires_at ({exp}) precedes issued_at ({})",
            claims.issued_at
        )));
    }
    Ok(())
}

/// Mint a signed offline Fieldbench licence key (`FB1-<payload_b64>.<sig_b64>`).
///
/// Serializes `claims` as compact canonical JSON, encodes it with base64url (no padding),
/// signs the exact UTF-8 payload bytes with Ed25519, and returns `FB1-<payload>.<sig>`.
pub fn mint_license_key(signing_key: &SigningKey, claims: &LicenseClaims) -> FbResult<String> {
    validate_claims_for_mint(claims)?;
    let payload_json = serde_json::to_string(claims)
        .map_err(|e| FbError::Serde(format!("failed to serialize license claims: {e}")))?;
    let payload_bytes = payload_json.as_bytes();
    let signature: Signature = signing_key.sign(payload_bytes);
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_bytes);
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    Ok(format!("{LICENSE_KEY_PREFIX}{payload_b64}.{sig_b64}"))
}

/// Verify an offline Fieldbench licence key against the production verifying key
/// (plus sandbox key fallback in debug builds or when `FIELDBENCH_ACCEPT_SANDBOX_KEY=1` is set).
///
/// Frozen contract signature preserved across CLI, Hub, and WASM Workbench.
pub fn verify_license_key(key: &str, now_epoch_s: u64) -> LicenseStatus {
    let prod = verify_license_key_with_pubkey(key, &production_verifying_key(), now_epoch_s);
    if prod.valid {
        return prod;
    }
    #[cfg(not(target_arch = "wasm32"))]
    let allow_sandbox = cfg!(debug_assertions)
        || std::env::var("FIELDBENCH_ACCEPT_SANDBOX_KEY")
            .ok()
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE"))
            .unwrap_or(false);
    #[cfg(target_arch = "wasm32")]
    let allow_sandbox = cfg!(debug_assertions);

    if allow_sandbox {
        let sb = verify_license_key_with_pubkey(
            key,
            &sandbox_signing_key().verifying_key(),
            now_epoch_s,
        );
        if sb.valid || sb.claims.is_some() {
            return sb;
        }
    }
    prod
}

/// Verify an offline Fieldbench licence key against an explicit Ed25519 `VerifyingKey`.
pub fn verify_license_key_with_pubkey(
    key: &str,
    pubkey: &VerifyingKey,
    now_epoch_s: u64,
) -> LicenseStatus {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return invalid_status(
            None,
            "no license key configured — running in Community (Free) mode",
        );
    }

    let Some(body) = trimmed.strip_prefix(LICENSE_KEY_PREFIX) else {
        return invalid_status(
            None,
            "malformed license key: expected 'FB1-' prefix (e.g. FB1-<payload>.<signature>)",
        );
    };

    let mut segments = body.split('.');
    let Some(payload_b64) = segments.next() else {
        return invalid_status(None, "malformed license key: missing payload segment");
    };
    let Some(sig_b64) = segments.next() else {
        return invalid_status(
            None,
            "malformed license key: expected '<payload>.<signature>' separated by '.'",
        );
    };
    if segments.next().is_some() {
        return invalid_status(
            None,
            "malformed license key: unexpected extra '.' segment in key body",
        );
    }
    if payload_b64.is_empty() || sig_b64.is_empty() {
        return invalid_status(
            None,
            "malformed license key: payload and signature segments must both be non-empty",
        );
    }

    let payload_bytes = match URL_SAFE_NO_PAD.decode(payload_b64) {
        Ok(bytes) => bytes,
        Err(e) => {
            return invalid_status(
                None,
                format!("malformed license key: invalid base64url payload ({e})"),
            );
        }
    };

    let sig_bytes_vec = match URL_SAFE_NO_PAD.decode(sig_b64) {
        Ok(bytes) => bytes,
        Err(e) => {
            return invalid_status(
                None,
                format!("malformed license key: invalid base64url signature ({e})"),
            );
        }
    };

    let sig_bytes: [u8; 64] = match sig_bytes_vec.try_into() {
        Ok(arr) => arr,
        Err(v) => {
            return invalid_status(
                None,
                format!(
                    "malformed license key: Ed25519 signature must be 64 bytes, got {}",
                    v.len()
                ),
            );
        }
    };

    let signature = Signature::from_bytes(&sig_bytes);
    if pubkey.verify_strict(&payload_bytes, &signature).is_err() {
        return invalid_status(
            None,
            "license signature verification failed: key tampered or signed by an untrusted key",
        );
    }

    let payload_str = match std::str::from_utf8(&payload_bytes) {
        Ok(s) => s,
        Err(e) => {
            return invalid_status(
                None,
                format!("malformed license payload: payload is not valid UTF-8 ({e})"),
            );
        }
    };

    let claims: LicenseClaims = match serde_json::from_str(payload_str) {
        Ok(c) => c,
        Err(e) => {
            return invalid_status(
                None,
                format!("malformed license payload: invalid JSON claims ({e})"),
            );
        }
    };

    if claims.key_id.trim().is_empty() {
        return invalid_status(
            Some(claims),
            "invalid license claims: key_id must not be empty",
        );
    }
    if claims.email.trim().is_empty() {
        return invalid_status(
            Some(claims),
            "invalid license claims: licensee email must not be empty",
        );
    }
    if claims.seats < 1 {
        return invalid_status(
            Some(claims),
            "invalid license claims: seat count must be at least 1",
        );
    }

    let max_allowed_issued = now_epoch_s.saturating_add(MAX_CLOCK_SKEW_SECS);
    if claims.issued_at > max_allowed_issued {
        let issued_at = claims.issued_at;
        return invalid_status(
            Some(claims),
            format!(
                "license key is not yet valid: issued_at ({issued_at}) is more than {MAX_CLOCK_SKEW_SECS}s ahead of clock ({now_epoch_s})"
            ),
        );
    }

    if let Some(exp) = claims.expires_at
        && now_epoch_s > exp
    {
        return invalid_status(
            Some(claims),
            format!(
                "license key expired at epoch {exp} (current clock {now_epoch_s}) — falling back to Community (Free) mode"
            ),
        );
    }

    let tier = claims.tier;
    let seats_word = if claims.seats == 1 { "seat" } else { "seats" };
    let expiry_text = match claims.expires_at {
        Some(exp) => format!("expires epoch {exp}"),
        None => "perpetual".to_string(),
    };
    let org_suffix = match claims.org.as_deref().map(str::trim) {
        Some(org) if !org.is_empty() => format!(" [{org}]"),
        _ => String::new(),
    };
    let reason = format!(
        "active {} license ({}) for {}{} — {} {}, {}",
        tier.display_name(),
        claims.key_id,
        claims.email,
        org_suffix,
        claims.seats,
        seats_word,
        expiry_text
    );

    LicenseStatus {
        valid: true,
        tier,
        claims: Some(claims),
        reason,
    }
}

fn invalid_status(claims: Option<LicenseClaims>, reason: impl Into<String>) -> LicenseStatus {
    LicenseStatus {
        valid: false,
        tier: LicenseTier::Free,
        claims,
        reason: reason.into(),
    }
}

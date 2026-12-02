//! Native filesystem and environment licence persistence (`~/.config/fieldbench/license.key`).
//!
//! Gated to `#[cfg(not(target_arch = "wasm32"))]`.

use crate::keys::{
    ENV_LICENSE_KEY, ENV_SIGNING_KEY_B64, ENV_VERIFYING_KEY_B64, decode_signing_key_b64,
    decode_verifying_key_b64, default_verifying_key, sandbox_signing_key,
    verify_license_key_with_pubkey,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use fb_core::{FbError, FbResult, LicenseStatus, LicenseTier};
use std::path::{Path, PathBuf};

/// Return the default licence file path (`~/.config/fieldbench/license.key`).
pub fn default_license_path() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    match home {
        Some(dir) => dir.join(".config").join("fieldbench").join("license.key"),
        None => PathBuf::from(".config")
            .join("fieldbench")
            .join("license.key"),
    }
}

/// Read an optional Ed25519 verifying key override from `FIELDBENCH_VERIFYING_KEY_B64`.
pub fn verifying_key_from_env() -> FbResult<Option<VerifyingKey>> {
    match std::env::var(ENV_VERIFYING_KEY_B64) {
        Ok(val) if !val.trim().is_empty() => decode_verifying_key_b64(&val).map(Some),
        _ => Ok(None),
    }
}

/// Read an optional Ed25519 signing key override from `FIELDBENCH_SIGNING_KEY_B64`.
pub fn signing_key_from_env() -> FbResult<Option<SigningKey>> {
    match std::env::var(ENV_SIGNING_KEY_B64) {
        Ok(val) if !val.trim().is_empty() => decode_signing_key_b64(&val).map(Some),
        _ => Ok(None),
    }
}

/// Resolve the active verifying key: `FIELDBENCH_VERIFYING_KEY_B64` if set, otherwise
/// [`default_verifying_key`].
pub fn active_verifying_key() -> FbResult<VerifyingKey> {
    match verifying_key_from_env()? {
        Some(vk) => Ok(vk),
        None => Ok(default_verifying_key()),
    }
}

/// Resolve the active signing key: `FIELDBENCH_SIGNING_KEY_B64` if set, otherwise
/// [`sandbox_signing_key`].
pub fn active_signing_key() -> FbResult<SigningKey> {
    match signing_key_from_env()? {
        Some(sk) => Ok(sk),
        None => Ok(sandbox_signing_key()),
    }
}

/// Load and verify a licence key from a specific file path using the default verifying key
/// (or `FIELDBENCH_VERIFYING_KEY_B64` if configured).
pub fn load_license_from_path(path: &Path, now_epoch_s: u64) -> LicenseStatus {
    let pubkey = match active_verifying_key() {
        Ok(vk) => vk,
        Err(e) => {
            return LicenseStatus {
                valid: false,
                tier: LicenseTier::Free,
                claims: None,
                reason: format!("invalid {ENV_VERIFYING_KEY_B64} override: {e}"),
            };
        }
    };
    load_license_from_path_with_pubkey(path, &pubkey, now_epoch_s)
}

/// Load and verify a licence key from a specific file path using an explicit `VerifyingKey`.
pub fn load_license_from_path_with_pubkey(
    path: &Path,
    pubkey: &VerifyingKey,
    now_epoch_s: u64,
) -> LicenseStatus {
    match std::fs::read_to_string(path) {
        Ok(contents) => verify_license_key_with_pubkey(&contents, pubkey, now_epoch_s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => LicenseStatus {
            valid: false,
            tier: LicenseTier::Free,
            claims: None,
            reason: format!(
                "no license key found at {} — running in Community (Free) mode",
                path.display()
            ),
        },
        Err(e) => LicenseStatus {
            valid: false,
            tier: LicenseTier::Free,
            claims: None,
            reason: format!(
                "unable to read license key at {}: {e} — running in Community (Free) mode",
                path.display()
            ),
        },
    }
}

/// Load and verify the active Fieldbench licence on native hosts.
///
/// Lookup precedence:
/// 1. `FIELDBENCH_LICENSE` environment variable (if set and non-empty).
/// 2. `~/.config/fieldbench/license.key` via [`default_license_path`].
///
/// If `FIELDBENCH_VERIFYING_KEY_B64` is set, verification uses that public key override;
/// otherwise [`default_verifying_key`] is used.
pub fn load_active_license(now_epoch_s: u64) -> LicenseStatus {
    let pubkey = match active_verifying_key() {
        Ok(vk) => vk,
        Err(e) => {
            return LicenseStatus {
                valid: false,
                tier: LicenseTier::Free,
                claims: None,
                reason: format!("invalid {ENV_VERIFYING_KEY_B64} override: {e}"),
            };
        }
    };

    if let Ok(env_key) = std::env::var(ENV_LICENSE_KEY) {
        let trimmed = env_key.trim();
        if !trimmed.is_empty() {
            return verify_license_key_with_pubkey(trimmed, &pubkey, now_epoch_s);
        }
    }

    let path = default_license_path();
    load_license_from_path_with_pubkey(&path, &pubkey, now_epoch_s)
}

/// Verify `key` against the active verifying key and persist it to `path`.
///
/// Refuses to write to disk if verification fails.
pub fn save_license_key(path: &Path, key: &str, now_epoch_s: u64) -> FbResult<LicenseStatus> {
    let pubkey = active_verifying_key()?;
    save_license_key_with_pubkey(path, key, &pubkey, now_epoch_s)
}

/// Verify `key` against an explicit `VerifyingKey` and persist it to `path`.
///
/// Creates parent directories as needed, writes the trimmed key with a trailing newline,
/// and restricts file mode to `0600` on Unix systems. Refuses to write if invalid.
pub fn save_license_key_with_pubkey(
    path: &Path,
    key: &str,
    pubkey: &VerifyingKey,
    now_epoch_s: u64,
) -> FbResult<LicenseStatus> {
    let status = verify_license_key_with_pubkey(key, pubkey, now_epoch_s);
    if !status.valid {
        return Err(FbError::License(format!(
            "refusing to save invalid license key: {}",
            status.reason
        )));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let normalized = format!("{}\n", key.trim());
    std::fs::write(path, normalized)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        let _ = std::fs::set_permissions(path, perms);
    }

    Ok(status)
}

//! Stripe live-key family guard preventing accidental live charges in test/sandbox builds.
//!
//! Catches all four Stripe live key prefixes (`sk_live_`, `rk_live_`, `pk_live_`,
//! `sk_org_live_`), case-insensitively and after trimming whitespace, and never echoes
//! secret key bodies into error messages.

use fb_core::{FbError, FbResult};

/// All four Stripe live-mode key prefixes guarded against accidental test-mode use.
pub const LIVE_STRIPE_KEY_PREFIXES: &[&str] = &["sk_live_", "rk_live_", "pk_live_", "sk_org_live_"];

/// Classification of a Stripe API key string without retaining its secret body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StripeKeyKind {
    LiveSecret,
    LiveRestricted,
    LivePublishable,
    LiveOrg,
    TestOrSandbox,
    Unknown,
}

impl StripeKeyKind {
    /// Returns `true` if this key belongs to any Stripe live-mode key family.
    pub fn is_live(self) -> bool {
        matches!(
            self,
            Self::LiveSecret | Self::LiveRestricted | Self::LivePublishable | Self::LiveOrg
        )
    }

    /// Safe non-secret prefix label suitable for error messages and audit logs.
    pub fn safe_prefix_label(self) -> &'static str {
        match self {
            Self::LiveSecret => "sk_live_***",
            Self::LiveRestricted => "rk_live_***",
            Self::LivePublishable => "pk_live_***",
            Self::LiveOrg => "sk_org_live_***",
            Self::TestOrSandbox => "*_test_***",
            Self::Unknown => "<unknown>",
        }
    }
}

/// Classify a Stripe API key by prefix (trimmed, ASCII case-insensitive).
pub fn classify_stripe_key(key: &str) -> StripeKeyKind {
    let lower = key.trim().to_ascii_lowercase();
    if lower.starts_with("sk_live_") {
        StripeKeyKind::LiveSecret
    } else if lower.starts_with("rk_live_") {
        StripeKeyKind::LiveRestricted
    } else if lower.starts_with("pk_live_") {
        StripeKeyKind::LivePublishable
    } else if lower.starts_with("sk_org_live_") {
        StripeKeyKind::LiveOrg
    } else if lower.starts_with("sk_test_")
        || lower.starts_with("rk_test_")
        || lower.starts_with("pk_test_")
        || lower.starts_with("sk_org_test_")
    {
        StripeKeyKind::TestOrSandbox
    } else {
        StripeKeyKind::Unknown
    }
}

/// Returns `true` if `key` matches any of the four Stripe live-mode key families
/// (`sk_live_`, `rk_live_`, `pk_live_`, `sk_org_live_`), trimmed and case-insensitively.
///
/// Frozen contract signature preserved across Hub, CLI, and billing checks.
pub fn is_live_stripe_key(key: &str) -> bool {
    classify_stripe_key(key).is_live()
}

/// Reject any live Stripe key unless `allow_live` is explicitly `true`.
///
/// Never includes the raw secret key in the returned error string.
pub fn assert_not_live_stripe_key(key: &str, allow_live: bool) -> FbResult<()> {
    let kind = classify_stripe_key(key);
    if kind.is_live() && !allow_live {
        return Err(FbError::License(format!(
            "blocked live Stripe key ({}): live billing credentials are refused while allow_live=false",
            kind.safe_prefix_label()
        )));
    }
    Ok(())
}

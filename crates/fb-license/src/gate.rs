//! Licence tier feature & trace-capacity gating (`TierGate`).

use fb_core::{FbError, FbResult, LicenseFeature, LicenseStatus, LicenseTier};

/// Maximum trace frame count permitted under the Community (Free) tier.
pub const FREE_TIER_MAX_TRACE_FRAMES: usize = 100_000;

/// Stateless policy enforcer mapping a verified [`LicenseStatus`] onto feature & trace gates.
pub struct TierGate;

impl TierGate {
    /// Resolve the effective tier for a [`LicenseStatus`].
    ///
    /// Any invalid status always collapses to [`LicenseTier::Free`] even if a caller
    /// manually populated `status.tier` with a higher tier.
    pub fn effective_tier(status: &LicenseStatus) -> LicenseTier {
        if status.valid {
            status.tier
        } else {
            LicenseTier::Free
        }
    }

    /// Return the lowest licence tier that includes `feature`.
    pub fn required_tier_for(feature: LicenseFeature) -> LicenseTier {
        if LicenseTier::Pro.includes(feature) {
            LicenseTier::Pro
        } else if LicenseTier::Team.includes(feature) {
            LicenseTier::Team
        } else {
            LicenseTier::Site
        }
    }

    /// Human-readable display label for a gated feature.
    pub fn feature_name(feature: LicenseFeature) -> &'static str {
        match feature {
            LicenseFeature::UnlimitedTrace => "Unlimited trace frames (>100,000)",
            LicenseFeature::Mf4BlfExport => "ASAM MDF4 / Vector BLF export",
            LicenseFeature::RestbusSim => "Restbus ECU simulation",
            LicenseFeature::CaplTranspile => "CAPL transpiler",
            LicenseFeature::UdsFlash => "UDS flash programming",
            LicenseFeature::StlAssertions => "STL temporal assertions",
            LicenseFeature::CiReports => "CI JUnit / SARIF / HTML reports",
            LicenseFeature::TeamHub => "Fieldbench Team Hub sync",
            LicenseFeature::FleetHil => "Fleet HIL orchestration",
        }
    }

    /// Assert that `status` grants access to `feature`.
    pub fn check_feature(status: &LicenseStatus, feature: LicenseFeature) -> FbResult<()> {
        let tier = Self::effective_tier(status);
        if tier.includes(feature) {
            return Ok(());
        }
        let needed = Self::required_tier_for(feature);
        Err(FbError::License(format!(
            "{} requires {} or higher (current tier: {}; status: {})",
            Self::feature_name(feature),
            needed.display_name(),
            tier.display_name(),
            status.reason
        )))
    }

    /// Assert that `frame_count` is allowed under `status`.
    ///
    /// Community (Free) is capped at [`FREE_TIER_MAX_TRACE_FRAMES`] (100,000 frames);
    /// Pro, Team, and Site tiers have unlimited trace capacity.
    pub fn check_trace_frame_limit(status: &LicenseStatus, frame_count: usize) -> FbResult<()> {
        let tier = Self::effective_tier(status);
        if tier.includes(LicenseFeature::UnlimitedTrace) {
            return Ok(());
        }
        if frame_count <= FREE_TIER_MAX_TRACE_FRAMES {
            return Ok(());
        }
        Err(FbError::License(format!(
            "trace has {frame_count} frames, exceeding the {} limit of {FREE_TIER_MAX_TRACE_FRAMES} frames — upgrade to {} for unlimited traces",
            LicenseTier::Free.display_name(),
            LicenseTier::Pro.display_name()
        )))
    }
}

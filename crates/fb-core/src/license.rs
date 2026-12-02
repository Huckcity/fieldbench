use serde::{Deserialize, Serialize};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum LicenseTier {
    #[default]
    Free,
    Pro,
    Team,
    Site,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseFeature {
    UnlimitedTrace,
    Mf4BlfExport,
    RestbusSim,
    CaplTranspile,
    UdsFlash,
    StlAssertions,
    CiReports,
    TeamHub,
    FleetHil,
}

impl LicenseTier {
    pub fn includes(self, feature: LicenseFeature) -> bool {
        match self {
            LicenseTier::Free => false,
            LicenseTier::Pro => matches!(
                feature,
                LicenseFeature::UnlimitedTrace
                    | LicenseFeature::Mf4BlfExport
                    | LicenseFeature::RestbusSim
                    | LicenseFeature::CaplTranspile
                    | LicenseFeature::UdsFlash
                    | LicenseFeature::StlAssertions
                    | LicenseFeature::CiReports
            ),
            LicenseTier::Team => !matches!(feature, LicenseFeature::FleetHil),
            LicenseTier::Site => true,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            LicenseTier::Free => "Community (Free)",
            LicenseTier::Pro => "Pro ($490/yr)",
            LicenseTier::Team => "Team ($1,990/yr)",
            LicenseTier::Site => "Site / Enterprise ($6,900/yr)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseClaims {
    pub key_id: String,
    pub tier: LicenseTier,
    pub email: String,
    #[serde(default)]
    pub org: Option<String>,
    pub seats: u32,
    pub issued_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseStatus {
    pub valid: bool,
    pub tier: LicenseTier,
    #[serde(default)]
    pub claims: Option<LicenseClaims>,
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_feature_matrix_monotonic() {
        assert!(!LicenseTier::Free.includes(LicenseFeature::RestbusSim));
        assert!(LicenseTier::Pro.includes(LicenseFeature::RestbusSim));
        assert!(LicenseTier::Pro.includes(LicenseFeature::CiReports));
        assert!(!LicenseTier::Pro.includes(LicenseFeature::TeamHub));
        assert!(LicenseTier::Team.includes(LicenseFeature::TeamHub));
        assert!(!LicenseTier::Team.includes(LicenseFeature::FleetHil));
        assert!(LicenseTier::Site.includes(LicenseFeature::FleetHil));
    }
}

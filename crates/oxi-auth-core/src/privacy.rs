use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;

/// Legal/residency compliance profile (independent of telemetry perimeter).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "kebab-case")]
pub enum ResidencyProfile {
    None,
    Gdpr,
    KzPdStrict,
    RuFz152Strict,
}

/// Jurisdiction determining statutory erasure deadlines and documentation requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub enum ErasureJurisdiction {
    /// GDPR Arts. 17–19 (without undue delay, 30 calendar days baseline).
    #[serde(rename = "gdpr_art17")]
    GdprArt17,
    /// Kazakhstan Law 94-V Art. 18 (1 working day / 24h upon confirmed withdrawal/unlawful processing).
    #[serde(rename = "kz_law_94v_art18")]
    KzLaw94VArt18,
    /// Russian Federation 152-FZ Art. 21 (7 working days for unlawful/inaccurate, up to 10/30 days per ground).
    #[serde(rename = "ru_fz152_art21")]
    RuFz152Art21,
}

impl ErasureJurisdiction {
    /// Compute the statutory target completion deadline from request receipt time `requested_at`.
    pub fn default_deadline(self, requested_at: DateTime<Utc>) -> DateTime<Utc> {
        let delta = match self {
            Self::GdprArt17 => Duration::days(30),
            Self::KzLaw94VArt18 => Duration::hours(24),
            Self::RuFz152Art21 => Duration::days(7),
        };
        requested_at
            .checked_add_signed(delta)
            .unwrap_or(DateTime::<Utc>::MAX_UTC)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GdprArt17 => "gdpr_art17",
            Self::KzLaw94VArt18 => "kz_law_94v_art18",
            Self::RuFz152Art21 => "ru_fz152_art21",
        }
    }
}

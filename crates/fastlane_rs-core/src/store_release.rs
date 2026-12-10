//! Enterprise Mobile Store Release Governance & Lifecycle State Machines:
//!
//! 1. **Cross-Platform Release-Gate Policy Engine**: blocks production submission/rollout
//!    before any mutating store API call if crash-free sessions, crash-free users, ANR rate,
//!    code coverage, dSYM verification, privacy manifest, or dependency license gates fail.
//! 2. **App Store Connect (`release-ios`)**:
//!    - `appStoreVersionPhasedReleases` (`INACTIVE` / `ACTIVE` / `PAUSED` / `COMPLETE` + delete)
//!    - `ageRatingDeclarations` offline validation, tier calculation (`4+`/`9+`/`12+`/`17+`) & live PATCH
//!    - `appEncryptionDeclarations` creation & build attachment (`PATCH /v1/builds/{id}`)
//!    - `reviewSubmissions` state-machine submission, cancel & polling (`READY_FOR_REVIEW` ->
//!      `WAITING_FOR_REVIEW` -> `IN_REVIEW` -> `COMPLETE` / `UNRESOLVED_ISSUES` / `CANCELED`)
//! 3. **Google Play (`release-android`)**:
//!    - `internalappsharingartifacts` (`.aab` bundles & `.apk` uploads with SHA-256/MD5 checks)
//!    - `countryAvailability` matrix fetching & `countryTargeting` validation
//!    - Country-targeted staged rollout edit transaction (`edits.insert` -> `countryAvailability` ->
//!      `tracks.update` -> `edits.commit`)

use crate::api::{decode_jwt, verify_es256_jwt, verify_rs256_jwt, TransientFault};
use crate::crypto::{base64_encode, hex_encode, md5_digest, sha256};
use crate::error::FastlaneError;
use crate::http::{
    send_http_request_binary_with_retry, send_http_request_with_retry, HttpRequest,
    MockRouteResponse, RecordingMockServer, RetryPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// 1. Cross-Platform Release-Gate Policy Engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ReleaseGatePolicy {
    /// Minimum required crash-free session percentage (e.g. `99.5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_crash_free_sessions_pct: Option<f64>,
    /// Minimum required crash-free user percentage (e.g. `99.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_crash_free_users_pct: Option<f64>,
    /// Maximum allowed Android ANR rate percentage (Google Play bad-behavior threshold is `0.47`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_anr_rate_pct: Option<f64>,
    /// Minimum required line/test code coverage percentage (e.g. `80.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_coverage_pct: Option<f64>,
    /// Maximum allowed license policy violations (usually `Some(0)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_license_violations: Option<usize>,
    /// Maximum allowed unpinned/branch dependencies (usually `Some(0)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_unpinned_dependencies: Option<usize>,
    /// Require `.dSYM.zip` Mach-O UUID verification to have passed.
    #[serde(default)]
    pub require_dsym_verified: bool,
    /// Require `PrivacyInfo.xcprivacy` validation to have passed.
    #[serde(default)]
    pub require_privacy_manifest_valid: bool,
    /// Maximum allowed initial rollout percentage (e.g. `25.0` prevents accidental 100% blast).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rollout_step_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ReleaseGateMetrics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash_free_sessions_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash_free_users_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anr_rate_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_pct: Option<f64>,
    #[serde(default)]
    pub license_violations: usize,
    #[serde(default)]
    pub unpinned_dependencies: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsym_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_manifest_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_rollout_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseGateCheckResult {
    pub rule: String,
    pub passed: bool,
    pub actual: String,
    pub threshold: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseGateReport {
    pub passed: bool,
    pub blocking_reasons: Vec<String>,
    pub checks: Vec<ReleaseGateCheckResult>,
}

fn is_valid_pct(v: f64) -> bool {
    v.is_finite() && (0.0..=100.0).contains(&v)
}

/// Evaluate release-gate policy against current quality/stability/compliance metrics.
pub fn evaluate_release_gate(
    policy: &ReleaseGatePolicy,
    metrics: &ReleaseGateMetrics,
) -> ReleaseGateReport {
    let mut checks = Vec::new();
    let mut blocking_reasons = Vec::new();

    if let Some(min_cfs) = policy.min_crash_free_sessions_pct {
        let threshold = format!(">= {min_cfs:.2}%");
        match metrics.crash_free_sessions_pct {
            Some(actual) if is_valid_pct(actual) && is_valid_pct(min_cfs) => {
                let passed = actual >= min_cfs;
                let msg = if passed {
                    format!("crash-free sessions {actual:.2}% meets threshold {threshold}")
                } else {
                    format!(
                        "BLOCKED: crash-free sessions {actual:.2}% is below required {threshold}"
                    )
                };
                if !passed {
                    blocking_reasons.push(msg.clone());
                }
                checks.push(ReleaseGateCheckResult {
                    rule: "min_crash_free_sessions_pct".to_string(),
                    passed,
                    actual: format!("{actual:.2}%"),
                    threshold,
                    message: msg,
                });
            }
            Some(actual) => {
                let msg = format!(
                    "BLOCKED: invalid crash-free sessions value ({actual}) or threshold ({min_cfs})"
                );
                blocking_reasons.push(msg.clone());
                checks.push(ReleaseGateCheckResult {
                    rule: "min_crash_free_sessions_pct".to_string(),
                    passed: false,
                    actual: format!("{actual}"),
                    threshold,
                    message: msg,
                });
            }
            None => {
                let msg = format!(
                    "BLOCKED: missing crash_free_sessions_pct metric (required {threshold})"
                );
                blocking_reasons.push(msg.clone());
                checks.push(ReleaseGateCheckResult {
                    rule: "min_crash_free_sessions_pct".to_string(),
                    passed: false,
                    actual: "missing".to_string(),
                    threshold,
                    message: msg,
                });
            }
        }
    }

    if let Some(min_cfu) = policy.min_crash_free_users_pct {
        let threshold = format!(">= {min_cfu:.2}%");
        match metrics.crash_free_users_pct {
            Some(actual) if is_valid_pct(actual) && is_valid_pct(min_cfu) => {
                let passed = actual >= min_cfu;
                let msg = if passed {
                    format!("crash-free users {actual:.2}% meets threshold {threshold}")
                } else {
                    format!("BLOCKED: crash-free users {actual:.2}% is below required {threshold}")
                };
                if !passed {
                    blocking_reasons.push(msg.clone());
                }
                checks.push(ReleaseGateCheckResult {
                    rule: "min_crash_free_users_pct".to_string(),
                    passed,
                    actual: format!("{actual:.2}%"),
                    threshold,
                    message: msg,
                });
            }
            Some(actual) => {
                let msg = format!(
                    "BLOCKED: invalid crash-free users value ({actual}) or threshold ({min_cfu})"
                );
                blocking_reasons.push(msg.clone());
                checks.push(ReleaseGateCheckResult {
                    rule: "min_crash_free_users_pct".to_string(),
                    passed: false,
                    actual: format!("{actual}"),
                    threshold,
                    message: msg,
                });
            }
            None => {
                let msg =
                    format!("BLOCKED: missing crash_free_users_pct metric (required {threshold})");
                blocking_reasons.push(msg.clone());
                checks.push(ReleaseGateCheckResult {
                    rule: "min_crash_free_users_pct".to_string(),
                    passed: false,
                    actual: "missing".to_string(),
                    threshold,
                    message: msg,
                });
            }
        }
    }

    if let Some(max_anr) = policy.max_anr_rate_pct {
        let threshold = format!("<= {max_anr:.2}%");
        match metrics.anr_rate_pct {
            Some(actual) if is_valid_pct(actual) && is_valid_pct(max_anr) => {
                let passed = actual <= max_anr;
                let msg = if passed {
                    format!("ANR rate {actual:.2}% is within threshold {threshold}")
                } else {
                    format!("BLOCKED: ANR rate {actual:.2}% exceeds maximum allowed {threshold}")
                };
                if !passed {
                    blocking_reasons.push(msg.clone());
                }
                checks.push(ReleaseGateCheckResult {
                    rule: "max_anr_rate_pct".to_string(),
                    passed,
                    actual: format!("{actual:.2}%"),
                    threshold,
                    message: msg,
                });
            }
            Some(actual) => {
                let msg =
                    format!("BLOCKED: invalid ANR rate value ({actual}) or threshold ({max_anr})");
                blocking_reasons.push(msg.clone());
                checks.push(ReleaseGateCheckResult {
                    rule: "max_anr_rate_pct".to_string(),
                    passed: false,
                    actual: format!("{actual}"),
                    threshold,
                    message: msg,
                });
            }
            None => {
                let msg = format!("BLOCKED: missing anr_rate_pct metric (required {threshold})");
                blocking_reasons.push(msg.clone());
                checks.push(ReleaseGateCheckResult {
                    rule: "max_anr_rate_pct".to_string(),
                    passed: false,
                    actual: "missing".to_string(),
                    threshold,
                    message: msg,
                });
            }
        }
    }

    if let Some(min_cov) = policy.min_coverage_pct {
        let threshold = format!(">= {min_cov:.2}%");
        match metrics.coverage_pct {
            Some(actual) if is_valid_pct(actual) && is_valid_pct(min_cov) => {
                let passed = actual >= min_cov;
                let msg = if passed {
                    format!("code coverage {actual:.2}% meets threshold {threshold}")
                } else {
                    format!("BLOCKED: code coverage {actual:.2}% is below required {threshold}")
                };
                if !passed {
                    blocking_reasons.push(msg.clone());
                }
                checks.push(ReleaseGateCheckResult {
                    rule: "min_coverage_pct".to_string(),
                    passed,
                    actual: format!("{actual:.2}%"),
                    threshold,
                    message: msg,
                });
            }
            Some(actual) => {
                let msg =
                    format!("BLOCKED: invalid coverage value ({actual}) or threshold ({min_cov})");
                blocking_reasons.push(msg.clone());
                checks.push(ReleaseGateCheckResult {
                    rule: "min_coverage_pct".to_string(),
                    passed: false,
                    actual: format!("{actual}"),
                    threshold,
                    message: msg,
                });
            }
            None => {
                let msg = format!("BLOCKED: missing coverage_pct metric (required {threshold})");
                blocking_reasons.push(msg.clone());
                checks.push(ReleaseGateCheckResult {
                    rule: "min_coverage_pct".to_string(),
                    passed: false,
                    actual: "missing".to_string(),
                    threshold,
                    message: msg,
                });
            }
        }
    }

    if let Some(max_lic) = policy.max_license_violations {
        let passed = metrics.license_violations <= max_lic;
        let threshold = format!("<= {max_lic}");
        let msg = if passed {
            format!(
                "license violations ({}) within threshold {threshold}",
                metrics.license_violations
            )
        } else {
            format!(
                "BLOCKED: {} license policy violation(s) exceed maximum allowed {max_lic}",
                metrics.license_violations
            )
        };
        if !passed {
            blocking_reasons.push(msg.clone());
        }
        checks.push(ReleaseGateCheckResult {
            rule: "max_license_violations".to_string(),
            passed,
            actual: metrics.license_violations.to_string(),
            threshold,
            message: msg,
        });
    }

    if let Some(max_unpinned) = policy.max_unpinned_dependencies {
        let passed = metrics.unpinned_dependencies <= max_unpinned;
        let threshold = format!("<= {max_unpinned}");
        let msg = if passed {
            format!(
                "unpinned dependencies ({}) within threshold {threshold}",
                metrics.unpinned_dependencies
            )
        } else {
            format!(
                "BLOCKED: {} unpinned dependency(ies) exceed maximum allowed {max_unpinned}",
                metrics.unpinned_dependencies
            )
        };
        if !passed {
            blocking_reasons.push(msg.clone());
        }
        checks.push(ReleaseGateCheckResult {
            rule: "max_unpinned_dependencies".to_string(),
            passed,
            actual: metrics.unpinned_dependencies.to_string(),
            threshold,
            message: msg,
        });
    }

    if policy.require_dsym_verified {
        let passed = metrics.dsym_verified == Some(true);
        let msg = if passed {
            "dSYM Mach-O LC_UUID verification passed".to_string()
        } else {
            "BLOCKED: dSYM Mach-O LC_UUID verification is required and did not pass".to_string()
        };
        if !passed {
            blocking_reasons.push(msg.clone());
        }
        checks.push(ReleaseGateCheckResult {
            rule: "require_dsym_verified".to_string(),
            passed,
            actual: match metrics.dsym_verified {
                Some(b) => b.to_string(),
                None => "missing".to_string(),
            },
            threshold: "true".to_string(),
            message: msg,
        });
    }

    if policy.require_privacy_manifest_valid {
        let passed = metrics.privacy_manifest_valid == Some(true);
        let msg = if passed {
            "PrivacyInfo.xcprivacy validation passed".to_string()
        } else {
            "BLOCKED: PrivacyInfo.xcprivacy validation is required and did not pass".to_string()
        };
        if !passed {
            blocking_reasons.push(msg.clone());
        }
        checks.push(ReleaseGateCheckResult {
            rule: "require_privacy_manifest_valid".to_string(),
            passed,
            actual: match metrics.privacy_manifest_valid {
                Some(b) => b.to_string(),
                None => "missing".to_string(),
            },
            threshold: "true".to_string(),
            message: msg,
        });
    }

    if let Some(max_step) = policy.max_rollout_step_pct {
        if let Some(requested) = metrics.requested_rollout_pct {
            let threshold = format!("<= {max_step:.2}%");
            let passed = is_valid_pct(requested) && is_valid_pct(max_step) && requested <= max_step;
            let msg = if passed {
                format!("requested rollout {requested:.2}% is within cap {threshold}")
            } else {
                format!(
                    "BLOCKED: requested rollout {requested:.2}% exceeds maximum step {threshold}"
                )
            };
            if !passed {
                blocking_reasons.push(msg.clone());
            }
            checks.push(ReleaseGateCheckResult {
                rule: "max_rollout_step_pct".to_string(),
                passed,
                actual: format!("{requested:.2}%"),
                threshold,
                message: msg,
            });
        }
    }

    ReleaseGateReport {
        passed: blocking_reasons.is_empty(),
        blocking_reasons,
        checks,
    }
}

// ---------------------------------------------------------------------------
// 2. App Store Connect Phased Release, Age Rating, Encryption & Review Lifecycle
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PhasedReleaseState {
    Inactive,
    Active,
    Paused,
    Complete,
}

impl PhasedReleaseState {
    pub fn as_asc_str(&self) -> &'static str {
        match self {
            Self::Inactive => "INACTIVE",
            Self::Active => "ACTIVE",
            Self::Paused => "PAUSED",
            Self::Complete => "COMPLETE",
        }
    }

    pub fn parse_asc_str(s: &str) -> Result<Self, FastlaneError> {
        match s.trim().to_ascii_uppercase().as_str() {
            "INACTIVE" => Ok(Self::Inactive),
            "ACTIVE" => Ok(Self::Active),
            "PAUSED" => Ok(Self::Paused),
            "COMPLETE" => Ok(Self::Complete),
            other => Err(FastlaneError::ApiError {
                message: format!(
                    "invalid App Store Connect phasedReleaseState '{other}' (expected INACTIVE, ACTIVE, PAUSED, or COMPLETE)"
                ),
            }),
        }
    }
}

/// Validate legal App Store Connect `appStoreVersionPhasedReleases` state transitions.
pub fn validate_phased_release_transition(
    from: PhasedReleaseState,
    to: PhasedReleaseState,
) -> Result<(), FastlaneError> {
    let valid = matches!(
        (from, to),
        (PhasedReleaseState::Inactive, PhasedReleaseState::Active)
            | (PhasedReleaseState::Active, PhasedReleaseState::Paused)
            | (PhasedReleaseState::Active, PhasedReleaseState::Complete)
            | (PhasedReleaseState::Paused, PhasedReleaseState::Active)
            | (PhasedReleaseState::Paused, PhasedReleaseState::Complete)
    );
    if valid {
        Ok(())
    } else {
        Err(FastlaneError::ApiError {
            message: format!(
                "illegal phased release state transition {} -> {}",
                from.as_asc_str(),
                to.as_asc_str()
            ),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PhasedReleaseRecord {
    pub id: String,
    pub app_store_version_id: String,
    pub state: PhasedReleaseState,
    pub current_day_number: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_date: Option<String>,
    pub total_pause_duration: u32,
    #[serde(default)]
    pub retries: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgeRatingFrequency {
    #[default]
    None,
    InfrequentOrMild,
    FrequentOrIntense,
}

impl AgeRatingFrequency {
    pub fn as_asc_str(&self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::InfrequentOrMild => "INFREQUENT_OR_MILD",
            Self::FrequentOrIntense => "FREQUENT_OR_INTENSE",
        }
    }

    pub fn severity_rank(&self) -> u8 {
        match self {
            Self::None => 0,
            Self::InfrequentOrMild => 1,
            Self::FrequentOrIntense => 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AgeRatingDeclarationSpec {
    #[serde(default)]
    pub alcohol_tobacco_or_drug_use_or_references: AgeRatingFrequency,
    #[serde(default)]
    pub contests: AgeRatingFrequency,
    #[serde(default)]
    pub gambling_simulated: AgeRatingFrequency,
    #[serde(default)]
    pub horror_or_fear_themes: AgeRatingFrequency,
    #[serde(default)]
    pub mature_or_suggestive_themes: AgeRatingFrequency,
    #[serde(default)]
    pub medical_or_treatment_information: AgeRatingFrequency,
    #[serde(default)]
    pub profanity_or_crude_humor: AgeRatingFrequency,
    #[serde(default)]
    pub sexual_content_graphic_and_nudity: AgeRatingFrequency,
    #[serde(default)]
    pub sexual_content_or_nudity: AgeRatingFrequency,
    #[serde(default)]
    pub violence_cartoon_or_fantasy: AgeRatingFrequency,
    #[serde(default)]
    pub violence_realistic: AgeRatingFrequency,
    #[serde(default)]
    pub violence_realistic_prolonged_graphic_or_sadistic: AgeRatingFrequency,
    #[serde(default)]
    pub gambling: bool,
    #[serde(default)]
    pub unrestricted_web_access: bool,
    #[serde(default)]
    pub seventeen_plus: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kids_age_band: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgeRatingValidationReport {
    pub valid: bool,
    pub computed_age_tier: String,
    pub issues: Vec<String>,
}

const VALID_KIDS_AGE_BANDS: &[&str] = &["FIVE_AND_UNDER", "SIX_TO_EIGHT", "NINE_TO_ELEVEN"];

/// Validate an App Store Connect `ageRatingDeclarations` payload and compute the resulting Apple age tier (`4+`, `9+`, `12+`, `17+`).
pub fn validate_age_rating_declaration(
    spec: &AgeRatingDeclarationSpec,
) -> AgeRatingValidationReport {
    let mut issues = Vec::new();

    if let Some(ref band) = spec.kids_age_band {
        if !VALID_KIDS_AGE_BANDS.contains(&band.as_str()) {
            issues.push(format!(
                "invalid kidsAgeBand '{band}' (expected one of FIVE_AND_UNDER, SIX_TO_EIGHT, NINE_TO_ELEVEN)"
            ));
        }
    }

    // Compute Apple App Store age tier deterministically.
    let is_17_plus = spec.seventeen_plus
        || spec.gambling
        || spec.unrestricted_web_access
        || spec.sexual_content_graphic_and_nudity != AgeRatingFrequency::None
        || spec.violence_realistic_prolonged_graphic_or_sadistic != AgeRatingFrequency::None
        || spec.alcohol_tobacco_or_drug_use_or_references == AgeRatingFrequency::FrequentOrIntense
        || spec.mature_or_suggestive_themes == AgeRatingFrequency::FrequentOrIntense
        || spec.profanity_or_crude_humor == AgeRatingFrequency::FrequentOrIntense
        || spec.sexual_content_or_nudity == AgeRatingFrequency::FrequentOrIntense
        || spec.gambling_simulated == AgeRatingFrequency::FrequentOrIntense
        || spec.violence_realistic == AgeRatingFrequency::FrequentOrIntense;

    let is_12_plus = !is_17_plus
        && (spec.alcohol_tobacco_or_drug_use_or_references == AgeRatingFrequency::InfrequentOrMild
            || spec.mature_or_suggestive_themes == AgeRatingFrequency::InfrequentOrMild
            || spec.medical_or_treatment_information != AgeRatingFrequency::None
            || spec.profanity_or_crude_humor == AgeRatingFrequency::InfrequentOrMild
            || spec.sexual_content_or_nudity == AgeRatingFrequency::InfrequentOrMild
            || spec.gambling_simulated == AgeRatingFrequency::InfrequentOrMild
            || spec.contests == AgeRatingFrequency::FrequentOrIntense
            || spec.horror_or_fear_themes == AgeRatingFrequency::FrequentOrIntense
            || spec.violence_realistic == AgeRatingFrequency::InfrequentOrMild);

    let is_9_plus = !is_17_plus
        && !is_12_plus
        && (spec.contests == AgeRatingFrequency::InfrequentOrMild
            || spec.horror_or_fear_themes == AgeRatingFrequency::InfrequentOrMild
            || spec.violence_cartoon_or_fantasy != AgeRatingFrequency::None);

    let tier = if is_17_plus {
        "17+"
    } else if is_12_plus {
        "12+"
    } else if is_9_plus {
        "9+"
    } else {
        "4+"
    };

    if spec.kids_age_band.is_some() && (is_17_plus || is_12_plus) {
        issues.push(format!(
            "kidsAgeBand cannot be set when declared content yields a {tier} age rating"
        ));
    }

    AgeRatingValidationReport {
        valid: issues.is_empty(),
        computed_age_tier: tier.to_string(),
        issues,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgeRatingPatchResult {
    pub declaration_id: String,
    pub computed_age_tier: String,
    pub retries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppEncryptionDeclarationSpec {
    pub app_id: String,
    pub uses_encryption: bool,
    pub exempt: bool,
    pub contains_proprietary_cryptography: bool,
    pub contains_third_party_cryptography: bool,
    pub available_on_french_store: bool,
    #[serde(default = "default_ios_platform")]
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_description: Option<String>,
}

fn default_ios_platform() -> String {
    "IOS".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppEncryptionDeclarationResult {
    pub declaration_id: String,
    pub state: String,
    pub uses_encryption: bool,
    pub exempt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_build_id: Option<String>,
    pub retries: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReviewSubmissionState {
    ReadyForReview,
    WaitingForReview,
    InReview,
    UnresolvedIssues,
    Canceling,
    Canceled,
    Complete,
}

impl ReviewSubmissionState {
    pub fn as_asc_str(&self) -> &'static str {
        match self {
            Self::ReadyForReview => "READY_FOR_REVIEW",
            Self::WaitingForReview => "WAITING_FOR_REVIEW",
            Self::InReview => "IN_REVIEW",
            Self::UnresolvedIssues => "UNRESOLVED_ISSUES",
            Self::Canceling => "CANCELING",
            Self::Canceled => "CANCELED",
            Self::Complete => "COMPLETE",
        }
    }

    pub fn parse_asc_str(s: &str) -> Result<Self, FastlaneError> {
        match s.trim().to_ascii_uppercase().as_str() {
            "READY_FOR_REVIEW" => Ok(Self::ReadyForReview),
            "WAITING_FOR_REVIEW" => Ok(Self::WaitingForReview),
            "IN_REVIEW" => Ok(Self::InReview),
            "UNRESOLVED_ISSUES" => Ok(Self::UnresolvedIssues),
            "CANCELING" => Ok(Self::Canceling),
            "CANCELED" => Ok(Self::Canceled),
            "COMPLETE" => Ok(Self::Complete),
            other => Err(FastlaneError::ApiError {
                message: format!("unknown App Store Connect reviewSubmission state '{other}'"),
            }),
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Complete | Self::UnresolvedIssues | Self::Canceled
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReviewSubmissionItemIssue {
    pub item_id: String,
    pub state: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AscReviewSubmissionParams {
    pub app_id: String,
    pub app_store_version_id: String,
    #[serde(default = "default_ios_platform")]
    pub platform: String,
    /// When `true`, polls `GET /v1/reviewSubmissions/{id}` until a terminal state is reached.
    #[serde(default = "default_true")]
    pub poll_until_terminal: bool,
    /// Maximum poll attempts before returning a timeout error.
    #[serde(default = "default_max_polls")]
    pub max_polls: usize,
}

fn default_true() -> bool {
    true
}

fn default_max_polls() -> usize {
    16
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReviewSubmissionResult {
    pub submission_id: String,
    pub item_id: String,
    pub platform: String,
    pub final_state: ReviewSubmissionState,
    pub state_history: Vec<ReviewSubmissionState>,
    pub poll_count: usize,
    pub unresolved_issues: Vec<ReviewSubmissionItemIssue>,
    pub retries: usize,
}

fn asc_auth_headers(bearer_token: &str, json_body: bool) -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert(
        "Authorization".to_string(),
        format!("Bearer {bearer_token}"),
    );
    h.insert("Accept".to_string(), "application/json".to_string());
    if json_body {
        h.insert("Content-Type".to_string(), "application/json".to_string());
    }
    h
}

fn parse_phased_release_response(
    body: &str,
    default_version_id: &str,
    retries: usize,
) -> Result<PhasedReleaseRecord, FastlaneError> {
    let v: serde_json::Value = serde_json::from_str(body)?;
    let data = v.get("data").unwrap_or(&v);
    let id = data
        .get("id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let attrs = data.get("attributes").unwrap_or(&serde_json::Value::Null);
    let state_str = attrs
        .get("phasedReleaseState")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("INACTIVE");
    let state = PhasedReleaseState::parse_asc_str(state_str)?;
    let current_day_number = attrs
        .get("currentDayNumber")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as u32;
    let total_pause_duration = attrs
        .get("totalPauseDuration")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as u32;
    let start_date = attrs
        .get("startDate")
        .and_then(serde_json::Value::as_str)
        .map(String::from);
    let version_id = data
        .pointer("/relationships/appStoreVersion/data/id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(default_version_id)
        .to_string();
    Ok(PhasedReleaseRecord {
        id,
        app_store_version_id: version_id,
        state,
        current_day_number,
        start_date,
        total_pause_duration,
        retries,
    })
}

/// Create an App Store Connect `appStoreVersionPhasedReleases` resource (`POST /v1/appStoreVersionPhasedReleases`).
pub fn asc_create_phased_release(
    base_url: &str,
    bearer_token: &str,
    app_store_version_id: &str,
    initial_state: PhasedReleaseState,
    retry: &RetryPolicy,
) -> Result<PhasedReleaseRecord, FastlaneError> {
    if !matches!(
        initial_state,
        PhasedReleaseState::Inactive | PhasedReleaseState::Active
    ) {
        return Err(FastlaneError::ApiError {
            message: format!(
                "phased release initial_state must be INACTIVE or ACTIVE, got {}",
                initial_state.as_asc_str()
            ),
        });
    }
    let payload = json!({
        "data": {
            "type": "appStoreVersionPhasedReleases",
            "attributes": {
                "phasedReleaseState": initial_state.as_asc_str()
            },
            "relationships": {
                "appStoreVersion": {
                    "data": {
                        "type": "appStoreVersions",
                        "id": app_store_version_id
                    }
                }
            }
        }
    });
    let req = HttpRequest {
        method: "POST".to_string(),
        path: "/v1/appStoreVersionPhasedReleases".to_string(),
        headers: asc_auth_headers(bearer_token, true),
        body: payload.to_string(),
    };
    let out = send_http_request_with_retry(base_url, &req, retry)?;
    if out.response.status_code != 200 && out.response.status_code != 201 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "ASC create phased release failed (HTTP {}): {}",
                out.response.status_code, out.response.body
            ),
        });
    }
    parse_phased_release_response(&out.response.body, app_store_version_id, out.retries)
}

/// Update an existing `appStoreVersionPhasedReleases` state (`PATCH /v1/appStoreVersionPhasedReleases/{id}`).
pub fn asc_update_phased_release(
    base_url: &str,
    bearer_token: &str,
    phased_release_id: &str,
    target_state: PhasedReleaseState,
    retry: &RetryPolicy,
) -> Result<PhasedReleaseRecord, FastlaneError> {
    let payload = json!({
        "data": {
            "type": "appStoreVersionPhasedReleases",
            "id": phased_release_id,
            "attributes": {
                "phasedReleaseState": target_state.as_asc_str()
            }
        }
    });
    let req = HttpRequest {
        method: "PATCH".to_string(),
        path: format!("/v1/appStoreVersionPhasedReleases/{phased_release_id}"),
        headers: asc_auth_headers(bearer_token, true),
        body: payload.to_string(),
    };
    let out = send_http_request_with_retry(base_url, &req, retry)?;
    if out.response.status_code != 200 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "ASC update phased release '{phased_release_id}' failed (HTTP {}): {}",
                out.response.status_code, out.response.body
            ),
        });
    }
    parse_phased_release_response(&out.response.body, "", out.retries)
}

/// Delete / cancel an `appStoreVersionPhasedReleases` (`DELETE /v1/appStoreVersionPhasedReleases/{id}`).
pub fn asc_delete_phased_release(
    base_url: &str,
    bearer_token: &str,
    phased_release_id: &str,
    retry: &RetryPolicy,
) -> Result<usize, FastlaneError> {
    let req = HttpRequest {
        method: "DELETE".to_string(),
        path: format!("/v1/appStoreVersionPhasedReleases/{phased_release_id}"),
        headers: asc_auth_headers(bearer_token, false),
        body: String::new(),
    };
    let out = send_http_request_with_retry(base_url, &req, retry)?;
    if out.response.status_code != 204 && out.response.status_code != 200 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "ASC delete phased release '{phased_release_id}' failed (HTTP {}): {}",
                out.response.status_code, out.response.body
            ),
        });
    }
    Ok(out.retries)
}

/// Validate and PATCH an App Store Connect `ageRatingDeclarations` resource (`PATCH /v1/ageRatingDeclarations/{id}`).
pub fn asc_patch_age_rating_declaration(
    base_url: &str,
    bearer_token: &str,
    declaration_id: &str,
    spec: &AgeRatingDeclarationSpec,
    retry: &RetryPolicy,
) -> Result<AgeRatingPatchResult, FastlaneError> {
    let validation = validate_age_rating_declaration(spec);
    if !validation.valid {
        return Err(FastlaneError::ApiError {
            message: format!(
                "invalid ageRatingDeclaration: {}",
                validation.issues.join("; ")
            ),
        });
    }
    let mut attrs = serde_json::Map::new();
    attrs.insert(
        "alcoholTobaccoOrDrugUseOrReferences".to_string(),
        json!(spec.alcohol_tobacco_or_drug_use_or_references.as_asc_str()),
    );
    attrs.insert("contests".to_string(), json!(spec.contests.as_asc_str()));
    attrs.insert(
        "gamblingSimulated".to_string(),
        json!(spec.gambling_simulated.as_asc_str()),
    );
    attrs.insert(
        "horrorOrFearThemes".to_string(),
        json!(spec.horror_or_fear_themes.as_asc_str()),
    );
    attrs.insert(
        "matureOrSuggestiveThemes".to_string(),
        json!(spec.mature_or_suggestive_themes.as_asc_str()),
    );
    attrs.insert(
        "medicalOrTreatmentInformation".to_string(),
        json!(spec.medical_or_treatment_information.as_asc_str()),
    );
    attrs.insert(
        "profanityOrCrudeHumor".to_string(),
        json!(spec.profanity_or_crude_humor.as_asc_str()),
    );
    attrs.insert(
        "sexualContentGraphicAndNudity".to_string(),
        json!(spec.sexual_content_graphic_and_nudity.as_asc_str()),
    );
    attrs.insert(
        "sexualContentOrNudity".to_string(),
        json!(spec.sexual_content_or_nudity.as_asc_str()),
    );
    attrs.insert(
        "violenceCartoonOrFantasy".to_string(),
        json!(spec.violence_cartoon_or_fantasy.as_asc_str()),
    );
    attrs.insert(
        "violenceRealistic".to_string(),
        json!(spec.violence_realistic.as_asc_str()),
    );
    attrs.insert(
        "violenceRealisticProlongedGraphicOrSadistic".to_string(),
        json!(spec
            .violence_realistic_prolonged_graphic_or_sadistic
            .as_asc_str()),
    );
    attrs.insert("gambling".to_string(), json!(spec.gambling));
    attrs.insert(
        "unrestrictedWebAccess".to_string(),
        json!(spec.unrestricted_web_access),
    );
    attrs.insert("seventeenPlus".to_string(), json!(spec.seventeen_plus));
    if let Some(ref band) = spec.kids_age_band {
        attrs.insert("kidsAgeBand".to_string(), json!(band));
    }

    let payload = json!({
        "data": {
            "type": "ageRatingDeclarations",
            "id": declaration_id,
            "attributes": attrs
        }
    });
    let req = HttpRequest {
        method: "PATCH".to_string(),
        path: format!("/v1/ageRatingDeclarations/{declaration_id}"),
        headers: asc_auth_headers(bearer_token, true),
        body: payload.to_string(),
    };
    let out = send_http_request_with_retry(base_url, &req, retry)?;
    if out.response.status_code != 200 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "ASC PATCH ageRatingDeclarations/{declaration_id} failed (HTTP {}): {}",
                out.response.status_code, out.response.body
            ),
        });
    }
    Ok(AgeRatingPatchResult {
        declaration_id: declaration_id.to_string(),
        computed_age_tier: validation.computed_age_tier,
        retries: out.retries,
    })
}

/// Create an App Store Connect `appEncryptionDeclarations` resource (`POST /v1/appEncryptionDeclarations`)
/// and optionally attach it to a build (`PATCH /v1/builds/{buildId}`).
pub fn asc_create_and_attach_encryption_declaration(
    base_url: &str,
    bearer_token: &str,
    spec: &AppEncryptionDeclarationSpec,
    attach_build_id: Option<&str>,
    retry: &RetryPolicy,
) -> Result<AppEncryptionDeclarationResult, FastlaneError> {
    if spec.app_id.trim().is_empty() {
        return Err(FastlaneError::ApiError {
            message: "appEncryptionDeclaration app_id must not be empty".to_string(),
        });
    }
    let mut attrs = serde_json::Map::new();
    attrs.insert("usesEncryption".to_string(), json!(spec.uses_encryption));
    attrs.insert("exempt".to_string(), json!(spec.exempt));
    attrs.insert(
        "containsProprietaryCryptography".to_string(),
        json!(spec.contains_proprietary_cryptography),
    );
    attrs.insert(
        "containsThirdPartyCryptography".to_string(),
        json!(spec.contains_third_party_cryptography),
    );
    attrs.insert(
        "availableOnFrenchStore".to_string(),
        json!(spec.available_on_french_store),
    );
    attrs.insert("platform".to_string(), json!(spec.platform));
    if let Some(ref desc) = spec.app_description {
        attrs.insert("appDescription".to_string(), json!(desc));
    }

    let payload = json!({
        "data": {
            "type": "appEncryptionDeclarations",
            "attributes": attrs,
            "relationships": {
                "app": {
                    "data": {
                        "type": "apps",
                        "id": spec.app_id
                    }
                }
            }
        }
    });
    let req = HttpRequest {
        method: "POST".to_string(),
        path: "/v1/appEncryptionDeclarations".to_string(),
        headers: asc_auth_headers(bearer_token, true),
        body: payload.to_string(),
    };
    let out = send_http_request_with_retry(base_url, &req, retry)?;
    if out.response.status_code != 200 && out.response.status_code != 201 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "ASC POST appEncryptionDeclarations failed (HTTP {}): {}",
                out.response.status_code, out.response.body
            ),
        });
    }
    let mut total_retries = out.retries;
    let body_json: serde_json::Value = serde_json::from_str(&out.response.body)?;
    let decl_id = body_json
        .pointer("/data/id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let state = body_json
        .pointer("/data/attributes/appEncryptionDeclarationState")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("APPROVED")
        .to_string();
    let code_value = body_json
        .pointer("/data/attributes/codeValue")
        .and_then(serde_json::Value::as_str)
        .map(String::from);

    let mut attached = None;
    if let Some(build_id) = attach_build_id {
        let patch_body = json!({
            "data": {
                "type": "builds",
                "id": build_id,
                "attributes": {
                    "usesNonExemptEncryption": spec.uses_encryption && !spec.exempt
                },
                "relationships": {
                    "appEncryptionDeclaration": {
                        "data": {
                            "type": "appEncryptionDeclarations",
                            "id": decl_id
                        }
                    }
                }
            }
        });
        let patch_req = HttpRequest {
            method: "PATCH".to_string(),
            path: format!("/v1/builds/{build_id}"),
            headers: asc_auth_headers(bearer_token, true),
            body: patch_body.to_string(),
        };
        let patch_out = send_http_request_with_retry(base_url, &patch_req, retry)?;
        total_retries += patch_out.retries;
        if patch_out.response.status_code != 200 {
            return Err(FastlaneError::ApiError {
                message: format!(
                    "ASC PATCH builds/{build_id} encryption attachment failed (HTTP {}): {}",
                    patch_out.response.status_code, patch_out.response.body
                ),
            });
        }
        attached = Some(build_id.to_string());
    }

    Ok(AppEncryptionDeclarationResult {
        declaration_id: decl_id,
        state,
        uses_encryption: spec.uses_encryption,
        exempt: spec.exempt,
        code_value,
        attached_build_id: attached,
        retries: total_retries,
    })
}

/// Create an App Store Connect `reviewSubmissions` resource, attach the `appStoreVersion` item,
/// submit it (`submitted: true`), and optionally poll the review state machine to a terminal state.
pub fn asc_submit_and_poll_review(
    base_url: &str,
    bearer_token: &str,
    params: &AscReviewSubmissionParams,
    retry: &RetryPolicy,
) -> Result<ReviewSubmissionResult, FastlaneError> {
    let mut total_retries = 0usize;
    let mut state_history = Vec::new();

    // 1. POST /v1/reviewSubmissions
    let create_payload = json!({
        "data": {
            "type": "reviewSubmissions",
            "attributes": {
                "platform": params.platform
            },
            "relationships": {
                "app": {
                    "data": {
                        "type": "apps",
                        "id": params.app_id
                    }
                }
            }
        }
    });
    let create_req = HttpRequest {
        method: "POST".to_string(),
        path: "/v1/reviewSubmissions".to_string(),
        headers: asc_auth_headers(bearer_token, true),
        body: create_payload.to_string(),
    };
    let create_out = send_http_request_with_retry(base_url, &create_req, retry)?;
    total_retries += create_out.retries;
    if create_out.response.status_code != 200 && create_out.response.status_code != 201 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "ASC create reviewSubmission failed (HTTP {}): {}",
                create_out.response.status_code, create_out.response.body
            ),
        });
    }
    let create_json: serde_json::Value = serde_json::from_str(&create_out.response.body)?;
    let submission_id = create_json
        .pointer("/data/id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| FastlaneError::ApiError {
            message: "reviewSubmission response missing data.id".to_string(),
        })?
        .to_string();
    let initial_state = ReviewSubmissionState::parse_asc_str(
        create_json
            .pointer("/data/attributes/state")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("READY_FOR_REVIEW"),
    )?;
    state_history.push(initial_state);

    // 2. POST /v1/reviewSubmissionItems
    let item_payload = json!({
        "data": {
            "type": "reviewSubmissionItems",
            "relationships": {
                "reviewSubmission": {
                    "data": {
                        "type": "reviewSubmissions",
                        "id": submission_id
                    }
                },
                "appStoreVersion": {
                    "data": {
                        "type": "appStoreVersions",
                        "id": params.app_store_version_id
                    }
                }
            }
        }
    });
    let item_req = HttpRequest {
        method: "POST".to_string(),
        path: "/v1/reviewSubmissionItems".to_string(),
        headers: asc_auth_headers(bearer_token, true),
        body: item_payload.to_string(),
    };
    let item_out = send_http_request_with_retry(base_url, &item_req, retry)?;
    total_retries += item_out.retries;
    if item_out.response.status_code != 200 && item_out.response.status_code != 201 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "ASC create reviewSubmissionItem failed (HTTP {}): {}",
                item_out.response.status_code, item_out.response.body
            ),
        });
    }
    let item_json: serde_json::Value = serde_json::from_str(&item_out.response.body)?;
    let item_id = item_json
        .pointer("/data/id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("item-unknown")
        .to_string();

    // 3. PATCH /v1/reviewSubmissions/{id} with submitted: true
    let submit_payload = json!({
        "data": {
            "type": "reviewSubmissions",
            "id": submission_id,
            "attributes": {
                "submitted": true
            }
        }
    });
    let submit_req = HttpRequest {
        method: "PATCH".to_string(),
        path: format!("/v1/reviewSubmissions/{submission_id}"),
        headers: asc_auth_headers(bearer_token, true),
        body: submit_payload.to_string(),
    };
    let submit_out = send_http_request_with_retry(base_url, &submit_req, retry)?;
    total_retries += submit_out.retries;
    if submit_out.response.status_code != 200 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "ASC submit reviewSubmission '{submission_id}' failed (HTTP {}): {}",
                submit_out.response.status_code, submit_out.response.body
            ),
        });
    }
    let submit_json: serde_json::Value = serde_json::from_str(&submit_out.response.body)?;
    let mut current_state = ReviewSubmissionState::parse_asc_str(
        submit_json
            .pointer("/data/attributes/state")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("WAITING_FOR_REVIEW"),
    )?;
    if state_history.last().copied() != Some(current_state) {
        state_history.push(current_state);
    }

    let mut poll_count = 0usize;
    let mut unresolved_issues = Vec::new();

    if params.poll_until_terminal && !current_state.is_terminal() {
        let max_polls = params.max_polls.max(1);
        for _ in 0..max_polls {
            poll_count += 1;
            let poll_req = HttpRequest {
                method: "GET".to_string(),
                path: format!("/v1/reviewSubmissions/{submission_id}?include=items"),
                headers: asc_auth_headers(bearer_token, false),
                body: String::new(),
            };
            let poll_out = send_http_request_with_retry(base_url, &poll_req, retry)?;
            total_retries += poll_out.retries;
            if poll_out.response.status_code != 200 {
                return Err(FastlaneError::ApiError {
                    message: format!(
                        "ASC poll reviewSubmission '{submission_id}' failed (HTTP {}): {}",
                        poll_out.response.status_code, poll_out.response.body
                    ),
                });
            }
            let poll_json: serde_json::Value = serde_json::from_str(&poll_out.response.body)?;
            current_state = ReviewSubmissionState::parse_asc_str(
                poll_json
                    .pointer("/data/attributes/state")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("WAITING_FOR_REVIEW"),
            )?;
            if state_history.last().copied() != Some(current_state) {
                state_history.push(current_state);
            }
            if current_state == ReviewSubmissionState::UnresolvedIssues {
                if let Some(included) = poll_json
                    .get("included")
                    .and_then(serde_json::Value::as_array)
                {
                    for inc in included {
                        let inc_id = inc
                            .get("id")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let inc_state = inc
                            .pointer("/attributes/state")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("REJECTED")
                            .to_string();
                        let reason = inc
                            .pointer("/attributes/rejectionReason")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("App Review reported unresolved issues")
                            .to_string();
                        unresolved_issues.push(ReviewSubmissionItemIssue {
                            item_id: inc_id,
                            state: inc_state,
                            reason,
                        });
                    }
                }
            }
            if current_state.is_terminal() {
                break;
            }
        }
        if !current_state.is_terminal() {
            return Err(FastlaneError::ApiError {
                message: format!(
                    "reviewSubmission '{submission_id}' did not reach a terminal state after {poll_count} polls (last state: {})",
                    current_state.as_asc_str()
                ),
            });
        }
    }

    Ok(ReviewSubmissionResult {
        submission_id,
        item_id,
        platform: params.platform.clone(),
        final_state: current_state,
        state_history,
        poll_count,
        unresolved_issues,
        retries: total_retries,
    })
}

/// Cancel an in-flight App Store Connect `reviewSubmissions` (`PATCH /v1/reviewSubmissions/{id}` with `canceled: true`).
pub fn asc_cancel_review_submission(
    base_url: &str,
    bearer_token: &str,
    submission_id: &str,
    retry: &RetryPolicy,
) -> Result<(ReviewSubmissionState, usize), FastlaneError> {
    let payload = json!({
        "data": {
            "type": "reviewSubmissions",
            "id": submission_id,
            "attributes": {
                "canceled": true
            }
        }
    });
    let req = HttpRequest {
        method: "PATCH".to_string(),
        path: format!("/v1/reviewSubmissions/{submission_id}"),
        headers: asc_auth_headers(bearer_token, true),
        body: payload.to_string(),
    };
    let out = send_http_request_with_retry(base_url, &req, retry)?;
    if out.response.status_code != 200 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "ASC cancel reviewSubmission '{submission_id}' failed (HTTP {}): {}",
                out.response.status_code, out.response.body
            ),
        });
    }
    let v: serde_json::Value = serde_json::from_str(&out.response.body)?;
    let state = ReviewSubmissionState::parse_asc_str(
        v.pointer("/data/attributes/state")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("CANCELED"),
    )?;
    Ok((state, out.retries))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IosGovernedReleaseParams {
    pub app_id: String,
    pub app_store_version_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(default = "default_ios_platform")]
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phased_release_initial_state: Option<PhasedReleaseState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_rating_declaration_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_rating: Option<AgeRatingDeclarationSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<AppEncryptionDeclarationSpec>,
    #[serde(default)]
    pub submit_for_review: bool,
    #[serde(default = "default_true")]
    pub poll_until_terminal: bool,
    #[serde(default = "default_max_polls")]
    pub max_polls: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_gate_policy: Option<ReleaseGatePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_gate_metrics: Option<ReleaseGateMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IosGovernedReleaseResult {
    pub blocked_by_gate: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_report: Option<ReleaseGateReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_rating_result: Option<AgeRatingPatchResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_result: Option<AppEncryptionDeclarationResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phased_release: Option<PhasedReleaseRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_submission: Option<ReviewSubmissionResult>,
}

/// Orchestrate a governed iOS App Store release: release-gate policy evaluation first
/// (zero mutations if blocked), followed by age rating, encryption declaration, phased release,
/// and `reviewSubmissions` state-machine polling.
pub fn execute_ios_governed_release(
    base_url: &str,
    bearer_token: &str,
    params: &IosGovernedReleaseParams,
    retry: &RetryPolicy,
) -> Result<IosGovernedReleaseResult, FastlaneError> {
    let gate_report = if let Some(ref policy) = params.release_gate_policy {
        let metrics = params.release_gate_metrics.clone().unwrap_or_default();
        let report = evaluate_release_gate(policy, &metrics);
        if !report.passed {
            return Ok(IosGovernedReleaseResult {
                blocked_by_gate: true,
                gate_report: Some(report),
                age_rating_result: None,
                encryption_result: None,
                phased_release: None,
                review_submission: None,
            });
        }
        Some(report)
    } else {
        None
    };

    let age_rating_result = match (&params.age_rating_declaration_id, &params.age_rating) {
        (Some(decl_id), Some(spec)) => Some(asc_patch_age_rating_declaration(
            base_url,
            bearer_token,
            decl_id,
            spec,
            retry,
        )?),
        _ => None,
    };

    let encryption_result = if let Some(ref enc_spec) = params.encryption {
        Some(asc_create_and_attach_encryption_declaration(
            base_url,
            bearer_token,
            enc_spec,
            params.build_id.as_deref(),
            retry,
        )?)
    } else {
        None
    };

    let phased_release = if let Some(initial_state) = params.phased_release_initial_state {
        Some(asc_create_phased_release(
            base_url,
            bearer_token,
            &params.app_store_version_id,
            initial_state,
            retry,
        )?)
    } else {
        None
    };

    let review_submission = if params.submit_for_review {
        Some(asc_submit_and_poll_review(
            base_url,
            bearer_token,
            &AscReviewSubmissionParams {
                app_id: params.app_id.clone(),
                app_store_version_id: params.app_store_version_id.clone(),
                platform: params.platform.clone(),
                poll_until_terminal: params.poll_until_terminal,
                max_polls: params.max_polls,
            },
            retry,
        )?)
    } else {
        None
    };

    Ok(IosGovernedReleaseResult {
        blocked_by_gate: false,
        gate_report,
        age_rating_result,
        encryption_result,
        phased_release,
        review_submission,
    })
}

// ---------------------------------------------------------------------------
// 3. Play Store Internal App Sharing & Country Availability Matrix
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlayArtifactKind {
    Bundle,
    Apk,
}

impl PlayArtifactKind {
    pub fn endpoint_segment(&self) -> &'static str {
        match self {
            Self::Bundle => "bundles",
            Self::Apk => "apks",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayInternalSharingUploadParams {
    pub package_name: String,
    pub artifact_kind: PlayArtifactKind,
    pub artifact_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayInternalSharingUploadResult {
    pub package_name: String,
    pub artifact_kind: PlayArtifactKind,
    pub download_url: String,
    pub certificate_fingerprint: String,
    pub sha256: String,
    pub byte_size: usize,
    pub retries: usize,
}

/// Upload an `.aab` or `.apk` to Google Play Internal App Sharing (`internalappsharingartifacts`).
pub fn play_upload_internal_app_sharing(
    base_url: &str,
    access_token: &str,
    params: &PlayInternalSharingUploadParams,
    retry: &RetryPolicy,
) -> Result<PlayInternalSharingUploadResult, FastlaneError> {
    if params.package_name.trim().is_empty() {
        return Err(FastlaneError::ApiError {
            message: "Play package_name must not be empty".to_string(),
        });
    }
    if params.artifact_bytes.is_empty() {
        return Err(FastlaneError::ApiError {
            message: "Internal App Sharing artifact bytes must not be empty".to_string(),
        });
    }
    let actual_sha = hex_encode(&sha256(&params.artifact_bytes));
    let actual_md5_b64 = base64_encode(&md5_digest(&params.artifact_bytes));
    let mut headers = BTreeMap::new();
    headers.insert(
        "Authorization".to_string(),
        format!("Bearer {access_token}"),
    );
    headers.insert(
        "Content-Type".to_string(),
        "application/octet-stream".to_string(),
    );
    headers.insert("X-Upload-Content-SHA256".to_string(), actual_sha.clone());
    headers.insert("Content-MD5".to_string(), actual_md5_b64);

    let path = format!(
        "/upload/androidpublisher/v3/applications/{}/internalappsharingartifacts/{}?uploadType=media",
        params.package_name,
        params.artifact_kind.endpoint_segment()
    );
    let out = send_http_request_binary_with_retry(
        base_url,
        "POST",
        &path,
        &headers,
        &params.artifact_bytes,
        retry,
    )?;
    if out.response.status_code != 200 && out.response.status_code != 201 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "Google Play internalappsharingartifacts upload failed (HTTP {}): {}",
                out.response.status_code, out.response.body
            ),
        });
    }
    let v: serde_json::Value = serde_json::from_str(&out.response.body)?;
    let download_url = v
        .get("downloadUrl")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let certificate_fingerprint = v
        .get("certificateFingerprint")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let resp_sha = v
        .get("sha256")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(&actual_sha)
        .to_string();

    Ok(PlayInternalSharingUploadResult {
        package_name: params.package_name.clone(),
        artifact_kind: params.artifact_kind,
        download_url,
        certificate_fingerprint,
        sha256: resp_sha,
        byte_size: params.artifact_bytes.len(),
        retries: out.retries,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayTrackCountryAvailability {
    pub track: String,
    pub countries: Vec<String>,
    pub rest_of_world: bool,
    #[serde(default)]
    pub sync_with_production: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayCountryTargetingSpec {
    pub countries: Vec<String>,
    #[serde(default)]
    pub include_rest_of_world: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayCountryMatrixIssue {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayCountryMatrixReport {
    pub valid: bool,
    pub track: String,
    pub requested_countries: Vec<String>,
    pub approved_countries: Vec<String>,
    pub unavailable_countries: Vec<String>,
    pub invalid_codes: Vec<String>,
    pub duplicate_codes: Vec<String>,
    pub include_rest_of_world: bool,
    pub issues: Vec<PlayCountryMatrixIssue>,
}

/// Check strict ISO 3166-1 alpha-2 format (2 uppercase ASCII letters).
pub fn is_valid_iso3166_alpha2(code: &str) -> bool {
    code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase())
}

/// Validate requested Play Store country targeting against the track's `countryAvailability` matrix.
pub fn validate_play_country_matrix(
    availability: &PlayTrackCountryAvailability,
    targeting: &PlayCountryTargetingSpec,
) -> PlayCountryMatrixReport {
    let available_set: BTreeSet<String> = availability
        .countries
        .iter()
        .map(|c| c.trim().to_ascii_uppercase())
        .collect();

    let mut seen = BTreeSet::new();
    let mut approved = BTreeSet::new();
    let mut unavailable = BTreeSet::new();
    let mut invalid = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    let mut issues = Vec::new();

    if targeting.countries.is_empty() && !targeting.include_rest_of_world {
        issues.push(PlayCountryMatrixIssue {
            code: "EMPTY_COUNTRY_TARGETING".to_string(),
            country_code: None,
            message:
                "countryTargeting must specify at least one country or includeRestOfWorld=true"
                    .to_string(),
        });
    }

    if targeting.include_rest_of_world && !availability.rest_of_world {
        issues.push(PlayCountryMatrixIssue {
            code: "REST_OF_WORLD_UNAVAILABLE".to_string(),
            country_code: None,
            message: format!(
                "includeRestOfWorld=true requested, but track '{}' does not enable restOfWorld",
                availability.track
            ),
        });
    }

    for raw in &targeting.countries {
        let code = raw.trim();
        if !is_valid_iso3166_alpha2(code) {
            invalid.insert(code.to_string());
            issues.push(PlayCountryMatrixIssue {
                code: "INVALID_ISO_COUNTRY_CODE".to_string(),
                country_code: Some(code.to_string()),
                message: format!(
                    "'{code}' is not a valid uppercase ISO 3166-1 alpha-2 country code"
                ),
            });
            continue;
        }
        if !seen.insert(code.to_string()) {
            duplicates.insert(code.to_string());
            issues.push(PlayCountryMatrixIssue {
                code: "DUPLICATE_COUNTRY_CODE".to_string(),
                country_code: Some(code.to_string()),
                message: format!("duplicate country code '{code}' in countryTargeting"),
            });
            continue;
        }
        if available_set.contains(code) {
            approved.insert(code.to_string());
        } else {
            unavailable.insert(code.to_string());
            issues.push(PlayCountryMatrixIssue {
                code: "COUNTRY_UNAVAILABLE_ON_TRACK".to_string(),
                country_code: Some(code.to_string()),
                message: format!(
                    "country '{code}' is not enabled in Play countryAvailability for track '{}'",
                    availability.track
                ),
            });
        }
    }

    PlayCountryMatrixReport {
        valid: issues.is_empty(),
        track: availability.track.clone(),
        requested_countries: targeting.countries.clone(),
        approved_countries: approved.into_iter().collect(),
        unavailable_countries: unavailable.into_iter().collect(),
        invalid_codes: invalid.into_iter().collect(),
        duplicate_codes: duplicates.into_iter().collect(),
        include_rest_of_world: targeting.include_rest_of_world,
        issues,
    }
}

/// Fetch `countryAvailability` for a track inside an active Google Play Edit transaction.
pub fn play_fetch_country_availability(
    base_url: &str,
    access_token: &str,
    package_name: &str,
    edit_id: &str,
    track: &str,
    retry: &RetryPolicy,
) -> Result<(PlayTrackCountryAvailability, usize), FastlaneError> {
    let mut headers = BTreeMap::new();
    headers.insert(
        "Authorization".to_string(),
        format!("Bearer {access_token}"),
    );
    let req = HttpRequest {
        method: "GET".to_string(),
        path: format!(
            "/androidpublisher/v3/applications/{package_name}/edits/{edit_id}/countryAvailability/{track}"
        ),
        headers,
        body: String::new(),
    };
    let out = send_http_request_with_retry(base_url, &req, retry)?;
    if out.response.status_code != 200 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "Play GET countryAvailability/{track} failed (HTTP {}): {}",
                out.response.status_code, out.response.body
            ),
        });
    }
    let v: serde_json::Value = serde_json::from_str(&out.response.body)?;
    let countries = v
        .get("countries")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c.get("countryCode").and_then(serde_json::Value::as_str))
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let rest_of_world = v
        .get("restOfWorld")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let sync_with_production = v
        .get("syncWithProduction")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    Ok((
        PlayTrackCountryAvailability {
            track: track.to_string(),
            countries,
            rest_of_world,
            sync_with_production,
        },
        out.retries,
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AndroidGovernedReleaseParams {
    pub package_name: String,
    pub track: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_fraction: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_sharing_artifact: Option<PlayInternalSharingUploadParams>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_targeting: Option<PlayCountryTargetingSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_gate_policy: Option<ReleaseGatePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_gate_metrics: Option<ReleaseGateMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AndroidGovernedReleaseResult {
    pub blocked_by_gate: bool,
    pub committed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_report: Option<ReleaseGateReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_sharing: Option<PlayInternalSharingUploadResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_matrix: Option<PlayCountryMatrixReport>,
    pub retries: usize,
}

/// Orchestrate a governed Android Google Play release: evaluate release-gate policy first
/// (zero mutations if blocked), optionally upload to Internal App Sharing, open Play Edit,
/// validate `countryAvailability` matrix before mutating tracks, update track with
/// `countryTargeting`, and commit edit.
pub fn execute_android_governed_release(
    base_url: &str,
    access_token: &str,
    params: &AndroidGovernedReleaseParams,
    retry: &RetryPolicy,
) -> Result<AndroidGovernedReleaseResult, FastlaneError> {
    let gate_report = if let Some(ref policy) = params.release_gate_policy {
        let mut metrics = params.release_gate_metrics.clone().unwrap_or_default();
        if metrics.requested_rollout_pct.is_none() {
            if let Some(uf) = params.user_fraction {
                metrics.requested_rollout_pct = Some(uf * 100.0);
            }
        }
        let report = evaluate_release_gate(policy, &metrics);
        if !report.passed {
            return Ok(AndroidGovernedReleaseResult {
                blocked_by_gate: true,
                committed: false,
                edit_id: None,
                gate_report: Some(report),
                internal_sharing: None,
                country_matrix: None,
                retries: 0,
            });
        }
        Some(report)
    } else {
        None
    };

    let mut total_retries = 0usize;

    let internal_sharing = if let Some(ref ias) = params.internal_sharing_artifact {
        let res = play_upload_internal_app_sharing(base_url, access_token, ias, retry)?;
        total_retries += res.retries;
        Some(res)
    } else {
        None
    };

    // If neither country targeting nor a version_code track update is requested, return after internal sharing.
    if params.country_targeting.is_none() && params.version_code.is_none() {
        return Ok(AndroidGovernedReleaseResult {
            blocked_by_gate: false,
            committed: false,
            edit_id: None,
            gate_report,
            internal_sharing,
            country_matrix: None,
            retries: total_retries,
        });
    }

    let mut json_headers = BTreeMap::new();
    json_headers.insert(
        "Authorization".to_string(),
        format!("Bearer {access_token}"),
    );
    json_headers.insert("Content-Type".to_string(), "application/json".to_string());

    // 1. edits.insert
    let edit_req = HttpRequest {
        method: "POST".to_string(),
        path: format!(
            "/androidpublisher/v3/applications/{}/edits",
            params.package_name
        ),
        headers: json_headers.clone(),
        body: "{}".to_string(),
    };
    let edit_out = send_http_request_with_retry(base_url, &edit_req, retry)?;
    total_retries += edit_out.retries;
    if edit_out.response.status_code != 200 && edit_out.response.status_code != 201 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "Play edits.insert failed (HTTP {}): {}",
                edit_out.response.status_code, edit_out.response.body
            ),
        });
    }
    let edit_json: serde_json::Value = serde_json::from_str(&edit_out.response.body)?;
    let edit_id = edit_json
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| FastlaneError::ApiError {
            message: "Play edits.insert response missing id".to_string(),
        })?
        .to_string();

    // 2. Validate countryAvailability matrix if targeting is provided
    let country_matrix = if let Some(ref targeting) = params.country_targeting {
        let (avail, r) = play_fetch_country_availability(
            base_url,
            access_token,
            &params.package_name,
            &edit_id,
            &params.track,
            retry,
        )?;
        total_retries += r;
        let report = validate_play_country_matrix(&avail, targeting);
        if !report.valid {
            return Ok(AndroidGovernedReleaseResult {
                blocked_by_gate: false,
                committed: false,
                edit_id: Some(edit_id),
                gate_report,
                internal_sharing,
                country_matrix: Some(report),
                retries: total_retries,
            });
        }
        Some(report)
    } else {
        None
    };

    // 3. PUT tracks/{track} with countryTargeting & versionCodes
    let status = match params.user_fraction {
        Some(f) if f > 0.0 && f < 1.0 => "inProgress",
        _ => "completed",
    };
    let mut release_obj = serde_json::Map::new();
    release_obj.insert("status".to_string(), json!(status));
    if let Some(vc) = params.version_code {
        release_obj.insert("versionCodes".to_string(), json!([vc.to_string()]));
    }
    if let Some(ref rn) = params.release_name {
        release_obj.insert("name".to_string(), json!(rn));
    }
    if let Some(f) = params.user_fraction {
        if f > 0.0 && f < 1.0 {
            release_obj.insert("userFraction".to_string(), json!(f));
        }
    }
    if let Some(ref cm) = country_matrix {
        release_obj.insert(
            "countryTargeting".to_string(),
            json!({
                "countries": cm.approved_countries,
                "includeRestOfWorld": cm.include_rest_of_world
            }),
        );
    }
    let track_payload = json!({
        "track": params.track,
        "releases": [release_obj]
    });
    let track_req = HttpRequest {
        method: "PUT".to_string(),
        path: format!(
            "/androidpublisher/v3/applications/{}/edits/{edit_id}/tracks/{}",
            params.package_name, params.track
        ),
        headers: json_headers.clone(),
        body: track_payload.to_string(),
    };
    let track_out = send_http_request_with_retry(base_url, &track_req, retry)?;
    total_retries += track_out.retries;
    if track_out.response.status_code != 200 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "Play tracks.update failed (HTTP {}): {}",
                track_out.response.status_code, track_out.response.body
            ),
        });
    }

    // 4. POST edits/{edit_id}:commit
    let commit_req = HttpRequest {
        method: "POST".to_string(),
        path: format!(
            "/androidpublisher/v3/applications/{}/edits/{edit_id}:commit",
            params.package_name
        ),
        headers: json_headers,
        body: String::new(),
    };
    let commit_out = send_http_request_with_retry(base_url, &commit_req, retry)?;
    total_retries += commit_out.retries;
    if commit_out.response.status_code != 200 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "Play edits.commit failed (HTTP {}): {}",
                commit_out.response.status_code, commit_out.response.body
            ),
        });
    }

    Ok(AndroidGovernedReleaseResult {
        blocked_by_gate: false,
        committed: true,
        edit_id: Some(edit_id),
        gate_report,
        internal_sharing,
        country_matrix,
        retries: total_retries,
    })
}

// ---------------------------------------------------------------------------
// 4. Stateful HTTP Mock Servers (ASC Release Lifecycle & Play Governance)
// ---------------------------------------------------------------------------

fn consume_fault(
    faults: &mut [TransientFault],
    method: &str,
    path: &str,
) -> Option<MockRouteResponse> {
    for f in faults.iter_mut() {
        if f.remaining > 0
            && f.method.eq_ignore_ascii_case(method)
            && path.contains(&f.path_contains)
        {
            f.remaining -= 1;
            let mut resp = MockRouteResponse::status_json(
                f.status_code,
                json!({ "error": format!("injected transient fault HTTP {}", f.status_code) }),
            );
            if let Some(ref ra) = f.retry_after {
                resp = resp.with_header("Retry-After", ra.clone());
            }
            return Some(resp);
        }
    }
    None
}

#[derive(Debug, Clone, Default)]
pub struct AscReleaseMockConfig {
    pub expected_es256_public_key_pem: Option<String>,
    /// Sequence of states returned on successive `GET /v1/reviewSubmissions/{id}` polls after submit.
    pub review_poll_states: Vec<ReviewSubmissionState>,
    /// Rejection reasons returned when `review_poll_states` reaches `UnresolvedIssues`.
    pub rejection_reasons: Vec<String>,
    pub transient_faults: Vec<TransientFault>,
}

struct MockPhasedRelease {
    app_store_version_id: String,
    state: PhasedReleaseState,
    current_day_number: u32,
    total_pause_duration: u32,
}

struct MockReviewSubmission {
    platform: String,
    state: ReviewSubmissionState,
    item_ids: Vec<String>,
    poll_cursor: usize,
}

struct AscReleaseMockState {
    expected_es256_public_key_pem: Option<String>,
    phased_releases: BTreeMap<String, MockPhasedRelease>,
    age_ratings: BTreeMap<String, serde_json::Value>,
    encryption_declarations: BTreeMap<String, serde_json::Value>,
    build_encryption_links: BTreeMap<String, String>,
    review_submissions: BTreeMap<String, MockReviewSubmission>,
    review_poll_states: Vec<ReviewSubmissionState>,
    rejection_reasons: Vec<String>,
    faults: Vec<TransientFault>,
    seq: u64,
}

/// Start a stateful local HTTP mock server implementing App Store Connect
/// `appStoreVersionPhasedReleases`, `ageRatingDeclarations`, `appEncryptionDeclarations`,
/// `builds`, and `reviewSubmissions` state-machine polling.
pub fn start_stateful_asc_release_mock(
    config: AscReleaseMockConfig,
) -> Result<RecordingMockServer, FastlaneError> {
    let default_states = if config.review_poll_states.is_empty() {
        vec![
            ReviewSubmissionState::WaitingForReview,
            ReviewSubmissionState::InReview,
            ReviewSubmissionState::Complete,
        ]
    } else {
        config.review_poll_states
    };

    let mut state = AscReleaseMockState {
        expected_es256_public_key_pem: config.expected_es256_public_key_pem,
        phased_releases: BTreeMap::new(),
        age_ratings: BTreeMap::new(),
        encryption_declarations: BTreeMap::new(),
        build_encryption_links: BTreeMap::new(),
        review_submissions: BTreeMap::new(),
        review_poll_states: default_states,
        rejection_reasons: config.rejection_reasons,
        faults: config.transient_faults,
        seq: 1,
    };

    RecordingMockServer::start_with_handler(move |rec| {
        if let Some(resp) = consume_fault(&mut state.faults, &rec.method, &rec.path) {
            return resp;
        }

        // Auth verification
        let auth = rec
            .headers
            .get("authorization")
            .map(String::as_str)
            .unwrap_or("");
        let Some(token) = auth.strip_prefix("Bearer ") else {
            return MockRouteResponse::status_json(401, json!({ "error": "missing Bearer token" }));
        };
        if let Some(ref pub_pem) = state.expected_es256_public_key_pem {
            if verify_es256_jwt(token, pub_pem).is_err() {
                return MockRouteResponse::status_json(
                    401,
                    json!({ "error": "invalid ES256 JWT" }),
                );
            }
        } else if token.trim().is_empty() {
            return MockRouteResponse::status_json(401, json!({ "error": "empty Bearer token" }));
        }

        let path_no_q = rec.path.split('?').next().unwrap_or(&rec.path);

        // 1. POST /v1/appStoreVersionPhasedReleases
        if rec.method == "POST" && path_no_q == "/v1/appStoreVersionPhasedReleases" {
            let Some(ref jb) = rec.json_body else {
                return MockRouteResponse::status_json(400, json!({ "error": "invalid JSON" }));
            };
            let state_str = jb
                .pointer("/data/attributes/phasedReleaseState")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("INACTIVE");
            let parsed_state = match PhasedReleaseState::parse_asc_str(state_str) {
                Ok(s) => s,
                Err(e) => {
                    return MockRouteResponse::status_json(400, json!({ "error": e.to_string() }));
                }
            };
            let ver_id = jb
                .pointer("/data/relationships/appStoreVersion/data/id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("ver-1")
                .to_string();
            let id = format!("phased-{}", state.seq);
            state.seq += 1;
            let day = if parsed_state == PhasedReleaseState::Active {
                1
            } else {
                0
            };
            state.phased_releases.insert(
                id.clone(),
                MockPhasedRelease {
                    app_store_version_id: ver_id.clone(),
                    state: parsed_state,
                    current_day_number: day,
                    total_pause_duration: 0,
                },
            );
            return MockRouteResponse::created_json(json!({
                "data": {
                    "type": "appStoreVersionPhasedReleases",
                    "id": id,
                    "attributes": {
                        "phasedReleaseState": parsed_state.as_asc_str(),
                        "currentDayNumber": day,
                        "startDate": "2026-01-15T10:00:00Z",
                        "totalPauseDuration": 0
                    },
                    "relationships": {
                        "appStoreVersion": { "data": { "type": "appStoreVersions", "id": ver_id } }
                    }
                }
            }));
        }

        // 2. PATCH /v1/appStoreVersionPhasedReleases/{id}
        if rec.method == "PATCH" && path_no_q.starts_with("/v1/appStoreVersionPhasedReleases/") {
            let id = path_no_q
                .strip_prefix("/v1/appStoreVersionPhasedReleases/")
                .unwrap_or("");
            let Some(pr) = state.phased_releases.get_mut(id) else {
                return MockRouteResponse::status_json(
                    404,
                    json!({ "error": "phased release not found" }),
                );
            };
            let target_str = rec
                .json_body
                .as_ref()
                .and_then(|v| v.pointer("/data/attributes/phasedReleaseState"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let target_state = match PhasedReleaseState::parse_asc_str(target_str) {
                Ok(s) => s,
                Err(e) => {
                    return MockRouteResponse::status_json(400, json!({ "error": e.to_string() }));
                }
            };
            if let Err(e) = validate_phased_release_transition(pr.state, target_state) {
                return MockRouteResponse::status_json(409, json!({ "error": e.to_string() }));
            }
            if pr.state == PhasedReleaseState::Active && target_state == PhasedReleaseState::Paused
            {
                pr.total_pause_duration += 1;
            }
            if target_state == PhasedReleaseState::Active && pr.current_day_number == 0 {
                pr.current_day_number = 1;
            }
            if target_state == PhasedReleaseState::Complete {
                pr.current_day_number = 7;
            }
            pr.state = target_state;
            return MockRouteResponse::ok_json(json!({
                "data": {
                    "type": "appStoreVersionPhasedReleases",
                    "id": id,
                    "attributes": {
                        "phasedReleaseState": pr.state.as_asc_str(),
                        "currentDayNumber": pr.current_day_number,
                        "startDate": "2026-01-15T10:00:00Z",
                        "totalPauseDuration": pr.total_pause_duration
                    },
                    "relationships": {
                        "appStoreVersion": { "data": { "type": "appStoreVersions", "id": pr.app_store_version_id } }
                    }
                }
            }));
        }

        // 3. DELETE /v1/appStoreVersionPhasedReleases/{id}
        if rec.method == "DELETE" && path_no_q.starts_with("/v1/appStoreVersionPhasedReleases/") {
            let id = path_no_q
                .strip_prefix("/v1/appStoreVersionPhasedReleases/")
                .unwrap_or("");
            if state.phased_releases.remove(id).is_some() {
                return MockRouteResponse::status_json(204, json!({}));
            }
            return MockRouteResponse::status_json(
                404,
                json!({ "error": "phased release not found" }),
            );
        }

        // 4. PATCH /v1/ageRatingDeclarations/{id}
        if rec.method == "PATCH" && path_no_q.starts_with("/v1/ageRatingDeclarations/") {
            let id = path_no_q
                .strip_prefix("/v1/ageRatingDeclarations/")
                .unwrap_or("");
            let attrs = rec
                .json_body
                .as_ref()
                .and_then(|v| v.pointer("/data/attributes"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            state.age_ratings.insert(id.to_string(), attrs.clone());
            return MockRouteResponse::ok_json(json!({
                "data": {
                    "type": "ageRatingDeclarations",
                    "id": id,
                    "attributes": attrs
                }
            }));
        }

        // 5. POST /v1/appEncryptionDeclarations
        if rec.method == "POST" && path_no_q == "/v1/appEncryptionDeclarations" {
            let attrs = rec
                .json_body
                .as_ref()
                .and_then(|v| v.pointer("/data/attributes"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let id = format!("enc-decl-{}", state.seq);
            state.seq += 1;
            let exempt = attrs
                .get("exempt")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let decl_state = if exempt { "EXEMPT" } else { "APPROVED" };
            let code_val = format!("ERN-{:06}", state.seq);
            state
                .encryption_declarations
                .insert(id.clone(), attrs.clone());
            return MockRouteResponse::created_json(json!({
                "data": {
                    "type": "appEncryptionDeclarations",
                    "id": id,
                    "attributes": {
                        "appEncryptionDeclarationState": decl_state,
                        "codeValue": code_val,
                        "usesEncryption": attrs.get("usesEncryption").and_then(serde_json::Value::as_bool).unwrap_or(false),
                        "exempt": exempt
                    }
                }
            }));
        }

        // 6. PATCH /v1/builds/{id}
        if rec.method == "PATCH" && path_no_q.starts_with("/v1/builds/") {
            let build_id = path_no_q.strip_prefix("/v1/builds/").unwrap_or("");
            if let Some(decl_id) = rec
                .json_body
                .as_ref()
                .and_then(|v| v.pointer("/data/relationships/appEncryptionDeclaration/data/id"))
                .and_then(serde_json::Value::as_str)
            {
                if !state.encryption_declarations.contains_key(decl_id) {
                    return MockRouteResponse::status_json(
                        404,
                        json!({ "error": format!("encryption declaration '{decl_id}' not found") }),
                    );
                }
                state
                    .build_encryption_links
                    .insert(build_id.to_string(), decl_id.to_string());
            }
            return MockRouteResponse::ok_json(json!({
                "data": {
                    "type": "builds",
                    "id": build_id
                }
            }));
        }

        // 7. POST /v1/reviewSubmissions
        if rec.method == "POST" && path_no_q == "/v1/reviewSubmissions" {
            let platform = rec
                .json_body
                .as_ref()
                .and_then(|v| v.pointer("/data/attributes/platform"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("IOS")
                .to_string();
            let id = format!("rsub-{}", state.seq);
            state.seq += 1;
            state.review_submissions.insert(
                id.clone(),
                MockReviewSubmission {
                    platform: platform.clone(),
                    state: ReviewSubmissionState::ReadyForReview,
                    item_ids: Vec::new(),
                    poll_cursor: 0,
                },
            );
            return MockRouteResponse::created_json(json!({
                "data": {
                    "type": "reviewSubmissions",
                    "id": id,
                    "attributes": {
                        "platform": platform,
                        "state": "READY_FOR_REVIEW"
                    }
                }
            }));
        }

        // 8. POST /v1/reviewSubmissionItems
        if rec.method == "POST" && path_no_q == "/v1/reviewSubmissionItems" {
            let sub_id = rec
                .json_body
                .as_ref()
                .and_then(|v| v.pointer("/data/relationships/reviewSubmission/data/id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let Some(sub) = state.review_submissions.get_mut(sub_id) else {
                return MockRouteResponse::status_json(
                    404,
                    json!({ "error": "reviewSubmission not found" }),
                );
            };
            let item_id = format!("rsitem-{}", state.seq);
            state.seq += 1;
            sub.item_ids.push(item_id.clone());
            return MockRouteResponse::created_json(json!({
                "data": {
                    "type": "reviewSubmissionItems",
                    "id": item_id,
                    "attributes": { "state": "READY_FOR_REVIEW" }
                }
            }));
        }

        // 9. PATCH /v1/reviewSubmissions/{id}
        if rec.method == "PATCH" && path_no_q.starts_with("/v1/reviewSubmissions/") {
            let sub_id = path_no_q
                .strip_prefix("/v1/reviewSubmissions/")
                .unwrap_or("");
            let Some(sub) = state.review_submissions.get_mut(sub_id) else {
                return MockRouteResponse::status_json(
                    404,
                    json!({ "error": "reviewSubmission not found" }),
                );
            };
            let submitted = rec
                .json_body
                .as_ref()
                .and_then(|v| v.pointer("/data/attributes/submitted"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let canceled = rec
                .json_body
                .as_ref()
                .and_then(|v| v.pointer("/data/attributes/canceled"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if canceled {
                if sub.state == ReviewSubmissionState::Complete {
                    return MockRouteResponse::status_json(
                        409,
                        json!({ "error": "cannot cancel already COMPLETE reviewSubmission" }),
                    );
                }
                sub.state = ReviewSubmissionState::Canceled;
            } else if submitted {
                if sub.item_ids.is_empty() {
                    return MockRouteResponse::status_json(
                        409,
                        json!({ "error": "cannot submit reviewSubmission with zero items" }),
                    );
                }
                sub.state = ReviewSubmissionState::WaitingForReview;
            }
            return MockRouteResponse::ok_json(json!({
                "data": {
                    "type": "reviewSubmissions",
                    "id": sub_id,
                    "attributes": {
                        "platform": sub.platform,
                        "state": sub.state.as_asc_str()
                    }
                }
            }));
        }

        // 10. GET /v1/reviewSubmissions/{id}
        if rec.method == "GET" && path_no_q.starts_with("/v1/reviewSubmissions/") {
            let sub_id = path_no_q
                .strip_prefix("/v1/reviewSubmissions/")
                .unwrap_or("");
            let Some(sub) = state.review_submissions.get_mut(sub_id) else {
                return MockRouteResponse::status_json(
                    404,
                    json!({ "error": "reviewSubmission not found" }),
                );
            };
            if !sub.state.is_terminal() && !state.review_poll_states.is_empty() {
                let idx = sub.poll_cursor.min(state.review_poll_states.len() - 1);
                if let Some(&next_state) = state.review_poll_states.get(idx) {
                    sub.state = next_state;
                }
                sub.poll_cursor += 1;
            }
            let mut included = Vec::new();
            if sub.state == ReviewSubmissionState::UnresolvedIssues {
                for (i, item_id) in sub.item_ids.iter().enumerate() {
                    let reason = state.rejection_reasons.get(i).cloned().unwrap_or_else(|| {
                        "Guideline 2.1 - Performance - App Completeness".to_string()
                    });
                    included.push(json!({
                        "type": "reviewSubmissionItems",
                        "id": item_id,
                        "attributes": {
                            "state": "REJECTED",
                            "rejectionReason": reason
                        }
                    }));
                }
            }
            return MockRouteResponse::ok_json(json!({
                "data": {
                    "type": "reviewSubmissions",
                    "id": sub_id,
                    "attributes": {
                        "platform": sub.platform,
                        "state": sub.state.as_asc_str()
                    }
                },
                "included": included
            }));
        }

        MockRouteResponse::status_json(
            404,
            json!({ "error": format!("unhandled ASC release route {} {}", rec.method, rec.path) }),
        )
    })
}

#[derive(Debug, Clone, Default)]
pub struct GplayGovernanceMockConfig {
    pub expected_rsa_public_key_pem: Option<String>,
    pub track_country_availability: BTreeMap<String, PlayTrackCountryAvailability>,
    pub transient_faults: Vec<TransientFault>,
}

struct GplayGovEditState {
    package_name: String,
    tracks_updated: BTreeMap<String, serde_json::Value>,
    committed: bool,
}

struct GplayGovernanceMockState {
    expected_rsa_public_key_pem: Option<String>,
    issued_tokens: BTreeSet<String>,
    track_country_availability: BTreeMap<String, PlayTrackCountryAvailability>,
    edits: BTreeMap<String, GplayGovEditState>,
    faults: Vec<TransientFault>,
    seq: u64,
}

/// Start a stateful local HTTP mock server implementing Google Play Internal App Sharing
/// (`internalappsharingartifacts/{bundles|apks}`), `countryAvailability/{track}`, and
/// country-targeted `tracks.update` + `edits.commit`.
pub fn start_stateful_gplay_governance_mock(
    config: GplayGovernanceMockConfig,
) -> Result<RecordingMockServer, FastlaneError> {
    let mut state = GplayGovernanceMockState {
        expected_rsa_public_key_pem: config.expected_rsa_public_key_pem,
        issued_tokens: BTreeSet::new(),
        track_country_availability: config.track_country_availability,
        edits: BTreeMap::new(),
        faults: config.transient_faults,
        seq: 1,
    };

    RecordingMockServer::start_with_handler(move |rec| {
        if let Some(resp) = consume_fault(&mut state.faults, &rec.method, &rec.path) {
            return resp;
        }

        // OAuth2 /token
        if rec.method == "POST" && rec.path == "/token" {
            let mut grant_type = None;
            let mut assertion = None;
            for pair in rec.body.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "grant_type" {
                        grant_type = Some(v);
                    } else if k == "assertion" {
                        assertion = Some(v);
                    }
                }
            }
            if grant_type != Some("urn:ietf:params:oauth:grant-type:jwt-bearer") {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "unsupported_grant_type" }),
                );
            }
            let Some(jwt) = assertion else {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "missing_assertion" }),
                );
            };
            if let Some(ref pub_pem) = state.expected_rsa_public_key_pem {
                if verify_rs256_jwt(jwt, pub_pem).is_err() {
                    return MockRouteResponse::status_json(
                        401,
                        json!({ "error": "invalid_grant" }),
                    );
                }
            } else if decode_jwt(jwt).is_err() {
                return MockRouteResponse::status_json(401, json!({ "error": "malformed_jwt" }));
            }
            let token = format!("ya29.gov-token-{}", state.seq);
            state.seq += 1;
            state.issued_tokens.insert(token.clone());
            return MockRouteResponse::ok_json(json!({
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": 3600
            }));
        }

        // Require Bearer token
        let auth = rec
            .headers
            .get("authorization")
            .map(String::as_str)
            .unwrap_or("");
        let Some(bearer) = auth.strip_prefix("Bearer ") else {
            return MockRouteResponse::status_json(401, json!({ "error": "missing Bearer token" }));
        };
        if !state.issued_tokens.is_empty() && !state.issued_tokens.contains(bearer) {
            return MockRouteResponse::status_json(401, json!({ "error": "unknown access token" }));
        }

        let path_no_q = rec.path.split('?').next().unwrap_or(&rec.path);

        // 1. POST /upload/androidpublisher/v3/applications/{pkg}/internalappsharingartifacts/{bundles|apks}
        if rec.method == "POST"
            && path_no_q.starts_with("/upload/androidpublisher/v3/applications/")
            && path_no_q.contains("/internalappsharingartifacts/")
        {
            let rest = path_no_q
                .strip_prefix("/upload/androidpublisher/v3/applications/")
                .unwrap_or("");
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() != 3 || parts.get(1).copied() != Some("internalappsharingartifacts") {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "invalid internalappsharingartifacts path" }),
                );
            }
            let pkg = parts.first().copied().unwrap_or("");
            let kind = parts.get(2).copied().unwrap_or("");
            if kind != "bundles" && kind != "apks" {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": format!("unsupported artifact kind '{kind}'") }),
                );
            }
            if rec.raw_body.is_empty() {
                return MockRouteResponse::status_json(400, json!({ "error": "empty artifact" }));
            }
            let actual_sha = hex_encode(&sha256(&rec.raw_body));
            let actual_md5 = base64_encode(&md5_digest(&rec.raw_body));
            if let Some(expected_sha) = rec.headers.get("x-upload-content-sha256") {
                if expected_sha != &actual_sha {
                    return MockRouteResponse::status_json(
                        400,
                        json!({ "error": "artifact SHA-256 mismatch" }),
                    );
                }
            }
            if let Some(expected_md5) = rec.headers.get("content-md5") {
                if expected_md5 != &actual_md5 {
                    return MockRouteResponse::status_json(
                        400,
                        json!({ "error": "artifact Content-MD5 mismatch" }),
                    );
                }
            }
            let artifact_id = state.seq;
            state.seq += 1;
            let cert_fp = format!(
                "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:{:02X}:00",
                artifact_id % 256
            );
            return MockRouteResponse::ok_json(json!({
                "downloadUrl": format!("https://play.google.com/apps/test/{pkg}/{artifact_id}"),
                "certificateFingerprint": cert_fp,
                "sha256": actual_sha
            }));
        }

        // 2. POST /androidpublisher/v3/applications/{pkg}/edits
        if rec.method == "POST"
            && path_no_q.starts_with("/androidpublisher/v3/applications/")
            && path_no_q.ends_with("/edits")
        {
            let pkg = path_no_q
                .strip_prefix("/androidpublisher/v3/applications/")
                .and_then(|s| s.strip_suffix("/edits"))
                .unwrap_or("")
                .to_string();
            let edit_id = format!("gov-edit-{}", state.seq);
            state.seq += 1;
            state.edits.insert(
                edit_id.clone(),
                GplayGovEditState {
                    package_name: pkg,
                    tracks_updated: BTreeMap::new(),
                    committed: false,
                },
            );
            return MockRouteResponse::ok_json(json!({
                "id": edit_id,
                "expiryTimeSeconds": "1700003600"
            }));
        }

        // 3. GET /androidpublisher/v3/applications/{pkg}/edits/{edit_id}/countryAvailability/{track}
        if rec.method == "GET"
            && path_no_q.starts_with("/androidpublisher/v3/applications/")
            && path_no_q.contains("/countryAvailability/")
        {
            let rest = path_no_q
                .strip_prefix("/androidpublisher/v3/applications/")
                .unwrap_or("");
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() != 5
                || parts.get(1).copied() != Some("edits")
                || parts.get(3).copied() != Some("countryAvailability")
            {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "invalid countryAvailability path" }),
                );
            }
            let edit_id = parts.get(2).copied().unwrap_or("");
            let track = parts.get(4).copied().unwrap_or("");
            if !state.edits.contains_key(edit_id) {
                return MockRouteResponse::status_json(404, json!({ "error": "edit not found" }));
            }
            let avail = state
                .track_country_availability
                .get(track)
                .cloned()
                .unwrap_or_else(|| PlayTrackCountryAvailability {
                    track: track.to_string(),
                    countries: vec![
                        "US".to_string(),
                        "FR".to_string(),
                        "DE".to_string(),
                        "GB".to_string(),
                        "JP".to_string(),
                    ],
                    rest_of_world: true,
                    sync_with_production: false,
                });
            let countries_json: Vec<serde_json::Value> = avail
                .countries
                .iter()
                .map(|c| json!({ "countryCode": c }))
                .collect();
            return MockRouteResponse::ok_json(json!({
                "countries": countries_json,
                "restOfWorld": avail.rest_of_world,
                "syncWithProduction": avail.sync_with_production
            }));
        }

        // 4. PUT /androidpublisher/v3/applications/{pkg}/edits/{edit_id}/tracks/{track}
        if rec.method == "PUT"
            && path_no_q.starts_with("/androidpublisher/v3/applications/")
            && path_no_q.contains("/tracks/")
        {
            let rest = path_no_q
                .strip_prefix("/androidpublisher/v3/applications/")
                .unwrap_or("");
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() != 5 {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "invalid track path" }),
                );
            }
            let pkg = parts.first().copied().unwrap_or("");
            let edit_id = parts.get(2).copied().unwrap_or("");
            let track = parts.get(4).copied().unwrap_or("");
            let Some(edit) = state.edits.get_mut(edit_id) else {
                return MockRouteResponse::status_json(404, json!({ "error": "edit not found" }));
            };
            if edit.committed || edit.package_name != pkg {
                return MockRouteResponse::status_json(
                    409,
                    json!({ "error": "edit committed or package mismatch" }),
                );
            }
            let body = rec.json_body.clone().unwrap_or_else(|| json!({}));
            edit.tracks_updated.insert(track.to_string(), body.clone());
            return MockRouteResponse::ok_json(body);
        }

        // 5. POST /androidpublisher/v3/applications/{pkg}/edits/{edit_id}:commit
        if rec.method == "POST"
            && path_no_q.starts_with("/androidpublisher/v3/applications/")
            && path_no_q.ends_with(":commit")
        {
            let rest = path_no_q
                .strip_prefix("/androidpublisher/v3/applications/")
                .and_then(|s| s.strip_suffix(":commit"))
                .unwrap_or("");
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() != 3 {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "invalid commit path" }),
                );
            }
            let edit_id = parts.get(2).copied().unwrap_or("");
            let Some(edit) = state.edits.get_mut(edit_id) else {
                return MockRouteResponse::status_json(404, json!({ "error": "edit not found" }));
            };
            if edit.committed {
                return MockRouteResponse::status_json(
                    409,
                    json!({ "error": "edit already committed" }),
                );
            }
            edit.committed = true;
            return MockRouteResponse::ok_json(json!({
                "id": edit_id,
                "expiryTimeSeconds": "1700003600"
            }));
        }

        MockRouteResponse::status_json(
            404,
            json!({ "error": format!("unhandled Play governance route {} {}", rec.method, rec.path) }),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn phased_release_lifecycle_and_illegal_post_complete_pause() {
        let server = start_stateful_asc_release_mock(AscReleaseMockConfig::default()).unwrap();
        let retry = RetryPolicy::default();

        let created = asc_create_phased_release(
            &server.base_url(),
            "test-token",
            "ver-100",
            PhasedReleaseState::Active,
            &retry,
        )
        .unwrap();
        assert_eq!(created.state, PhasedReleaseState::Active);
        assert_eq!(created.current_day_number, 1);

        let paused = asc_update_phased_release(
            &server.base_url(),
            "test-token",
            &created.id,
            PhasedReleaseState::Paused,
            &retry,
        )
        .unwrap();
        assert_eq!(paused.state, PhasedReleaseState::Paused);
        assert_eq!(paused.total_pause_duration, 1);

        let resumed = asc_update_phased_release(
            &server.base_url(),
            "test-token",
            &created.id,
            PhasedReleaseState::Active,
            &retry,
        )
        .unwrap();
        assert_eq!(resumed.state, PhasedReleaseState::Active);

        let completed = asc_update_phased_release(
            &server.base_url(),
            "test-token",
            &created.id,
            PhasedReleaseState::Complete,
            &retry,
        )
        .unwrap();
        assert_eq!(completed.state, PhasedReleaseState::Complete);
        assert_eq!(completed.current_day_number, 7);

        // Cannot pause once COMPLETE
        let err = asc_update_phased_release(
            &server.base_url(),
            "test-token",
            &created.id,
            PhasedReleaseState::Paused,
            &retry,
        )
        .unwrap_err();
        assert!(err.to_string().contains("409"));

        let _ = server.finish();
    }

    #[test]
    fn review_submission_poll_to_complete_and_rejection() {
        let server = start_stateful_asc_release_mock(AscReleaseMockConfig {
            review_poll_states: vec![
                ReviewSubmissionState::WaitingForReview,
                ReviewSubmissionState::InReview,
                ReviewSubmissionState::Complete,
            ],
            ..AscReleaseMockConfig::default()
        })
        .unwrap();

        let res = asc_submit_and_poll_review(
            &server.base_url(),
            "test-token",
            &AscReviewSubmissionParams {
                app_id: "app-1".to_string(),
                app_store_version_id: "ver-1".to_string(),
                platform: "IOS".to_string(),
                poll_until_terminal: true,
                max_polls: 10,
            },
            &RetryPolicy::default(),
        )
        .unwrap();
        assert_eq!(res.final_state, ReviewSubmissionState::Complete);
        assert_eq!(
            res.state_history,
            vec![
                ReviewSubmissionState::ReadyForReview,
                ReviewSubmissionState::WaitingForReview,
                ReviewSubmissionState::InReview,
                ReviewSubmissionState::Complete,
            ]
        );
        let _ = server.finish();

        // Rejection path
        let rej_server = start_stateful_asc_release_mock(AscReleaseMockConfig {
            review_poll_states: vec![
                ReviewSubmissionState::InReview,
                ReviewSubmissionState::UnresolvedIssues,
            ],
            rejection_reasons: vec!["Guideline 5.1.1 - Privacy - Data Collection".to_string()],
            ..AscReleaseMockConfig::default()
        })
        .unwrap();
        let rej = asc_submit_and_poll_review(
            &rej_server.base_url(),
            "test-token",
            &AscReviewSubmissionParams {
                app_id: "app-1".to_string(),
                app_store_version_id: "ver-2".to_string(),
                platform: "IOS".to_string(),
                poll_until_terminal: true,
                max_polls: 10,
            },
            &RetryPolicy::default(),
        )
        .unwrap();
        assert_eq!(rej.final_state, ReviewSubmissionState::UnresolvedIssues);
        assert_eq!(rej.unresolved_issues.len(), 1);
        assert!(rej.unresolved_issues[0].reason.contains("5.1.1"));
        let _ = rej_server.finish();
    }

    #[test]
    fn play_internal_sharing_and_country_matrix_gate() {
        let mut avail = BTreeMap::new();
        avail.insert(
            "production".to_string(),
            PlayTrackCountryAvailability {
                track: "production".to_string(),
                countries: vec!["US".to_string(), "FR".to_string(), "DE".to_string()],
                rest_of_world: false,
                sync_with_production: true,
            },
        );
        let server = start_stateful_gplay_governance_mock(GplayGovernanceMockConfig {
            track_country_availability: avail,
            ..GplayGovernanceMockConfig::default()
        })
        .unwrap();

        let blocked = execute_android_governed_release(
            &server.base_url(),
            "ya29.test",
            &AndroidGovernedReleaseParams {
                package_name: "com.example.app".to_string(),
                track: "production".to_string(),
                version_code: Some(42),
                release_name: Some("1.2.0".to_string()),
                user_fraction: Some(0.1),
                internal_sharing_artifact: None,
                country_targeting: Some(PlayCountryTargetingSpec {
                    countries: vec!["US".to_string(), "FR".to_string()],
                    include_rest_of_world: false,
                }),
                release_gate_policy: Some(ReleaseGatePolicy {
                    min_crash_free_sessions_pct: Some(99.5),
                    max_anr_rate_pct: Some(0.47),
                    ..ReleaseGatePolicy::default()
                }),
                release_gate_metrics: Some(ReleaseGateMetrics {
                    crash_free_sessions_pct: Some(99.8),
                    anr_rate_pct: Some(0.85), // exceeds 0.47!
                    ..ReleaseGateMetrics::default()
                }),
            },
            &RetryPolicy::default(),
        )
        .unwrap();
        assert!(blocked.blocked_by_gate);
        assert!(!blocked.committed);
        let reqs = server.finish();
        assert!(
            reqs.is_empty(),
            "release gate failure must make zero HTTP requests"
        );
    }

    proptest! {
        #[test]
        fn prop_release_gate_monotonic_and_panic_free(
            cfs in 0.0f64..=100.0,
            min_cfs in 0.0f64..=100.0,
            anr in 0.0f64..=100.0,
            max_anr in 0.0f64..=100.0,
            cov in 0.0f64..=100.0,
            min_cov in 0.0f64..=100.0,
        ) {
            let policy = ReleaseGatePolicy {
                min_crash_free_sessions_pct: Some(min_cfs),
                max_anr_rate_pct: Some(max_anr),
                min_coverage_pct: Some(min_cov),
                ..ReleaseGatePolicy::default()
            };
            let metrics = ReleaseGateMetrics {
                crash_free_sessions_pct: Some(cfs),
                anr_rate_pct: Some(anr),
                coverage_pct: Some(cov),
                ..ReleaseGateMetrics::default()
            };
            let rep = evaluate_release_gate(&policy, &metrics);
            let expected_pass = cfs >= min_cfs && anr <= max_anr && cov >= min_cov;
            prop_assert_eq!(rep.passed, expected_pass);
            prop_assert_eq!(rep.blocking_reasons.is_empty(), expected_pass);
        }

        #[test]
        fn prop_country_matrix_validation_never_panics(
            codes in proptest::collection::vec("[A-Za-z0-9_]{0,5}", 0..12),
            rest in any::<bool>(),
            avail_rest in any::<bool>(),
        ) {
            let availability = PlayTrackCountryAvailability {
                track: "production".to_string(),
                countries: vec!["US".to_string(), "FR".to_string(), "DE".to_string(), "JP".to_string()],
                rest_of_world: avail_rest,
                sync_with_production: false,
            };
            let targeting = PlayCountryTargetingSpec {
                countries: codes,
                include_rest_of_world: rest,
            };
            let rep = validate_play_country_matrix(&availability, &targeting);
            prop_assert_eq!(rep.valid, rep.issues.is_empty());
            if rest && !avail_rest {
                prop_assert!(!rep.valid);
            }
        }

        #[test]
        fn prop_phased_release_and_age_rating_invariants(
            raw_state in "\\PC{0,32}",
            gambling in any::<bool>(),
            unrestricted_web in any::<bool>(),
            seventeen in any::<bool>(),
            kids_band in proptest::option::of(prop_oneof![
                Just("FIVE_AND_UNDER".to_string()),
                Just("SIX_TO_EIGHT".to_string()),
                Just("NINE_TO_ELEVEN".to_string()),
                Just("INVALID_BAND".to_string()),
            ]),
        ) {
            let _ = PhasedReleaseState::parse_asc_str(&raw_state);
            // COMPLETE has no legal outgoing transitions
            for target in [
                PhasedReleaseState::Inactive,
                PhasedReleaseState::Active,
                PhasedReleaseState::Paused,
                PhasedReleaseState::Complete,
            ] {
                prop_assert!(validate_phased_release_transition(PhasedReleaseState::Complete, target).is_err());
            }

            let spec = AgeRatingDeclarationSpec {
                gambling,
                unrestricted_web_access: unrestricted_web,
                seventeen_plus: seventeen,
                kids_age_band: kids_band.clone(),
                ..AgeRatingDeclarationSpec::default()
            };
            let rep = validate_age_rating_declaration(&spec);
            prop_assert!(matches!(rep.computed_age_tier.as_str(), "4+" | "9+" | "12+" | "17+"));
            if kids_band.is_some() && (gambling || unrestricted_web || seventeen) {
                prop_assert!(!rep.valid);
            }
        }
    }
}

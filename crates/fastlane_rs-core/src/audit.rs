//! OASIS SARIF 2.1.0 Mobile Store-Rejection & Security Unified Auditor.
//!
//! Pure-Rust (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`):
//! - Unifies signing (`.mobileprovision` CMS signing matrix), Apple `PrivacyInfo.xcprivacy`,
//!   mobile dependency pinning & SPDX license compliance, StoreKit 2 `.storekit` configs,
//!   App Store & Google Play PNG/JPEG screenshots, binary `.ipa` / `.apk` / `.aab` preflight,
//!   and release-to-release `diff-builds` regression checks into a single deterministic report.
//! - Emits valid **OASIS SARIF 2.1.0** (`https://json.schemastore.org/sarif-2.1.0.json`)
//!   ready for GitHub Code Scanning and GitLab Security ingestion, with exact `ruleId` /
//!   `ruleIndex` alignment, normalized relative artifact URIs, `security-severity` metadata,
//!   `partialFingerprints`, and automatic secret redaction.

use crate::artifacts::{
    diff_builds_bytes, diff_builds_files, inspect_apk_detailed_bytes, inspect_apk_detailed_file,
    inspect_ipa_detailed_bytes, inspect_ipa_detailed_file, ArtifactIssueSeverity, BuildDiffOptions,
};
use crate::crypto::{hex_encode, sha256};
use crate::deeplinks::{
    deeplinks_report_to_unified_findings, verify_deeplinks_from_paths, verify_deeplinks_in_memory,
    DeepLinkVerifyInput, DeepLinkVerifyPaths,
};
use crate::doctor::DEFAULT_MIN_PLAY_TARGET_SDK;
use crate::error::FastlaneError;
use crate::l10n::{
    audit_l10n_catalog, audit_l10n_from_paths, l10n_report_to_unified_findings, L10nAuditOptions,
    L10nCatalog,
};
use crate::pb::{
    validate_aab_feature_delivery_bytes, validate_aab_feature_delivery_file, AabBudgetOptions,
    AabPreflightSeverity,
};
use crate::privacy_manifest::{
    validate_privacy_manifest_bytes, validate_privacy_manifest_file, PrivacyIssueSeverity,
};
use crate::provisioning::{
    parse_mobileprovision_cms, parse_mobileprovision_file, validate_signing_matrix,
    SigningMatrixSeverity, SigningMatrixTarget,
};
use crate::redact::SecretRedactor;
use crate::screenshots::{
    validate_screenshots_dir, validate_screenshots_map, ScreenshotPlatform, ScreenshotSeverity,
    ScreenshotValidationOptions,
};
use crate::storekit::{
    validate_storekit_file, validate_storekit_str, StoreKitSeverity, StoreKitValidationOptions,
};
use crate::supply_chain::{
    audit_dependencies, load_mobile_dependencies, parse_lockfile_auto, AuditSeverity,
    DependencyAuditOptions, MobileDependency,
};
use crate::zip::ZipLimits;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Canonical OASIS SARIF 2.1.0 JSON schema URI.
pub const SARIF_2_1_0_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
/// Canonical OASIS SARIF version string.
pub const SARIF_2_1_0_VERSION: &str = "2.1.0";
/// Tool information URI embedded in SARIF `tool.driver.informationUri`.
pub const SARIF_TOOL_INFO_URI: &str = "https://github.com/louismarie/fastlane-rs";

/// Normalized finding severity mapped directly to SARIF 2.1.0 levels (`error`, `warning`, `note`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SarifLevel {
    Error,
    Warning,
    Note,
}

impl SarifLevel {
    pub fn as_sarif_str(&self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Note => "note",
        }
    }

    pub fn default_security_severity(&self) -> &'static str {
        match self {
            Self::Error => "8.0",
            Self::Warning => "5.0",
            Self::Note => "2.0",
        }
    }
}

/// Unified domain finding emitted prior to and alongside SARIF 2.1.0 projection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnifiedAuditFinding {
    pub domain: String,
    pub rule_id: String,
    pub level: SarifLevel,
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub itms_code: Option<String>,
    pub message: String,
}

// ---------------------------------------------------------------------------
// OASIS SARIF 2.1.0 Wire Schema Structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SarifRuleDefaultConfiguration {
    pub level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SarifRuleProperties {
    pub category: String,
    pub tags: Vec<String>,
    #[serde(rename = "security-severity")]
    pub security_severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SarifReportingDescriptor {
    pub id: String,
    pub name: String,
    pub short_description: SarifMessage,
    pub full_description: SarifMessage,
    pub default_configuration: SarifRuleDefaultConfiguration,
    pub properties: SarifRuleProperties,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SarifToolComponent {
    pub name: String,
    pub version: String,
    pub information_uri: String,
    pub rules: Vec<SarifReportingDescriptor>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SarifTool {
    pub driver: SarifToolComponent,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SarifArtifactLocation {
    pub uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SarifRegion {
    pub start_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    pub artifact_location: SarifArtifactLocation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<SarifRegion>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SarifResultProperties {
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub itms_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    pub rule_id: String,
    pub rule_index: usize,
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    pub partial_fingerprints: BTreeMap<String, String>,
    pub properties: SarifResultProperties,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SarifInvocationProperties {
    pub audit_passed: bool,
    pub error_count: usize,
    pub warning_count: usize,
    pub note_count: usize,
    pub domains_checked: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SarifInvocation {
    pub execution_successful: bool,
    pub properties: SarifInvocationProperties,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SarifRun {
    pub tool: SarifTool,
    pub results: Vec<SarifResult>,
    pub invocations: Vec<SarifInvocation>,
}

/// Top-level OASIS SARIF 2.1.0 log object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<SarifRun>,
}

/// Validation report produced by `validate_sarif_2_1_0`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SarifValidationReport {
    pub valid: bool,
    pub runs_checked: usize,
    pub rules_checked: usize,
    pub results_checked: usize,
    pub errors: Vec<String>,
}

/// Unified audit report combining normalized findings and valid OASIS SARIF 2.1.0 output.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnifiedAuditReport {
    pub passed: bool,
    pub domains_checked: Vec<String>,
    pub error_count: usize,
    pub warning_count: usize,
    pub note_count: usize,
    pub findings: Vec<UnifiedAuditFinding>,
    pub sarif: SarifLog,
}

// ---------------------------------------------------------------------------
// File-Based and In-Memory Audit Inputs
// ---------------------------------------------------------------------------

/// Filesystem-backed options for `fastlane-rs audit`.
#[derive(Debug, Clone)]
pub struct UnifiedAuditOptions {
    pub project_dir: PathBuf,
    pub signing_profile: Option<PathBuf>,
    pub signing_target: Option<SigningMatrixTarget>,
    pub privacy_manifest: Option<PathBuf>,
    pub deps_files: Vec<PathBuf>,
    pub deps_dir: Option<PathBuf>,
    pub deps_options: DependencyAuditOptions,
    pub storekit: Option<PathBuf>,
    pub storekit_options: StoreKitValidationOptions,
    pub ios_screenshots: Option<PathBuf>,
    pub ios_screenshots_options: ScreenshotValidationOptions,
    pub android_screenshots: Option<PathBuf>,
    pub android_screenshots_options: ScreenshotValidationOptions,
    pub ipa: Option<PathBuf>,
    pub apk: Option<PathBuf>,
    pub aab: Option<PathBuf>,
    pub aab_budget: AabBudgetOptions,
    pub diff_old_build: Option<PathBuf>,
    pub diff_new_build: Option<PathBuf>,
    pub diff_options: BuildDiffOptions,
    pub l10n_dir: Option<PathBuf>,
    pub l10n_files: Vec<PathBuf>,
    pub l10n_options: L10nAuditOptions,
    pub deeplinks: Option<DeepLinkVerifyPaths>,
    pub min_target_sdk: u32,
    pub zip_limits: ZipLimits,
    pub fail_on_warnings: bool,
}

impl Default for UnifiedAuditOptions {
    fn default() -> Self {
        Self {
            project_dir: PathBuf::from("."),
            signing_profile: None,
            signing_target: None,
            privacy_manifest: None,
            deps_files: Vec::new(),
            deps_dir: None,
            deps_options: DependencyAuditOptions::default(),
            storekit: None,
            storekit_options: StoreKitValidationOptions::default(),
            ios_screenshots: None,
            ios_screenshots_options: ScreenshotValidationOptions::default(),
            android_screenshots: None,
            android_screenshots_options: ScreenshotValidationOptions::default(),
            ipa: None,
            apk: None,
            aab: None,
            aab_budget: AabBudgetOptions::default(),
            diff_old_build: None,
            diff_new_build: None,
            diff_options: BuildDiffOptions::default(),
            l10n_dir: None,
            l10n_files: Vec::new(),
            l10n_options: L10nAuditOptions::default(),
            deeplinks: None,
            min_target_sdk: DEFAULT_MIN_PLAY_TARGET_SDK,
            zip_limits: ZipLimits::default(),
            fail_on_warnings: false,
        }
    }
}

/// In-memory build-diff pair input for unified auditing.
#[derive(Debug, Clone)]
pub struct BuildDiffAuditInput {
    pub old_name: String,
    pub old_bytes: Vec<u8>,
    pub new_name: String,
    pub new_bytes: Vec<u8>,
    pub options: BuildDiffOptions,
}

/// In-memory audit input across all mobile store-rejection & security domains.
#[derive(Debug, Clone)]
pub struct UnifiedAuditInput {
    pub signing_profile: Option<(String, Vec<u8>, SigningMatrixTarget)>,
    pub privacy_manifest: Option<(String, Vec<u8>)>,
    pub lockfiles: Vec<(String, String)>,
    pub deps_options: DependencyAuditOptions,
    pub storekit: Option<(String, String, StoreKitValidationOptions)>,
    pub ios_screenshots: Option<(BTreeMap<String, Vec<u8>>, ScreenshotValidationOptions)>,
    pub android_screenshots: Option<(BTreeMap<String, Vec<u8>>, ScreenshotValidationOptions)>,
    pub ipa: Option<(String, Vec<u8>)>,
    pub apk: Option<(String, Vec<u8>)>,
    pub aab: Option<(String, Vec<u8>, AabBudgetOptions)>,
    pub build_diff: Option<BuildDiffAuditInput>,
    pub l10n: Option<(L10nCatalog, L10nAuditOptions)>,
    pub deeplinks: Option<DeepLinkVerifyInput>,
    pub min_target_sdk: u32,
    pub zip_limits: ZipLimits,
    pub fail_on_warnings: bool,
}

impl Default for UnifiedAuditInput {
    fn default() -> Self {
        Self {
            signing_profile: None,
            privacy_manifest: None,
            lockfiles: Vec::new(),
            deps_options: DependencyAuditOptions::default(),
            storekit: None,
            ios_screenshots: None,
            android_screenshots: None,
            ipa: None,
            apk: None,
            aab: None,
            build_diff: None,
            l10n: None,
            deeplinks: None,
            min_target_sdk: DEFAULT_MIN_PLAY_TARGET_SDK,
            zip_limits: ZipLimits::default(),
            fail_on_warnings: false,
        }
    }
}

/// Run the unified mobile store-rejection & security audit from disk paths and emit SARIF 2.1.0.
pub fn run_unified_audit_from_files(
    opts: &UnifiedAuditOptions,
    redactor: Option<&SecretRedactor>,
) -> Result<UnifiedAuditReport, FastlaneError> {
    let mut domains = BTreeSet::new();
    let mut findings = Vec::new();
    let root = &opts.project_dir;

    // 1. Signing (.mobileprovision CMS matrix)
    if let Some(ref prof_path) = opts.signing_profile {
        domains.insert("signing".to_string());
        let uri = relative_uri(root, prof_path);
        match parse_mobileprovision_file(prof_path) {
            Ok(parsed) => {
                if let Some(ref target) = opts.signing_target {
                    let rep = validate_signing_matrix(&parsed, target);
                    collect_signing_findings(&uri, &rep.errors, &rep.warnings, &mut findings);
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "signing".to_string(),
                    rule_id: "SIGNING_PROFILE_PARSE_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: Some("ITMS-90161".to_string()),
                    message: err.to_string(),
                });
            }
        }
    }

    // 2. PrivacyInfo.xcprivacy
    if let Some(ref pm_path) = opts.privacy_manifest {
        domains.insert("privacy_manifest".to_string());
        let uri = relative_uri(root, pm_path);
        match validate_privacy_manifest_file(pm_path) {
            Ok(rep) => {
                for iss in &rep.issues {
                    findings.push(UnifiedAuditFinding {
                        domain: "privacy_manifest".to_string(),
                        rule_id: format!("PRIVACY_{}", sanitize_rule_id(&iss.code)),
                        level: match iss.severity {
                            PrivacyIssueSeverity::Error => SarifLevel::Error,
                            PrivacyIssueSeverity::Warning => SarifLevel::Warning,
                        },
                        uri: uri.clone(),
                        line: None,
                        itms_code: Some("ITMS-91053".to_string()),
                        message: iss.message.clone(),
                    });
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "privacy_manifest".to_string(),
                    rule_id: "PRIVACY_MANIFEST_PARSE_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: Some("ITMS-91053".to_string()),
                    message: err.to_string(),
                });
            }
        }
    }

    // 3. Mobile Dependencies & Licenses
    if !opts.deps_files.is_empty() || opts.deps_dir.is_some() {
        domains.insert("dependencies".to_string());
        let search_dir = opts.deps_dir.as_deref().unwrap_or(root);
        match load_mobile_dependencies(Some(search_dir), &opts.deps_files) {
            Ok(deps) => {
                let rep = audit_dependencies(&deps, &opts.deps_options);
                for f in &rep.findings {
                    findings.push(UnifiedAuditFinding {
                        domain: "dependencies".to_string(),
                        rule_id: format!("DEPS_{}", sanitize_rule_id(&f.code)),
                        level: match f.severity {
                            AuditSeverity::Error => SarifLevel::Error,
                            AuditSeverity::Warning => SarifLevel::Warning,
                            AuditSeverity::Info => SarifLevel::Note,
                        },
                        uri: normalize_artifact_uri(&f.source_file),
                        line: None,
                        itms_code: None,
                        message: f.message.clone(),
                    });
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "dependencies".to_string(),
                    rule_id: "DEPS_LOCKFILE_PARSE_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri: relative_uri(root, search_dir),
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    // 4. StoreKit 2 `.storekit`
    if let Some(ref sk_path) = opts.storekit {
        domains.insert("storekit".to_string());
        let uri = relative_uri(root, sk_path);
        match validate_storekit_file(sk_path, &opts.storekit_options) {
            Ok(rep) => {
                for iss in rep.errors.iter().chain(rep.warnings.iter()) {
                    findings.push(UnifiedAuditFinding {
                        domain: "storekit".to_string(),
                        rule_id: format!("STOREKIT_{}", sanitize_rule_id(&iss.code)),
                        level: match iss.severity {
                            StoreKitSeverity::Error => SarifLevel::Error,
                            StoreKitSeverity::Warning => SarifLevel::Warning,
                        },
                        uri: uri.clone(),
                        line: None,
                        itms_code: None,
                        message: iss.message.clone(),
                    });
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "storekit".to_string(),
                    rule_id: "STOREKIT_PARSE_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    // 5. App Store & Google Play Screenshots
    if let Some(ref ios_dir) = opts.ios_screenshots {
        domains.insert("screenshots_ios".to_string());
        let base_uri = relative_uri(root, ios_dir);
        match validate_screenshots_dir(
            ScreenshotPlatform::Ios,
            ios_dir,
            &opts.ios_screenshots_options,
        ) {
            Ok(rep) => {
                collect_screenshot_findings(
                    "screenshots_ios",
                    &base_uri,
                    &rep.errors,
                    &rep.warnings,
                    &mut findings,
                );
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "screenshots_ios".to_string(),
                    rule_id: "SCREENSHOT_IOS_LOAD_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri: base_uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    if let Some(ref android_dir) = opts.android_screenshots {
        domains.insert("screenshots_android".to_string());
        let base_uri = relative_uri(root, android_dir);
        match validate_screenshots_dir(
            ScreenshotPlatform::Android,
            android_dir,
            &opts.android_screenshots_options,
        ) {
            Ok(rep) => {
                collect_screenshot_findings(
                    "screenshots_android",
                    &base_uri,
                    &rep.errors,
                    &rep.warnings,
                    &mut findings,
                );
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "screenshots_android".to_string(),
                    rule_id: "SCREENSHOT_ANDROID_LOAD_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri: base_uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    // 6. Binary `.ipa` Preflight
    if let Some(ref ipa_path) = opts.ipa {
        domains.insert("ipa".to_string());
        let uri = relative_uri(root, ipa_path);
        match inspect_ipa_detailed_file(ipa_path, opts.zip_limits) {
            Ok(rep) => {
                for iss in rep.errors.iter().chain(rep.warnings.iter()) {
                    findings.push(UnifiedAuditFinding {
                        domain: "ipa".to_string(),
                        rule_id: sanitize_rule_id(&iss.code),
                        level: map_artifact_severity(iss.severity),
                        uri: uri.clone(),
                        line: None,
                        itms_code: iss.itms_code.clone(),
                        message: iss.message.clone(),
                    });
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "ipa".to_string(),
                    rule_id: "IPA_INSPECT_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    // 7. Binary `.apk` Preflight
    if let Some(ref apk_path) = opts.apk {
        domains.insert("apk".to_string());
        let uri = relative_uri(root, apk_path);
        match inspect_apk_detailed_file(apk_path, opts.min_target_sdk, opts.zip_limits) {
            Ok(rep) => {
                for iss in rep.errors.iter().chain(rep.warnings.iter()) {
                    findings.push(UnifiedAuditFinding {
                        domain: "apk".to_string(),
                        rule_id: sanitize_rule_id(&iss.code),
                        level: map_artifact_severity(iss.severity),
                        uri: uri.clone(),
                        line: None,
                        itms_code: None,
                        message: iss.message.clone(),
                    });
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "apk".to_string(),
                    rule_id: "APK_INSPECT_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    // 8. Binary `.aab` Play Feature Delivery & Budget Preflight
    if let Some(ref aab_path) = opts.aab {
        domains.insert("aab".to_string());
        let uri = relative_uri(root, aab_path);
        let mut budget = opts.aab_budget.clone();
        budget.min_target_sdk = i64::from(opts.min_target_sdk);
        match validate_aab_feature_delivery_file(aab_path, opts.zip_limits, &budget) {
            Ok(rep) => {
                for iss in rep.errors.iter().chain(rep.warnings.iter()) {
                    findings.push(UnifiedAuditFinding {
                        domain: "aab".to_string(),
                        rule_id: format!("AAB_{}", sanitize_rule_id(&iss.code)),
                        level: match iss.severity {
                            AabPreflightSeverity::Error => SarifLevel::Error,
                            AabPreflightSeverity::Warning => SarifLevel::Warning,
                        },
                        uri: uri.clone(),
                        line: None,
                        itms_code: None,
                        message: iss.message.clone(),
                    });
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "aab".to_string(),
                    rule_id: "AAB_INSPECT_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    // 9. Release-to-Release Build Regression Diff
    if let (Some(ref old_p), Some(ref new_p)) = (&opts.diff_old_build, &opts.diff_new_build) {
        domains.insert("build_diff".to_string());
        let uri = relative_uri(root, new_p);
        match diff_builds_files(old_p, new_p, &opts.diff_options, opts.zip_limits) {
            Ok(rep) => {
                for iss in &rep.findings {
                    findings.push(UnifiedAuditFinding {
                        domain: "build_diff".to_string(),
                        rule_id: sanitize_rule_id(&iss.code),
                        level: map_artifact_severity(iss.severity),
                        uri: uri.clone(),
                        line: None,
                        itms_code: None,
                        message: iss.message.clone(),
                    });
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "build_diff".to_string(),
                    rule_id: "DIFF_BUILDS_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    // 10. Mobile Localization (`l10n`)
    if opts.l10n_dir.is_some() || !opts.l10n_files.is_empty() {
        domains.insert("l10n".to_string());
        match audit_l10n_from_paths(
            opts.l10n_dir.as_deref(),
            &opts.l10n_files,
            None,
            None,
            opts.l10n_options.clone(),
        ) {
            Ok((_cat, rep)) => {
                findings.extend(l10n_report_to_unified_findings(&rep));
            }
            Err(err) => {
                let uri = opts
                    .l10n_dir
                    .as_deref()
                    .map(|p| relative_uri(root, p))
                    .unwrap_or_else(|| "l10n".to_string());
                findings.push(UnifiedAuditFinding {
                    domain: "l10n".to_string(),
                    rule_id: "L10N_LOAD_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    // 11. Universal Links (AASA) & Android App Links (`assetlinks.json`)
    if let Some(ref dl_paths) = opts.deeplinks {
        if dl_paths.aasa_path.is_some() || dl_paths.assetlinks_path.is_some() {
            domains.insert("deeplinks".to_string());
            match verify_deeplinks_from_paths(dl_paths) {
                Ok(rep) => {
                    findings.extend(deeplinks_report_to_unified_findings(&rep));
                }
                Err(err) => {
                    let uri = dl_paths
                        .aasa_path
                        .as_deref()
                        .or(dl_paths.assetlinks_path.as_deref())
                        .map(|p| relative_uri(root, p))
                        .unwrap_or_else(|| "deeplinks".to_string());
                    findings.push(UnifiedAuditFinding {
                        domain: "deeplinks".to_string(),
                        rule_id: "DEEPLINK_PARSE_ERROR".to_string(),
                        level: SarifLevel::Error,
                        uri,
                        line: None,
                        itms_code: None,
                        message: err.to_string(),
                    });
                }
            }
        }
    }

    Ok(finalize_unified_audit(
        domains.into_iter().collect(),
        findings,
        opts.fail_on_warnings,
        redactor,
    ))
}

/// Run the unified mobile store-rejection & security audit entirely in memory and emit SARIF 2.1.0.
pub fn run_unified_audit_in_memory(
    input: &UnifiedAuditInput,
    redactor: Option<&SecretRedactor>,
) -> Result<UnifiedAuditReport, FastlaneError> {
    let mut domains = BTreeSet::new();
    let mut findings = Vec::new();

    // 1. Signing (.mobileprovision CMS matrix)
    if let Some((ref path, ref raw_profile, ref target)) = input.signing_profile {
        domains.insert("signing".to_string());
        let uri = normalize_artifact_uri(path);
        match parse_mobileprovision_cms(raw_profile) {
            Ok(parsed) => {
                let rep = validate_signing_matrix(&parsed, target);
                collect_signing_findings(&uri, &rep.errors, &rep.warnings, &mut findings);
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "signing".to_string(),
                    rule_id: "SIGNING_PROFILE_PARSE_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: Some("ITMS-90161".to_string()),
                    message: err.to_string(),
                });
            }
        }
    }

    // 2. PrivacyInfo.xcprivacy
    if let Some((ref path, ref raw_plist)) = input.privacy_manifest {
        domains.insert("privacy_manifest".to_string());
        let uri = normalize_artifact_uri(path);
        match validate_privacy_manifest_bytes(raw_plist, path) {
            Ok(rep) => {
                for iss in &rep.issues {
                    findings.push(UnifiedAuditFinding {
                        domain: "privacy_manifest".to_string(),
                        rule_id: format!("PRIVACY_{}", sanitize_rule_id(&iss.code)),
                        level: match iss.severity {
                            PrivacyIssueSeverity::Error => SarifLevel::Error,
                            PrivacyIssueSeverity::Warning => SarifLevel::Warning,
                        },
                        uri: uri.clone(),
                        line: None,
                        itms_code: Some("ITMS-91053".to_string()),
                        message: iss.message.clone(),
                    });
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "privacy_manifest".to_string(),
                    rule_id: "PRIVACY_MANIFEST_PARSE_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: Some("ITMS-91053".to_string()),
                    message: err.to_string(),
                });
            }
        }
    }

    // 3. Mobile Dependencies & Licenses
    if !input.lockfiles.is_empty() {
        domains.insert("dependencies".to_string());
        let mut all_deps: Vec<MobileDependency> = Vec::new();
        for (path, content) in &input.lockfiles {
            match parse_lockfile_auto(Path::new(path), content) {
                Ok(mut parsed) => all_deps.append(&mut parsed),
                Err(err) => {
                    findings.push(UnifiedAuditFinding {
                        domain: "dependencies".to_string(),
                        rule_id: "DEPS_LOCKFILE_PARSE_ERROR".to_string(),
                        level: SarifLevel::Error,
                        uri: normalize_artifact_uri(path),
                        line: None,
                        itms_code: None,
                        message: err.to_string(),
                    });
                }
            }
        }
        let rep = audit_dependencies(&all_deps, &input.deps_options);
        for f in &rep.findings {
            findings.push(UnifiedAuditFinding {
                domain: "dependencies".to_string(),
                rule_id: format!("DEPS_{}", sanitize_rule_id(&f.code)),
                level: match f.severity {
                    AuditSeverity::Error => SarifLevel::Error,
                    AuditSeverity::Warning => SarifLevel::Warning,
                    AuditSeverity::Info => SarifLevel::Note,
                },
                uri: normalize_artifact_uri(&f.source_file),
                line: None,
                itms_code: None,
                message: f.message.clone(),
            });
        }
    }

    // 4. StoreKit 2 `.storekit`
    if let Some((ref path, ref json_str, ref sk_opts)) = input.storekit {
        domains.insert("storekit".to_string());
        let uri = normalize_artifact_uri(path);
        match validate_storekit_str(json_str, sk_opts) {
            Ok(rep) => {
                for iss in rep.errors.iter().chain(rep.warnings.iter()) {
                    findings.push(UnifiedAuditFinding {
                        domain: "storekit".to_string(),
                        rule_id: format!("STOREKIT_{}", sanitize_rule_id(&iss.code)),
                        level: match iss.severity {
                            StoreKitSeverity::Error => SarifLevel::Error,
                            StoreKitSeverity::Warning => SarifLevel::Warning,
                        },
                        uri: uri.clone(),
                        line: None,
                        itms_code: None,
                        message: iss.message.clone(),
                    });
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "storekit".to_string(),
                    rule_id: "STOREKIT_PARSE_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    // 5. App Store & Google Play Screenshots
    if let Some((ref files, ref sc_opts)) = input.ios_screenshots {
        domains.insert("screenshots_ios".to_string());
        let rep = validate_screenshots_map(ScreenshotPlatform::Ios, files, sc_opts);
        collect_screenshot_findings(
            "screenshots_ios",
            "fastlane/screenshots",
            &rep.errors,
            &rep.warnings,
            &mut findings,
        );
    }

    if let Some((ref files, ref sc_opts)) = input.android_screenshots {
        domains.insert("screenshots_android".to_string());
        let rep = validate_screenshots_map(ScreenshotPlatform::Android, files, sc_opts);
        collect_screenshot_findings(
            "screenshots_android",
            "fastlane/metadata/android",
            &rep.errors,
            &rep.warnings,
            &mut findings,
        );
    }

    // 6. Binary `.ipa` Preflight
    if let Some((ref path, ref bytes)) = input.ipa {
        domains.insert("ipa".to_string());
        let uri = normalize_artifact_uri(path);
        match inspect_ipa_detailed_bytes(bytes, input.zip_limits) {
            Ok(rep) => {
                for iss in rep.errors.iter().chain(rep.warnings.iter()) {
                    findings.push(UnifiedAuditFinding {
                        domain: "ipa".to_string(),
                        rule_id: sanitize_rule_id(&iss.code),
                        level: map_artifact_severity(iss.severity),
                        uri: uri.clone(),
                        line: None,
                        itms_code: iss.itms_code.clone(),
                        message: iss.message.clone(),
                    });
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "ipa".to_string(),
                    rule_id: "IPA_INSPECT_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    // 7. Binary `.apk` Preflight
    if let Some((ref path, ref bytes)) = input.apk {
        domains.insert("apk".to_string());
        let uri = normalize_artifact_uri(path);
        match inspect_apk_detailed_bytes(bytes, input.min_target_sdk, input.zip_limits) {
            Ok(rep) => {
                for iss in rep.errors.iter().chain(rep.warnings.iter()) {
                    findings.push(UnifiedAuditFinding {
                        domain: "apk".to_string(),
                        rule_id: sanitize_rule_id(&iss.code),
                        level: map_artifact_severity(iss.severity),
                        uri: uri.clone(),
                        line: None,
                        itms_code: None,
                        message: iss.message.clone(),
                    });
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "apk".to_string(),
                    rule_id: "APK_INSPECT_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    // 8. Binary `.aab` Play Feature Delivery & Budget Preflight
    if let Some((ref path, ref bytes, ref budget)) = input.aab {
        domains.insert("aab".to_string());
        let uri = normalize_artifact_uri(path);
        let mut effective_budget = budget.clone();
        effective_budget.min_target_sdk = i64::from(input.min_target_sdk);
        match validate_aab_feature_delivery_bytes(bytes, input.zip_limits, &effective_budget) {
            Ok(rep) => {
                for iss in rep.errors.iter().chain(rep.warnings.iter()) {
                    findings.push(UnifiedAuditFinding {
                        domain: "aab".to_string(),
                        rule_id: format!("AAB_{}", sanitize_rule_id(&iss.code)),
                        level: match iss.severity {
                            AabPreflightSeverity::Error => SarifLevel::Error,
                            AabPreflightSeverity::Warning => SarifLevel::Warning,
                        },
                        uri: uri.clone(),
                        line: None,
                        itms_code: None,
                        message: iss.message.clone(),
                    });
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "aab".to_string(),
                    rule_id: "AAB_INSPECT_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    // 9. Release-to-Release Build Regression Diff
    if let Some(ref diff_in) = input.build_diff {
        domains.insert("build_diff".to_string());
        let uri = normalize_artifact_uri(&diff_in.new_name);
        match diff_builds_bytes(
            &diff_in.old_bytes,
            Some(diff_in.old_name.as_str()),
            &diff_in.new_bytes,
            Some(diff_in.new_name.as_str()),
            &diff_in.options,
            input.zip_limits,
        ) {
            Ok(rep) => {
                for iss in &rep.findings {
                    findings.push(UnifiedAuditFinding {
                        domain: "build_diff".to_string(),
                        rule_id: sanitize_rule_id(&iss.code),
                        level: map_artifact_severity(iss.severity),
                        uri: uri.clone(),
                        line: None,
                        itms_code: None,
                        message: iss.message.clone(),
                    });
                }
            }
            Err(err) => {
                findings.push(UnifiedAuditFinding {
                    domain: "build_diff".to_string(),
                    rule_id: "DIFF_BUILDS_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    // 10. Mobile Localization (`l10n`)
    if let Some((ref catalog, ref l10n_opts)) = input.l10n {
        domains.insert("l10n".to_string());
        let rep = audit_l10n_catalog(catalog, l10n_opts);
        findings.extend(l10n_report_to_unified_findings(&rep));
    }

    // 11. Universal Links (AASA) & Android App Links (`assetlinks.json`)
    if let Some(ref dl_in) = input.deeplinks {
        domains.insert("deeplinks".to_string());
        match verify_deeplinks_in_memory(dl_in) {
            Ok(rep) => {
                findings.extend(deeplinks_report_to_unified_findings(&rep));
            }
            Err(err) => {
                let uri = dl_in
                    .aasa_bytes
                    .as_ref()
                    .map(|(p, _)| normalize_artifact_uri(p))
                    .or_else(|| {
                        dl_in
                            .assetlinks_bytes
                            .as_ref()
                            .map(|(p, _)| normalize_artifact_uri(p))
                    })
                    .unwrap_or_else(|| "deeplinks".to_string());
                findings.push(UnifiedAuditFinding {
                    domain: "deeplinks".to_string(),
                    rule_id: "DEEPLINK_PARSE_ERROR".to_string(),
                    level: SarifLevel::Error,
                    uri,
                    line: None,
                    itms_code: None,
                    message: err.to_string(),
                });
            }
        }
    }

    Ok(finalize_unified_audit(
        domains.into_iter().collect(),
        findings,
        input.fail_on_warnings,
        redactor,
    ))
}

/// Build an OASIS SARIF 2.1.0 log from any slice of `UnifiedAuditFinding`s with deterministic
/// rule table indexing, normalized URIs, fingerprints, and secret redaction.
pub fn build_sarif_2_1_0(
    domains_checked: &[String],
    findings: &[UnifiedAuditFinding],
    audit_passed: bool,
    redactor: Option<&SecretRedactor>,
) -> SarifLog {
    let default_red = SecretRedactor::new();
    let red = redactor.unwrap_or(&default_red);

    // Redact & sort findings deterministically
    let mut normalized: Vec<UnifiedAuditFinding> = findings
        .iter()
        .map(|f| UnifiedAuditFinding {
            domain: f.domain.clone(),
            rule_id: sanitize_rule_id(&f.rule_id),
            level: f.level,
            uri: normalize_artifact_uri(&red.redact_str(&f.uri)),
            line: f.line.filter(|&l| l >= 1),
            itms_code: f.itms_code.clone(),
            message: red.redact_str(&f.message),
        })
        .collect();

    normalized.sort_by(|a, b| {
        a.level
            .cmp(&b.level)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.uri.cmp(&b.uri))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.message.cmp(&b.message))
    });

    // Collect deduplicated rules in sorted BTreeMap order by rule_id
    let mut rules_map: BTreeMap<String, (SarifLevel, String)> = BTreeMap::new();
    for f in &normalized {
        rules_map
            .entry(f.rule_id.clone())
            .and_modify(|(lvl, _)| {
                if f.level < *lvl {
                    *lvl = f.level;
                }
            })
            .or_insert_with(|| (f.level, f.domain.clone()));
    }

    let mut rule_indices: BTreeMap<String, usize> = BTreeMap::new();
    let mut rules: Vec<SarifReportingDescriptor> = Vec::with_capacity(rules_map.len());
    for (idx, (rule_id, (level, domain))) in rules_map.into_iter().enumerate() {
        rule_indices.insert(rule_id.clone(), idx);
        let pascal_name = to_pascal_case(&rule_id);
        let human_title = humanize_rule_id(&rule_id);
        let mut tags = vec![
            "mobile".to_string(),
            "store-rejection".to_string(),
            domain.clone(),
        ];
        if is_security_rule(&rule_id, &domain) {
            tags.push("security".to_string());
        }
        rules.push(SarifReportingDescriptor {
            id: rule_id,
            name: pascal_name,
            short_description: SarifMessage {
                text: human_title.clone(),
            },
            full_description: SarifMessage {
                text: format!(
                    "Mobile pre-submission store-rejection & security rule ({domain}): {human_title}."
                ),
            },
            default_configuration: SarifRuleDefaultConfiguration {
                level: level.as_sarif_str().to_string(),
            },
            properties: SarifRuleProperties {
                category: domain,
                tags,
                security_severity: level.default_security_severity().to_string(),
            },
        });
    }

    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    let mut note_count = 0usize;
    let mut results: Vec<SarifResult> = Vec::with_capacity(normalized.len());

    for f in &normalized {
        match f.level {
            SarifLevel::Error => error_count += 1,
            SarifLevel::Warning => warning_count += 1,
            SarifLevel::Note => note_count += 1,
        }
        let rule_index = rule_indices.get(&f.rule_id).copied().unwrap_or(0);
        let fingerprint_input = format!(
            "{}|{}|{}|{}",
            f.rule_id,
            f.uri,
            f.line.unwrap_or(0),
            f.message
        );
        let digest = hex_encode(&sha256(fingerprint_input.as_bytes()));
        let short_fp = digest.get(..32).unwrap_or(&digest).to_string();
        let mut partial_fingerprints = BTreeMap::new();
        partial_fingerprints.insert("primaryLocationLineHash".to_string(), short_fp);

        results.push(SarifResult {
            rule_id: f.rule_id.clone(),
            rule_index,
            level: f.level.as_sarif_str().to_string(),
            message: SarifMessage {
                text: f.message.clone(),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation { uri: f.uri.clone() },
                    region: f.line.map(|start_line| SarifRegion { start_line }),
                },
            }],
            partial_fingerprints,
            properties: SarifResultProperties {
                domain: f.domain.clone(),
                itms_code: f.itms_code.clone(),
            },
        });
    }

    SarifLog {
        schema: SARIF_2_1_0_SCHEMA.to_string(),
        version: SARIF_2_1_0_VERSION.to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifToolComponent {
                    name: "fastlane-rs".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    information_uri: SARIF_TOOL_INFO_URI.to_string(),
                    rules,
                },
            },
            results,
            invocations: vec![SarifInvocation {
                execution_successful: true,
                properties: SarifInvocationProperties {
                    audit_passed,
                    error_count,
                    warning_count,
                    note_count,
                    domains_checked: domains_checked.to_vec(),
                },
            }],
        }],
    }
}

/// Strictly validate OASIS SARIF 2.1.0 structural, indexing, URI, and fingerprint invariants.
pub fn validate_sarif_2_1_0(log: &SarifLog) -> SarifValidationReport {
    let mut errors = Vec::new();
    let mut rules_checked = 0usize;
    let mut results_checked = 0usize;

    if log.version != SARIF_2_1_0_VERSION {
        errors.push(format!(
            "SARIF version must be '{SARIF_2_1_0_VERSION}', got '{}'",
            log.version
        ));
    }
    if !log.schema.contains("sarif-2.1.0") {
        errors.push(format!(
            "SARIF $schema URI must reference sarif-2.1.0, got '{}'",
            log.schema
        ));
    }
    if log.runs.is_empty() {
        errors.push("SARIF log must contain at least one run".to_string());
    }

    for (run_idx, run) in log.runs.iter().enumerate() {
        if run.tool.driver.name.trim().is_empty() {
            errors.push(format!("run[{run_idx}].tool.driver.name must be non-empty"));
        }
        let mut seen_rule_ids = BTreeSet::new();
        for (r_idx, rule) in run.tool.driver.rules.iter().enumerate() {
            rules_checked += 1;
            if rule.id.trim().is_empty() {
                errors.push(format!(
                    "run[{run_idx}].tool.driver.rules[{r_idx}].id must be non-empty"
                ));
            }
            if !seen_rule_ids.insert(rule.id.clone()) {
                errors.push(format!("run[{run_idx}] duplicate rule id '{}'", rule.id));
            }
            if !matches!(
                rule.default_configuration.level.as_str(),
                "error" | "warning" | "note" | "none"
            ) {
                errors.push(format!(
                    "run[{run_idx}] rule '{}' has invalid default level '{}'",
                    rule.id, rule.default_configuration.level
                ));
            }
        }

        for (res_idx, res) in run.results.iter().enumerate() {
            results_checked += 1;
            if !matches!(res.level.as_str(), "error" | "warning" | "note" | "none") {
                errors.push(format!(
                    "run[{run_idx}].results[{res_idx}] has invalid level '{}'",
                    res.level
                ));
            }
            if res.message.text.trim().is_empty() {
                errors.push(format!(
                    "run[{run_idx}].results[{res_idx}] message.text must be non-empty"
                ));
            }
            match run.tool.driver.rules.get(res.rule_index) {
                Some(rule) if rule.id == res.rule_id => {}
                Some(rule) => {
                    errors.push(format!(
                        "run[{run_idx}].results[{res_idx}] ruleIndex {} points to '{}', expected '{}'",
                        res.rule_index, rule.id, res.rule_id
                    ));
                }
                None => {
                    errors.push(format!(
                        "run[{run_idx}].results[{res_idx}] ruleIndex {} out of bounds (rules len {})",
                        res.rule_index,
                        run.tool.driver.rules.len()
                    ));
                }
            }
            if res.locations.is_empty() {
                errors.push(format!(
                    "run[{run_idx}].results[{res_idx}] must include at least one location"
                ));
            }
            for (loc_idx, loc) in res.locations.iter().enumerate() {
                let uri = &loc.physical_location.artifact_location.uri;
                if uri.trim().is_empty()
                    || uri.starts_with('/')
                    || uri.starts_with('\\')
                    || uri.split('/').any(|seg| seg == "..")
                {
                    errors.push(format!(
                        "run[{run_idx}].results[{res_idx}].locations[{loc_idx}] invalid relative artifact URI '{uri}'"
                    ));
                }
                if let Some(ref reg) = loc.physical_location.region {
                    if reg.start_line == 0 {
                        errors.push(format!(
                            "run[{run_idx}].results[{res_idx}].locations[{loc_idx}] region.startLine must be >= 1"
                        ));
                    }
                }
            }
            if !res
                .partial_fingerprints
                .contains_key("primaryLocationLineHash")
            {
                errors.push(format!(
                    "run[{run_idx}].results[{res_idx}] missing partialFingerprints.primaryLocationLineHash"
                ));
            }
        }
    }

    SarifValidationReport {
        valid: errors.is_empty(),
        runs_checked: log.runs.len(),
        rules_checked,
        results_checked,
        errors,
    }
}

// ---------------------------------------------------------------------------
// Internal Helpers
// ---------------------------------------------------------------------------

fn finalize_unified_audit(
    domains_checked: Vec<String>,
    findings: Vec<UnifiedAuditFinding>,
    fail_on_warnings: bool,
    redactor: Option<&SecretRedactor>,
) -> UnifiedAuditReport {
    let default_red = SecretRedactor::new();
    let red = redactor.unwrap_or(&default_red);

    let mut clean_findings: Vec<UnifiedAuditFinding> = findings
        .into_iter()
        .map(|f| UnifiedAuditFinding {
            domain: f.domain,
            rule_id: sanitize_rule_id(&f.rule_id),
            level: f.level,
            uri: normalize_artifact_uri(&red.redact_str(&f.uri)),
            line: f.line.filter(|&l| l >= 1),
            itms_code: f.itms_code,
            message: red.redact_str(&f.message),
        })
        .collect();

    clean_findings.sort_by(|a, b| {
        a.level
            .cmp(&b.level)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.uri.cmp(&b.uri))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.message.cmp(&b.message))
    });

    let error_count = clean_findings
        .iter()
        .filter(|f| f.level == SarifLevel::Error)
        .count();
    let warning_count = clean_findings
        .iter()
        .filter(|f| f.level == SarifLevel::Warning)
        .count();
    let note_count = clean_findings
        .iter()
        .filter(|f| f.level == SarifLevel::Note)
        .count();

    let passed = error_count == 0 && (!fail_on_warnings || warning_count == 0);
    let sarif = build_sarif_2_1_0(&domains_checked, &clean_findings, passed, Some(red));

    UnifiedAuditReport {
        passed,
        domains_checked,
        error_count,
        warning_count,
        note_count,
        findings: clean_findings,
        sarif,
    }
}

fn collect_signing_findings(
    uri: &str,
    errors: &[crate::provisioning::SigningMatrixIssue],
    warnings: &[crate::provisioning::SigningMatrixIssue],
    out: &mut Vec<UnifiedAuditFinding>,
) {
    for iss in errors.iter().chain(warnings.iter()) {
        out.push(UnifiedAuditFinding {
            domain: "signing".to_string(),
            rule_id: format!("SIGNING_{}", sanitize_rule_id(&iss.code)),
            level: match iss.severity {
                SigningMatrixSeverity::Error => SarifLevel::Error,
                SigningMatrixSeverity::Warning => SarifLevel::Warning,
            },
            uri: uri.to_string(),
            line: None,
            itms_code: iss.itms_code.clone(),
            message: iss.message.clone(),
        });
    }
}

fn collect_screenshot_findings(
    domain: &str,
    base_uri: &str,
    errors: &[crate::screenshots::ScreenshotIssue],
    warnings: &[crate::screenshots::ScreenshotIssue],
    out: &mut Vec<UnifiedAuditFinding>,
) {
    for iss in errors.iter().chain(warnings.iter()) {
        let uri = match iss.path.as_deref() {
            Some(p) if !p.trim().is_empty() => normalize_artifact_uri(p),
            _ => normalize_artifact_uri(base_uri),
        };
        out.push(UnifiedAuditFinding {
            domain: domain.to_string(),
            rule_id: format!("SCREENSHOT_{}", sanitize_rule_id(&iss.code)),
            level: match iss.severity {
                ScreenshotSeverity::Error => SarifLevel::Error,
                ScreenshotSeverity::Warning => SarifLevel::Warning,
            },
            uri,
            line: None,
            itms_code: iss.itms_code.clone(),
            message: iss.message.clone(),
        });
    }
}

fn map_artifact_severity(sev: ArtifactIssueSeverity) -> SarifLevel {
    match sev {
        ArtifactIssueSeverity::Error => SarifLevel::Error,
        ArtifactIssueSeverity::Warning => SarifLevel::Warning,
        ArtifactIssueSeverity::Info => SarifLevel::Note,
    }
}

fn relative_uri(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    normalize_artifact_uri(&rel.to_string_lossy())
}

/// Normalize any path into a safe SARIF 2.1.0 relative forward-slash URI (never starting with `/` or `..`).
pub fn normalize_artifact_uri(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let stripped_drive = if replaced.len() >= 2 && replaced.as_bytes().get(1) == Some(&b':') {
        replaced.get(2..).unwrap_or(&replaced)
    } else {
        replaced.as_str()
    };
    let parts: Vec<&str> = stripped_drive
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .collect();
    if parts.is_empty() {
        "mobile-project".to_string()
    } else {
        parts.join("/")
    }
}

fn sanitize_rule_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else if matches!(ch, '_' | '-' | '.' | ' ') && !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "MOBILE_AUDIT_FINDING".to_string()
    } else {
        trimmed.to_string()
    }
}

fn to_pascal_case(rule_id: &str) -> String {
    let mut out = String::new();
    for part in rule_id.split('_').filter(|p| !p.is_empty()) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for rest in chars {
                out.push(rest.to_ascii_lowercase());
            }
        }
    }
    if out.is_empty() {
        "MobileAuditRule".to_string()
    } else {
        out
    }
}

fn humanize_rule_id(rule_id: &str) -> String {
    let words: Vec<String> = rule_id
        .split('_')
        .filter(|p| !p.is_empty())
        .enumerate()
        .map(|(i, w)| {
            let lower = w.to_ascii_lowercase();
            if i == 0 {
                let mut chars = lower.chars();
                match chars.next() {
                    Some(c) => format!("{}{}", c.to_ascii_uppercase(), chars.as_str()),
                    None => lower,
                }
            } else {
                lower
            }
        })
        .collect();
    if words.is_empty() {
        "Mobile store preflight rule".to_string()
    } else {
        words.join(" ")
    }
}

fn is_security_rule(rule_id: &str, domain: &str) -> bool {
    matches!(domain, "signing" | "dependencies" | "privacy_manifest")
        || rule_id.contains("DEBUG")
        || rule_id.contains("CLEARTEXT")
        || rule_id.contains("ATS")
        || rule_id.contains("SIGN")
        || rule_id.contains("PERMISSION")
        || rule_id.contains("LICENSE")
        || rule_id.contains("BACKUP")
}

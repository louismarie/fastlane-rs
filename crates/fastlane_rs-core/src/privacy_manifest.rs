use crate::bplist::{parse_plist_bytes, PlistFormat};
use crate::error::FastlaneError;
use crate::match_vault::PlistValue;
use crate::zip::{SafeZipArchive, ZipLimits};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Severity level for `PrivacyInfo.xcprivacy` validation issues.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyIssueSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrivacyManifestIssue {
    pub severity: PrivacyIssueSeverity,
    pub code: String,
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessedApiEntry {
    pub api_type: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollectedDataEntry {
    pub data_type: String,
    pub linked: Option<bool>,
    pub tracking: Option<bool>,
    pub purposes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrivacyManifest {
    pub format: PlistFormat,
    pub tracking: Option<bool>,
    pub tracking_domains: Vec<String>,
    pub accessed_api_types: Vec<AccessedApiEntry>,
    pub collected_data_types: Vec<CollectedDataEntry>,
    pub unknown_top_level_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrivacyManifestReport {
    pub valid: bool,
    pub source_path: String,
    pub manifest: PrivacyManifest,
    pub issues: Vec<PrivacyManifestIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmbeddedPrivacyManifest {
    pub archive_entry: String,
    pub format: PlistFormat,
    pub valid: bool,
    pub tracking: Option<bool>,
    pub tracking_domains: Vec<String>,
    pub accessed_api_types: Vec<AccessedApiEntry>,
    pub collected_data_count: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub issues: Vec<PrivacyManifestIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundlePrivacyReport {
    pub valid: bool,
    pub app_manifest_present: bool,
    pub manifests: Vec<EmbeddedPrivacyManifest>,
    pub issues: Vec<PrivacyManifestIssue>,
}

/// Official Apple Required Reason API categories and their approved reason codes
/// (App Store Connect ITMS-91053 / ITMS-91056).
pub const REQUIRED_REASON_API_TABLES: &[(&str, &[&str])] = &[
    (
        "NSPrivacyAccessedAPICategoryFileTimestamp",
        &["C617.1", "DDA9.1", "3B52.1", "0A2A.1"],
    ),
    (
        "NSPrivacyAccessedAPICategorySystemBootTime",
        &["35F9.1", "8FFB.1", "3D61.1"],
    ),
    (
        "NSPrivacyAccessedAPICategoryDiskSpace",
        &["85F4.1", "E174.1", "7D9E.1", "B728.1"],
    ),
    (
        "NSPrivacyAccessedAPICategoryActiveKeyboards",
        &["3EC4.1", "54BD.1"],
    ),
    (
        "NSPrivacyAccessedAPICategoryUserDefaults",
        &["CA92.1", "1C8F.1", "C56D.1", "AC6B.1"],
    ),
];

/// Official Apple `NSPrivacyCollectedDataType` identifiers.
pub const OFFICIAL_COLLECTED_DATA_TYPES: &[&str] = &[
    "NSPrivacyCollectedDataTypeName",
    "NSPrivacyCollectedDataTypeEmailAddress",
    "NSPrivacyCollectedDataTypePhoneNumber",
    "NSPrivacyCollectedDataTypePhysicalAddress",
    "NSPrivacyCollectedDataTypeOtherUserContactInfo",
    "NSPrivacyCollectedDataTypeHealth",
    "NSPrivacyCollectedDataTypeFitness",
    "NSPrivacyCollectedDataTypePaymentInfo",
    "NSPrivacyCollectedDataTypeCreditInfo",
    "NSPrivacyCollectedDataTypeOtherFinancialInfo",
    "NSPrivacyCollectedDataTypePreciseLocation",
    "NSPrivacyCollectedDataTypeCoarseLocation",
    "NSPrivacyCollectedDataTypeSensitiveInfo",
    "NSPrivacyCollectedDataTypeContacts",
    "NSPrivacyCollectedDataTypeEmailsOrTextMessages",
    "NSPrivacyCollectedDataTypePhotosorVideos",
    "NSPrivacyCollectedDataTypeAudioData",
    "NSPrivacyCollectedDataTypeGameplayContent",
    "NSPrivacyCollectedDataTypeCustomerSupport",
    "NSPrivacyCollectedDataTypeOtherUserContent",
    "NSPrivacyCollectedDataTypeBrowsingHistory",
    "NSPrivacyCollectedDataTypeSearchHistory",
    "NSPrivacyCollectedDataTypeUserID",
    "NSPrivacyCollectedDataTypeDeviceID",
    "NSPrivacyCollectedDataTypePurchaseHistory",
    "NSPrivacyCollectedDataTypeProductInteraction",
    "NSPrivacyCollectedDataTypeAdvertisingData",
    "NSPrivacyCollectedDataTypeOtherUsageData",
    "NSPrivacyCollectedDataTypeCrashData",
    "NSPrivacyCollectedDataTypePerformanceData",
    "NSPrivacyCollectedDataTypeOtherDiagnosticData",
    "NSPrivacyCollectedDataTypeEnvironmentScanning",
    "NSPrivacyCollectedDataTypeHands",
    "NSPrivacyCollectedDataTypeHead",
    "NSPrivacyCollectedDataTypeOtherDataTypes",
];

/// Official Apple `NSPrivacyCollectedDataTypePurpose` identifiers.
pub const OFFICIAL_COLLECTED_DATA_PURPOSES: &[&str] = &[
    "NSPrivacyCollectedDataTypePurposeThirdPartyAdvertising",
    "NSPrivacyCollectedDataTypePurposeDeveloperAdvertising",
    "NSPrivacyCollectedDataTypePurposeAnalytics",
    "NSPrivacyCollectedDataTypePurposeProductPersonalization",
    "NSPrivacyCollectedDataTypePurposeAppFunctionality",
    "NSPrivacyCollectedDataTypePurposeOther",
];

/// Look up the official allowed reason codes for a Required Reason API category.
pub fn allowed_reasons_for_api_category(category: &str) -> Option<&'static [&'static str]> {
    REQUIRED_REASON_API_TABLES
        .iter()
        .find(|(cat, _)| *cat == category)
        .map(|(_, codes)| *codes)
}

/// Find which official Required Reason API category owns a given reason code (if any).
pub fn category_for_reason_code(reason_code: &str) -> Option<&'static str> {
    REQUIRED_REASON_API_TABLES
        .iter()
        .find(|(_, codes)| codes.contains(&reason_code))
        .map(|(cat, _)| *cat)
}

/// Parse and validate a `PrivacyInfo.xcprivacy` file from raw XML or `bplist00` bytes.
pub fn validate_privacy_manifest_bytes(
    bytes: &[u8],
    source_path: &str,
) -> Result<PrivacyManifestReport, FastlaneError> {
    let (format, root) = parse_plist_bytes(bytes)?;
    let dict = root.as_dict().ok_or_else(|| FastlaneError::PlistError {
        message: "PrivacyInfo.xcprivacy root element must be a dictionary".to_string(),
    })?;
    Ok(validate_privacy_manifest_dict(format, dict, source_path))
}

/// Parse and validate a standalone `PrivacyInfo.xcprivacy` file on disk.
pub fn validate_privacy_manifest_file(path: &Path) -> Result<PrivacyManifestReport, FastlaneError> {
    let bytes = fs::read(path)?;
    let label = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("PrivacyInfo.xcprivacy");
    validate_privacy_manifest_bytes(&bytes, label)
}

/// Inspect and validate all `PrivacyInfo.xcprivacy` manifests embedded inside a `.ipa`
/// or zipped `.xcframework` archive.
pub fn inspect_archive_privacy_manifests(
    archive_bytes: &[u8],
    limits: ZipLimits,
    require_app_manifest: bool,
) -> Result<BundlePrivacyReport, FastlaneError> {
    let zip = SafeZipArchive::open(archive_bytes, limits)?;
    inspect_zip_privacy_manifests(&zip, require_app_manifest)
}

/// Inspect all `PrivacyInfo.xcprivacy` files inside an already-opened `SafeZipArchive`.
pub fn inspect_zip_privacy_manifests(
    zip: &SafeZipArchive<'_>,
    require_app_manifest: bool,
) -> Result<BundlePrivacyReport, FastlaneError> {
    let mut entry_names: Vec<String> = zip
        .entries()
        .iter()
        .filter(|e| e.name == "PrivacyInfo.xcprivacy" || e.name.ends_with("/PrivacyInfo.xcprivacy"))
        .map(|e| e.name.clone())
        .collect();
    entry_names.sort();

    let mut manifests = Vec::new();
    let mut issues = Vec::new();
    let mut app_manifest_present = false;

    for name in entry_names {
        let parts: Vec<&str> = name.split('/').collect();
        if parts.len() == 3
            && parts.first().copied() == Some("Payload")
            && parts.get(1).is_some_and(|p| p.ends_with(".app"))
            && parts.get(2).copied() == Some("PrivacyInfo.xcprivacy")
        {
            app_manifest_present = true;
        }
        let raw = zip.read_entry(&name)?;
        match validate_privacy_manifest_bytes(&raw, &name) {
            Ok(report) => {
                let error_count = report
                    .issues
                    .iter()
                    .filter(|i| i.severity == PrivacyIssueSeverity::Error)
                    .count();
                let warning_count = report
                    .issues
                    .iter()
                    .filter(|i| i.severity == PrivacyIssueSeverity::Warning)
                    .count();
                for iss in &report.issues {
                    issues.push(iss.clone());
                }
                manifests.push(EmbeddedPrivacyManifest {
                    archive_entry: name,
                    format: report.manifest.format,
                    valid: report.valid,
                    tracking: report.manifest.tracking,
                    tracking_domains: report.manifest.tracking_domains,
                    accessed_api_types: report.manifest.accessed_api_types,
                    collected_data_count: report.manifest.collected_data_types.len(),
                    error_count,
                    warning_count,
                    issues: report.issues,
                });
            }
            Err(err) => {
                let iss = PrivacyManifestIssue {
                    severity: PrivacyIssueSeverity::Error,
                    code: "PRIVACY_MANIFEST_PARSE_ERROR".to_string(),
                    path: name.clone(),
                    message: format!("failed parsing {name}: {err}"),
                };
                issues.push(iss.clone());
                manifests.push(EmbeddedPrivacyManifest {
                    archive_entry: name,
                    format: PlistFormat::Xml,
                    valid: false,
                    tracking: None,
                    tracking_domains: Vec::new(),
                    accessed_api_types: Vec::new(),
                    collected_data_count: 0,
                    error_count: 1,
                    warning_count: 0,
                    issues: vec![iss],
                });
            }
        }
    }

    if require_app_manifest && !app_manifest_present {
        issues.push(PrivacyManifestIssue {
            severity: PrivacyIssueSeverity::Error,
            code: "PRIVACY_MANIFEST_MISSING_APP".to_string(),
            path: "Payload/*.app/PrivacyInfo.xcprivacy".to_string(),
            message: "app bundle is missing top-level PrivacyInfo.xcprivacy".to_string(),
        });
    }

    let valid = !issues
        .iter()
        .any(|i| i.severity == PrivacyIssueSeverity::Error);

    Ok(BundlePrivacyReport {
        valid,
        app_manifest_present,
        manifests,
        issues,
    })
}

/// Inspect a `.xcframework` directory on disk for all `PrivacyInfo.xcprivacy` manifests.
pub fn inspect_xcframework_dir_privacy_manifests(
    xcframework_dir: &Path,
) -> Result<BundlePrivacyReport, FastlaneError> {
    let mut found_files = Vec::new();
    collect_privacy_files_recursive(xcframework_dir, xcframework_dir, 0, &mut found_files)?;
    found_files.sort();

    let mut manifests = Vec::new();
    let mut issues = Vec::new();

    for (rel, full) in found_files {
        let raw = fs::read(&full)?;
        let report = validate_privacy_manifest_bytes(&raw, &rel)?;
        let error_count = report
            .issues
            .iter()
            .filter(|i| i.severity == PrivacyIssueSeverity::Error)
            .count();
        let warning_count = report
            .issues
            .iter()
            .filter(|i| i.severity == PrivacyIssueSeverity::Warning)
            .count();
        issues.extend(report.issues.clone());
        manifests.push(EmbeddedPrivacyManifest {
            archive_entry: rel,
            format: report.manifest.format,
            valid: report.valid,
            tracking: report.manifest.tracking,
            tracking_domains: report.manifest.tracking_domains,
            accessed_api_types: report.manifest.accessed_api_types,
            collected_data_count: report.manifest.collected_data_types.len(),
            error_count,
            warning_count,
            issues: report.issues,
        });
    }

    if manifests.is_empty() {
        issues.push(PrivacyManifestIssue {
            severity: PrivacyIssueSeverity::Warning,
            code: "PRIVACY_MANIFEST_NOT_FOUND".to_string(),
            path: xcframework_dir.display().to_string(),
            message: "no PrivacyInfo.xcprivacy found inside .xcframework".to_string(),
        });
    }

    let valid = !issues
        .iter()
        .any(|i| i.severity == PrivacyIssueSeverity::Error);

    Ok(BundlePrivacyReport {
        valid,
        app_manifest_present: !manifests.is_empty(),
        manifests,
        issues,
    })
}

fn collect_privacy_files_recursive(
    root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<(String, std::path::PathBuf)>,
) -> Result<(), FastlaneError> {
    if depth > 12 {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_privacy_files_recursive(root, &path, depth + 1, out)?;
        } else if path.file_name().and_then(|s| s.to_str()) == Some("PrivacyInfo.xcprivacy") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

fn validate_privacy_manifest_dict(
    format: PlistFormat,
    dict: &BTreeMap<String, PlistValue>,
    source_path: &str,
) -> PrivacyManifestReport {
    let mut issues = Vec::new();
    let mut unknown_top_level_keys = Vec::new();

    for key in dict.keys() {
        if !matches!(
            key.as_str(),
            "NSPrivacyTracking"
                | "NSPrivacyTrackingDomains"
                | "NSPrivacyCollectedDataTypes"
                | "NSPrivacyAccessedAPITypes"
        ) {
            unknown_top_level_keys.push(key.clone());
            issues.push(PrivacyManifestIssue {
                severity: PrivacyIssueSeverity::Warning,
                code: "PRIVACY_UNKNOWN_TOP_LEVEL_KEY".to_string(),
                path: source_path.to_string(),
                message: format!("unrecognized top-level key '{key}' in PrivacyInfo.xcprivacy"),
            });
        }
    }

    // 1. NSPrivacyTracking
    let tracking = match dict.get("NSPrivacyTracking") {
        Some(PlistValue::Bool(b)) => Some(*b),
        Some(_) => {
            issues.push(PrivacyManifestIssue {
                severity: PrivacyIssueSeverity::Error,
                code: "PRIVACY_INVALID_TRACKING_TYPE".to_string(),
                path: source_path.to_string(),
                message: "NSPrivacyTracking must be a boolean (<true/> or <false/>)".to_string(),
            });
            None
        }
        None => {
            issues.push(PrivacyManifestIssue {
                severity: PrivacyIssueSeverity::Warning,
                code: "PRIVACY_MISSING_TRACKING_KEY".to_string(),
                path: source_path.to_string(),
                message: "NSPrivacyTracking key is missing (recommended to set explicitly)"
                    .to_string(),
            });
            None
        }
    };

    // 2. NSPrivacyTrackingDomains
    let mut tracking_domains = Vec::new();
    let mut seen_domains = BTreeSet::new();
    match dict.get("NSPrivacyTrackingDomains") {
        Some(PlistValue::Array(items)) => {
            for (idx, item) in items.iter().enumerate() {
                match item {
                    PlistValue::String(domain) => {
                        let trimmed = domain.trim();
                        if !is_valid_tracking_domain(trimmed) {
                            issues.push(PrivacyManifestIssue {
                                severity: PrivacyIssueSeverity::Error,
                                code: "PRIVACY_INVALID_TRACKING_DOMAIN".to_string(),
                                path: source_path.to_string(),
                                message: format!(
                                    "NSPrivacyTrackingDomains[{idx}] '{domain}' must be a bare hostname (no scheme, path, or whitespace)"
                                ),
                            });
                        } else if !seen_domains.insert(trimmed.to_ascii_lowercase()) {
                            issues.push(PrivacyManifestIssue {
                                severity: PrivacyIssueSeverity::Warning,
                                code: "PRIVACY_DUPLICATE_TRACKING_DOMAIN".to_string(),
                                path: source_path.to_string(),
                                message: format!("duplicate tracking domain '{trimmed}'"),
                            });
                        }
                        tracking_domains.push(trimmed.to_string());
                    }
                    _ => {
                        issues.push(PrivacyManifestIssue {
                            severity: PrivacyIssueSeverity::Error,
                            code: "PRIVACY_INVALID_TRACKING_DOMAIN_TYPE".to_string(),
                            path: source_path.to_string(),
                            message: format!(
                                "NSPrivacyTrackingDomains[{idx}] must be a string hostname"
                            ),
                        });
                    }
                }
            }
        }
        Some(_) => {
            issues.push(PrivacyManifestIssue {
                severity: PrivacyIssueSeverity::Error,
                code: "PRIVACY_INVALID_TRACKING_DOMAINS_TYPE".to_string(),
                path: source_path.to_string(),
                message: "NSPrivacyTrackingDomains must be an array of domain strings".to_string(),
            });
        }
        None => {}
    }

    if tracking == Some(true) && tracking_domains.is_empty() {
        issues.push(PrivacyManifestIssue {
            severity: PrivacyIssueSeverity::Error,
            code: "PRIVACY_TRACKING_MISSING_DOMAINS".to_string(),
            path: source_path.to_string(),
            message: "NSPrivacyTracking is true but NSPrivacyTrackingDomains is empty".to_string(),
        });
    }

    // 3. NSPrivacyAccessedAPITypes (Required Reason APIs — ITMS-91053 / ITMS-91056)
    let mut accessed_api_types = Vec::new();
    let mut seen_categories = BTreeSet::new();
    match dict.get("NSPrivacyAccessedAPITypes") {
        Some(PlistValue::Array(items)) => {
            for (idx, item) in items.iter().enumerate() {
                let Some(entry_dict) = item.as_dict() else {
                    issues.push(PrivacyManifestIssue {
                        severity: PrivacyIssueSeverity::Error,
                        code: "PRIVACY_INVALID_API_ENTRY".to_string(),
                        path: source_path.to_string(),
                        message: format!("NSPrivacyAccessedAPITypes[{idx}] must be a dictionary"),
                    });
                    continue;
                };

                let api_type = match entry_dict.get("NSPrivacyAccessedAPIType") {
                    Some(PlistValue::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
                    _ => {
                        issues.push(PrivacyManifestIssue {
                            severity: PrivacyIssueSeverity::Error,
                            code: "PRIVACY_MISSING_API_CATEGORY".to_string(),
                            path: source_path.to_string(),
                            message: format!(
                                "NSPrivacyAccessedAPITypes[{idx}] is missing NSPrivacyAccessedAPIType string"
                            ),
                        });
                        continue;
                    }
                };

                if !seen_categories.insert(api_type.clone()) {
                    issues.push(PrivacyManifestIssue {
                        severity: PrivacyIssueSeverity::Warning,
                        code: "PRIVACY_DUPLICATE_API_CATEGORY".to_string(),
                        path: source_path.to_string(),
                        message: format!("duplicate Required Reason API category '{api_type}'"),
                    });
                }

                let allowed_codes = allowed_reasons_for_api_category(&api_type);
                if allowed_codes.is_none() {
                    issues.push(PrivacyManifestIssue {
                        severity: PrivacyIssueSeverity::Error,
                        code: "PRIVACY_UNKNOWN_API_CATEGORY".to_string(),
                        path: source_path.to_string(),
                        message: format!(
                            "unknown Required Reason API category '{api_type}' (ITMS-91053)"
                        ),
                    });
                }

                let mut reasons = Vec::new();
                let mut seen_reasons = BTreeSet::new();
                match entry_dict.get("NSPrivacyAccessedAPITypeReasons") {
                    Some(PlistValue::Array(reason_vals)) => {
                        if reason_vals.is_empty() {
                            issues.push(PrivacyManifestIssue {
                                severity: PrivacyIssueSeverity::Error,
                                code: "PRIVACY_EMPTY_API_REASONS".to_string(),
                                path: source_path.to_string(),
                                message: format!(
                                    "NSPrivacyAccessedAPITypeReasons for '{api_type}' must not be empty (ITMS-91053)"
                                ),
                            });
                        }
                        for (r_idx, rv) in reason_vals.iter().enumerate() {
                            match rv {
                                PlistValue::String(code_raw) => {
                                    let code = code_raw.trim().to_string();
                                    if !seen_reasons.insert(code.clone()) {
                                        issues.push(PrivacyManifestIssue {
                                            severity: PrivacyIssueSeverity::Warning,
                                            code: "PRIVACY_DUPLICATE_REASON_CODE".to_string(),
                                            path: source_path.to_string(),
                                            message: format!(
                                                "duplicate reason code '{code}' for '{api_type}'"
                                            ),
                                        });
                                    }
                                    if let Some(allowed) = allowed_codes {
                                        if !allowed.contains(&code.as_str()) {
                                            let hint = if let Some(other_cat) =
                                                category_for_reason_code(&code)
                                            {
                                                format!(" (code '{code}' belongs to {other_cat})")
                                            } else {
                                                String::new()
                                            };
                                            issues.push(PrivacyManifestIssue {
                                                severity: PrivacyIssueSeverity::Error,
                                                code: "PRIVACY_INVALID_REASON_CODE".to_string(),
                                                path: source_path.to_string(),
                                                message: format!(
                                                    "invalid reason code '{code}' for '{api_type}'{hint}; allowed: {}",
                                                    allowed.join(", ")
                                                ),
                                            });
                                        }
                                    }
                                    reasons.push(code);
                                }
                                _ => {
                                    issues.push(PrivacyManifestIssue {
                                        severity: PrivacyIssueSeverity::Error,
                                        code: "PRIVACY_INVALID_REASON_TYPE".to_string(),
                                        path: source_path.to_string(),
                                        message: format!(
                                            "NSPrivacyAccessedAPITypeReasons[{r_idx}] for '{api_type}' must be a string"
                                        ),
                                    });
                                }
                            }
                        }
                    }
                    None => {
                        issues.push(PrivacyManifestIssue {
                            severity: PrivacyIssueSeverity::Error,
                            code: "PRIVACY_MISSING_API_REASONS".to_string(),
                            path: source_path.to_string(),
                            message: format!(
                                "missing NSPrivacyAccessedAPITypeReasons array for '{api_type}' (ITMS-91053)"
                            ),
                        });
                    }
                    Some(_) => {
                        issues.push(PrivacyManifestIssue {
                            severity: PrivacyIssueSeverity::Error,
                            code: "PRIVACY_INVALID_API_REASONS_TYPE".to_string(),
                            path: source_path.to_string(),
                            message: format!(
                                "NSPrivacyAccessedAPITypeReasons for '{api_type}' must be an array of strings"
                            ),
                        });
                    }
                }

                accessed_api_types.push(AccessedApiEntry { api_type, reasons });
            }
        }
        Some(_) => {
            issues.push(PrivacyManifestIssue {
                severity: PrivacyIssueSeverity::Error,
                code: "PRIVACY_INVALID_API_TYPES_ARRAY".to_string(),
                path: source_path.to_string(),
                message: "NSPrivacyAccessedAPITypes must be an array of dictionaries".to_string(),
            });
        }
        None => {}
    }

    // 4. NSPrivacyCollectedDataTypes
    let mut collected_data_types = Vec::new();
    match dict.get("NSPrivacyCollectedDataTypes") {
        Some(PlistValue::Array(items)) => {
            for (idx, item) in items.iter().enumerate() {
                let Some(entry_dict) = item.as_dict() else {
                    issues.push(PrivacyManifestIssue {
                        severity: PrivacyIssueSeverity::Error,
                        code: "PRIVACY_INVALID_DATA_ENTRY".to_string(),
                        path: source_path.to_string(),
                        message: format!("NSPrivacyCollectedDataTypes[{idx}] must be a dictionary"),
                    });
                    continue;
                };

                let data_type = match entry_dict.get("NSPrivacyCollectedDataType") {
                    Some(PlistValue::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
                    _ => {
                        issues.push(PrivacyManifestIssue {
                            severity: PrivacyIssueSeverity::Error,
                            code: "PRIVACY_MISSING_DATA_TYPE".to_string(),
                            path: source_path.to_string(),
                            message: format!(
                                "NSPrivacyCollectedDataTypes[{idx}] is missing NSPrivacyCollectedDataType"
                            ),
                        });
                        continue;
                    }
                };

                if !OFFICIAL_COLLECTED_DATA_TYPES.contains(&data_type.as_str()) {
                    issues.push(PrivacyManifestIssue {
                        severity: PrivacyIssueSeverity::Warning,
                        code: "PRIVACY_UNKNOWN_DATA_TYPE".to_string(),
                        path: source_path.to_string(),
                        message: format!("unrecognized NSPrivacyCollectedDataType '{data_type}'"),
                    });
                }

                let linked = entry_dict
                    .get("NSPrivacyCollectedDataTypeLinked")
                    .and_then(PlistValue::as_bool);
                if linked.is_none() {
                    issues.push(PrivacyManifestIssue {
                        severity: PrivacyIssueSeverity::Error,
                        code: "PRIVACY_MISSING_DATA_LINKED".to_string(),
                        path: source_path.to_string(),
                        message: format!(
                            "NSPrivacyCollectedDataTypes[{idx}] ('{data_type}') missing boolean NSPrivacyCollectedDataTypeLinked"
                        ),
                    });
                }

                let data_tracking = entry_dict
                    .get("NSPrivacyCollectedDataTypeTracking")
                    .and_then(PlistValue::as_bool);
                if data_tracking.is_none() {
                    issues.push(PrivacyManifestIssue {
                        severity: PrivacyIssueSeverity::Error,
                        code: "PRIVACY_MISSING_DATA_TRACKING".to_string(),
                        path: source_path.to_string(),
                        message: format!(
                            "NSPrivacyCollectedDataTypes[{idx}] ('{data_type}') missing boolean NSPrivacyCollectedDataTypeTracking"
                        ),
                    });
                }

                let mut purposes = Vec::new();
                match entry_dict.get("NSPrivacyCollectedDataTypePurposes") {
                    Some(PlistValue::Array(p_vals)) => {
                        if p_vals.is_empty() {
                            issues.push(PrivacyManifestIssue {
                                severity: PrivacyIssueSeverity::Error,
                                code: "PRIVACY_EMPTY_DATA_PURPOSES".to_string(),
                                path: source_path.to_string(),
                                message: format!(
                                    "NSPrivacyCollectedDataTypes[{idx}] ('{data_type}') must declare at least one purpose"
                                ),
                            });
                        }
                        for pv in p_vals {
                            if let PlistValue::String(ps) = pv {
                                let trimmed = ps.trim().to_string();
                                if !OFFICIAL_COLLECTED_DATA_PURPOSES.contains(&trimmed.as_str()) {
                                    issues.push(PrivacyManifestIssue {
                                        severity: PrivacyIssueSeverity::Warning,
                                        code: "PRIVACY_UNKNOWN_DATA_PURPOSE".to_string(),
                                        path: source_path.to_string(),
                                        message: format!(
                                            "unrecognized NSPrivacyCollectedDataTypePurpose '{trimmed}'"
                                        ),
                                    });
                                }
                                purposes.push(trimmed);
                            }
                        }
                    }
                    _ => {
                        issues.push(PrivacyManifestIssue {
                            severity: PrivacyIssueSeverity::Error,
                            code: "PRIVACY_MISSING_DATA_PURPOSES".to_string(),
                            path: source_path.to_string(),
                            message: format!(
                                "NSPrivacyCollectedDataTypes[{idx}] ('{data_type}') missing NSPrivacyCollectedDataTypePurposes array"
                            ),
                        });
                    }
                }

                collected_data_types.push(CollectedDataEntry {
                    data_type,
                    linked,
                    tracking: data_tracking,
                    purposes,
                });
            }
        }
        Some(_) => {
            issues.push(PrivacyManifestIssue {
                severity: PrivacyIssueSeverity::Error,
                code: "PRIVACY_INVALID_DATA_TYPES_ARRAY".to_string(),
                path: source_path.to_string(),
                message: "NSPrivacyCollectedDataTypes must be an array of dictionaries".to_string(),
            });
        }
        None => {}
    }

    let valid = !issues
        .iter()
        .any(|i| i.severity == PrivacyIssueSeverity::Error);

    PrivacyManifestReport {
        valid,
        source_path: source_path.to_string(),
        manifest: PrivacyManifest {
            format,
            tracking,
            tracking_domains,
            accessed_api_types,
            collected_data_types,
            unknown_top_level_keys,
        },
        issues,
    }
}

fn is_valid_tracking_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    if domain.contains("://")
        || domain.contains('/')
        || domain.contains('?')
        || domain.contains('#')
        || domain.bytes().any(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

use crate::bplist::{parse_plist_bytes, PlistFormat};
use crate::deliver_preflight::{inspect_image_header, ImageFormat};
use crate::error::FastlaneError;
use crate::match_vault::{
    parse_mobileprovision, MobileProvision, PlistValue, ProvisioningProfileType,
};
use crate::x509::bundle_id_matches_pattern;
use crate::zip::{SafeZipArchive, ZipLimits};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// iOS `AppIcon.appiconset` (`Contents.json`) + PNG Deep Validator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IosPreflightSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppIconIssue {
    pub severity: IosPreflightSeverity,
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub itms_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppIconSlotInspection {
    pub idiom: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    pub size: String,
    pub scale: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub expected_width: u32,
    pub expected_height: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_height: Option<u32>,
    pub has_alpha: bool,
    pub is_marketing_1024: bool,
    pub valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppIconValidationReport {
    pub valid: bool,
    pub has_marketing_1024: bool,
    pub marketing_1024_has_alpha: bool,
    pub slots_checked: usize,
    pub slots: Vec<AppIconSlotInspection>,
    pub missing_files: Vec<String>,
    pub unreferenced_files: Vec<String>,
    pub errors: Vec<AppIconIssue>,
    pub warnings: Vec<AppIconIssue>,
}

#[derive(Debug, Deserialize)]
struct AppIconContentsJson {
    #[serde(default)]
    images: Vec<AppIconImageEntry>,
}

#[derive(Debug, Deserialize)]
struct AppIconImageEntry {
    #[serde(default)]
    size: Option<String>,
    #[serde(default)]
    idiom: Option<String>,
    #[serde(default)]
    scale: Option<String>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    platform: Option<String>,
}

/// Parse an Xcode `AppIcon.appiconset` size string (e.g. `"60x60"`, `"83.5x83.5"`, `"1024x1024"`)
/// and scale string (e.g. `"1x"`, `"2x"`, `"3x"`) into exact pixel dimensions `(width, height)`.
pub fn compute_expected_icon_pixels(size: &str, scale: &str) -> Option<(u32, u32)> {
    let (w_str, h_str) = size.trim().split_once('x')?;
    let w_pt = w_str.trim().parse::<f64>().ok()?;
    let h_pt = h_str.trim().parse::<f64>().ok()?;
    if !w_pt.is_finite() || !h_pt.is_finite() || w_pt <= 0.0 || h_pt <= 0.0 {
        return None;
    }
    let scale_clean = scale.trim().trim_end_matches('x').trim_end_matches('X');
    let mult = if scale_clean.is_empty() {
        1.0
    } else {
        scale_clean.parse::<f64>().ok()?
    };
    if !mult.is_finite() || mult <= 0.0 {
        return None;
    }
    let px_w = (w_pt * mult).round();
    let px_h = (h_pt * mult).round();
    if px_w <= 0.0 || px_h <= 0.0 || px_w > 16_384.0 || px_h > 16_384.0 {
        return None;
    }
    Some((px_w as u32, px_h as u32))
}

/// Validate an iOS `AppIcon.appiconset` (`Contents.json` + in-memory map of `filename -> bytes`).
///
/// Checks:
/// - `Contents.json` schema & non-empty `images` array
/// - Exact pixel dimensions matching `size * scale` (including `83.5x83.5@2x = 167x167`)
/// - Mandatory 1024×1024 App Store marketing icon (`ios-marketing` or Xcode 14+ `universal`/`ios` 1024×1024)
/// - Rejects alpha channel / transparency (`ITMS-90717`: RGBA / Grayscale+Alpha / `tRNS` chunk)
/// - Detects missing referenced icon files and unreferenced/orphan image files in `.appiconset`
pub fn validate_appiconset_map(
    contents_json: &str,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<AppIconValidationReport, FastlaneError> {
    let parsed: AppIconContentsJson =
        serde_json::from_str(contents_json).map_err(|e| FastlaneError::AppIconError {
            message: format!("invalid AppIcon.appiconset/Contents.json: {e}"),
        })?;

    let mut errors: Vec<AppIconIssue> = Vec::new();
    let mut warnings: Vec<AppIconIssue> = Vec::new();
    let mut slots: Vec<AppIconSlotInspection> = Vec::new();
    let mut missing_files: BTreeSet<String> = BTreeSet::new();
    let mut referenced_files: BTreeSet<String> = BTreeSet::new();

    if parsed.images.is_empty() {
        errors.push(AppIconIssue {
            severity: IosPreflightSeverity::Error,
            code: "appicon_empty_contents".to_string(),
            itms_code: Some("ITMS-90022".to_string()),
            filename: None,
            message: "AppIcon.appiconset/Contents.json contains no image entries".to_string(),
        });
    }

    let mut has_marketing_1024 = false;
    let mut marketing_1024_has_alpha = false;

    for entry in &parsed.images {
        let idiom = entry.idiom.clone().unwrap_or_else(|| "unknown".to_string());
        let platform = entry.platform.clone();
        let size = entry.size.clone().unwrap_or_default();
        // Xcode 14+ single-size universal 1024x1024 omits `scale` (defaults to 1x)
        let scale = entry.scale.clone().unwrap_or_else(|| "1x".to_string());

        let Some((expected_w, expected_h)) = compute_expected_icon_pixels(&size, &scale) else {
            errors.push(AppIconIssue {
                severity: IosPreflightSeverity::Error,
                code: "appicon_invalid_slot_spec".to_string(),
                itms_code: None,
                filename: entry.filename.clone(),
                message: format!(
                    "invalid AppIcon slot specification idiom='{idiom}' size='{size}' scale='{scale}'"
                ),
            });
            continue;
        };

        let is_ios_slot = matches!(
            idiom.as_str(),
            "iphone" | "ipad" | "ios-marketing" | "universal"
        ) && platform.as_deref().map(|p| p == "ios").unwrap_or(true);

        let is_marketing_1024 = is_ios_slot
            && expected_w == 1024
            && expected_h == 1024
            && (idiom == "ios-marketing"
                || (idiom == "universal" && platform.as_deref() == Some("ios")));

        let Some(ref fname) = entry.filename else {
            // Unassigned slot in Contents.json
            if is_marketing_1024 {
                errors.push(AppIconIssue {
                    severity: IosPreflightSeverity::Error,
                    code: "appicon_marketing_slot_unassigned".to_string(),
                    itms_code: Some("ITMS-90704".to_string()),
                    filename: None,
                    message: format!(
                        "mandatory 1024x1024 App Store marketing icon slot (idiom='{idiom}') has no filename assigned"
                    ),
                });
            } else {
                warnings.push(AppIconIssue {
                    severity: IosPreflightSeverity::Warning,
                    code: "appicon_unassigned_slot".to_string(),
                    itms_code: None,
                    filename: None,
                    message: format!(
                        "AppIcon slot {idiom} {size}@{scale} ({expected_w}x{expected_h}px) has no filename assigned"
                    ),
                });
            }
            slots.push(AppIconSlotInspection {
                idiom,
                platform,
                size,
                scale,
                filename: None,
                expected_width: expected_w,
                expected_height: expected_h,
                actual_width: None,
                actual_height: None,
                has_alpha: false,
                is_marketing_1024,
                valid: !is_marketing_1024,
            });
            continue;
        };

        if fname.contains('/') || fname.contains('\\') || fname.contains("..") {
            errors.push(AppIconIssue {
                severity: IosPreflightSeverity::Error,
                code: "appicon_unsafe_filename".to_string(),
                itms_code: None,
                filename: Some(fname.clone()),
                message: format!(
                    "AppIcon filename '{fname}' must be a plain filename inside AppIcon.appiconset"
                ),
            });
            continue;
        }

        referenced_files.insert(fname.clone());

        let Some(bytes) = files.get(fname) else {
            missing_files.insert(fname.clone());
            errors.push(AppIconIssue {
                severity: IosPreflightSeverity::Error,
                code: "appicon_missing_file".to_string(),
                itms_code: Some("ITMS-90022".to_string()),
                filename: Some(fname.clone()),
                message: format!(
                    "referenced AppIcon file '{fname}' ({idiom} {size}@{scale}, expected {expected_w}x{expected_h}px) is missing"
                ),
            });
            slots.push(AppIconSlotInspection {
                idiom,
                platform,
                size,
                scale,
                filename: Some(fname.clone()),
                expected_width: expected_w,
                expected_height: expected_h,
                actual_width: None,
                actual_height: None,
                has_alpha: false,
                is_marketing_1024,
                valid: false,
            });
            continue;
        };

        let header = match inspect_image_header(bytes) {
            Ok(h) => h,
            Err(e) => {
                errors.push(AppIconIssue {
                    severity: IosPreflightSeverity::Error,
                    code: "appicon_corrupt_image".to_string(),
                    itms_code: Some("ITMS-90023".to_string()),
                    filename: Some(fname.clone()),
                    message: format!("failed inspecting AppIcon '{fname}': {e}"),
                });
                slots.push(AppIconSlotInspection {
                    idiom,
                    platform,
                    size,
                    scale,
                    filename: Some(fname.clone()),
                    expected_width: expected_w,
                    expected_height: expected_h,
                    actual_width: None,
                    actual_height: None,
                    has_alpha: false,
                    is_marketing_1024,
                    valid: false,
                });
                continue;
            }
        };

        let mut slot_valid = true;

        if header.format != ImageFormat::Png {
            slot_valid = false;
            errors.push(AppIconIssue {
                severity: IosPreflightSeverity::Error,
                code: "appicon_not_png".to_string(),
                itms_code: Some("ITMS-90023".to_string()),
                filename: Some(fname.clone()),
                message: format!(
                    "AppIcon '{fname}' must be a PNG file (detected {:?})",
                    header.format
                ),
            });
        }

        if header.width != header.height {
            slot_valid = false;
            errors.push(AppIconIssue {
                severity: IosPreflightSeverity::Error,
                code: "appicon_non_square".to_string(),
                itms_code: Some("ITMS-90023".to_string()),
                filename: Some(fname.clone()),
                message: format!(
                    "AppIcon '{fname}' must be square, got {}x{}px",
                    header.width, header.height
                ),
            });
        }

        if header.width != expected_w || header.height != expected_h {
            slot_valid = false;
            errors.push(AppIconIssue {
                severity: IosPreflightSeverity::Error,
                code: "appicon_dimension_mismatch".to_string(),
                itms_code: Some("ITMS-90023".to_string()),
                filename: Some(fname.clone()),
                message: format!(
                    "AppIcon '{fname}' ({idiom} {size}@{scale}) has dimensions {}x{}px, expected {expected_w}x{expected_h}px",
                    header.width, header.height
                ),
            });
        }

        if header.has_alpha && is_ios_slot {
            slot_valid = false;
            if is_marketing_1024 {
                marketing_1024_has_alpha = true;
            }
            errors.push(AppIconIssue {
                severity: IosPreflightSeverity::Error,
                code: "appicon_alpha_channel_rejected".to_string(),
                itms_code: Some("ITMS-90717".to_string()),
                filename: Some(fname.clone()),
                message: format!(
                    "ITMS-90717: iOS AppIcon '{fname}' ({}x{}px) contains an alpha channel or transparency — App Store Connect requires opaque RGB PNG icons",
                    header.width, header.height
                ),
            });
        }

        if is_marketing_1024
            && header.format == ImageFormat::Png
            && header.width == 1024
            && header.height == 1024
        {
            has_marketing_1024 = true;
        }

        slots.push(AppIconSlotInspection {
            idiom,
            platform,
            size,
            scale,
            filename: Some(fname.clone()),
            expected_width: expected_w,
            expected_height: expected_h,
            actual_width: Some(header.width),
            actual_height: Some(header.height),
            has_alpha: header.has_alpha,
            is_marketing_1024,
            valid: slot_valid,
        });
    }

    if !has_marketing_1024 {
        errors.push(AppIconIssue {
            severity: IosPreflightSeverity::Error,
            code: "appicon_missing_marketing_1024".to_string(),
            itms_code: Some("ITMS-90704".to_string()),
            filename: None,
            message: "ITMS-90704: AppIcon.appiconset is missing a valid 1024x1024 App Store marketing icon (ios-marketing or universal iOS 1024x1024 PNG)".to_string(),
        });
    }

    let mut unreferenced_files = Vec::new();
    for fname in files.keys() {
        if fname == "Contents.json" || fname.starts_with('.') {
            continue;
        }
        if !referenced_files.contains(fname) {
            unreferenced_files.push(fname.clone());
            warnings.push(AppIconIssue {
                severity: IosPreflightSeverity::Warning,
                code: "appicon_unreferenced_file".to_string(),
                itms_code: None,
                filename: Some(fname.clone()),
                message: format!(
                    "orphan file '{fname}' in AppIcon.appiconset is not referenced by Contents.json"
                ),
            });
        }
    }

    Ok(AppIconValidationReport {
        valid: errors.is_empty(),
        has_marketing_1024,
        marketing_1024_has_alpha,
        slots_checked: slots.len(),
        slots,
        missing_files: missing_files.into_iter().collect(),
        unreferenced_files,
        errors,
        warnings,
    })
}

/// Validate an `AppIcon.appiconset` directory on disk.
pub fn validate_appiconset_dir(dir: &Path) -> Result<AppIconValidationReport, FastlaneError> {
    let contents_path = dir.join("Contents.json");
    let contents_json =
        fs::read_to_string(&contents_path).map_err(|e| FastlaneError::AppIconError {
            message: format!("failed reading {}: {e}", contents_path.display()),
        })?;

    let mut files = BTreeMap::new();
    let entries = fs::read_dir(dir).map_err(|e| FastlaneError::AppIconError {
        message: format!("failed reading directory {}: {e}", dir.display()),
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| FastlaneError::AppIconError {
            message: format!("failed reading directory entry in {}: {e}", dir.display()),
        })?;
        let path = entry.path();
        if path.is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name == "Contents.json" || name.starts_with('.') {
                    continue;
                }
                let bytes = fs::read(&path).map_err(|e| FastlaneError::AppIconError {
                    message: format!("failed reading {}: {e}", path.display()),
                })?;
                files.insert(name.to_string(), bytes);
            }
        }
    }

    validate_appiconset_map(&contents_json, &files)
}

// ---------------------------------------------------------------------------
// iOS `.entitlements` vs `.mobileprovision` Deep Validator (ITMS-90046 / ITMS-90163)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntitlementIssue {
    pub severity: IosPreflightSeverity,
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub itms_code: Option<String>,
    pub key: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntitlementsVerifyOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_bundle_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntitlementsValidationReport {
    pub valid: bool,
    pub profile_name: String,
    pub profile_type: ProvisioningProfileType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub checked_keys: Vec<String>,
    pub errors: Vec<EntitlementIssue>,
    pub warnings: Vec<EntitlementIssue>,
}

/// Parse an iOS `.entitlements` plist (XML or binary `bplist00`) into a sorted key-value map.
pub fn parse_entitlements_bytes(
    bytes: &[u8],
) -> Result<BTreeMap<String, PlistValue>, FastlaneError> {
    let (_, value) = parse_plist_bytes(bytes).map_err(|e| FastlaneError::EntitlementsError {
        message: format!("failed parsing .entitlements plist: {e}"),
    })?;
    match value {
        PlistValue::Dict(map) => Ok(map),
        _ => Err(FastlaneError::EntitlementsError {
            message: ".entitlements plist root must be a <dict>".to_string(),
        }),
    }
}

/// Validate an app's `.entitlements` plist bytes (XML or `bplist00`) against a parsed
/// `.mobileprovision` profile, catching App Store Connect `ITMS-90046` and `ITMS-90163`
/// code signing entitlement rejections offline in milliseconds.
pub fn validate_entitlements_against_profile(
    entitlements_bytes: &[u8],
    profile: &MobileProvision,
    opts: &EntitlementsVerifyOptions,
) -> Result<EntitlementsValidationReport, FastlaneError> {
    let app_ents = parse_entitlements_bytes(entitlements_bytes)?;
    Ok(validate_entitlements_map(&app_ents, profile, opts))
}

/// Validate a parsed entitlements map against a `MobileProvision`.
pub fn validate_entitlements_map(
    app_ents: &BTreeMap<String, PlistValue>,
    profile: &MobileProvision,
    opts: &EntitlementsVerifyOptions,
) -> EntitlementsValidationReport {
    let mut errors: Vec<EntitlementIssue> = Vec::new();
    let mut warnings: Vec<EntitlementIssue> = Vec::new();
    let checked_keys: Vec<String> = app_ents.keys().cloned().collect();

    let team_id = profile
        .entitlements
        .get("com.apple.developer.team-identifier")
        .and_then(PlistValue::as_str)
        .map(String::from)
        .or_else(|| profile.team_identifier.first().cloned());

    let app_id_prefix = profile
        .entitlements
        .get("application-identifier")
        .and_then(PlistValue::as_str)
        .and_then(|s| s.split_once('.').map(|(prefix, _)| format!("{prefix}.")))
        .or_else(|| team_id.as_ref().map(|t| format!("{t}.")));

    for (key, requested_val) in app_ents {
        match key.as_str() {
            "aps-environment" => {
                validate_aps_environment(requested_val, profile, &mut errors);
            }
            "com.apple.developer.associated-domains" => {
                validate_associated_domains(requested_val, profile, &mut errors);
            }
            "com.apple.security.application-groups" => {
                validate_application_groups(requested_val, profile, &mut errors);
            }
            "keychain-access-groups" => {
                validate_keychain_access_groups(
                    requested_val,
                    profile,
                    app_id_prefix.as_deref(),
                    opts.expected_bundle_id.as_deref(),
                    &mut errors,
                );
            }
            "get-task-allow" => {
                validate_get_task_allow(requested_val, profile, &mut errors);
            }
            "application-identifier" => {
                validate_application_identifier(
                    requested_val,
                    profile,
                    app_id_prefix.as_deref(),
                    opts.expected_bundle_id.as_deref(),
                    &mut errors,
                );
            }
            "com.apple.developer.team-identifier" => {
                if let Some(req_team) = requested_val.as_str() {
                    if let Some(ref prof_team) = team_id {
                        if req_team != prof_team {
                            errors.push(EntitlementIssue {
                                severity: IosPreflightSeverity::Error,
                                code: "entitlement_team_id_mismatch".to_string(),
                                itms_code: Some("ITMS-90046".to_string()),
                                key: key.clone(),
                                message: format!(
                                    "ITMS-90046: entitlement com.apple.developer.team-identifier '{req_team}' does not match profile team '{prof_team}'"
                                ),
                            });
                        }
                    }
                }
            }
            _ => {
                validate_generic_entitlement(
                    key,
                    requested_val,
                    profile,
                    &mut errors,
                    &mut warnings,
                );
            }
        }
    }

    EntitlementsValidationReport {
        valid: errors.is_empty(),
        profile_name: profile.name.clone(),
        profile_type: profile.profile_type,
        team_id,
        checked_keys,
        errors,
        warnings,
    }
}

fn validate_aps_environment(
    requested_val: &PlistValue,
    profile: &MobileProvision,
    errors: &mut Vec<EntitlementIssue>,
) {
    let Some(req_env) = requested_val.as_str() else {
        errors.push(EntitlementIssue {
            severity: IosPreflightSeverity::Error,
            code: "entitlement_aps_invalid_type".to_string(),
            itms_code: Some("ITMS-90163".to_string()),
            key: "aps-environment".to_string(),
            message: "ITMS-90163: aps-environment entitlement must be a string ('development' or 'production')".to_string(),
        });
        return;
    };

    if req_env != "development" && req_env != "production" {
        errors.push(EntitlementIssue {
            severity: IosPreflightSeverity::Error,
            code: "entitlement_aps_invalid_value".to_string(),
            itms_code: Some("ITMS-90163".to_string()),
            key: "aps-environment".to_string(),
            message: format!(
                "ITMS-90163: invalid aps-environment value '{req_env}' (expected 'development' or 'production')"
            ),
        });
        return;
    }

    if profile.profile_type == ProvisioningProfileType::AppStore && req_env != "production" {
        errors.push(EntitlementIssue {
            severity: IosPreflightSeverity::Error,
            code: "entitlement_aps_invalid_for_appstore".to_string(),
            itms_code: Some("ITMS-90046".to_string()),
            key: "aps-environment".to_string(),
            message: format!(
                "ITMS-90046: App Store provisioning profile requires aps-environment='production', but .entitlements specifies '{req_env}'"
            ),
        });
    }

    match profile
        .entitlements
        .get("aps-environment")
        .and_then(PlistValue::as_str)
    {
        Some(allowed) if allowed == req_env => {}
        Some(allowed) => {
            errors.push(EntitlementIssue {
                severity: IosPreflightSeverity::Error,
                code: "entitlement_aps_environment_mismatch".to_string(),
                itms_code: Some("ITMS-90046".to_string()),
                key: "aps-environment".to_string(),
                message: format!(
                    "ITMS-90046: .entitlements requests aps-environment='{req_env}', but profile '{}' only allows '{allowed}'",
                    profile.name
                ),
            });
        }
        None => {
            errors.push(EntitlementIssue {
                severity: IosPreflightSeverity::Error,
                code: "entitlement_not_in_profile".to_string(),
                itms_code: Some("ITMS-90046".to_string()),
                key: "aps-environment".to_string(),
                message: format!(
                    "ITMS-90046: .entitlements requests aps-environment='{req_env}', which is not enabled in provisioning profile '{}'",
                    profile.name
                ),
            });
        }
    }
}

const VALID_ASSOCIATED_DOMAIN_SERVICES: &[&str] = &[
    "applinks",
    "webcredentials",
    "activitycontinuation",
    "appclips",
    "managedapp",
];

fn validate_associated_domains(
    requested_val: &PlistValue,
    profile: &MobileProvision,
    errors: &mut Vec<EntitlementIssue>,
) {
    let key = "com.apple.developer.associated-domains";
    let Some(req_arr) = requested_val.as_array() else {
        errors.push(EntitlementIssue {
            severity: IosPreflightSeverity::Error,
            code: "entitlement_associated_domains_invalid_type".to_string(),
            itms_code: Some("ITMS-90163".to_string()),
            key: key.to_string(),
            message:
                "ITMS-90163: com.apple.developer.associated-domains must be an array of strings"
                    .to_string(),
        });
        return;
    };

    let allowed_values: Option<Vec<&str>> = profile.entitlements.get(key).and_then(|v| match v {
        PlistValue::Array(arr) => Some(arr.iter().filter_map(PlistValue::as_str).collect()),
        PlistValue::String(s) => Some(vec![s.as_str()]),
        _ => None,
    });

    if allowed_values.is_none() && !req_arr.is_empty() {
        errors.push(EntitlementIssue {
            severity: IosPreflightSeverity::Error,
            code: "entitlement_not_in_profile".to_string(),
            itms_code: Some("ITMS-90046".to_string()),
            key: key.to_string(),
            message: format!(
                "ITMS-90046: .entitlements requests com.apple.developer.associated-domains, which is not enabled in profile '{}'",
                profile.name
            ),
        });
        return;
    }

    let allowed = allowed_values.unwrap_or_default();
    let profile_allows_any = allowed.contains(&"*");

    for item in req_arr {
        let Some(domain) = item.as_str() else {
            errors.push(EntitlementIssue {
                severity: IosPreflightSeverity::Error,
                code: "entitlement_associated_domain_invalid_format".to_string(),
                itms_code: Some("ITMS-90163".to_string()),
                key: key.to_string(),
                message: "ITMS-90163: associated-domains entries must be strings".to_string(),
            });
            continue;
        };

        // Syntax check: `<service>:<host>[?mode=developer]`
        let domain_no_query = domain.split('?').next().unwrap_or(domain);
        let format_ok = domain_no_query
            .split_once(':')
            .map(|(svc, host)| {
                VALID_ASSOCIATED_DOMAIN_SERVICES.contains(&svc)
                    && !host.is_empty()
                    && !host.starts_with("//")
                    && !host.contains('/')
                    && host.contains('.')
            })
            .unwrap_or(false);

        if !format_ok {
            errors.push(EntitlementIssue {
                severity: IosPreflightSeverity::Error,
                code: "entitlement_associated_domain_invalid_format".to_string(),
                itms_code: Some("ITMS-90163".to_string()),
                key: key.to_string(),
                message: format!(
                    "ITMS-90163: invalid associated-domains entry '{domain}' (expected '<service>:<host>', e.g. 'applinks:example.com', without 'https://')"
                ),
            });
            continue;
        }

        if !profile_allows_any
            && !allowed
                .iter()
                .any(|&pat| associated_domain_matches(pat, domain_no_query))
        {
            errors.push(EntitlementIssue {
                severity: IosPreflightSeverity::Error,
                code: "entitlement_associated_domain_not_allowed".to_string(),
                itms_code: Some("ITMS-90046".to_string()),
                key: key.to_string(),
                message: format!(
                    "ITMS-90046: associated domain '{domain}' is not permitted by profile '{}' (allowed: {:?})",
                    profile.name, allowed
                ),
            });
        }
    }
}

fn associated_domain_matches(pattern: &str, requested: &str) -> bool {
    if pattern == "*" || pattern == requested {
        return true;
    }
    let Some((p_svc, p_host)) = pattern.split_once(':') else {
        return false;
    };
    let Some((r_svc, r_host)) = requested.split_once(':') else {
        return false;
    };
    if p_svc != r_svc {
        return false;
    }
    if let Some(suffix) = p_host.strip_prefix("*.") {
        r_host.ends_with(&format!(".{suffix}")) && r_host.len() > suffix.len() + 1
    } else {
        p_host == r_host
    }
}

fn validate_application_groups(
    requested_val: &PlistValue,
    profile: &MobileProvision,
    errors: &mut Vec<EntitlementIssue>,
) {
    let key = "com.apple.security.application-groups";
    let Some(req_arr) = requested_val.as_array() else {
        errors.push(EntitlementIssue {
            severity: IosPreflightSeverity::Error,
            code: "entitlement_app_groups_invalid_type".to_string(),
            itms_code: Some("ITMS-90163".to_string()),
            key: key.to_string(),
            message:
                "ITMS-90163: com.apple.security.application-groups must be an array of strings"
                    .to_string(),
        });
        return;
    };

    let allowed: Vec<&str> = profile
        .entitlements
        .get(key)
        .and_then(PlistValue::as_array)
        .map(|arr| arr.iter().filter_map(PlistValue::as_str).collect())
        .unwrap_or_default();

    if allowed.is_empty() && !req_arr.is_empty() {
        errors.push(EntitlementIssue {
            severity: IosPreflightSeverity::Error,
            code: "entitlement_app_group_not_in_profile".to_string(),
            itms_code: Some("ITMS-90046".to_string()),
            key: key.to_string(),
            message: format!(
                "ITMS-90046: .entitlements requests com.apple.security.application-groups, which is not enabled in profile '{}'",
                profile.name
            ),
        });
        return;
    }

    let allows_any = allowed.contains(&"*");

    for item in req_arr {
        let Some(group) = item.as_str() else {
            errors.push(EntitlementIssue {
                severity: IosPreflightSeverity::Error,
                code: "entitlement_app_group_invalid_format".to_string(),
                itms_code: Some("ITMS-90163".to_string()),
                key: key.to_string(),
                message: "ITMS-90163: application-groups entries must be strings".to_string(),
            });
            continue;
        };
        if !group.starts_with("group.") || group.len() <= "group.".len() {
            errors.push(EntitlementIssue {
                severity: IosPreflightSeverity::Error,
                code: "entitlement_app_group_invalid_format".to_string(),
                itms_code: Some("ITMS-90163".to_string()),
                key: key.to_string(),
                message: format!(
                    "ITMS-90163: application group identifier '{group}' must begin with 'group.'"
                ),
            });
            continue;
        }
        if !allows_any && !allowed.contains(&group) {
            errors.push(EntitlementIssue {
                severity: IosPreflightSeverity::Error,
                code: "entitlement_app_group_not_in_profile".to_string(),
                itms_code: Some("ITMS-90046".to_string()),
                key: key.to_string(),
                message: format!(
                    "ITMS-90046: application group '{group}' is not provisioned in profile '{}' (allowed: {:?})",
                    profile.name, allowed
                ),
            });
        }
    }
}

fn expand_xcode_entitlement_vars(
    raw: &str,
    app_id_prefix: Option<&str>,
    bundle_id: Option<&str>,
) -> String {
    let mut out = raw.to_string();
    if let Some(prefix) = app_id_prefix {
        out = out
            .replace("$(AppIdentifierPrefix)", prefix)
            .replace("$(TeamIdentifierPrefix)", prefix);
    }
    if let Some(bid) = bundle_id {
        out = out.replace("$(PRODUCT_BUNDLE_IDENTIFIER)", bid);
    }
    out
}

fn validate_keychain_access_groups(
    requested_val: &PlistValue,
    profile: &MobileProvision,
    app_id_prefix: Option<&str>,
    bundle_id: Option<&str>,
    errors: &mut Vec<EntitlementIssue>,
) {
    let key = "keychain-access-groups";
    let Some(req_arr) = requested_val.as_array() else {
        errors.push(EntitlementIssue {
            severity: IosPreflightSeverity::Error,
            code: "entitlement_keychain_invalid_type".to_string(),
            itms_code: Some("ITMS-90163".to_string()),
            key: key.to_string(),
            message: "ITMS-90163: keychain-access-groups must be an array of strings".to_string(),
        });
        return;
    };

    let allowed: Vec<&str> = profile
        .entitlements
        .get(key)
        .and_then(PlistValue::as_array)
        .map(|arr| arr.iter().filter_map(PlistValue::as_str).collect())
        .unwrap_or_default();

    if allowed.is_empty() && !req_arr.is_empty() {
        errors.push(EntitlementIssue {
            severity: IosPreflightSeverity::Error,
            code: "entitlement_keychain_group_not_in_profile".to_string(),
            itms_code: Some("ITMS-90046".to_string()),
            key: key.to_string(),
            message: format!(
                "ITMS-90046: .entitlements requests keychain-access-groups, which is absent in profile '{}'",
                profile.name
            ),
        });
        return;
    }

    for item in req_arr {
        let Some(raw_group) = item.as_str() else {
            continue;
        };
        let resolved = expand_xcode_entitlement_vars(raw_group, app_id_prefix, bundle_id);
        let matched = allowed
            .iter()
            .any(|&pat| bundle_id_matches_pattern(pat, &resolved));
        if !matched {
            errors.push(EntitlementIssue {
                severity: IosPreflightSeverity::Error,
                code: "entitlement_keychain_group_not_in_profile".to_string(),
                itms_code: Some("ITMS-90046".to_string()),
                key: key.to_string(),
                message: format!(
                    "ITMS-90046: keychain-access-group '{raw_group}' (resolved: '{resolved}') does not match profile '{}' allowed patterns {:?}",
                    profile.name, allowed
                ),
            });
        }
    }
}

fn validate_get_task_allow(
    requested_val: &PlistValue,
    profile: &MobileProvision,
    errors: &mut Vec<EntitlementIssue>,
) {
    let key = "get-task-allow";
    let Some(req_bool) = requested_val.as_bool() else {
        errors.push(EntitlementIssue {
            severity: IosPreflightSeverity::Error,
            code: "entitlement_get_task_allow_invalid_type".to_string(),
            itms_code: Some("ITMS-90163".to_string()),
            key: key.to_string(),
            message: "ITMS-90163: get-task-allow entitlement must be a boolean".to_string(),
        });
        return;
    };

    let prof_val = profile
        .entitlements
        .get(key)
        .and_then(PlistValue::as_bool)
        .unwrap_or(false);

    if req_bool && !prof_val {
        errors.push(EntitlementIssue {
            severity: IosPreflightSeverity::Error,
            code: "entitlement_get_task_allow_mismatch".to_string(),
            itms_code: Some("ITMS-90046".to_string()),
            key: key.to_string(),
            message: format!(
                "ITMS-90046: .entitlements sets get-task-allow=true, which is forbidden by {:?} profile '{}'",
                profile.profile_type, profile.name
            ),
        });
    }
}

fn validate_application_identifier(
    requested_val: &PlistValue,
    profile: &MobileProvision,
    app_id_prefix: Option<&str>,
    bundle_id: Option<&str>,
    errors: &mut Vec<EntitlementIssue>,
) {
    let key = "application-identifier";
    let Some(raw_req) = requested_val.as_str() else {
        return;
    };
    let resolved = expand_xcode_entitlement_vars(raw_req, app_id_prefix, bundle_id);
    if let Some(allowed) = profile.entitlements.get(key).and_then(PlistValue::as_str) {
        if !bundle_id_matches_pattern(allowed, &resolved) {
            errors.push(EntitlementIssue {
                severity: IosPreflightSeverity::Error,
                code: "entitlement_application_identifier_mismatch".to_string(),
                itms_code: Some("ITMS-90046".to_string()),
                key: key.to_string(),
                message: format!(
                    "ITMS-90046: application-identifier '{resolved}' does not match profile pattern '{allowed}'"
                ),
            });
        }
    }
}

fn validate_generic_entitlement(
    key: &str,
    requested_val: &PlistValue,
    profile: &MobileProvision,
    errors: &mut Vec<EntitlementIssue>,
    warnings: &mut Vec<EntitlementIssue>,
) {
    let Some(allowed_val) = profile.entitlements.get(key) else {
        errors.push(EntitlementIssue {
            severity: IosPreflightSeverity::Error,
            code: "entitlement_not_in_profile".to_string(),
            itms_code: Some("ITMS-90046".to_string()),
            key: key.to_string(),
            message: format!(
                "ITMS-90046: entitlement '{key}' requested in .entitlements is not present in provisioning profile '{}'",
                profile.name
            ),
        });
        return;
    };

    if allowed_val.as_str() == Some("*") {
        return;
    }

    match (requested_val, allowed_val) {
        (PlistValue::Array(req_arr), PlistValue::Array(allowed_arr)) => {
            let allows_any = allowed_arr.iter().any(|v| v.as_str() == Some("*"));
            if !allows_any {
                for item in req_arr {
                    if !allowed_arr.contains(item) {
                        errors.push(EntitlementIssue {
                            severity: IosPreflightSeverity::Error,
                            code: "entitlement_value_not_in_profile".to_string(),
                            itms_code: Some("ITMS-90046".to_string()),
                            key: key.to_string(),
                            message: format!(
                                "ITMS-90046: value {:?} for entitlement '{key}' is not permitted by profile '{}'",
                                item, profile.name
                            ),
                        });
                    }
                }
            }
        }
        (req, allowed) if req != allowed => {
            warnings.push(EntitlementIssue {
                severity: IosPreflightSeverity::Warning,
                code: "entitlement_value_differs".to_string(),
                itms_code: Some("ITMS-90046".to_string()),
                key: key.to_string(),
                message: format!(
                    "entitlement '{key}' value {:?} differs from profile value {:?}",
                    req, allowed
                ),
            });
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Deep iOS `.ipa` App Extension (`PlugIns/*.appex`) & ITMS Submission Preflight
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppExtensionInspection {
    pub extension_name: String,
    pub info_plist_path: String,
    pub info_plist_format: PlistFormat,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_os_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_point_identifier: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExportComplianceStatus {
    ExemptDeclared,
    NonExemptWithCode,
    NonExemptMissingCode,
    Missing,
    InvalidType,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageDescriptionRequirement {
    pub key: String,
    pub triggers: Vec<String>,
    pub present: bool,
    pub non_empty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpaPreflightIssue {
    pub severity: IosPreflightSeverity,
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub itms_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpaPreflightOptions {
    /// When true, missing `ITSAppUsesNonExemptEncryption` or missing compliance code is promoted to an error.
    #[serde(default)]
    pub require_export_compliance: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpaPreflightReport {
    pub valid: bool,
    pub app_bundle_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    pub app_extensions: Vec<AppExtensionInspection>,
    pub detected_frameworks: Vec<String>,
    pub required_usage_descriptions: Vec<UsageDescriptionRequirement>,
    pub export_compliance_status: ExportComplianceStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uses_non_exempt_encryption: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_compliance_code: Option<String>,
    pub errors: Vec<IpaPreflightIssue>,
    pub warnings: Vec<IpaPreflightIssue>,
}

/// Extract all embedded `Payload/<App>.app/PlugIns/*.appex/Info.plist` metadata deterministically
/// from an already-opened `.ipa` archive.
pub fn inspect_zip_app_extensions(
    zip: &SafeZipArchive<'_>,
    app_prefix: &str,
) -> Result<Vec<AppExtensionInspection>, FastlaneError> {
    let plugins_prefix = format!("{app_prefix}PlugIns/");
    let mut plist_paths: BTreeMap<String, String> = BTreeMap::new();

    for entry in zip.entries() {
        let Some(rest) = entry.name.strip_prefix(&plugins_prefix) else {
            continue;
        };
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() == 2
            && parts.first().is_some_and(|p| p.ends_with(".appex"))
            && parts.get(1).copied() == Some("Info.plist")
        {
            if let Some(ext_name) = parts.first() {
                plist_paths.insert((*ext_name).to_string(), entry.name.clone());
            }
        }
    }

    let mut extensions = Vec::with_capacity(plist_paths.len());
    for (extension_name, info_plist_path) in plist_paths {
        let bytes = zip.read_entry(&info_plist_path)?;
        let (fmt, val) = parse_plist_bytes(&bytes)?;
        let dict = val.as_dict().ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("App extension '{info_plist_path}' root must be a dictionary"),
        })?;
        let bundle_identifier = dict
            .get("CFBundleIdentifier")
            .and_then(PlistValue::as_str)
            .map(String::from);
        let short_version = dict
            .get("CFBundleShortVersionString")
            .and_then(PlistValue::as_str)
            .map(String::from);
        let build_version = dict
            .get("CFBundleVersion")
            .and_then(PlistValue::as_str)
            .map(String::from);
        let minimum_os_version = dict
            .get("MinimumOSVersion")
            .and_then(PlistValue::as_str)
            .map(String::from);
        let extension_point_identifier = dict
            .get("NSExtension")
            .and_then(PlistValue::as_dict)
            .and_then(|ns| ns.get("NSExtensionPointIdentifier"))
            .and_then(PlistValue::as_str)
            .map(String::from);

        extensions.push(AppExtensionInspection {
            extension_name,
            info_plist_path,
            info_plist_format: fmt,
            bundle_identifier,
            short_version,
            build_version,
            minimum_os_version,
            extension_point_identifier,
        });
    }

    Ok(extensions)
}

/// Deep offline App Store Connect ITMS submission preflight for an `.ipa` file on disk.
pub fn validate_ipa_preflight_file(
    path: &Path,
    limits: ZipLimits,
    opts: &IpaPreflightOptions,
) -> Result<IpaPreflightReport, FastlaneError> {
    let bytes = fs::read(path)?;
    validate_ipa_preflight_bytes(&bytes, limits, opts)
}

/// Deep offline App Store Connect ITMS submission preflight for raw `.ipa` archive bytes:
/// - Embedded `PlugIns/*.appex/Info.plist` inspection (Widgets, Share, Notification Extensions):
///   - `ITMS-90473`: `CFBundleShortVersionString` mismatch between parent `.app` and `.appex`
///   - `ITMS-90362`: `CFBundleVersion` mismatch between parent `.app` and `.appex`
///   - `ITMS-90347`: extension `CFBundleIdentifier` not prefixed with `<parent_bundle_id>.*`
/// - `ITMS-90683`: missing or empty `NS*UsageDescription` purpose strings when embedded frameworks,
///   `UIRequiredDeviceCapabilities`, `UIBackgroundModes`, or entitlements declare camera, photo,
///   location, bluetooth, microphone, contacts, calendar, Face ID, HealthKit, HomeKit, Motion,
///   NFC, Siri, or App Tracking usage
/// - `ITSAppUsesNonExemptEncryption` + `ITSEncryptionExportComplianceCode` export compliance check
pub fn validate_ipa_preflight_bytes(
    bytes: &[u8],
    limits: ZipLimits,
    opts: &IpaPreflightOptions,
) -> Result<IpaPreflightReport, FastlaneError> {
    let zip = SafeZipArchive::open(bytes, limits)?;
    validate_ipa_preflight_zip(&zip, opts)
}

pub fn validate_ipa_preflight_zip(
    zip: &SafeZipArchive<'_>,
    opts: &IpaPreflightOptions,
) -> Result<IpaPreflightReport, FastlaneError> {
    let info_entry = zip
        .entries()
        .iter()
        .find(|e| {
            let parts: Vec<&str> = e.name.split('/').collect();
            parts.len() == 3
                && parts.first().copied() == Some("Payload")
                && parts.get(1).is_some_and(|p| p.ends_with(".app"))
                && parts.get(2).copied() == Some("Info.plist")
        })
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "IPA archive missing Payload/<App>.app/Info.plist".to_string(),
        })?;

    let app_bundle_name = info_entry
        .name
        .split('/')
        .nth(1)
        .unwrap_or("App.app")
        .to_string();
    let app_prefix = format!("Payload/{app_bundle_name}/");

    let plist_bytes = zip.read_entry_meta(info_entry)?;
    let (_, plist_root) = parse_plist_bytes(&plist_bytes)?;
    let dict = plist_root
        .as_dict()
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "Info.plist root must be a dictionary".to_string(),
        })?;

    let bundle_identifier = dict
        .get("CFBundleIdentifier")
        .and_then(PlistValue::as_str)
        .map(String::from);
    let short_version = dict
        .get("CFBundleShortVersionString")
        .and_then(PlistValue::as_str)
        .map(String::from);
    let build_version = dict
        .get("CFBundleVersion")
        .and_then(PlistValue::as_str)
        .map(String::from);

    let mut errors: Vec<IpaPreflightIssue> = Vec::new();
    let mut warnings: Vec<IpaPreflightIssue> = Vec::new();

    // 1. Discover any PlugIns/*.appex directories missing Info.plist
    let plugins_prefix = format!("{app_prefix}PlugIns/");
    let mut all_appex_dirs: BTreeSet<String> = BTreeSet::new();
    for entry in zip.entries() {
        if let Some(rest) = entry.name.strip_prefix(&plugins_prefix) {
            if let Some(first) = rest.split('/').next() {
                if first.ends_with(".appex") {
                    all_appex_dirs.insert(first.to_string());
                }
            }
        }
    }

    let app_extensions = inspect_zip_app_extensions(zip, &app_prefix)?;
    let found_ext_names: BTreeSet<&str> = app_extensions
        .iter()
        .map(|e| e.extension_name.as_str())
        .collect();
    for ext_dir in &all_appex_dirs {
        if !found_ext_names.contains(ext_dir.as_str()) {
            errors.push(IpaPreflightIssue {
                severity: IosPreflightSeverity::Error,
                code: "appex_missing_info_plist".to_string(),
                itms_code: Some("ITMS-90362".to_string()),
                bundle: Some(ext_dir.clone()),
                key: None,
                message: format!(
                    "ITMS-90362: App extension 'PlugIns/{ext_dir}' is missing Info.plist"
                ),
            });
        }
    }

    // 2. Validate every embedded PlugIns/*.appex against parent .app
    let mut seen_ext_bundle_ids: BTreeSet<String> = BTreeSet::new();
    for ext in &app_extensions {
        // ITMS-90347: extension CFBundleIdentifier must be prefixed with "<parent_bundle_id>."
        match (&bundle_identifier, &ext.bundle_identifier) {
            (Some(parent_id), Some(ext_id)) => {
                let required_prefix = format!("{parent_id}.");
                let has_valid_prefix = ext_id.starts_with(&required_prefix)
                    && ext_id.len() > required_prefix.len()
                    && !ext_id.ends_with('.');
                if !has_valid_prefix {
                    errors.push(IpaPreflightIssue {
                        severity: IosPreflightSeverity::Error,
                        code: "appex_bundle_id_prefix_mismatch".to_string(),
                        itms_code: Some("ITMS-90347".to_string()),
                        bundle: Some(ext.extension_name.clone()),
                        key: Some("CFBundleIdentifier".to_string()),
                        message: format!(
                            "ITMS-90347: extension '{}' CFBundleIdentifier '{}' must be prefixed with parent app bundle ID '{parent_id}.'",
                            ext.extension_name, ext_id
                        ),
                    });
                }
                if !seen_ext_bundle_ids.insert(ext_id.clone()) {
                    errors.push(IpaPreflightIssue {
                        severity: IosPreflightSeverity::Error,
                        code: "appex_duplicate_bundle_id".to_string(),
                        itms_code: Some("ITMS-90347".to_string()),
                        bundle: Some(ext.extension_name.clone()),
                        key: Some("CFBundleIdentifier".to_string()),
                        message: format!(
                            "ITMS-90347: duplicate app extension CFBundleIdentifier '{ext_id}' in '{}'",
                            ext.extension_name
                        ),
                    });
                }
            }
            (_, None) => {
                errors.push(IpaPreflightIssue {
                    severity: IosPreflightSeverity::Error,
                    code: "appex_missing_bundle_id".to_string(),
                    itms_code: Some("ITMS-90347".to_string()),
                    bundle: Some(ext.extension_name.clone()),
                    key: Some("CFBundleIdentifier".to_string()),
                    message: format!(
                        "ITMS-90347: extension '{}' Info.plist is missing CFBundleIdentifier",
                        ext.extension_name
                    ),
                });
            }
            (None, Some(_)) => {}
        }

        // ITMS-90473: CFBundleShortVersionString mismatch between parent .app and .appex
        match (&short_version, &ext.short_version) {
            (Some(parent_ver), Some(ext_ver)) if parent_ver != ext_ver => {
                errors.push(IpaPreflightIssue {
                    severity: IosPreflightSeverity::Error,
                    code: "appex_short_version_mismatch".to_string(),
                    itms_code: Some("ITMS-90473".to_string()),
                    bundle: Some(ext.extension_name.clone()),
                    key: Some("CFBundleShortVersionString".to_string()),
                    message: format!(
                        "ITMS-90473: extension '{}' CFBundleShortVersionString '{}' does not match parent app '{}'",
                        ext.extension_name, ext_ver, parent_ver
                    ),
                });
            }
            (Some(parent_ver), None) => {
                errors.push(IpaPreflightIssue {
                    severity: IosPreflightSeverity::Error,
                    code: "appex_short_version_missing".to_string(),
                    itms_code: Some("ITMS-90473".to_string()),
                    bundle: Some(ext.extension_name.clone()),
                    key: Some("CFBundleShortVersionString".to_string()),
                    message: format!(
                        "ITMS-90473: extension '{}' is missing CFBundleShortVersionString (parent app has '{parent_ver}')",
                        ext.extension_name
                    ),
                });
            }
            _ => {}
        }

        // ITMS-90362: CFBundleVersion mismatch between parent .app and .appex
        match (&build_version, &ext.build_version) {
            (Some(parent_build), Some(ext_build)) if parent_build != ext_build => {
                errors.push(IpaPreflightIssue {
                    severity: IosPreflightSeverity::Error,
                    code: "appex_build_version_mismatch".to_string(),
                    itms_code: Some("ITMS-90362".to_string()),
                    bundle: Some(ext.extension_name.clone()),
                    key: Some("CFBundleVersion".to_string()),
                    message: format!(
                        "ITMS-90362: extension '{}' CFBundleVersion '{}' does not match parent app '{}'",
                        ext.extension_name, ext_build, parent_build
                    ),
                });
            }
            (Some(parent_build), None) => {
                errors.push(IpaPreflightIssue {
                    severity: IosPreflightSeverity::Error,
                    code: "appex_build_version_missing".to_string(),
                    itms_code: Some("ITMS-90362".to_string()),
                    bundle: Some(ext.extension_name.clone()),
                    key: Some("CFBundleVersion".to_string()),
                    message: format!(
                        "ITMS-90362: extension '{}' is missing CFBundleVersion (parent app has '{parent_build}')",
                        ext.extension_name
                    ),
                });
            }
            _ => {}
        }
    }

    // 3. Collect framework, capability, background-mode, and entitlement signals for ITMS-90683
    let mut detected_frameworks: BTreeSet<String> = BTreeSet::new();
    let mut required_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for entry in zip.entries() {
        if let Some(rel) = entry.name.strip_prefix(&app_prefix) {
            for seg in rel.split('/') {
                if seg.ends_with(".framework") {
                    detected_frameworks.insert(seg.to_string());
                }
            }
        }
    }

    for fw in &detected_frameworks {
        let trigger = format!("framework:{fw}");
        for req_key in usage_keys_for_framework(fw) {
            required_map
                .entry((*req_key).to_string())
                .or_default()
                .insert(trigger.clone());
        }
    }

    // Inspect UIRequiredDeviceCapabilities (array of strings OR dict of key -> true)
    if let Some(caps) = dict.get("UIRequiredDeviceCapabilities") {
        let cap_names: Vec<&str> = match caps {
            PlistValue::Array(arr) => arr.iter().filter_map(PlistValue::as_str).collect(),
            PlistValue::Dict(d) => d
                .iter()
                .filter_map(|(k, v)| (v.as_bool() == Some(true)).then_some(k.as_str()))
                .collect(),
            _ => Vec::new(),
        };
        for cap in cap_names {
            let trigger = format!("capability:{cap}");
            for req_key in usage_keys_for_capability(cap) {
                required_map
                    .entry((*req_key).to_string())
                    .or_default()
                    .insert(trigger.clone());
            }
        }
    }

    // Inspect UIBackgroundModes
    if let Some(PlistValue::Array(modes)) = dict.get("UIBackgroundModes") {
        for mode in modes.iter().filter_map(PlistValue::as_str) {
            let trigger = format!("background_mode:{mode}");
            for req_key in usage_keys_for_background_mode(mode) {
                required_map
                    .entry((*req_key).to_string())
                    .or_default()
                    .insert(trigger.clone());
            }
        }
    }

    // Inspect embedded.mobileprovision entitlements if present
    let prov_path = format!("{app_prefix}embedded.mobileprovision");
    if zip.contains(&prov_path) {
        if let Ok(prov_bytes) = zip.read_entry(&prov_path) {
            if let Ok(prof) = parse_mobileprovision(&prov_bytes) {
                for (ent_key, ent_val) in &prof.entitlements {
                    let enabled = match ent_val {
                        PlistValue::Bool(b) => *b,
                        PlistValue::Array(a) => !a.is_empty(),
                        PlistValue::String(s) => !s.trim().is_empty(),
                        _ => false,
                    };
                    if enabled {
                        let trigger = format!("entitlement:{ent_key}");
                        for req_key in usage_keys_for_entitlement(ent_key) {
                            required_map
                                .entry((*req_key).to_string())
                                .or_default()
                                .insert(trigger.clone());
                        }
                    }
                }
            }
        }
    }

    let mut required_usage_descriptions = Vec::with_capacity(required_map.len());
    for (key, triggers_set) in &required_map {
        let triggers: Vec<String> = triggers_set.iter().cloned().collect();
        let val_opt = dict.get(key);
        let present = val_opt.is_some();
        let non_empty = val_opt
            .and_then(PlistValue::as_str)
            .is_some_and(|s| !s.trim().is_empty());

        if !present {
            errors.push(IpaPreflightIssue {
                severity: IosPreflightSeverity::Error,
                code: "missing_usage_description".to_string(),
                itms_code: Some("ITMS-90683".to_string()),
                bundle: Some(app_bundle_name.clone()),
                key: Some(key.clone()),
                message: format!(
                    "ITMS-90683: Info.plist is missing required purpose string '{key}' (triggered by {})",
                    triggers.join(", ")
                ),
            });
        } else if !non_empty {
            errors.push(IpaPreflightIssue {
                severity: IosPreflightSeverity::Error,
                code: "empty_usage_description".to_string(),
                itms_code: Some("ITMS-90683".to_string()),
                bundle: Some(app_bundle_name.clone()),
                key: Some(key.clone()),
                message: format!(
                    "ITMS-90683: Info.plist purpose string '{key}' must be a non-empty string (triggered by {})",
                    triggers.join(", ")
                ),
            });
        }

        required_usage_descriptions.push(UsageDescriptionRequirement {
            key: key.clone(),
            triggers,
            present,
            non_empty,
        });
    }

    // Also catch any declared NS*UsageDescription key that is empty even if no framework was bundled
    for (k, v) in dict {
        if k.starts_with("NS") && k.ends_with("UsageDescription") && !required_map.contains_key(k) {
            let non_empty = v.as_str().is_some_and(|s| !s.trim().is_empty());
            if !non_empty {
                errors.push(IpaPreflightIssue {
                    severity: IosPreflightSeverity::Error,
                    code: "empty_usage_description".to_string(),
                    itms_code: Some("ITMS-90683".to_string()),
                    bundle: Some(app_bundle_name.clone()),
                    key: Some(k.clone()),
                    message: format!(
                        "ITMS-90683: Info.plist declares '{k}' with an empty or non-string value"
                    ),
                });
            }
        }
    }

    // 4. Export Compliance (`ITSAppUsesNonExemptEncryption` + `ITSEncryptionExportComplianceCode`)
    let export_compliance_code = dict
        .get("ITSEncryptionExportComplianceCode")
        .and_then(PlistValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    let (export_compliance_status, uses_non_exempt_encryption) = match dict
        .get("ITSAppUsesNonExemptEncryption")
    {
        Some(PlistValue::Bool(false)) => (ExportComplianceStatus::ExemptDeclared, Some(false)),
        Some(PlistValue::Bool(true)) => {
            if export_compliance_code.is_some() {
                (ExportComplianceStatus::NonExemptWithCode, Some(true))
            } else {
                let issue = IpaPreflightIssue {
                        severity: if opts.require_export_compliance {
                            IosPreflightSeverity::Error
                        } else {
                            IosPreflightSeverity::Warning
                        },
                        code: "export_compliance_code_missing".to_string(),
                        itms_code: None,
                        bundle: Some(app_bundle_name.clone()),
                        key: Some("ITSEncryptionExportComplianceCode".to_string()),
                        message: "Info.plist sets ITSAppUsesNonExemptEncryption=true without ITSEncryptionExportComplianceCode — App Store Connect will require manual export compliance review".to_string(),
                    };
                if opts.require_export_compliance {
                    errors.push(issue);
                } else {
                    warnings.push(issue);
                }
                (ExportComplianceStatus::NonExemptMissingCode, Some(true))
            }
        }
        Some(_) => {
            errors.push(IpaPreflightIssue {
                    severity: IosPreflightSeverity::Error,
                    code: "export_compliance_invalid_type".to_string(),
                    itms_code: Some("ITMS-90362".to_string()),
                    bundle: Some(app_bundle_name.clone()),
                    key: Some("ITSAppUsesNonExemptEncryption".to_string()),
                    message: "ITMS-90362: Info.plist ITSAppUsesNonExemptEncryption must be a boolean (<true/> or <false/>)".to_string(),
                });
            (ExportComplianceStatus::InvalidType, None)
        }
        None => {
            let issue = IpaPreflightIssue {
                    severity: if opts.require_export_compliance {
                        IosPreflightSeverity::Error
                    } else {
                        IosPreflightSeverity::Warning
                    },
                    code: "export_compliance_missing".to_string(),
                    itms_code: None,
                    bundle: Some(app_bundle_name.clone()),
                    key: Some("ITSAppUsesNonExemptEncryption".to_string()),
                    message: "Info.plist is missing ITSAppUsesNonExemptEncryption — TestFlight uploads will block on manual export compliance prompts unless set".to_string(),
                };
            if opts.require_export_compliance {
                errors.push(issue);
            } else {
                warnings.push(issue);
            }
            (ExportComplianceStatus::Missing, None)
        }
    };

    Ok(IpaPreflightReport {
        valid: errors.is_empty(),
        app_bundle_name,
        bundle_identifier,
        short_version,
        build_version,
        app_extensions,
        detected_frameworks: detected_frameworks.into_iter().collect(),
        required_usage_descriptions,
        export_compliance_status,
        uses_non_exempt_encryption,
        export_compliance_code,
        errors,
        warnings,
    })
}

fn usage_keys_for_framework(framework_name: &str) -> &'static [&'static str] {
    match framework_name {
        "AVFoundation.framework" | "VisionKit.framework" => &["NSCameraUsageDescription"],
        "Photos.framework" | "PhotosUI.framework" | "AssetsLibrary.framework" => {
            &["NSPhotoLibraryUsageDescription"]
        }
        "CoreLocation.framework" | "MapKit.framework" => &["NSLocationWhenInUseUsageDescription"],
        "CoreBluetooth.framework" => &["NSBluetoothAlwaysUsageDescription"],
        "Speech.framework" => &[
            "NSSpeechRecognitionUsageDescription",
            "NSMicrophoneUsageDescription",
        ],
        "Contacts.framework" | "ContactsUI.framework" => &["NSContactsUsageDescription"],
        "EventKit.framework" | "EventKitUI.framework" => &["NSCalendarsUsageDescription"],
        "LocalAuthentication.framework" => &["NSFaceIDUsageDescription"],
        "HealthKit.framework" => &["NSHealthShareUsageDescription"],
        "HomeKit.framework" => &["NSHomeKitUsageDescription"],
        "CoreMotion.framework" => &["NSMotionUsageDescription"],
        "AppTrackingTransparency.framework" => &["NSUserTrackingUsageDescription"],
        "CoreNFC.framework" => &["NFCReaderUsageDescription"],
        _ => &[],
    }
}

fn usage_keys_for_capability(cap: &str) -> &'static [&'static str] {
    match cap {
        "camera"
        | "still-camera"
        | "auto-focus-camera"
        | "front-facing-camera"
        | "video-camera"
        | "camera-flash" => &["NSCameraUsageDescription"],
        "gps" | "location-services" => &["NSLocationWhenInUseUsageDescription"],
        "bluetooth-le" => &["NSBluetoothAlwaysUsageDescription"],
        "microphone" => &["NSMicrophoneUsageDescription"],
        "healthkit" => &["NSHealthShareUsageDescription"],
        "nfc" => &["NFCReaderUsageDescription"],
        _ => &[],
    }
}

fn usage_keys_for_background_mode(mode: &str) -> &'static [&'static str] {
    match mode {
        "location" => &[
            "NSLocationWhenInUseUsageDescription",
            "NSLocationAlwaysAndWhenInUseUsageDescription",
        ],
        "bluetooth-central" | "bluetooth-peripheral" => &["NSBluetoothAlwaysUsageDescription"],
        "audio" | "voip" => &["NSMicrophoneUsageDescription"],
        _ => &[],
    }
}

fn usage_keys_for_entitlement(entitlement: &str) -> &'static [&'static str] {
    match entitlement {
        "com.apple.developer.healthkit" | "com.apple.developer.healthkit.access" => {
            &["NSHealthShareUsageDescription"]
        }
        "com.apple.developer.homekit" => &["NSHomeKitUsageDescription"],
        "com.apple.developer.nfc.readersession.formats" => &["NFCReaderUsageDescription"],
        "com.apple.developer.siri" => &["NSSiriUsageDescription"],
        "com.apple.developer.avfoundation.multitasking-camera-access" => {
            &["NSCameraUsageDescription"]
        }
        _ => &[],
    }
}

//! Pure-Rust Xcode `.xcarchive` bundle & iOS App Extension (`.appex` / `AppClips` / `Watch`)
//! inspector and pre-upload validator.
//!
//! Validates a complete `.xcarchive` tree (directory on disk, zipped `.xcarchive.zip`, or
//! in-memory path map):
//! - Top-level `Info.plist` (`ArchiveVersion`, `SchemeName`, `ApplicationProperties`) cross-checked
//!   against `Products/Applications/*.app/Info.plist`
//! - Parent `.app` Info.plist (XML or `bplist00`), Mach-O `LC_UUID`s, `PrivacyInfo.xcprivacy`,
//!   and entitlements (`archived-expanded-entitlements.xcent` / `embedded.mobileprovision`)
//! - Every embedded `PlugIns/*.appex` (WidgetKit, Notification Service, Notification Content, Share,
//!   Action, Intents, Keyboard, File Provider, Safari Web Extension, Network Extension, etc.) and
//!   `AppClips/*.app`:
//!   - `CFBundleIdentifier` strictly prefixed by `<parent_bundle_id>.` (`ITMS-90347`)
//!   - Matching `CFBundleShortVersionString` (`ITMS-90473`) & `CFBundleVersion` (`ITMS-90362`)
//!   - Valid numeric `MinimumOSVersion >= parent MinimumOSVersion`
//!   - Valid official `NSExtensionPointIdentifier` (or `EXExtensionPointIdentifier` / `NSAppClip`)
//!   - Matching Mach-O `LC_UUID` per architecture in `dSYMs/*.dSYM`
//!   - Presence & validity of `PrivacyInfo.xcprivacy`
//! - Embedded `Watch/*.app` companion apps (`WKCompanionAppBundleIdentifier`, prefix, versions, dSYM)

use crate::bplist::{parse_plist_bytes, PlistFormat};
use crate::error::FastlaneError;
use crate::ios_preflight::parse_entitlements_bytes;
use crate::macho::{parse_macho_bytes, MachoBinaryInfo};
use crate::match_vault::{parse_mobileprovision, PlistValue};
use crate::privacy_manifest::{validate_privacy_manifest_bytes, PrivacyIssueSeverity};
use crate::zip::{SafeZipArchive, ZipLimits};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Official Apple App Extension Point Identifiers (`NSExtensionPointIdentifier` / `EXExtensionPointIdentifier`).
pub const KNOWN_EXTENSION_POINT_IDS: &[(&str, &str)] = &[
    ("com.apple.widgetkit-extension", "widgetkit"),
    ("com.apple.widget-extension", "today_widget"),
    (
        "com.apple.usernotifications.service",
        "notification_service",
    ),
    (
        "com.apple.usernotifications.content-extension",
        "notification_content",
    ),
    ("com.apple.share-services", "share"),
    ("com.apple.ui-services", "action_ui"),
    ("com.apple.services", "action"),
    ("com.apple.intents-service", "intents"),
    ("com.apple.intents-ui-service", "intents_ui"),
    ("com.apple.keyboard-service", "custom_keyboard"),
    ("com.apple.photo-editing", "photo_editing"),
    ("com.apple.fileprovider-nonui", "file_provider"),
    ("com.apple.fileprovider-actionsui", "file_provider_ui"),
    ("com.apple.fileprovider-ui", "file_provider_ui"),
    ("com.apple.broadcast-services-upload", "broadcast_upload"),
    ("com.apple.broadcast-services-setupui", "broadcast_setup_ui"),
    ("com.apple.callkit.call-directory", "call_directory"),
    ("com.apple.Safari.content-blocker", "safari_content_blocker"),
    ("com.apple.Safari.web-extension", "safari_web_extension"),
    (
        "com.apple.authentication-services-credential-provider-ui",
        "credential_provider",
    ),
    ("com.apple.identitylookup.message-filter", "message_filter"),
    (
        "com.apple.networkextension.packet-tunnel",
        "network_packet_tunnel",
    ),
    ("com.apple.networkextension.app-proxy", "network_app_proxy"),
    (
        "com.apple.networkextension.filter-data",
        "network_filter_data",
    ),
    ("com.apple.networkextension.dns-proxy", "network_dns_proxy"),
    ("com.apple.quicklook.preview", "quicklook_preview"),
    ("com.apple.quicklook.thumbnail", "quicklook_thumbnail"),
    ("com.apple.spotlight.import", "spotlight_import"),
    ("com.apple.spotlight.index", "spotlight_index"),
    ("com.apple.message-payload-provider", "imessage"),
    ("com.apple.watchkit", "watchkit"),
    (
        "com.apple.background-asset-downloader-extension",
        "background_assets",
    ),
    ("com.apple.appclip", "app_clip"),
    ("com.apple.ctk-tokens", "cryptotokenkit"),
    ("com.apple.Matter.Commissioning", "matter_commissioning"),
];

/// Classify a known Apple `NSExtensionPointIdentifier` into a short canonical extension kind.
pub fn classify_extension_point(point_id: &str) -> Option<&'static str> {
    KNOWN_EXTENSION_POINT_IDS
        .iter()
        .find(|(id, _)| *id == point_id)
        .map(|(_, kind)| *kind)
}

/// Severity for `.xcarchive` validation diagnostics.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum XcarchiveSeverity {
    Error,
    Warning,
}

/// Individual validation diagnostic produced during `.xcarchive` inspection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XcarchiveIssue {
    pub severity: XcarchiveSeverity,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub itms_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<String>,
    pub message: String,
}

/// Validation policy options for `.xcarchive` inspection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XcarchiveOptions {
    /// Require `PrivacyInfo.xcprivacy` inside the parent `.app` bundle (default `true`).
    pub require_app_privacy_manifest: bool,
    /// Require `PrivacyInfo.xcprivacy` inside every embedded `.appex` bundle (default `true`).
    pub require_appex_privacy_manifest: bool,
    /// Require matching `LC_UUID` in `dSYMs/` for every Mach-O binary found in `.app` and `.appex` (default `true`).
    pub require_dsym_match: bool,
    /// Allow `get-task-allow = true` in entitlements without flagging an error (default `false`, App Store rejects debuggable archives).
    pub allow_get_task_allow: bool,
}

impl Default for XcarchiveOptions {
    fn default() -> Self {
        Self {
            require_app_privacy_manifest: true,
            require_appex_privacy_manifest: true,
            require_dsym_match: true,
            allow_get_task_allow: false,
        }
    }
}

/// Metadata parsed from top-level `.xcarchive/Info.plist`.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XcarchiveRootInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_version: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
}

/// DWARF `.dSYM` bundle discovered under `dSYMs/`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XcarchiveDsymInfo {
    pub dsym_name: String,
    pub binary_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_identifier: Option<String>,
    pub uuids_by_arch: BTreeMap<String, String>,
}

/// Entitlements summary extracted from `.xcent`, `.entitlements`, or `embedded.mobileprovision`.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XcarchiveEntitlementsSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aps_environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub get_task_allow: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub associated_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
}

/// Inspected parent `.app` inside `Products/Applications/*.app`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XcarchiveAppInfo {
    pub bundle_name: String,
    pub bundle_path: String,
    pub plist_format: PlistFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_name: Option<String>,
    pub binary_uuids_by_arch: BTreeMap<String, String>,
    pub dsym_matched: bool,
    pub privacy_manifest_present: bool,
    pub privacy_manifest_valid: bool,
    pub entitlements: XcarchiveEntitlementsSummary,
}

/// Inspected embedded `.appex` (or `AppClips/*.app`) bundle inside the `.xcarchive`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XcarchiveExtensionInfo {
    pub bundle_name: String,
    pub bundle_path: String,
    pub is_app_clip: bool,
    pub plist_format: PlistFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_point_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_name: Option<String>,
    pub binary_uuids_by_arch: BTreeMap<String, String>,
    pub dsym_matched: bool,
    pub privacy_manifest_present: bool,
    pub privacy_manifest_valid: bool,
    pub bundle_id_prefixed: bool,
    pub version_matches_parent: bool,
    pub min_os_compatible: bool,
    pub extension_point_valid: bool,
}

/// Inspected embedded `Watch/*.app` companion bundle inside the `.xcarchive`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XcarchiveWatchAppInfo {
    pub bundle_name: String,
    pub bundle_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub companion_bundle_identifier: Option<String>,
    pub binary_uuids_by_arch: BTreeMap<String, String>,
    pub dsym_matched: bool,
    pub privacy_manifest_present: bool,
    pub privacy_manifest_valid: bool,
}

/// Complete inspection & validation report for an Xcode `.xcarchive`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XcarchiveReport {
    pub valid: bool,
    pub root_info: XcarchiveRootInfo,
    pub app: XcarchiveAppInfo,
    pub extensions: Vec<XcarchiveExtensionInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub watch_apps: Vec<XcarchiveWatchAppInfo>,
    pub dsyms: Vec<XcarchiveDsymInfo>,
    pub errors: Vec<XcarchiveIssue>,
    pub warnings: Vec<XcarchiveIssue>,
}

/// Parse a dotted iOS/watchOS OS version string (e.g., `"15.0"`, `"16.4.1"`, `"17"`) into `(major, minor, patch)`.
/// Rejects empty strings, non-numeric components, leading/trailing dots, or more than 4 components.
pub fn parse_os_version(raw: &str) -> Option<(u32, u32, u32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let mut nums = [0u32; 3];
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let val = part.parse::<u32>().ok()?;
        if let Some(slot) = nums.get_mut(idx) {
            *slot = val;
        }
    }
    Some((nums[0], nums[1], nums[2]))
}

/// Check strict App Store extension bundle ID prefix rule (`ITMS-90347`):
/// `ext_id` must begin with `<parent_id>.` and have a non-empty valid suffix.
pub fn is_strict_bundle_id_child(parent_id: &str, child_id: &str) -> bool {
    let parent = parent_id.trim();
    let child = child_id.trim();
    if parent.is_empty() || child.is_empty() {
        return false;
    }
    let Some(suffix) = child.strip_prefix(parent).and_then(|s| s.strip_prefix('.')) else {
        return false;
    };
    !suffix.is_empty()
        && !suffix.starts_with('.')
        && !suffix.ends_with('.')
        && !suffix.contains("..")
}

/// Inspect an `.xcarchive` directory on disk.
pub fn inspect_xcarchive_dir(
    dir: &Path,
    opts: &XcarchiveOptions,
) -> Result<XcarchiveReport, FastlaneError> {
    if !dir.is_dir() {
        return Err(FastlaneError::ArchiveError {
            message: format!("xcarchive path '{}' is not a directory", dir.display()),
        });
    }
    let mut files = BTreeMap::new();
    collect_dir_files(dir, dir, &mut files, 0)?;
    inspect_xcarchive_map(&files, opts)
}

const MAX_DIR_DEPTH: usize = 16;
const MAX_XCARCHIVE_FILES: usize = 20_000;

fn collect_dir_files(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
    depth: usize,
) -> Result<(), FastlaneError> {
    if depth > MAX_DIR_DEPTH {
        return Err(FastlaneError::ArchiveError {
            message: format!("xcarchive directory depth exceeded limit ({MAX_DIR_DEPTH})"),
        });
    }
    let mut entries: Vec<fs::DirEntry> = Vec::new();
    for entry_res in fs::read_dir(current)? {
        entries.push(entry_res?);
    }
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_dir_files(root, &path, out, depth + 1)?;
        } else if meta.is_file() {
            if out.len() >= MAX_XCARCHIVE_FILES {
                return Err(FastlaneError::ArchiveError {
                    message: format!("xcarchive exceeded max file count ({MAX_XCARCHIVE_FILES})"),
                });
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|e| FastlaneError::ArchiveError {
                    message: format!("failed computing relative xcarchive path: {e}"),
                })?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("/");
            // Only read files relevant to .xcarchive inspection to keep memory bounded
            if is_relevant_xcarchive_file(&rel_str) {
                let bytes = fs::read(&path)?;
                out.insert(rel_str, bytes);
            }
        }
    }
    Ok(())
}

fn is_relevant_xcarchive_file(rel: &str) -> bool {
    if rel == "Info.plist"
        || rel.ends_with("/Info.plist")
        || rel.ends_with("/PrivacyInfo.xcprivacy")
        || rel.ends_with("/embedded.mobileprovision")
        || rel.ends_with(".entitlements")
        || rel.ends_with(".xcent")
        || rel.contains("/Contents/Resources/DWARF/")
    {
        return true;
    }
    // Main app / extension / watch executables directly inside *.app/ or *.appex/
    if rel.starts_with("Products/Applications/") {
        if let Some((parent, file)) = rel.rsplit_once('/') {
            if (parent.ends_with(".app") || parent.ends_with(".appex")) && !file.contains('.') {
                return true;
            }
        }
    }
    false
}

/// Inspect a zipped `.xcarchive.zip` archive from bytes with ZIP-bomb & traversal protection.
pub fn inspect_xcarchive_zip_bytes(
    bytes: &[u8],
    limits: ZipLimits,
    opts: &XcarchiveOptions,
) -> Result<XcarchiveReport, FastlaneError> {
    let zip = SafeZipArchive::open(bytes, limits)?;
    let mut files = BTreeMap::new();
    for entry in zip.entries() {
        if entry.name.ends_with('/') {
            continue;
        }
        let data = zip.read_entry(&entry.name)?;
        files.insert(entry.name.clone(), data);
    }
    inspect_xcarchive_map(&files, opts)
}

/// Normalize optional leading `<Name>.xcarchive/` wrapper prefix in an in-memory map.
fn normalize_xcarchive_paths(raw: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Vec<u8>> {
    if raw.contains_key("Info.plist") || raw.keys().any(|k| k.starts_with("Products/Applications/"))
    {
        return raw.clone();
    }
    // Check if all entries share a single `<Something>.xcarchive/` prefix
    let mut first_prefix: Option<&str> = None;
    for k in raw.keys() {
        if let Some((head, _)) = k.split_once('/') {
            if head.ends_with(".xcarchive") {
                match first_prefix {
                    None => first_prefix = Some(head),
                    Some(prev) if prev == head => {}
                    Some(_) => return raw.clone(),
                }
            }
        }
    }
    if let Some(prefix) = first_prefix {
        let strip_str = format!("{prefix}/");
        let mut out = BTreeMap::new();
        for (k, v) in raw {
            let new_k = k.strip_prefix(&strip_str).unwrap_or(k).to_string();
            out.insert(new_k, v.clone());
        }
        out
    } else {
        raw.clone()
    }
}

/// Inspect and validate a complete `.xcarchive` represented as a `relative_path -> bytes` map.
pub fn inspect_xcarchive_map(
    raw_files: &BTreeMap<String, Vec<u8>>,
    opts: &XcarchiveOptions,
) -> Result<XcarchiveReport, FastlaneError> {
    let files = normalize_xcarchive_paths(raw_files);
    let mut errors: Vec<XcarchiveIssue> = Vec::new();
    let mut warnings: Vec<XcarchiveIssue> = Vec::new();

    // 1. Parse top-level Info.plist
    let root_plist_bytes = files
        .get("Info.plist")
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "xcarchive missing top-level Info.plist".to_string(),
        })?;
    let (_root_fmt, root_val) = parse_plist_bytes(root_plist_bytes)?;
    let root_dict = root_val
        .as_dict()
        .ok_or_else(|| FastlaneError::PlistError {
            message: "xcarchive top-level Info.plist root must be a dictionary".to_string(),
        })?;
    let root_info = extract_root_info(root_dict);

    // 2. Locate parent .app under Products/Applications/*.app/Info.plist
    let app_info_path = locate_parent_app_plist(&files, &root_info)?;
    let app_dir = app_info_path
        .strip_suffix("/Info.plist")
        .unwrap_or(&app_info_path)
        .to_string();
    let app_bundle_name = app_dir.rsplit('/').next().unwrap_or(&app_dir).to_string();

    let app_plist_bytes = files
        .get(&app_info_path)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("missing parent app plist '{app_info_path}'"),
        })?;
    let (app_plist_fmt, app_plist_val) = parse_plist_bytes(app_plist_bytes)?;
    let app_dict = app_plist_val
        .as_dict()
        .ok_or_else(|| FastlaneError::PlistError {
            message: format!("parent app '{app_info_path}' root must be a dictionary"),
        })?;

    let parent_bundle_id = plist_str(app_dict, "CFBundleIdentifier");
    let parent_short_ver = plist_str(app_dict, "CFBundleShortVersionString");
    let parent_build_ver = plist_str(app_dict, "CFBundleVersion");
    let parent_min_os = plist_str(app_dict, "MinimumOSVersion");
    let parent_exec = plist_str(app_dict, "CFBundleExecutable")
        .or_else(|| app_bundle_name.strip_suffix(".app").map(String::from));

    if parent_bundle_id.is_none() {
        errors.push(XcarchiveIssue {
            severity: XcarchiveSeverity::Error,
            code: "app_missing_bundle_id".to_string(),
            itms_code: Some("ITMS-90057".to_string()),
            bundle: Some(app_bundle_name.clone()),
            message: format!(
                "parent app '{app_bundle_name}' Info.plist is missing CFBundleIdentifier"
            ),
        });
    }
    if parent_short_ver.is_none() {
        errors.push(XcarchiveIssue {
            severity: XcarchiveSeverity::Error,
            code: "app_missing_short_version".to_string(),
            itms_code: Some("ITMS-90057".to_string()),
            bundle: Some(app_bundle_name.clone()),
            message: format!(
                "parent app '{app_bundle_name}' Info.plist is missing CFBundleShortVersionString"
            ),
        });
    }
    if parent_build_ver.is_none() {
        errors.push(XcarchiveIssue {
            severity: XcarchiveSeverity::Error,
            code: "app_missing_build_version".to_string(),
            itms_code: Some("ITMS-90057".to_string()),
            bundle: Some(app_bundle_name.clone()),
            message: format!(
                "parent app '{app_bundle_name}' Info.plist is missing CFBundleVersion"
            ),
        });
    }

    // Cross-check root Info.plist ApplicationProperties against embedded .app/Info.plist
    if let (Some(ref r_bid), Some(ref a_bid)) = (&root_info.bundle_identifier, &parent_bundle_id) {
        if r_bid != a_bid {
            errors.push(XcarchiveIssue {
                severity: XcarchiveSeverity::Error,
                code: "root_plist_bundle_id_mismatch".to_string(),
                itms_code: None,
                bundle: Some(app_bundle_name.clone()),
                message: format!(
                    "xcarchive Info.plist ApplicationProperties.CFBundleIdentifier ('{r_bid}') does not match app Info.plist ('{a_bid}')"
                ),
            });
        }
    }
    if let (Some(ref r_sv), Some(ref a_sv)) = (&root_info.short_version, &parent_short_ver) {
        if r_sv != a_sv {
            errors.push(XcarchiveIssue {
                severity: XcarchiveSeverity::Error,
                code: "root_plist_short_version_mismatch".to_string(),
                itms_code: None,
                bundle: Some(app_bundle_name.clone()),
                message: format!(
                    "xcarchive Info.plist ApplicationProperties.CFBundleShortVersionString ('{r_sv}') does not match app Info.plist ('{a_sv}')"
                ),
            });
        }
    }
    if let (Some(ref r_bv), Some(ref a_bv)) = (&root_info.build_version, &parent_build_ver) {
        if r_bv != a_bv {
            errors.push(XcarchiveIssue {
                severity: XcarchiveSeverity::Error,
                code: "root_plist_build_version_mismatch".to_string(),
                itms_code: None,
                bundle: Some(app_bundle_name.clone()),
                message: format!(
                    "xcarchive Info.plist ApplicationProperties.CFBundleVersion ('{r_bv}') does not match app Info.plist ('{a_bv}')"
                ),
            });
        }
    }

    let parent_min_os_parsed = match &parent_min_os {
        Some(raw) => match parse_os_version(raw) {
            Some(v) => Some(v),
            None => {
                errors.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Error,
                    code: "app_invalid_min_os_version".to_string(),
                    itms_code: None,
                    bundle: Some(app_bundle_name.clone()),
                    message: format!(
                        "parent app '{app_bundle_name}' has invalid MinimumOSVersion '{raw}'"
                    ),
                });
                None
            }
        },
        None => None,
    };

    // 3. Parse all dSYMs under dSYMs/*.dSYM/
    let dsyms = parse_xcarchive_dsyms(&files, &mut errors)?;
    let dsym_uuid_index = build_dsym_uuid_index(&dsyms);

    // 4. Inspect parent app Mach-O binary & verify LC_UUID against dSYMs
    let app_uuids = inspect_bundle_executable_macho(
        &files,
        &app_dir,
        parent_exec.as_deref(),
        &app_bundle_name,
        &mut errors,
    );
    let app_dsym_matched = verify_bundle_dsym_uuids(
        &app_bundle_name,
        parent_exec.as_deref(),
        &app_uuids,
        &dsym_uuid_index,
        &dsyms,
        opts.require_dsym_match,
        false,
        &mut errors,
        &mut warnings,
    );

    // 5. Inspect parent app PrivacyInfo.xcprivacy
    let (app_privacy_present, app_privacy_valid) = check_bundle_privacy_manifest(
        &files,
        &app_dir,
        &app_bundle_name,
        opts.require_app_privacy_manifest,
        false,
        &mut errors,
    );

    // 6. Inspect parent app entitlements
    let entitlements = inspect_bundle_entitlements(
        &files,
        &app_dir,
        &app_bundle_name,
        parent_bundle_id.as_deref(),
        root_info.team.as_deref(),
        opts.allow_get_task_allow,
        &mut errors,
        &mut warnings,
    );

    let app = XcarchiveAppInfo {
        bundle_name: app_bundle_name.clone(),
        bundle_path: app_dir.clone(),
        plist_format: app_plist_fmt,
        bundle_identifier: parent_bundle_id.clone(),
        short_version: parent_short_ver.clone(),
        build_version: parent_build_ver.clone(),
        minimum_os_version: parent_min_os.clone(),
        executable_name: parent_exec.clone(),
        binary_uuids_by_arch: app_uuids,
        dsym_matched: app_dsym_matched,
        privacy_manifest_present: app_privacy_present,
        privacy_manifest_valid: app_privacy_valid,
        entitlements,
    };

    // 7. Discover & validate every embedded PlugIns/*.appex and AppClips/*.app
    let mut extensions: Vec<XcarchiveExtensionInfo> = Vec::new();
    let ext_targets = discover_extension_bundles(&files, &app_dir);

    for (ext_dir, is_app_clip) in ext_targets {
        let ext_plist_path = format!("{ext_dir}/Info.plist");
        let ext_name = ext_dir.rsplit('/').next().unwrap_or(&ext_dir).to_string();

        let Some(ext_plist_bytes) = files.get(&ext_plist_path) else {
            errors.push(XcarchiveIssue {
                severity: XcarchiveSeverity::Error,
                code: "appex_missing_info_plist".to_string(),
                itms_code: Some("ITMS-90057".to_string()),
                bundle: Some(ext_name),
                message: format!("embedded extension '{ext_dir}' is missing Info.plist"),
            });
            continue;
        };

        let (ext_fmt, ext_val) = match parse_plist_bytes(ext_plist_bytes) {
            Ok(parsed) => parsed,
            Err(e) => {
                errors.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Error,
                    code: "appex_invalid_info_plist".to_string(),
                    itms_code: Some("ITMS-90057".to_string()),
                    bundle: Some(ext_name),
                    message: format!("failed parsing '{ext_plist_path}': {e}"),
                });
                continue;
            }
        };
        let Some(ext_dict) = ext_val.as_dict() else {
            errors.push(XcarchiveIssue {
                severity: XcarchiveSeverity::Error,
                code: "appex_invalid_info_plist".to_string(),
                itms_code: Some("ITMS-90057".to_string()),
                bundle: Some(ext_name),
                message: format!("extension '{ext_plist_path}' root must be a dictionary"),
            });
            continue;
        };

        let ext_bid = plist_str(ext_dict, "CFBundleIdentifier");
        let ext_short_ver = plist_str(ext_dict, "CFBundleShortVersionString");
        let ext_build_ver = plist_str(ext_dict, "CFBundleVersion");
        let ext_min_os = plist_str(ext_dict, "MinimumOSVersion");
        let ext_exec = plist_str(ext_dict, "CFBundleExecutable").or_else(|| {
            ext_name
                .strip_suffix(".appex")
                .or_else(|| ext_name.strip_suffix(".app"))
                .map(String::from)
        });

        // 7a. Bundle ID strictly prefixed by parent CFBundleIdentifier (ITMS-90347)
        let bundle_id_prefixed = match (&parent_bundle_id, &ext_bid) {
            (Some(p_bid), Some(e_bid)) => {
                if is_strict_bundle_id_child(p_bid, e_bid) {
                    true
                } else {
                    errors.push(XcarchiveIssue {
                        severity: XcarchiveSeverity::Error,
                        code: "appex_bundle_id_prefix".to_string(),
                        itms_code: Some("ITMS-90347".to_string()),
                        bundle: Some(ext_name.clone()),
                        message: format!(
                            "ITMS-90347: extension '{ext_name}' CFBundleIdentifier '{e_bid}' must be strictly prefixed by '{p_bid}.'"
                        ),
                    });
                    false
                }
            }
            (_, None) => {
                errors.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Error,
                    code: "appex_missing_bundle_id".to_string(),
                    itms_code: Some("ITMS-90347".to_string()),
                    bundle: Some(ext_name.clone()),
                    message: format!(
                        "ITMS-90347: extension '{ext_name}' is missing CFBundleIdentifier"
                    ),
                });
                false
            }
            (None, Some(_)) => false,
        };

        // 7b. Matching CFBundleShortVersionString (ITMS-90473) & CFBundleVersion (ITMS-90362)
        let mut version_matches_parent = true;
        match (&parent_short_ver, &ext_short_ver) {
            (Some(p_sv), Some(e_sv)) if p_sv != e_sv => {
                version_matches_parent = false;
                errors.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Error,
                    code: "appex_short_version_mismatch".to_string(),
                    itms_code: Some("ITMS-90473".to_string()),
                    bundle: Some(ext_name.clone()),
                    message: format!(
                        "ITMS-90473: extension '{ext_name}' CFBundleShortVersionString '{e_sv}' does not match parent app '{p_sv}'"
                    ),
                });
            }
            (Some(p_sv), None) => {
                version_matches_parent = false;
                errors.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Error,
                    code: "appex_short_version_missing".to_string(),
                    itms_code: Some("ITMS-90473".to_string()),
                    bundle: Some(ext_name.clone()),
                    message: format!(
                        "ITMS-90473: extension '{ext_name}' is missing CFBundleShortVersionString (parent has '{p_sv}')"
                    ),
                });
            }
            _ => {}
        }
        match (&parent_build_ver, &ext_build_ver) {
            (Some(p_bv), Some(e_bv)) if p_bv != e_bv => {
                version_matches_parent = false;
                errors.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Error,
                    code: "appex_build_version_mismatch".to_string(),
                    itms_code: Some("ITMS-90362".to_string()),
                    bundle: Some(ext_name.clone()),
                    message: format!(
                        "ITMS-90362: extension '{ext_name}' CFBundleVersion '{e_bv}' does not match parent app '{p_bv}'"
                    ),
                });
            }
            (Some(p_bv), None) => {
                version_matches_parent = false;
                errors.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Error,
                    code: "appex_build_version_missing".to_string(),
                    itms_code: Some("ITMS-90362".to_string()),
                    bundle: Some(ext_name.clone()),
                    message: format!(
                        "ITMS-90362: extension '{ext_name}' is missing CFBundleVersion (parent has '{p_bv}')"
                    ),
                });
            }
            _ => {}
        }

        // 7c. Valid MinimumOSVersion >= parent MinimumOSVersion
        let min_os_compatible = match &ext_min_os {
            None => {
                errors.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Error,
                    code: "appex_min_os_missing".to_string(),
                    itms_code: None,
                    bundle: Some(ext_name.clone()),
                    message: format!(
                        "extension '{ext_name}' Info.plist is missing MinimumOSVersion"
                    ),
                });
                false
            }
            Some(raw) => match parse_os_version(raw) {
                None => {
                    errors.push(XcarchiveIssue {
                        severity: XcarchiveSeverity::Error,
                        code: "appex_min_os_invalid".to_string(),
                        itms_code: None,
                        bundle: Some(ext_name.clone()),
                        message: format!(
                            "extension '{ext_name}' has invalid MinimumOSVersion '{raw}'"
                        ),
                    });
                    false
                }
                Some(ext_ver) => {
                    if let Some(p_ver) = parent_min_os_parsed {
                        if ext_ver < p_ver {
                            errors.push(XcarchiveIssue {
                                severity: XcarchiveSeverity::Error,
                                code: "appex_min_os_below_parent".to_string(),
                                itms_code: None,
                                bundle: Some(ext_name.clone()),
                                message: format!(
                                    "extension '{ext_name}' MinimumOSVersion '{raw}' is lower than parent app MinimumOSVersion '{}'",
                                    parent_min_os.as_deref().unwrap_or("")
                                ),
                            });
                            false
                        } else {
                            true
                        }
                    } else {
                        true
                    }
                }
            },
        };

        // 7d. Valid NSExtensionPointIdentifier (or NSAppClip for AppClips/*.app)
        let (ext_point_id, ext_kind, ext_point_valid) =
            extract_and_validate_extension_point(ext_dict, &ext_name, is_app_clip, &mut errors);

        // 7e. Matching LC_UUID in dSYMs/
        let ext_uuids = inspect_bundle_executable_macho(
            &files,
            &ext_dir,
            ext_exec.as_deref(),
            &ext_name,
            &mut errors,
        );
        let ext_dsym_matched = verify_bundle_dsym_uuids(
            &ext_name,
            ext_exec.as_deref(),
            &ext_uuids,
            &dsym_uuid_index,
            &dsyms,
            opts.require_dsym_match,
            true,
            &mut errors,
            &mut warnings,
        );

        // 7f. Valid PrivacyInfo.xcprivacy presence
        let (ext_privacy_present, ext_privacy_valid) = check_bundle_privacy_manifest(
            &files,
            &ext_dir,
            &ext_name,
            opts.require_appex_privacy_manifest,
            true,
            &mut errors,
        );

        extensions.push(XcarchiveExtensionInfo {
            bundle_name: ext_name,
            bundle_path: ext_dir,
            is_app_clip,
            plist_format: ext_fmt,
            bundle_identifier: ext_bid,
            short_version: ext_short_ver,
            build_version: ext_build_ver,
            minimum_os_version: ext_min_os,
            extension_point_identifier: ext_point_id,
            extension_kind: ext_kind,
            executable_name: ext_exec,
            binary_uuids_by_arch: ext_uuids,
            dsym_matched: ext_dsym_matched,
            privacy_manifest_present: ext_privacy_present,
            privacy_manifest_valid: ext_privacy_valid,
            bundle_id_prefixed,
            version_matches_parent,
            min_os_compatible,
            extension_point_valid: ext_point_valid,
        });
    }

    // 8. Discover & validate Watch/*.app companion apps
    let watch_apps = inspect_watch_apps(
        &files,
        &app_dir,
        parent_bundle_id.as_deref(),
        parent_short_ver.as_deref(),
        parent_build_ver.as_deref(),
        &dsym_uuid_index,
        &dsyms,
        opts,
        &mut errors,
        &mut warnings,
    );

    Ok(XcarchiveReport {
        valid: errors.is_empty(),
        root_info,
        app,
        extensions,
        watch_apps,
        dsyms,
        errors,
        warnings,
    })
}

fn plist_str(dict: &BTreeMap<String, PlistValue>, key: &str) -> Option<String> {
    dict.get(key)
        .and_then(PlistValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn extract_root_info(dict: &BTreeMap<String, PlistValue>) -> XcarchiveRootInfo {
    let mut info = XcarchiveRootInfo {
        name: plist_str(dict, "Name"),
        scheme_name: plist_str(dict, "SchemeName"),
        archive_version: dict.get("ArchiveVersion").and_then(|v| match v {
            PlistValue::Integer(n) => Some(*n),
            PlistValue::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        }),
        ..XcarchiveRootInfo::default()
    };
    if let Some(app_props) = dict
        .get("ApplicationProperties")
        .and_then(PlistValue::as_dict)
    {
        info.application_path = plist_str(app_props, "ApplicationPath");
        info.bundle_identifier = plist_str(app_props, "CFBundleIdentifier");
        info.short_version = plist_str(app_props, "CFBundleShortVersionString");
        info.build_version = plist_str(app_props, "CFBundleVersion");
        info.signing_identity = plist_str(app_props, "SigningIdentity");
        info.team = plist_str(app_props, "Team");
    }
    info
}

fn locate_parent_app_plist(
    files: &BTreeMap<String, Vec<u8>>,
    root_info: &XcarchiveRootInfo,
) -> Result<String, FastlaneError> {
    if let Some(ref app_path) = root_info.application_path {
        let trimmed = app_path.trim_start_matches('/');
        let candidate = format!("Products/{trimmed}/Info.plist");
        if files.contains_key(&candidate) {
            return Ok(candidate);
        }
    }
    // Fallback: locate deterministic Products/Applications/<App>.app/Info.plist
    for path in files.keys() {
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() == 4
            && parts.first().copied() == Some("Products")
            && parts.get(1).copied() == Some("Applications")
            && parts.get(2).is_some_and(|p| p.ends_with(".app"))
            && parts.get(3).copied() == Some("Info.plist")
        {
            return Ok(path.clone());
        }
    }
    Err(FastlaneError::ArchiveError {
        message: "xcarchive does not contain Products/Applications/*.app/Info.plist".to_string(),
    })
}

fn discover_extension_bundles(
    files: &BTreeMap<String, Vec<u8>>,
    app_dir: &str,
) -> Vec<(String, bool)> {
    let plugins_prefix = format!("{app_dir}/PlugIns/");
    let clips_prefix = format!("{app_dir}/AppClips/");
    let mut found: BTreeMap<String, bool> = BTreeMap::new();

    for path in files.keys() {
        if let Some(rest) = path.strip_prefix(&plugins_prefix) {
            if let Some((bundle, _)) = rest.split_once('/') {
                if bundle.ends_with(".appex") {
                    found.insert(format!("{app_dir}/PlugIns/{bundle}"), false);
                }
            }
        } else if let Some(rest) = path.strip_prefix(&clips_prefix) {
            if let Some((bundle, _)) = rest.split_once('/') {
                if bundle.ends_with(".app") {
                    found.insert(format!("{app_dir}/AppClips/{bundle}"), true);
                }
            }
        }
    }

    found.into_iter().collect()
}

fn extract_and_validate_extension_point(
    ext_dict: &BTreeMap<String, PlistValue>,
    ext_name: &str,
    is_app_clip: bool,
    errors: &mut Vec<XcarchiveIssue>,
) -> (Option<String>, Option<String>, bool) {
    if is_app_clip {
        let has_ns_app_clip = ext_dict
            .get("NSAppClip")
            .and_then(PlistValue::as_dict)
            .is_some();
        if has_ns_app_clip {
            return (
                Some("com.apple.appclip".to_string()),
                Some("app_clip".to_string()),
                true,
            );
        }
        // Also allow explicit NSExtensionPointIdentifier == com.apple.appclip
        if let Some(pt) = ext_dict
            .get("NSExtension")
            .and_then(PlistValue::as_dict)
            .and_then(|d| plist_str(d, "NSExtensionPointIdentifier"))
        {
            if pt == "com.apple.appclip" {
                return (Some(pt), Some("app_clip".to_string()), true);
            }
        }
        errors.push(XcarchiveIssue {
            severity: XcarchiveSeverity::Error,
            code: "appclip_missing_nsappclip".to_string(),
            itms_code: Some("ITMS-90837".to_string()),
            bundle: Some(ext_name.to_string()),
            message: format!(
                "App Clip '{ext_name}' Info.plist must declare an NSAppClip dictionary"
            ),
        });
        return (None, Some("app_clip".to_string()), false);
    }

    let point_id = ext_dict
        .get("NSExtension")
        .and_then(PlistValue::as_dict)
        .and_then(|d| plist_str(d, "NSExtensionPointIdentifier"))
        .or_else(|| {
            ext_dict
                .get("EXAppExtensionAttributes")
                .and_then(PlistValue::as_dict)
                .and_then(|d| plist_str(d, "EXExtensionPointIdentifier"))
        });

    let Some(pid) = point_id else {
        errors.push(XcarchiveIssue {
            severity: XcarchiveSeverity::Error,
            code: "appex_missing_extension_point".to_string(),
            itms_code: Some("ITMS-90361".to_string()),
            bundle: Some(ext_name.to_string()),
            message: format!(
                "extension '{ext_name}' Info.plist is missing NSExtension.NSExtensionPointIdentifier"
            ),
        });
        return (None, None, false);
    };

    match classify_extension_point(&pid) {
        Some(kind) => (Some(pid), Some(kind.to_string()), true),
        None => {
            errors.push(XcarchiveIssue {
                severity: XcarchiveSeverity::Error,
                code: "appex_invalid_extension_point".to_string(),
                itms_code: Some("ITMS-90361".to_string()),
                bundle: Some(ext_name.to_string()),
                message: format!(
                    "extension '{ext_name}' declares unrecognized NSExtensionPointIdentifier '{pid}'"
                ),
            });
            (Some(pid), None, false)
        }
    }
}

fn parse_xcarchive_dsyms(
    files: &BTreeMap<String, Vec<u8>>,
    errors: &mut Vec<XcarchiveIssue>,
) -> Result<Vec<XcarchiveDsymInfo>, FastlaneError> {
    let mut out = Vec::new();
    for (path, bytes) in files {
        let Some(rest) = path.strip_prefix("dSYMs/") else {
            continue;
        };
        // dSYMs/<Name>.dSYM/Contents/Resources/DWARF/<Binary>
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() == 5
            && parts.first().is_some_and(|p| p.ends_with(".dSYM"))
            && parts.get(1).copied() == Some("Contents")
            && parts.get(2).copied() == Some("Resources")
            && parts.get(3).copied() == Some("DWARF")
        {
            let dsym_name = parts.first().copied().unwrap_or("").to_string();
            let binary_name = parts.get(4).copied().unwrap_or("").to_string();
            let dsym_plist_path = format!("dSYMs/{dsym_name}/Contents/Info.plist");
            let bundle_identifier = files
                .get(&dsym_plist_path)
                .and_then(|b| parse_plist_bytes(b).ok())
                .and_then(|(_, v)| v.as_dict().and_then(|d| plist_str(d, "CFBundleIdentifier")));

            match parse_macho_bytes(bytes) {
                Ok(macho) => {
                    out.push(XcarchiveDsymInfo {
                        dsym_name,
                        binary_name,
                        bundle_identifier,
                        uuids_by_arch: macho.uuids_by_arch(),
                    });
                }
                Err(e) => {
                    errors.push(XcarchiveIssue {
                        severity: XcarchiveSeverity::Error,
                        code: "dsym_corrupt_macho".to_string(),
                        itms_code: None,
                        bundle: Some(dsym_name),
                        message: format!("failed parsing DWARF Mach-O '{path}': {e}"),
                    });
                }
            }
        }
    }
    Ok(out)
}

fn build_dsym_uuid_index(dsyms: &[XcarchiveDsymInfo]) -> BTreeMap<(String, String), String> {
    let mut idx = BTreeMap::new();
    for d in dsyms {
        for (arch, uuid) in &d.uuids_by_arch {
            idx.insert((arch.clone(), uuid.clone()), d.dsym_name.clone());
        }
    }
    idx
}

fn inspect_bundle_executable_macho(
    files: &BTreeMap<String, Vec<u8>>,
    bundle_dir: &str,
    exec_name: Option<&str>,
    bundle_name: &str,
    errors: &mut Vec<XcarchiveIssue>,
) -> BTreeMap<String, String> {
    let Some(exec) = exec_name else {
        return BTreeMap::new();
    };
    let bin_path = format!("{bundle_dir}/{exec}");
    let Some(bin_bytes) = files.get(&bin_path) else {
        return BTreeMap::new();
    };
    match parse_macho_bytes(bin_bytes) {
        Ok(info) => extract_macho_uuids(&info),
        Err(e) => {
            errors.push(XcarchiveIssue {
                severity: XcarchiveSeverity::Error,
                code: "macho_corrupt_binary".to_string(),
                itms_code: None,
                bundle: Some(bundle_name.to_string()),
                message: format!("failed parsing Mach-O binary '{bin_path}': {e}"),
            });
            BTreeMap::new()
        }
    }
}

fn extract_macho_uuids(info: &MachoBinaryInfo) -> BTreeMap<String, String> {
    info.uuids_by_arch()
}

#[allow(clippy::too_many_arguments)]
fn verify_bundle_dsym_uuids(
    bundle_name: &str,
    exec_name: Option<&str>,
    binary_uuids: &BTreeMap<String, String>,
    dsym_uuid_index: &BTreeMap<(String, String), String>,
    dsyms: &[XcarchiveDsymInfo],
    require_dsym_match: bool,
    is_extension: bool,
    errors: &mut Vec<XcarchiveIssue>,
    warnings: &mut Vec<XcarchiveIssue>,
) -> bool {
    if binary_uuids.is_empty() {
        return true;
    }
    let mut all_matched = true;
    let prefix = if is_extension { "appex" } else { "app" };
    let matching_named_dsym = exec_name.and_then(|ex| {
        dsyms
            .iter()
            .find(|d| d.binary_name == ex || d.dsym_name == format!("{bundle_name}.dSYM"))
    });

    for (arch, uuid) in binary_uuids {
        if dsym_uuid_index.contains_key(&(arch.clone(), uuid.clone())) {
            continue;
        }
        all_matched = false;
        let (code, msg) = if let Some(dsym) = matching_named_dsym {
            let actual = dsym
                .uuids_by_arch
                .get(arch)
                .map(String::as_str)
                .unwrap_or("<missing arch>");
            (
                format!("{prefix}_dsym_uuid_mismatch"),
                format!(
                    "bundle '{bundle_name}' ({arch}) Mach-O LC_UUID {uuid} does not match '{}' ({actual})",
                    dsym.dsym_name
                ),
            )
        } else {
            (
                format!("{prefix}_dsym_missing"),
                format!(
                    "bundle '{bundle_name}' ({arch}) Mach-O LC_UUID {uuid} has no matching .dSYM in dSYMs/"
                ),
            )
        };
        let issue = XcarchiveIssue {
            severity: if require_dsym_match {
                XcarchiveSeverity::Error
            } else {
                XcarchiveSeverity::Warning
            },
            code,
            itms_code: None,
            bundle: Some(bundle_name.to_string()),
            message: msg,
        };
        if require_dsym_match {
            errors.push(issue);
        } else {
            warnings.push(issue);
        }
    }

    all_matched
}

fn check_bundle_privacy_manifest(
    files: &BTreeMap<String, Vec<u8>>,
    bundle_dir: &str,
    bundle_name: &str,
    required: bool,
    is_extension: bool,
    errors: &mut Vec<XcarchiveIssue>,
) -> (bool, bool) {
    let privacy_path = format!("{bundle_dir}/PrivacyInfo.xcprivacy");
    let prefix = if is_extension { "appex" } else { "app" };
    let Some(bytes) = files.get(&privacy_path) else {
        if required {
            errors.push(XcarchiveIssue {
                severity: XcarchiveSeverity::Error,
                code: format!("{prefix}_privacy_manifest_missing"),
                itms_code: Some("ITMS-91053".to_string()),
                bundle: Some(bundle_name.to_string()),
                message: format!(
                    "bundle '{bundle_name}' is missing required PrivacyInfo.xcprivacy"
                ),
            });
        }
        return (false, !required);
    };

    match validate_privacy_manifest_bytes(bytes, &privacy_path) {
        Ok(report) => {
            if !report.valid {
                for iss in report
                    .issues
                    .iter()
                    .filter(|i| i.severity == PrivacyIssueSeverity::Error)
                {
                    errors.push(XcarchiveIssue {
                        severity: XcarchiveSeverity::Error,
                        code: format!("{prefix}_privacy_manifest_invalid"),
                        itms_code: Some("ITMS-91053".to_string()),
                        bundle: Some(bundle_name.to_string()),
                        message: format!(
                            "bundle '{bundle_name}' PrivacyInfo.xcprivacy error [{}]: {}",
                            iss.code, iss.message
                        ),
                    });
                }
            }
            (true, report.valid)
        }
        Err(e) => {
            errors.push(XcarchiveIssue {
                severity: XcarchiveSeverity::Error,
                code: format!("{prefix}_privacy_manifest_invalid"),
                itms_code: Some("ITMS-91053".to_string()),
                bundle: Some(bundle_name.to_string()),
                message: format!("failed parsing '{privacy_path}': {e}"),
            });
            (true, false)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_bundle_entitlements(
    files: &BTreeMap<String, Vec<u8>>,
    app_dir: &str,
    app_name: &str,
    parent_bundle_id: Option<&str>,
    root_team: Option<&str>,
    allow_get_task_allow: bool,
    errors: &mut Vec<XcarchiveIssue>,
    warnings: &mut Vec<XcarchiveIssue>,
) -> XcarchiveEntitlementsSummary {
    // Prefer archived-expanded-entitlements.xcent, then *.entitlements, then embedded.mobileprovision
    let xcent_path = format!("{app_dir}/archived-expanded-entitlements.xcent");
    let custom_ent_path = files
        .keys()
        .find(|k| k.starts_with(&format!("{app_dir}/")) && k.ends_with(".entitlements"))
        .cloned();
    let prov_path = format!("{app_dir}/embedded.mobileprovision");

    let (source, ent_map) = if let Some(b) = files.get(&xcent_path) {
        match parse_entitlements_bytes(b) {
            Ok(map) => (Some(xcent_path), map),
            Err(e) => {
                errors.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Error,
                    code: "app_entitlements_parse_error".to_string(),
                    itms_code: None,
                    bundle: Some(app_name.to_string()),
                    message: format!("failed parsing '{xcent_path}': {e}"),
                });
                return XcarchiveEntitlementsSummary::default();
            }
        }
    } else if let Some(ep) = custom_ent_path {
        if let Some(b) = files.get(&ep) {
            match parse_entitlements_bytes(b) {
                Ok(map) => (Some(ep), map),
                Err(e) => {
                    errors.push(XcarchiveIssue {
                        severity: XcarchiveSeverity::Error,
                        code: "app_entitlements_parse_error".to_string(),
                        itms_code: None,
                        bundle: Some(app_name.to_string()),
                        message: format!("failed parsing '{ep}': {e}"),
                    });
                    return XcarchiveEntitlementsSummary::default();
                }
            }
        } else {
            return XcarchiveEntitlementsSummary::default();
        }
    } else if let Some(b) = files.get(&prov_path) {
        match parse_mobileprovision(b) {
            Ok(prof) => (Some(prov_path), prof.entitlements),
            Err(e) => {
                warnings.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Warning,
                    code: "app_mobileprovision_parse_warning".to_string(),
                    itms_code: None,
                    bundle: Some(app_name.to_string()),
                    message: format!("failed parsing '{prov_path}': {e}"),
                });
                return XcarchiveEntitlementsSummary::default();
            }
        }
    } else {
        return XcarchiveEntitlementsSummary::default();
    };

    let application_identifier = plist_str(&ent_map, "application-identifier");
    let team_identifier = plist_str(&ent_map, "com.apple.developer.team-identifier");
    let aps_environment = plist_str(&ent_map, "aps-environment");
    let get_task_allow = ent_map.get("get-task-allow").and_then(PlistValue::as_bool);

    let app_groups = extract_plist_string_array(&ent_map, "com.apple.security.application-groups");
    let associated_domains =
        extract_plist_string_array(&ent_map, "com.apple.developer.associated-domains");
    let keys: Vec<String> = ent_map.keys().cloned().collect();

    if get_task_allow == Some(true) && !allow_get_task_allow {
        errors.push(XcarchiveIssue {
            severity: XcarchiveSeverity::Error,
            code: "entitlements_get_task_allow_enabled".to_string(),
            itms_code: Some("ITMS-90046".to_string()),
            bundle: Some(app_name.to_string()),
            message: format!(
                "ITMS-90046: archive '{app_name}' entitlements set get-task-allow=true (App Store rejects debuggable archives)"
            ),
        });
    }

    if let (Some(team_root), Some(ref team_ent)) = (root_team, &team_identifier) {
        if team_root != team_ent {
            errors.push(XcarchiveIssue {
                severity: XcarchiveSeverity::Error,
                code: "entitlements_team_mismatch".to_string(),
                itms_code: None,
                bundle: Some(app_name.to_string()),
                message: format!(
                    "entitlements team '{team_ent}' does not match xcarchive Info.plist Team '{team_root}'"
                ),
            });
        }
    }

    if let (Some(p_bid), Some(ref app_id_ent)) = (parent_bundle_id, &application_identifier) {
        let stripped = app_id_ent
            .split_once('.')
            .map(|(_, rest)| rest)
            .unwrap_or(app_id_ent.as_str());
        if stripped != "*" && stripped != p_bid && !stripped.ends_with(".*") {
            errors.push(XcarchiveIssue {
                severity: XcarchiveSeverity::Error,
                code: "entitlements_app_id_mismatch".to_string(),
                itms_code: Some("ITMS-90046".to_string()),
                bundle: Some(app_name.to_string()),
                message: format!(
                    "entitlements application-identifier '{app_id_ent}' does not match app CFBundleIdentifier '{p_bid}'"
                ),
            });
        }
    }

    XcarchiveEntitlementsSummary {
        source,
        application_identifier,
        team_identifier,
        aps_environment,
        get_task_allow,
        app_groups,
        associated_domains,
        keys,
    }
}

fn extract_plist_string_array(dict: &BTreeMap<String, PlistValue>, key: &str) -> Vec<String> {
    let mut vals: BTreeSet<String> = BTreeSet::new();
    if let Some(PlistValue::Array(arr)) = dict.get(key) {
        for item in arr {
            if let Some(s) = item.as_str() {
                if !s.trim().is_empty() {
                    vals.insert(s.trim().to_string());
                }
            }
        }
    }
    vals.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
fn inspect_watch_apps(
    files: &BTreeMap<String, Vec<u8>>,
    app_dir: &str,
    parent_bundle_id: Option<&str>,
    parent_short_ver: Option<&str>,
    parent_build_ver: Option<&str>,
    dsym_uuid_index: &BTreeMap<(String, String), String>,
    dsyms: &[XcarchiveDsymInfo],
    opts: &XcarchiveOptions,
    errors: &mut Vec<XcarchiveIssue>,
    warnings: &mut Vec<XcarchiveIssue>,
) -> Vec<XcarchiveWatchAppInfo> {
    let watch_prefix = format!("{app_dir}/Watch/");
    let mut watch_dirs: BTreeSet<String> = BTreeSet::new();
    for path in files.keys() {
        if let Some(rest) = path.strip_prefix(&watch_prefix) {
            if let Some((bundle, _)) = rest.split_once('/') {
                if bundle.ends_with(".app") {
                    watch_dirs.insert(format!("{app_dir}/Watch/{bundle}"));
                }
            }
        }
    }

    let mut out = Vec::new();
    for w_dir in watch_dirs {
        let w_name = w_dir.rsplit('/').next().unwrap_or(&w_dir).to_string();
        let w_plist = format!("{w_dir}/Info.plist");
        let Some(bytes) = files.get(&w_plist) else {
            errors.push(XcarchiveIssue {
                severity: XcarchiveSeverity::Error,
                code: "watch_missing_info_plist".to_string(),
                itms_code: Some("ITMS-90057".to_string()),
                bundle: Some(w_name),
                message: format!("embedded Watch app '{w_dir}' is missing Info.plist"),
            });
            continue;
        };
        let Ok((_, val)) = parse_plist_bytes(bytes) else {
            errors.push(XcarchiveIssue {
                severity: XcarchiveSeverity::Error,
                code: "watch_invalid_info_plist".to_string(),
                itms_code: Some("ITMS-90057".to_string()),
                bundle: Some(w_name),
                message: format!("failed parsing Watch app '{w_plist}'"),
            });
            continue;
        };
        let Some(dict) = val.as_dict() else {
            continue;
        };
        let w_bid = plist_str(dict, "CFBundleIdentifier");
        let w_sv = plist_str(dict, "CFBundleShortVersionString");
        let w_bv = plist_str(dict, "CFBundleVersion");
        let companion = plist_str(dict, "WKCompanionAppBundleIdentifier");
        let w_exec = plist_str(dict, "CFBundleExecutable")
            .or_else(|| w_name.strip_suffix(".app").map(String::from));

        if let (Some(p_bid), Some(ref bid)) = (parent_bundle_id, &w_bid) {
            if !is_strict_bundle_id_child(p_bid, bid) {
                errors.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Error,
                    code: "watch_bundle_id_prefix".to_string(),
                    itms_code: Some("ITMS-90347".to_string()),
                    bundle: Some(w_name.clone()),
                    message: format!(
                        "Watch app '{w_name}' CFBundleIdentifier '{bid}' must be strictly prefixed by '{p_bid}.'"
                    ),
                });
            }
        }
        if let (Some(p_bid), Some(ref comp)) = (parent_bundle_id, &companion) {
            if comp != p_bid {
                errors.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Error,
                    code: "watch_companion_mismatch".to_string(),
                    itms_code: Some("ITMS-90392".to_string()),
                    bundle: Some(w_name.clone()),
                    message: format!(
                        "Watch app '{w_name}' WKCompanionAppBundleIdentifier '{comp}' does not match parent app '{p_bid}'"
                    ),
                });
            }
        }
        if let (Some(p_sv), Some(ref sv)) = (parent_short_ver, &w_sv) {
            if sv != p_sv {
                errors.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Error,
                    code: "watch_short_version_mismatch".to_string(),
                    itms_code: Some("ITMS-90473".to_string()),
                    bundle: Some(w_name.clone()),
                    message: format!(
                        "Watch app '{w_name}' CFBundleShortVersionString '{sv}' does not match parent app '{p_sv}'"
                    ),
                });
            }
        }
        if let (Some(p_bv), Some(ref bv)) = (parent_build_ver, &w_bv) {
            if bv != p_bv {
                errors.push(XcarchiveIssue {
                    severity: XcarchiveSeverity::Error,
                    code: "watch_build_version_mismatch".to_string(),
                    itms_code: Some("ITMS-90362".to_string()),
                    bundle: Some(w_name.clone()),
                    message: format!(
                        "Watch app '{w_name}' CFBundleVersion '{bv}' does not match parent app '{p_bv}'"
                    ),
                });
            }
        }

        let w_uuids =
            inspect_bundle_executable_macho(files, &w_dir, w_exec.as_deref(), &w_name, errors);
        let w_dsym_matched = verify_bundle_dsym_uuids(
            &w_name,
            w_exec.as_deref(),
            &w_uuids,
            dsym_uuid_index,
            dsyms,
            opts.require_dsym_match,
            true,
            errors,
            warnings,
        );
        let (w_priv_present, w_priv_valid) = check_bundle_privacy_manifest(
            files, &w_dir, &w_name, false, // Watch app PrivacyInfo is checked if present
            true, errors,
        );

        out.push(XcarchiveWatchAppInfo {
            bundle_name: w_name,
            bundle_path: w_dir,
            bundle_identifier: w_bid,
            short_version: w_sv,
            build_version: w_bv,
            companion_bundle_identifier: companion,
            binary_uuids_by_arch: w_uuids,
            dsym_matched: w_dsym_matched,
            privacy_manifest_present: w_priv_present,
            privacy_manifest_valid: w_priv_valid,
        });
    }
    out
}

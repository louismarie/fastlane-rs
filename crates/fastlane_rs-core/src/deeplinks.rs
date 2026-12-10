//! Apple Universal Links (`apple-app-site-association`) & Android App Links (`assetlinks.json`)
//! Deep-Link Verifier & Route Simulator.
//!
//! Pure-Rust (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`):
//! - Validates Apple `apple-app-site-association` (AASA) JSON:
//!   - 128 KiB (131,072 byte) Apple CDN file-size limit
//!   - v1 (`paths` with `NOT ` exclusions, `*`, `?`, legacy `apps: []`, `appID`) &
//!     v2 (`appIDs`, `components` with `/`, `?` string/map, `#`, `exclude`, `caseSensitive`,
//!     `percentEncoded`, `substitutionVariables`, plus `webcredentials` & `appclips`)
//!   - Strict `<10-char TeamID>.<BundleID>` App ID validation & shadowed-exclusion detection
//!   - Cross-check against `.mobileprovision` CMS profiles, `.entitlements`
//!     (`com.apple.developer.associated-domains` `applinks:`), and `Info.plist` (`CFBundleIdentifier`)
//! - Validates Android `.well-known/assetlinks.json` (Digital Asset Links):
//!   - `delegate_permission/common.handle_all_urls`, `namespace: "android_app"`, valid `package_name`,
//!     exact 32-byte colon-hex SHA-256 certificate fingerprints (catching SHA-1 pastes & bad hex)
//!   - Cross-check against `AndroidManifest.xml` (`android:autoVerify="true"`, `VIEW` + `DEFAULT` +
//!     `BROWSABLE` categories, `<data>` schemes/hosts/paths, and package name)
//! - Simulates `--test-url https://...` routing against both Apple AASA v1/v2 and Android App Links!
//! - Emits OASIS SARIF 2.1.0 diagnostics ready for GitHub Code Scanning / GitLab Security.

use crate::audit::{build_sarif_2_1_0, SarifLevel, SarifLog, UnifiedAuditFinding};
use crate::error::FastlaneError;
use crate::ios_preflight::parse_entitlements_bytes;
use crate::l10n::{parse_xml_document, XmlElement};
use crate::match_vault::PlistValue;
use crate::provisioning::{
    extract_bundle_id_from_info_plist, parse_mobileprovision_cms, ParsedMobileProvision,
};
use crate::redact::SecretRedactor;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Apple CDN hard uncompressed file-size limit for `apple-app-site-association` (128 KiB).
pub const AASA_MAX_BYTES: usize = 128 * 1024;

/// Maximum `assetlinks.json` size accepted (1 MiB).
pub const ASSETLINKS_MAX_BYTES: usize = 1024 * 1024;

/// Canonical Android App Links relation URI in `.well-known/assetlinks.json`.
pub const ANDROID_HANDLE_ALL_URLS_RELATION: &str = "delegate_permission/common.handle_all_urls";

/// Secondary valid Digital Asset Links relation (Smart Lock / Credential Manager).
pub const ANDROID_GET_LOGIN_CREDS_RELATION: &str = "delegate_permission/common.get_login_creds";

/// Canonical Android App Links intent action.
pub const ANDROID_ACTION_VIEW: &str = "android.intent.action.VIEW";
pub const ANDROID_CATEGORY_DEFAULT: &str = "android.intent.category.DEFAULT";
pub const ANDROID_CATEGORY_BROWSABLE: &str = "android.intent.category.BROWSABLE";

// ---------------------------------------------------------------------------
// Severity & Issue Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DeepLinkSeverity {
    Error,
    Warning,
    Note,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeepLinkIssue {
    pub severity: DeepLinkSeverity,
    pub platform: String,
    pub code: String,
    pub source_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub message: String,
}

// ---------------------------------------------------------------------------
// Apple AASA (apple-app-site-association) Structures
// ---------------------------------------------------------------------------

/// Query matcher inside an AASA v2 `components` object (either raw pattern string or param map).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum AasaQueryMatcher {
    String(String),
    Map(BTreeMap<String, String>),
}

/// Single AASA v2 `components` rule object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AasaComponentRule {
    #[serde(rename = "/", default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(rename = "?", default, skip_serializing_if = "Option::is_none")]
    pub query: Option<AasaQueryMatcher>,
    #[serde(rename = "#", default, skip_serializing_if = "Option::is_none")]
    pub fragment: Option<String>,
    #[serde(default)]
    pub exclude: bool,
    /// Per Apple AASA v2 spec, `caseSensitive` defaults to `true`.
    #[serde(default = "default_true_bool")]
    pub case_sensitive: bool,
    /// Per Apple AASA v2 spec, `percentEncoded` defaults to `true`.
    #[serde(default = "default_true_bool")]
    pub percent_encoded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(default)]
    pub unknown_keys: Vec<String>,
}

fn default_true_bool() -> bool {
    true
}

/// Single entry inside `applinks.details[]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AasaDetailEntry {
    pub app_ids: Vec<String>,
    /// Legacy v1 path patterns (`"/items/*"`, `"NOT /admin/*"`).
    #[serde(default)]
    pub paths: Vec<String>,
    /// Modern v2 component rules (takes precedence over `paths` on iOS 13+).
    #[serde(default)]
    pub components: Vec<AasaComponentRule>,
    pub has_legacy_app_id: bool,
    pub has_v2_app_ids: bool,
}

/// Parsed Apple `apple-app-site-association` document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedAasa {
    pub byte_len: usize,
    pub has_applinks: bool,
    pub legacy_apps: Vec<String>,
    pub details: Vec<AasaDetailEntry>,
    pub substitution_variables: BTreeMap<String, Vec<String>>,
    pub webcredentials_apps: Vec<String>,
    pub appclips_apps: Vec<String>,
    pub activitycontinuation_apps: Vec<String>,
    pub schema_version_detected: String,
}

/// Parsed associated domain entry from `com.apple.developer.associated-domains`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedAssociatedDomain {
    pub raw: String,
    pub service: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Cross-check context for Apple AASA verification (derived from `.mobileprovision`, `.entitlements`, `Info.plist`, or CLI).
#[derive(Debug, Clone, Default)]
pub struct AasaCrossCheckContext {
    pub source_file: String,
    pub team_id: Option<String>,
    pub bundle_id: Option<String>,
    pub expected_domains: Vec<String>,
    pub associated_domains_entitlement: Vec<String>,
    pub profile: Option<ParsedMobileProvision>,
}

// ---------------------------------------------------------------------------
// Android `assetlinks.json` & `AndroidManifest.xml` Structures
// ---------------------------------------------------------------------------

/// Single Digital Asset Links statement in `.well-known/assetlinks.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetLinkStatement {
    pub relation: Vec<String>,
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(default)]
    pub sha256_cert_fingerprints: Vec<String>,
}

/// Parsed `.well-known/assetlinks.json` file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedAssetLinks {
    pub byte_len: usize,
    pub statements: Vec<AssetLinkStatement>,
}

/// Single `<data .../>` element inside an Android `<intent-filter>`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AndroidIntentData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_suffix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_advanced_pattern: Option<String>,
}

/// Parsed Android `<intent-filter>` extracted from an `<activity>` or `<activity-alias>`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AndroidAppLinkFilter {
    pub activity_name: String,
    pub auto_verify: bool,
    pub actions: Vec<String>,
    pub categories: Vec<String>,
    pub data_elements: Vec<AndroidIntentData>,
    pub line: usize,
}

/// Parsed deep-link metadata from plain XML `AndroidManifest.xml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ParsedAndroidDeepLinkManifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    pub intent_filters: Vec<AndroidAppLinkFilter>,
}

/// Cross-check context for Android `assetlinks.json` verification.
#[derive(Debug, Clone, Default)]
pub struct AssetLinksCrossCheckContext {
    pub source_file: String,
    pub package_name: Option<String>,
    pub expected_domains: Vec<String>,
    pub expected_sha256_fingerprints: Vec<String>,
    pub android_manifest: Option<ParsedAndroidDeepLinkManifest>,
}

// ---------------------------------------------------------------------------
// URL Parser & Route Simulation Types
// ---------------------------------------------------------------------------

/// Parsed HTTP/HTTPS deep-link URL for offline route simulation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedDeepLinkUrl {
    pub raw: String,
    pub scheme: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(default)]
    pub query_params: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment: Option<String>,
}

/// iOS Universal Links route simulation outcome for one URL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IosRouteMatchResult {
    pub matched: bool,
    pub domain_entitled: Option<bool>,
    pub matched_app_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded_by_rule: Option<String>,
    pub reason: String,
}

/// Android App Links route simulation outcome for one URL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AndroidRouteMatchResult {
    pub matched: bool,
    pub verified_app_link: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_activity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    pub reason: String,
}

/// Combined route simulation result for one `--test-url`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeepLinkUrlSimulation {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ios: Option<IosRouteMatchResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android: Option<AndroidRouteMatchResult>,
}

/// Complete verification report combining AASA, `assetlinks.json`, cross-checks, and URL simulations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeepLinkVerificationReport {
    pub passed: bool,
    pub error_count: usize,
    pub warning_count: usize,
    pub note_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aasa: Option<ParsedAasa>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assetlinks: Option<ParsedAssetLinks>,
    #[serde(default)]
    pub url_simulations: Vec<DeepLinkUrlSimulation>,
    pub errors: Vec<DeepLinkIssue>,
    pub warnings: Vec<DeepLinkIssue>,
    pub notes: Vec<DeepLinkIssue>,
}

// ---------------------------------------------------------------------------
// Identifier & Fingerprint Validators
// ---------------------------------------------------------------------------

/// Validate Apple `TeamID.BundleID` format (10-char ASCII alphanumeric Team ID + `.` + bundle ID).
pub fn is_valid_apple_app_id(raw: &str) -> bool {
    let Some((team, bundle)) = raw.split_once('.') else {
        return false;
    };
    if team.len() != 10 || !team.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    if bundle.is_empty()
        || bundle.starts_with('.')
        || bundle.ends_with('.')
        || bundle.contains("..")
    {
        return false;
    }
    bundle.split('.').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'*'))
    })
}

/// Validate Android `package_name` (applicationId: >= 2 dot-separated Java identifier segments).
pub fn is_valid_android_package_name(raw: &str) -> bool {
    let segments: Vec<&str> = raw.split('.').collect();
    if segments.len() < 2 {
        return false;
    }
    for seg in segments {
        let Some(&first) = seg.as_bytes().first() else {
            return false;
        };
        if !first.is_ascii_alphabetic() {
            return false;
        }
        if !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
    }
    true
}

/// Classification of an Android `sha256_cert_fingerprints` string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sha256FingerprintValidity {
    ValidUppercase,
    ValidLowercaseOrMixed,
    LooksLikeSha1,
    Malformed,
}

/// Validate colon-separated 32-byte SHA-256 certificate fingerprint format
/// (`AA:BB:...:FF`, 32 hex pairs = 95 characters).
pub fn classify_android_sha256_fingerprint(raw: &str) -> Sha256FingerprintValidity {
    let parts: Vec<&str> = raw.split(':').collect();
    let all_hex_pairs = !parts.is_empty()
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    if !all_hex_pairs {
        return Sha256FingerprintValidity::Malformed;
    }
    if parts.len() == 20 {
        return Sha256FingerprintValidity::LooksLikeSha1;
    }
    if parts.len() != 32 {
        return Sha256FingerprintValidity::Malformed;
    }
    if raw.bytes().all(|b| !b.is_ascii_lowercase()) {
        Sha256FingerprintValidity::ValidUppercase
    } else {
        Sha256FingerprintValidity::ValidLowercaseOrMixed
    }
}

/// Normalize a colon-hex or raw-hex SHA-256 fingerprint to canonical uppercase `XX:XX:...` form.
pub fn normalize_sha256_colon_hex(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-' | '\t' | '\r' | '\n'))
        .collect();
    if cleaned.len() != 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let upper = cleaned.to_ascii_uppercase();
    let mut pairs = Vec::with_capacity(32);
    for i in (0..64).step_by(2) {
        if let Some(p) = upper.get(i..i + 2) {
            pairs.push(p);
        }
    }
    Some(pairs.join(":"))
}

/// Parse an iOS `com.apple.developer.associated-domains` entitlement string such as
/// `"applinks:example.com"`, `"applinks:*.example.com?mode=developer"`, or flag invalid
/// entries like `"applinks:https://example.com/path"`.
pub fn parse_associated_domain_entry(raw: &str) -> ParsedAssociatedDomain {
    let trimmed = raw.trim();
    if trimmed == "*" {
        return ParsedAssociatedDomain {
            raw: raw.to_string(),
            service: "*".to_string(),
            host: "*".to_string(),
            mode: None,
            valid: true,
            error: None,
        };
    }
    let Some((service, rest)) = trimmed.split_once(':') else {
        return ParsedAssociatedDomain {
            raw: raw.to_string(),
            service: String::new(),
            host: String::new(),
            mode: None,
            valid: false,
            error: Some(format!(
                "associated domain '{raw}' missing '<service>:<domain>' prefix (e.g. 'applinks:example.com')"
            )),
        };
    };
    let known_service = matches!(
        service,
        "applinks" | "webcredentials" | "activitycontinuation" | "appclips"
    );
    if !known_service {
        return ParsedAssociatedDomain {
            raw: raw.to_string(),
            service: service.to_string(),
            host: rest.to_string(),
            mode: None,
            valid: false,
            error: Some(format!(
                "unknown associated-domains service '{service}' in '{raw}'"
            )),
        };
    }
    let (host_part, mode_part) = match rest.split_once('?') {
        Some((h, q)) => (h, Some(q.to_string())),
        None => (rest, None),
    };
    if host_part.starts_with("http://")
        || host_part.starts_with("https://")
        || host_part.contains('/')
        || host_part.trim().is_empty()
        || host_part.contains(' ')
    {
        return ParsedAssociatedDomain {
            raw: raw.to_string(),
            service: service.to_string(),
            host: host_part.to_string(),
            mode: mode_part,
            valid: false,
            error: Some(format!(
                "associated domain '{raw}' must contain only a bare hostname (no scheme or path)"
            )),
        };
    }
    if let Some(ref q) = mode_part {
        if !matches!(
            q.as_str(),
            "mode=developer" | "mode=managed" | "mode=developer+managed" | "mode=managed+developer"
        ) {
            return ParsedAssociatedDomain {
                raw: raw.to_string(),
                service: service.to_string(),
                host: host_part.to_string(),
                mode: mode_part.clone(),
                valid: false,
                error: Some(format!(
                    "associated domain '{raw}' has invalid query parameter '?{q}' (expected ?mode=developer or ?mode=managed)"
                )),
            };
        }
    }
    ParsedAssociatedDomain {
        raw: raw.to_string(),
        service: service.to_string(),
        host: host_part.to_ascii_lowercase(),
        mode: mode_part,
        valid: true,
        error: None,
    }
}

/// Match a URL hostname against an Apple `applinks:` domain pattern (`example.com` or `*.example.com`).
/// Per Apple Universal Links spec, `*.example.com` matches subdomains (`shop.example.com`)
/// and does NOT match the bare apex `example.com`.
pub fn apple_host_matches_domain(url_host: &str, domain_pattern: &str) -> bool {
    let h = url_host.to_ascii_lowercase();
    let p = domain_pattern.to_ascii_lowercase();
    if p == "*" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if h.len() > suffix.len() + 1 && h.ends_with(suffix) {
            let dot_idx = h.len() - suffix.len() - 1;
            return h.as_bytes().get(dot_idx) == Some(&b'.');
        }
        false
    } else {
        h == p
    }
}

/// Match a URL hostname against an Android `<data android:host="...">` pattern (`example.com` or `*.example.com`).
pub fn android_host_matches_pattern(url_host: &str, host_pattern: &str) -> bool {
    let h = url_host.to_ascii_lowercase();
    let p = host_pattern.to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix("*.") {
        if h.len() > suffix.len() + 1 && h.ends_with(suffix) {
            let dot_idx = h.len() - suffix.len() - 1;
            return h.as_bytes().get(dot_idx) == Some(&b'.');
        }
        false
    } else {
        h == p
    }
}

// ---------------------------------------------------------------------------
// 1. Apple AASA Parser & Validator
// ---------------------------------------------------------------------------

/// Parse an Apple `apple-app-site-association` JSON byte slice (supporting v1 & v2).
pub fn parse_aasa_bytes(bytes: &[u8]) -> Result<ParsedAasa, FastlaneError> {
    let text = std::str::from_utf8(bytes).map_err(|e| FastlaneError::DeepLinkError {
        message: format!("apple-app-site-association is not valid UTF-8: {e}"),
    })?;
    let val: JsonValue = serde_json::from_str(text).map_err(|e| FastlaneError::DeepLinkError {
        message: format!("invalid apple-app-site-association JSON: {e}"),
    })?;
    let obj = val
        .as_object()
        .ok_or_else(|| FastlaneError::DeepLinkError {
            message: "apple-app-site-association root must be a JSON object".to_string(),
        })?;

    let mut has_applinks = false;
    let mut legacy_apps = Vec::new();
    let mut details = Vec::new();
    let mut substitution_variables: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut uses_v1 = false;
    let mut uses_v2 = false;

    if let Some(al_val) = obj.get("applinks") {
        has_applinks = true;
        let al = al_val
            .as_object()
            .ok_or_else(|| FastlaneError::DeepLinkError {
                message: "AASA 'applinks' field must be a JSON object".to_string(),
            })?;

        if let Some(apps_val) = al.get("apps") {
            let apps_arr = apps_val
                .as_array()
                .ok_or_else(|| FastlaneError::DeepLinkError {
                    message: "AASA 'applinks.apps' must be a JSON array".to_string(),
                })?;
            for item in apps_arr {
                if let Some(s) = item.as_str() {
                    legacy_apps.push(s.to_string());
                } else {
                    legacy_apps.push(item.to_string());
                }
            }
        }

        if let Some(sv_val) = al.get("substitutionVariables") {
            let sv_obj = sv_val
                .as_object()
                .ok_or_else(|| FastlaneError::DeepLinkError {
                    message: "AASA 'applinks.substitutionVariables' must be a JSON object"
                        .to_string(),
                })?;
            for (var_name, vals) in sv_obj {
                let arr = vals
                    .as_array()
                    .ok_or_else(|| FastlaneError::DeepLinkError {
                        message: format!(
                            "AASA substitutionVariables['{var_name}'] must be an array of strings"
                        ),
                    })?;
                let mut list = Vec::new();
                for v in arr {
                    let s = v.as_str().ok_or_else(|| FastlaneError::DeepLinkError {
                        message: format!(
                            "AASA substitutionVariables['{var_name}'] entries must be strings"
                        ),
                    })?;
                    list.push(s.to_string());
                }
                substitution_variables.insert(var_name.clone(), list);
            }
        }

        if let Some(details_val) = al.get("details") {
            let det_arr = details_val
                .as_array()
                .ok_or_else(|| FastlaneError::DeepLinkError {
                    message: "AASA 'applinks.details' must be a JSON array".to_string(),
                })?;
            for (d_idx, entry_val) in det_arr.iter().enumerate() {
                let entry_obj =
                    entry_val
                        .as_object()
                        .ok_or_else(|| FastlaneError::DeepLinkError {
                            message: format!("AASA applinks.details[{d_idx}] must be an object"),
                        })?;

                let mut app_ids = Vec::new();
                let mut has_legacy_app_id = false;
                let mut has_v2_app_ids = false;

                if let Some(id_val) = entry_obj.get("appID") {
                    has_legacy_app_id = true;
                    uses_v1 = true;
                    let s = id_val
                        .as_str()
                        .ok_or_else(|| FastlaneError::DeepLinkError {
                            message: format!(
                                "AASA applinks.details[{d_idx}].appID must be a string"
                            ),
                        })?;
                    app_ids.push(s.to_string());
                }
                if let Some(ids_val) = entry_obj.get("appIDs") {
                    has_v2_app_ids = true;
                    uses_v2 = true;
                    let ids_arr =
                        ids_val
                            .as_array()
                            .ok_or_else(|| FastlaneError::DeepLinkError {
                                message: format!(
                                "AASA applinks.details[{d_idx}].appIDs must be an array of strings"
                            ),
                            })?;
                    for id_item in ids_arr {
                        let s = id_item
                            .as_str()
                            .ok_or_else(|| FastlaneError::DeepLinkError {
                                message: format!(
                                    "AASA applinks.details[{d_idx}].appIDs elements must be strings"
                                ),
                            })?;
                        app_ids.push(s.to_string());
                    }
                }

                let mut paths = Vec::new();
                if let Some(paths_val) = entry_obj.get("paths") {
                    uses_v1 = true;
                    let p_arr =
                        paths_val
                            .as_array()
                            .ok_or_else(|| FastlaneError::DeepLinkError {
                                message: format!(
                                "AASA applinks.details[{d_idx}].paths must be an array of strings"
                            ),
                            })?;
                    for p in p_arr {
                        let s = p.as_str().ok_or_else(|| FastlaneError::DeepLinkError {
                            message: format!(
                                "AASA applinks.details[{d_idx}].paths elements must be strings"
                            ),
                        })?;
                        paths.push(s.to_string());
                    }
                }

                let mut components = Vec::new();
                if let Some(comp_val) = entry_obj.get("components") {
                    uses_v2 = true;
                    let c_arr =
                        comp_val
                            .as_array()
                            .ok_or_else(|| FastlaneError::DeepLinkError {
                                message: format!(
                                    "AASA applinks.details[{d_idx}].components must be an array of objects"
                                ),
                            })?;
                    for (c_idx, c_item) in c_arr.iter().enumerate() {
                        let c_obj =
                            c_item
                                .as_object()
                                .ok_or_else(|| FastlaneError::DeepLinkError {
                                    message: format!(
                                        "AASA applinks.details[{d_idx}].components[{c_idx}] must be an object"
                                    ),
                                })?;
                        let path = match c_obj.get("/") {
                            Some(v) => Some(
                                v.as_str()
                                    .ok_or_else(|| FastlaneError::DeepLinkError {
                                        message: format!(
                                            "AASA components[{c_idx}]['/'] must be a string"
                                        ),
                                    })?
                                    .to_string(),
                            ),
                            None => None,
                        };
                        let query = match c_obj.get("?") {
                            Some(JsonValue::String(s)) => Some(AasaQueryMatcher::String(s.clone())),
                            Some(JsonValue::Object(m)) => {
                                let mut map = BTreeMap::new();
                                for (k, v) in m {
                                    let vs =
                                        v.as_str().ok_or_else(|| FastlaneError::DeepLinkError {
                                            message: format!(
                                                "AASA components[{c_idx}]['?']['{k}'] must be a string"
                                            ),
                                        })?;
                                    map.insert(k.clone(), vs.to_string());
                                }
                                Some(AasaQueryMatcher::Map(map))
                            }
                            Some(_) => {
                                return Err(FastlaneError::DeepLinkError {
                                    message: format!(
                                        "AASA components[{c_idx}]['?'] must be a string or object"
                                    ),
                                });
                            }
                            None => None,
                        };
                        let fragment = match c_obj.get("#") {
                            Some(v) => Some(
                                v.as_str()
                                    .ok_or_else(|| FastlaneError::DeepLinkError {
                                        message: format!(
                                            "AASA components[{c_idx}]['#'] must be a string"
                                        ),
                                    })?
                                    .to_string(),
                            ),
                            None => None,
                        };
                        let exclude = c_obj
                            .get("exclude")
                            .and_then(JsonValue::as_bool)
                            .unwrap_or(false);
                        let case_sensitive = c_obj
                            .get("caseSensitive")
                            .and_then(JsonValue::as_bool)
                            .unwrap_or(true);
                        let percent_encoded = c_obj
                            .get("percentEncoded")
                            .and_then(JsonValue::as_bool)
                            .unwrap_or(true);
                        let comment = c_obj
                            .get("comment")
                            .and_then(JsonValue::as_str)
                            .map(String::from);

                        let mut unknown_keys = Vec::new();
                        for k in c_obj.keys() {
                            if !matches!(
                                k.as_str(),
                                "/" | "?"
                                    | "#"
                                    | "exclude"
                                    | "caseSensitive"
                                    | "percentEncoded"
                                    | "comment"
                            ) {
                                unknown_keys.push(k.clone());
                            }
                        }
                        unknown_keys.sort();

                        components.push(AasaComponentRule {
                            path,
                            query,
                            fragment,
                            exclude,
                            case_sensitive,
                            percent_encoded,
                            comment,
                            unknown_keys,
                        });
                    }
                }

                details.push(AasaDetailEntry {
                    app_ids,
                    paths,
                    components,
                    has_legacy_app_id,
                    has_v2_app_ids,
                });
            }
        }
    }

    let extract_apps_section = |section_name: &str| -> Result<Vec<String>, FastlaneError> {
        let Some(sec_val) = obj.get(section_name) else {
            return Ok(Vec::new());
        };
        let sec_obj = sec_val
            .as_object()
            .ok_or_else(|| FastlaneError::DeepLinkError {
                message: format!("AASA '{section_name}' must be a JSON object"),
            })?;
        let Some(apps_val) = sec_obj.get("apps") else {
            return Ok(Vec::new());
        };
        let arr = apps_val
            .as_array()
            .ok_or_else(|| FastlaneError::DeepLinkError {
                message: format!("AASA '{section_name}.apps' must be a JSON array"),
            })?;
        let mut out = Vec::new();
        for item in arr {
            let s = item.as_str().ok_or_else(|| FastlaneError::DeepLinkError {
                message: format!("AASA '{section_name}.apps' elements must be strings"),
            })?;
            out.push(s.to_string());
        }
        Ok(out)
    };

    let webcredentials_apps = extract_apps_section("webcredentials")?;
    let appclips_apps = extract_apps_section("appclips")?;
    let activitycontinuation_apps = extract_apps_section("activitycontinuation")?;

    let schema_version_detected = match (uses_v1, uses_v2) {
        (true, true) => "v1+v2".to_string(),
        (false, true) => "v2".to_string(),
        (true, false) => "v1".to_string(),
        (false, false) => "empty".to_string(),
    };

    Ok(ParsedAasa {
        byte_len: bytes.len(),
        has_applinks,
        legacy_apps,
        details,
        substitution_variables,
        webcredentials_apps,
        appclips_apps,
        activitycontinuation_apps,
        schema_version_detected,
    })
}

/// Parse AASA from a JSON string.
pub fn parse_aasa_str(json: &str) -> Result<ParsedAasa, FastlaneError> {
    parse_aasa_bytes(json.as_bytes())
}

/// Validate a parsed Apple `apple-app-site-association` document and optionally cross-check it
/// against `.mobileprovision`, `.entitlements`, `Info.plist`, Team ID, Bundle ID, and domains.
pub fn validate_aasa(aasa: &ParsedAasa, ctx: &AasaCrossCheckContext) -> Vec<DeepLinkIssue> {
    let mut issues = Vec::new();
    let src = if ctx.source_file.is_empty() {
        "apple-app-site-association".to_string()
    } else {
        ctx.source_file.clone()
    };

    // 1. 128 KiB Apple CDN file-size limit
    if aasa.byte_len > AASA_MAX_BYTES {
        issues.push(DeepLinkIssue {
            severity: DeepLinkSeverity::Error,
            platform: "ios".to_string(),
            code: "AASA_FILE_TOO_LARGE".to_string(),
            source_file: src.clone(),
            line: None,
            message: format!(
                "apple-app-site-association is {} bytes, exceeding Apple CDN's 128 KiB ({AASA_MAX_BYTES} byte) uncompressed limit",
                aasa.byte_len
            ),
        });
    }

    // 2. applinks presence & legacy apps array check
    if !aasa.has_applinks
        && aasa.webcredentials_apps.is_empty()
        && aasa.appclips_apps.is_empty()
        && aasa.activitycontinuation_apps.is_empty()
    {
        issues.push(DeepLinkIssue {
            severity: DeepLinkSeverity::Error,
            platform: "ios".to_string(),
            code: "AASA_MISSING_SECTIONS".to_string(),
            source_file: src.clone(),
            line: None,
            message: "apple-app-site-association defines no applinks, webcredentials, appclips, or activitycontinuation sections".to_string(),
        });
    }

    if !aasa.legacy_apps.is_empty() {
        issues.push(DeepLinkIssue {
            severity: DeepLinkSeverity::Error,
            platform: "ios".to_string(),
            code: "AASA_LEGACY_APPS_NON_EMPTY".to_string(),
            source_file: src.clone(),
            line: None,
            message: format!(
                "applinks.apps must be an empty array [] (or omitted in v2); found {} unexpected entries",
                aasa.legacy_apps.len()
            ),
        });
    }

    if aasa.has_applinks && aasa.details.is_empty() {
        issues.push(DeepLinkIssue {
            severity: DeepLinkSeverity::Error,
            platform: "ios".to_string(),
            code: "AASA_EMPTY_DETAILS".to_string(),
            source_file: src.clone(),
            line: None,
            message: "applinks.details array is empty; no iOS apps will match Universal Links"
                .to_string(),
        });
    }

    let mut all_applinks_app_ids: BTreeSet<String> = BTreeSet::new();

    for (d_idx, detail) in aasa.details.iter().enumerate() {
        if detail.app_ids.is_empty() {
            issues.push(DeepLinkIssue {
                severity: DeepLinkSeverity::Error,
                platform: "ios".to_string(),
                code: "AASA_MISSING_APP_IDS".to_string(),
                source_file: src.clone(),
                line: None,
                message: format!(
                    "applinks.details[{d_idx}] defines neither 'appID' nor non-empty 'appIDs'"
                ),
            });
        }
        for app_id in &detail.app_ids {
            all_applinks_app_ids.insert(app_id.clone());
            if !is_valid_apple_app_id(app_id) {
                issues.push(DeepLinkIssue {
                    severity: DeepLinkSeverity::Error,
                    platform: "ios".to_string(),
                    code: "AASA_INVALID_APP_ID".to_string(),
                    source_file: src.clone(),
                    line: None,
                    message: format!(
                        "applinks.details[{d_idx}] invalid Apple App ID '{app_id}' (expected '<10-char TeamID>.<BundleID>')"
                    ),
                });
            }
        }

        if detail.paths.is_empty() && detail.components.is_empty() {
            issues.push(DeepLinkIssue {
                severity: DeepLinkSeverity::Error,
                platform: "ios".to_string(),
                code: "AASA_MISSING_RULES".to_string(),
                source_file: src.clone(),
                line: None,
                message: format!(
                    "applinks.details[{d_idx}] defines neither v1 'paths' nor v2 'components' routing rules"
                ),
            });
        }

        // Check v1 paths ordering (shadowed NOT rules) & empty patterns
        let mut seen_catch_all_v1: Option<&str> = None;
        for (p_idx, pat) in detail.paths.iter().enumerate() {
            if pat.trim().is_empty() {
                issues.push(DeepLinkIssue {
                    severity: DeepLinkSeverity::Error,
                    platform: "ios".to_string(),
                    code: "AASA_EMPTY_PATH_PATTERN".to_string(),
                    source_file: src.clone(),
                    line: None,
                    message: format!("applinks.details[{d_idx}].paths[{p_idx}] is empty"),
                });
                continue;
            }
            if let Some(catch_all) = seen_catch_all_v1 {
                if pat.starts_with("NOT ") {
                    issues.push(DeepLinkIssue {
                        severity: DeepLinkSeverity::Warning,
                        platform: "ios".to_string(),
                        code: "AASA_SHADOWED_RULE".to_string(),
                        source_file: src.clone(),
                        line: None,
                        message: format!(
                            "applinks.details[{d_idx}].paths[{p_idx}] exclusion '{pat}' appears AFTER catch-all '{catch_all}' and is unreachable (first match wins)"
                        ),
                    });
                }
            }
            if pat == "*" || pat == "/*" {
                seen_catch_all_v1 = Some(pat.as_str());
            }
        }

        // Check v2 components
        let mut seen_catch_all_v2 = false;
        for (c_idx, comp) in detail.components.iter().enumerate() {
            if comp.path.is_none() && comp.query.is_none() && comp.fragment.is_none() {
                issues.push(DeepLinkIssue {
                    severity: DeepLinkSeverity::Error,
                    platform: "ios".to_string(),
                    code: "AASA_EMPTY_COMPONENT".to_string(),
                    source_file: src.clone(),
                    line: None,
                    message: format!(
                        "applinks.details[{d_idx}].components[{c_idx}] has none of '/', '?', or '#'"
                    ),
                });
            }
            for unk in &comp.unknown_keys {
                issues.push(DeepLinkIssue {
                    severity: DeepLinkSeverity::Warning,
                    platform: "ios".to_string(),
                    code: "AASA_UNKNOWN_COMPONENT_KEY".to_string(),
                    source_file: src.clone(),
                    line: None,
                    message: format!(
                        "applinks.details[{d_idx}].components[{c_idx}] contains unrecognized key '{unk}'"
                    ),
                });
            }
            // Validate referenced $(var) exist in substitutionVariables
            for p in [comp.path.as_deref(), comp.fragment.as_deref()]
                .into_iter()
                .flatten()
            {
                check_aasa_substitution_refs(
                    p,
                    &aasa.substitution_variables,
                    d_idx,
                    c_idx,
                    &src,
                    &mut issues,
                );
            }
            if seen_catch_all_v2 && comp.exclude {
                issues.push(DeepLinkIssue {
                    severity: DeepLinkSeverity::Warning,
                    platform: "ios".to_string(),
                    code: "AASA_SHADOWED_RULE".to_string(),
                    source_file: src.clone(),
                    line: None,
                    message: format!(
                        "applinks.details[{d_idx}].components[{c_idx}] exclude rule appears AFTER an unconditional catch-all component and is unreachable (first match wins)"
                    ),
                });
            }
            let is_unconditional_catch_all = !comp.exclude
                && comp.query.is_none()
                && comp.fragment.is_none()
                && matches!(comp.path.as_deref(), Some("*") | Some("/*"));
            if is_unconditional_catch_all {
                seen_catch_all_v2 = true;
            }
        }
    }

    // Validate App IDs in webcredentials / appclips / activitycontinuation
    for (sec, apps) in [
        ("webcredentials", &aasa.webcredentials_apps),
        ("appclips", &aasa.appclips_apps),
        ("activitycontinuation", &aasa.activitycontinuation_apps),
    ] {
        for app_id in apps {
            if !is_valid_apple_app_id(app_id) {
                issues.push(DeepLinkIssue {
                    severity: DeepLinkSeverity::Error,
                    platform: "ios".to_string(),
                    code: "AASA_INVALID_APP_ID".to_string(),
                    source_file: src.clone(),
                    line: None,
                    message: format!(
                        "{sec}.apps contains invalid Apple App ID '{app_id}' (expected '<10-char TeamID>.<BundleID>')"
                    ),
                });
            }
        }
    }

    // 3. Cross-check TeamID.BundleID against .mobileprovision / Info.plist / CLI
    let effective_team = ctx.team_id.clone().or_else(|| {
        ctx.profile
            .as_ref()
            .and_then(|p| p.team_identifier.first().cloned())
    });
    let effective_bundle = ctx.bundle_id.clone().or_else(|| {
        ctx.profile
            .as_ref()
            .and_then(|p| p.bundle_id_pattern.clone())
            .filter(|b| !b.contains('*'))
    });

    if let (Some(team), Some(bundle)) = (effective_team.as_deref(), effective_bundle.as_deref()) {
        let expected_app_id = format!("{team}.{bundle}");
        if !all_applinks_app_ids.is_empty() && !all_applinks_app_ids.contains(&expected_app_id) {
            issues.push(DeepLinkIssue {
                severity: DeepLinkSeverity::Error,
                platform: "ios".to_string(),
                code: "AASA_APP_ID_MISMATCH".to_string(),
                source_file: src.clone(),
                line: None,
                message: format!(
                    "expected App ID '{expected_app_id}' (TeamID='{team}', BundleID='{bundle}') is not listed in AASA applinks.details ({:?})",
                    all_applinks_app_ids
                ),
            });
        }
    }

    // 4. Cross-check associated-domains entitlements & .mobileprovision grants
    let mut parsed_ent_domains: Vec<ParsedAssociatedDomain> = Vec::new();
    for raw_dom in &ctx.associated_domains_entitlement {
        let parsed = parse_associated_domain_entry(raw_dom);
        if !parsed.valid {
            issues.push(DeepLinkIssue {
                severity: DeepLinkSeverity::Error,
                platform: "ios".to_string(),
                code: "AASA_INVALID_ASSOCIATED_DOMAIN".to_string(),
                source_file: src.clone(),
                line: None,
                message: parsed
                    .error
                    .clone()
                    .unwrap_or_else(|| format!("invalid associated domain '{raw_dom}'")),
            });
        }
        parsed_ent_domains.push(parsed);
    }

    // Check that .mobileprovision grants com.apple.developer.associated-domains if app requests it or expects domains
    if let Some(ref prof) = ctx.profile {
        let prof_doms = &prof.associated_domains;
        let profile_allows_any = prof
            .entitlements
            .get("com.apple.developer.associated-domains")
            .and_then(PlistValue::as_str)
            == Some("*")
            || prof_doms.iter().any(|d| d == "*");
        if !ctx.associated_domains_entitlement.is_empty()
            && !profile_allows_any
            && prof_doms.is_empty()
        {
            issues.push(DeepLinkIssue {
                severity: DeepLinkSeverity::Error,
                platform: "ios".to_string(),
                code: "AASA_ENTITLEMENT_NOT_IN_PROFILE".to_string(),
                source_file: src.clone(),
                line: None,
                message: "provisioning profile does not grant 'com.apple.developer.associated-domains' entitlement required for Universal Links".to_string(),
            });
        } else if !profile_allows_any {
            for ent_dom in &parsed_ent_domains {
                if ent_dom.valid && ent_dom.service == "applinks" {
                    let permitted = prof_doms.iter().any(|pd| {
                        let pp = parse_associated_domain_entry(pd);
                        pp.service == "applinks"
                            && apple_host_matches_domain(&ent_dom.host, &pp.host)
                    });
                    if !permitted {
                        issues.push(DeepLinkIssue {
                            severity: DeepLinkSeverity::Error,
                            platform: "ios".to_string(),
                            code: "AASA_ENTITLEMENT_NOT_IN_PROFILE".to_string(),
                            source_file: src.clone(),
                            line: None,
                            message: format!(
                                "associated domain '{}' is not authorized by provisioning profile entitlements ({:?})",
                                ent_dom.raw, prof_doms
                            ),
                        });
                    }
                }
            }
        }
    }

    // Check expected target domains against associated-domains entitlement (or profile domains when entitlements omitted)
    if !ctx.expected_domains.is_empty() {
        let effective_domains: Vec<ParsedAssociatedDomain> = if !parsed_ent_domains.is_empty() {
            parsed_ent_domains
        } else if let Some(ref prof) = ctx.profile {
            let mut doms: Vec<ParsedAssociatedDomain> = prof
                .associated_domains
                .iter()
                .map(|d| parse_associated_domain_entry(d))
                .collect();
            if prof
                .entitlements
                .get("com.apple.developer.associated-domains")
                .and_then(PlistValue::as_str)
                == Some("*")
            {
                doms.push(parse_associated_domain_entry("*"));
            }
            doms
        } else {
            Vec::new()
        };

        if !effective_domains.is_empty()
            || !ctx.associated_domains_entitlement.is_empty()
            || ctx.profile.is_some()
        {
            for dom in &ctx.expected_domains {
                let dom_clean = dom.trim().to_ascii_lowercase();
                let matched = effective_domains.iter().any(|ed| {
                    ed.valid
                        && (ed.service == "*"
                            || (ed.service == "applinks"
                                && apple_host_matches_domain(&dom_clean, &ed.host)))
                });
                if !matched {
                    issues.push(DeepLinkIssue {
                        severity: DeepLinkSeverity::Error,
                        platform: "ios".to_string(),
                        code: "AASA_DOMAIN_MISSING_IN_ENTITLEMENTS".to_string(),
                        source_file: src.clone(),
                        line: None,
                        message: format!(
                            "domain '{dom_clean}' is not covered by 'applinks:' in com.apple.developer.associated-domains entitlements"
                        ),
                    });
                }
            }
        }
    }

    issues
}

fn check_aasa_substitution_refs(
    pattern: &str,
    vars: &BTreeMap<String, Vec<String>>,
    d_idx: usize,
    c_idx: usize,
    src: &str,
    issues: &mut Vec<DeepLinkIssue>,
) {
    let mut cursor = pattern;
    while let Some(start) = cursor.find("$(") {
        let after = cursor.get(start + 2..).unwrap_or("");
        if let Some(end) = after.find(')') {
            let var_name = after.get(..end).unwrap_or("");
            if !var_name.is_empty()
                && !vars.contains_key(var_name)
                && !matches!(
                    var_name,
                    "alpha" | "upper" | "lower" | "alnum" | "digit" | "xdigit" | "region" | "lang"
                )
            {
                issues.push(DeepLinkIssue {
                    severity: DeepLinkSeverity::Warning,
                    platform: "ios".to_string(),
                    code: "AASA_UNDEFINED_SUBSTITUTION_VAR".to_string(),
                    source_file: src.to_string(),
                    line: None,
                    message: format!(
                        "applinks.details[{d_idx}].components[{c_idx}] references '$({var_name})' which is not defined in substitutionVariables"
                    ),
                });
            }
            cursor = after.get(end + 1..).unwrap_or("");
        } else {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Android `assetlinks.json` & `AndroidManifest.xml` Parsers + Validator
// ---------------------------------------------------------------------------

/// Parse Android `.well-known/assetlinks.json` raw bytes.
pub fn parse_assetlinks_bytes(bytes: &[u8]) -> Result<ParsedAssetLinks, FastlaneError> {
    if bytes.len() > ASSETLINKS_MAX_BYTES {
        return Err(FastlaneError::DeepLinkError {
            message: format!(
                "assetlinks.json size {} exceeds {} byte limit",
                bytes.len(),
                ASSETLINKS_MAX_BYTES
            ),
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|e| FastlaneError::DeepLinkError {
        message: format!("assetlinks.json is not valid UTF-8: {e}"),
    })?;
    let val: JsonValue = serde_json::from_str(text).map_err(|e| FastlaneError::DeepLinkError {
        message: format!("invalid assetlinks.json JSON: {e}"),
    })?;
    let arr = val.as_array().ok_or_else(|| FastlaneError::DeepLinkError {
        message: "assetlinks.json root must be a JSON array of statements".to_string(),
    })?;

    let mut statements = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| FastlaneError::DeepLinkError {
                message: format!("assetlinks.json[{idx}] must be a JSON object"),
            })?;

        let rel_arr = obj
            .get("relation")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| FastlaneError::DeepLinkError {
                message: format!("assetlinks.json[{idx}] missing 'relation' array"),
            })?;
        let mut relation = Vec::with_capacity(rel_arr.len());
        for r in rel_arr {
            let s = r.as_str().ok_or_else(|| FastlaneError::DeepLinkError {
                message: format!("assetlinks.json[{idx}].relation elements must be strings"),
            })?;
            relation.push(s.to_string());
        }

        let target = obj
            .get("target")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| FastlaneError::DeepLinkError {
                message: format!("assetlinks.json[{idx}] missing 'target' object"),
            })?;

        let namespace = target
            .get("namespace")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let package_name = target
            .get("package_name")
            .and_then(JsonValue::as_str)
            .map(String::from);
        let site = target
            .get("site")
            .and_then(JsonValue::as_str)
            .map(String::from);

        let mut sha256_cert_fingerprints = Vec::new();
        if let Some(fps_val) = target.get("sha256_cert_fingerprints") {
            let fps_arr = fps_val
                .as_array()
                .ok_or_else(|| FastlaneError::DeepLinkError {
                    message: format!(
                        "assetlinks.json[{idx}].target.sha256_cert_fingerprints must be an array"
                    ),
                })?;
            for fp in fps_arr {
                let s = fp.as_str().ok_or_else(|| FastlaneError::DeepLinkError {
                    message: format!(
                        "assetlinks.json[{idx}].target.sha256_cert_fingerprints elements must be strings"
                    ),
                })?;
                sha256_cert_fingerprints.push(s.to_string());
            }
        }

        statements.push(AssetLinkStatement {
            relation,
            namespace,
            package_name,
            site,
            sha256_cert_fingerprints,
        });
    }

    Ok(ParsedAssetLinks {
        byte_len: bytes.len(),
        statements,
    })
}

/// Parse Android `assetlinks.json` from a JSON string.
pub fn parse_assetlinks_str(json: &str) -> Result<ParsedAssetLinks, FastlaneError> {
    parse_assetlinks_bytes(json.as_bytes())
}

/// Parse plain-text XML `AndroidManifest.xml` extracting `package` and all `<intent-filter>`
/// blocks under `<activity>` / `<activity-alias>` for Android App Links cross-checking & routing.
pub fn parse_android_manifest_deeplinks_xml(
    xml: &str,
    source_file: &str,
) -> Result<ParsedAndroidDeepLinkManifest, FastlaneError> {
    let root = parse_xml_document(xml, source_file).map_err(|e| FastlaneError::DeepLinkError {
        message: format!("invalid AndroidManifest.xml '{source_file}': {e}"),
    })?;
    if root.tag != "manifest" {
        return Err(FastlaneError::DeepLinkError {
            message: format!(
                "'{source_file}': expected root <manifest> tag, got <{}>",
                root.tag
            ),
        });
    }

    let package_name = root
        .attrs
        .get("package")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut intent_filters = Vec::new();
    for app_el in root.child_elements() {
        if app_el.tag != "application" {
            continue;
        }
        for comp in app_el.child_elements() {
            if comp.tag != "activity" && comp.tag != "activity-alias" {
                continue;
            }
            let activity_name = get_android_attr(comp, "name")
                .unwrap_or("UnnamedActivity")
                .to_string();

            for filt in comp.child_elements() {
                if filt.tag != "intent-filter" {
                    continue;
                }
                let auto_verify = get_android_attr(filt, "autoVerify")
                    .map(|v| v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let mut actions = Vec::new();
                let mut categories = Vec::new();
                let mut data_elements = Vec::new();

                for sub in filt.child_elements() {
                    match sub.tag.as_str() {
                        "action" => {
                            if let Some(name) = get_android_attr(sub, "name") {
                                actions.push(name.to_string());
                            }
                        }
                        "category" => {
                            if let Some(name) = get_android_attr(sub, "name") {
                                categories.push(name.to_string());
                            }
                        }
                        "data" => {
                            data_elements.push(AndroidIntentData {
                                scheme: get_android_attr(sub, "scheme").map(String::from),
                                host: get_android_attr(sub, "host").map(String::from),
                                port: get_android_attr(sub, "port").map(String::from),
                                path: get_android_attr(sub, "path").map(String::from),
                                path_prefix: get_android_attr(sub, "pathPrefix").map(String::from),
                                path_pattern: get_android_attr(sub, "pathPattern")
                                    .map(String::from),
                                path_suffix: get_android_attr(sub, "pathSuffix").map(String::from),
                                path_advanced_pattern: get_android_attr(sub, "pathAdvancedPattern")
                                    .map(String::from),
                            });
                        }
                        _ => {}
                    }
                }

                // Collect filters that handle web schemes OR explicitly declare autoVerify="true"
                let has_web_scheme = data_elements.iter().any(|d| {
                    d.scheme.as_deref().is_some_and(|s| {
                        s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("http")
                    })
                });
                if auto_verify || has_web_scheme {
                    intent_filters.push(AndroidAppLinkFilter {
                        activity_name: activity_name.clone(),
                        auto_verify,
                        actions,
                        categories,
                        data_elements,
                        line: filt.line,
                    });
                }
            }
        }
    }

    Ok(ParsedAndroidDeepLinkManifest {
        package_name,
        intent_filters,
    })
}

fn get_android_attr<'a>(el: &'a XmlElement, local_name: &str) -> Option<&'a str> {
    let prefixed = format!("android:{local_name}");
    el.attrs
        .get(&prefixed)
        .or_else(|| el.attrs.get(local_name))
        .map(String::as_str)
}

/// Validate `.well-known/assetlinks.json` and cross-check against `AndroidManifest.xml`,
/// expected package name, signing SHA-256 fingerprints, and target domains.
pub fn validate_assetlinks(
    al: &ParsedAssetLinks,
    ctx: &AssetLinksCrossCheckContext,
) -> Vec<DeepLinkIssue> {
    let mut issues = Vec::new();
    let src = if ctx.source_file.is_empty() {
        ".well-known/assetlinks.json".to_string()
    } else {
        ctx.source_file.clone()
    };

    if al.statements.is_empty() {
        issues.push(DeepLinkIssue {
            severity: DeepLinkSeverity::Error,
            platform: "android".to_string(),
            code: "ASSETLINKS_EMPTY_STATEMENTS".to_string(),
            source_file: src.clone(),
            line: None,
            message: "assetlinks.json contains zero statements".to_string(),
        });
    }

    let mut authorized_packages: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut found_any_handle_all_urls = false;

    for (idx, stmt) in al.statements.iter().enumerate() {
        if stmt.relation.is_empty() {
            issues.push(DeepLinkIssue {
                severity: DeepLinkSeverity::Error,
                platform: "android".to_string(),
                code: "ASSETLINKS_EMPTY_RELATION".to_string(),
                source_file: src.clone(),
                line: None,
                message: format!("assetlinks.json[{idx}] has an empty 'relation' array"),
            });
        }

        let has_handle_all = stmt
            .relation
            .iter()
            .any(|r| r == ANDROID_HANDLE_ALL_URLS_RELATION);
        if has_handle_all {
            found_any_handle_all_urls = true;
        }

        match stmt.namespace.as_str() {
            "android_app" => {
                if !has_handle_all
                    && !stmt
                        .relation
                        .iter()
                        .any(|r| r == ANDROID_GET_LOGIN_CREDS_RELATION)
                {
                    issues.push(DeepLinkIssue {
                        severity: DeepLinkSeverity::Warning,
                        platform: "android".to_string(),
                        code: "ASSETLINKS_UNKNOWN_RELATION".to_string(),
                        source_file: src.clone(),
                        line: None,
                        message: format!(
                            "assetlinks.json[{idx}] targets android_app without '{ANDROID_HANDLE_ALL_URLS_RELATION}'"
                        ),
                    });
                }

                let pkg_ok = match stmt.package_name.as_deref() {
                    Some(pkg) if is_valid_android_package_name(pkg) => Some(pkg),
                    Some(pkg) => {
                        issues.push(DeepLinkIssue {
                            severity: DeepLinkSeverity::Error,
                            platform: "android".to_string(),
                            code: "ASSETLINKS_INVALID_PACKAGE_NAME".to_string(),
                            source_file: src.clone(),
                            line: None,
                            message: format!(
                                "assetlinks.json[{idx}] invalid Android package_name '{pkg}'"
                            ),
                        });
                        None
                    }
                    None => {
                        issues.push(DeepLinkIssue {
                            severity: DeepLinkSeverity::Error,
                            platform: "android".to_string(),
                            code: "ASSETLINKS_MISSING_PACKAGE_NAME".to_string(),
                            source_file: src.clone(),
                            line: None,
                            message: format!(
                                "assetlinks.json[{idx}] android_app target missing 'package_name'"
                            ),
                        });
                        None
                    }
                };

                if stmt.sha256_cert_fingerprints.is_empty() {
                    issues.push(DeepLinkIssue {
                        severity: DeepLinkSeverity::Error,
                        platform: "android".to_string(),
                        code: "ASSETLINKS_MISSING_FINGERPRINTS".to_string(),
                        source_file: src.clone(),
                        line: None,
                        message: format!(
                            "assetlinks.json[{idx}] android_app target has empty 'sha256_cert_fingerprints'"
                        ),
                    });
                }

                let mut seen_fps: BTreeSet<String> = BTreeSet::new();
                for (fp_idx, fp) in stmt.sha256_cert_fingerprints.iter().enumerate() {
                    match classify_android_sha256_fingerprint(fp) {
                        Sha256FingerprintValidity::ValidUppercase => {
                            if !seen_fps.insert(fp.clone()) {
                                issues.push(DeepLinkIssue {
                                    severity: DeepLinkSeverity::Warning,
                                    platform: "android".to_string(),
                                    code: "ASSETLINKS_DUPLICATE_FINGERPRINT".to_string(),
                                    source_file: src.clone(),
                                    line: None,
                                    message: format!(
                                        "assetlinks.json[{idx}].target.sha256_cert_fingerprints[{fp_idx}] duplicates '{fp}'"
                                    ),
                                });
                            }
                            if has_handle_all {
                                if let Some(pkg) = pkg_ok {
                                    authorized_packages
                                        .entry(pkg.to_string())
                                        .or_default()
                                        .insert(fp.clone());
                                }
                            }
                        }
                        Sha256FingerprintValidity::ValidLowercaseOrMixed => {
                            let upper = fp.to_ascii_uppercase();
                            issues.push(DeepLinkIssue {
                                severity: DeepLinkSeverity::Warning,
                                platform: "android".to_string(),
                                code: "ASSETLINKS_LOWERCASE_FINGERPRINT".to_string(),
                                source_file: src.clone(),
                                line: None,
                                message: format!(
                                    "assetlinks.json[{idx}].target.sha256_cert_fingerprints[{fp_idx}] uses lowercase hex; Google Digital Asset Links expects uppercase colon-hex"
                                ),
                            });
                            if has_handle_all {
                                if let Some(pkg) = pkg_ok {
                                    authorized_packages
                                        .entry(pkg.to_string())
                                        .or_default()
                                        .insert(upper);
                                }
                            }
                        }
                        Sha256FingerprintValidity::LooksLikeSha1 => {
                            issues.push(DeepLinkIssue {
                                severity: DeepLinkSeverity::Error,
                                platform: "android".to_string(),
                                code: "ASSETLINKS_INVALID_FINGERPRINT".to_string(),
                                source_file: src.clone(),
                                line: None,
                                message: format!(
                                    "assetlinks.json[{idx}].target.sha256_cert_fingerprints[{fp_idx}] looks like a 20-byte SHA-1 fingerprint ('{fp}'); Android App Links requires 32-byte colon-hex SHA-256"
                                ),
                            });
                        }
                        Sha256FingerprintValidity::Malformed => {
                            issues.push(DeepLinkIssue {
                                severity: DeepLinkSeverity::Error,
                                platform: "android".to_string(),
                                code: "ASSETLINKS_INVALID_FINGERPRINT".to_string(),
                                source_file: src.clone(),
                                line: None,
                                message: format!(
                                    "assetlinks.json[{idx}].target.sha256_cert_fingerprints[{fp_idx}] '{fp}' is not a valid 32-byte colon-separated SHA-256 fingerprint"
                                ),
                            });
                        }
                    }
                }
            }
            "web" => {
                if stmt
                    .site
                    .as_deref()
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
                {
                    issues.push(DeepLinkIssue {
                        severity: DeepLinkSeverity::Error,
                        platform: "android".to_string(),
                        code: "ASSETLINKS_MISSING_WEB_SITE".to_string(),
                        source_file: src.clone(),
                        line: None,
                        message: format!(
                            "assetlinks.json[{idx}] web target missing 'site' origin URL"
                        ),
                    });
                }
            }
            other => {
                issues.push(DeepLinkIssue {
                    severity: DeepLinkSeverity::Error,
                    platform: "android".to_string(),
                    code: "ASSETLINKS_INVALID_NAMESPACE".to_string(),
                    source_file: src.clone(),
                    line: None,
                    message: format!(
                        "assetlinks.json[{idx}] invalid target namespace '{other}' (expected 'android_app' or 'web')"
                    ),
                });
            }
        }
    }

    if !al.statements.is_empty() && !found_any_handle_all_urls {
        issues.push(DeepLinkIssue {
            severity: DeepLinkSeverity::Error,
            platform: "android".to_string(),
            code: "ASSETLINKS_MISSING_HANDLE_ALL_URLS".to_string(),
            source_file: src.clone(),
            line: None,
            message: format!(
                "assetlinks.json contains no statement granting '{ANDROID_HANDLE_ALL_URLS_RELATION}'"
            ),
        });
    }

    // Cross-check expected package_name (from CLI or AndroidManifest.xml)
    let effective_pkg = ctx.package_name.clone().or_else(|| {
        ctx.android_manifest
            .as_ref()
            .and_then(|m| m.package_name.clone())
    });

    if let Some(ref pkg) = effective_pkg {
        if !authorized_packages.contains_key(pkg) {
            issues.push(DeepLinkIssue {
                severity: DeepLinkSeverity::Error,
                platform: "android".to_string(),
                code: "ASSETLINKS_PACKAGE_MISMATCH".to_string(),
                source_file: src.clone(),
                line: None,
                message: format!(
                    "Android package '{pkg}' is not authorized with '{ANDROID_HANDLE_ALL_URLS_RELATION}' and a valid SHA-256 fingerprint in assetlinks.json"
                ),
            });
        } else if !ctx.expected_sha256_fingerprints.is_empty() {
            let pkg_fps = authorized_packages.get(pkg);
            for exp_fp in &ctx.expected_sha256_fingerprints {
                let normalized = normalize_sha256_colon_hex(exp_fp);
                let matched = match (normalized.as_deref(), pkg_fps) {
                    (Some(norm), Some(set)) => set.contains(norm),
                    _ => false,
                };
                if !matched {
                    issues.push(DeepLinkIssue {
                        severity: DeepLinkSeverity::Error,
                        platform: "android".to_string(),
                        code: "ASSETLINKS_FINGERPRINT_MISMATCH".to_string(),
                        source_file: src.clone(),
                        line: None,
                        message: format!(
                            "expected signing certificate SHA-256 fingerprint '{exp_fp}' for package '{pkg}' is not listed in assetlinks.json"
                        ),
                    });
                }
            }
        }
    } else if !ctx.expected_sha256_fingerprints.is_empty() {
        let all_fps: BTreeSet<&String> = authorized_packages
            .values()
            .flat_map(|s| s.iter())
            .collect();
        for exp_fp in &ctx.expected_sha256_fingerprints {
            let normalized = normalize_sha256_colon_hex(exp_fp);
            let matched = normalized.as_ref().is_some_and(|n| all_fps.contains(n));
            if !matched {
                issues.push(DeepLinkIssue {
                    severity: DeepLinkSeverity::Error,
                    platform: "android".to_string(),
                    code: "ASSETLINKS_FINGERPRINT_MISMATCH".to_string(),
                    source_file: src.clone(),
                    line: None,
                    message: format!(
                        "expected signing certificate SHA-256 fingerprint '{exp_fp}' is not listed in assetlinks.json"
                    ),
                });
            }
        }
    }

    // Cross-check AndroidManifest.xml intent-filters
    if let Some(ref manifest) = ctx.android_manifest {
        let mut verified_https_hosts: Vec<String> = Vec::new();
        for filt in &manifest.intent_filters {
            let has_view = filt.actions.iter().any(|a| a == ANDROID_ACTION_VIEW);
            let has_default = filt
                .categories
                .iter()
                .any(|c| c == ANDROID_CATEGORY_DEFAULT);
            let has_browsable = filt
                .categories
                .iter()
                .any(|c| c == ANDROID_CATEGORY_BROWSABLE);

            let schemes: BTreeSet<String> = filt
                .data_elements
                .iter()
                .filter_map(|d| d.scheme.as_deref().map(|s| s.to_ascii_lowercase()))
                .collect();
            let hosts: Vec<String> = filt
                .data_elements
                .iter()
                .filter_map(|d| d.host.clone())
                .collect();

            let has_https = schemes.contains("https");
            let has_http = schemes.contains("http");
            let has_custom_scheme = schemes.iter().any(|s| s != "http" && s != "https");

            if filt.auto_verify {
                if !has_view || !has_default || !has_browsable {
                    issues.push(DeepLinkIssue {
                        severity: DeepLinkSeverity::Error,
                        platform: "android".to_string(),
                        code: "ASSETLINKS_INCOMPLETE_INTENT_FILTER".to_string(),
                        source_file: "AndroidManifest.xml".to_string(),
                        line: Some(filt.line),
                        message: format!(
                            "activity '{}' autoVerify=\"true\" intent-filter must declare VIEW action plus DEFAULT and BROWSABLE categories (has VIEW={has_view}, DEFAULT={has_default}, BROWSABLE={has_browsable})",
                            filt.activity_name
                        ),
                    });
                }
                if !has_https {
                    issues.push(DeepLinkIssue {
                        severity: DeepLinkSeverity::Error,
                        platform: "android".to_string(),
                        code: "ASSETLINKS_MISSING_HTTPS_SCHEME".to_string(),
                        source_file: "AndroidManifest.xml".to_string(),
                        line: Some(filt.line),
                        message: format!(
                            "activity '{}' autoVerify=\"true\" intent-filter must include android:scheme=\"https\"",
                            filt.activity_name
                        ),
                    });
                }
                if has_custom_scheme {
                    issues.push(DeepLinkIssue {
                        severity: DeepLinkSeverity::Warning,
                        platform: "android".to_string(),
                        code: "ASSETLINKS_MIXED_CUSTOM_SCHEME".to_string(),
                        source_file: "AndroidManifest.xml".to_string(),
                        line: Some(filt.line),
                        message: format!(
                            "activity '{}' autoVerify=\"true\" intent-filter mixes custom URL scheme(s) with http/https; split custom schemes into a separate intent-filter",
                            filt.activity_name
                        ),
                    });
                }
                if hosts.is_empty() {
                    issues.push(DeepLinkIssue {
                        severity: DeepLinkSeverity::Error,
                        platform: "android".to_string(),
                        code: "ASSETLINKS_MISSING_HOST".to_string(),
                        source_file: "AndroidManifest.xml".to_string(),
                        line: Some(filt.line),
                        message: format!(
                            "activity '{}' autoVerify=\"true\" intent-filter declares no android:host",
                            filt.activity_name
                        ),
                    });
                } else if has_view && has_default && has_browsable && has_https {
                    verified_https_hosts.extend(hosts);
                }
            } else if (has_https || has_http) && has_view && has_browsable {
                issues.push(DeepLinkIssue {
                    severity: DeepLinkSeverity::Error,
                    platform: "android".to_string(),
                    code: "ASSETLINKS_MISSING_AUTO_VERIFY".to_string(),
                    source_file: "AndroidManifest.xml".to_string(),
                    line: Some(filt.line),
                    message: format!(
                        "activity '{}' web intent-filter for hosts {:?} is missing android:autoVerify=\"true\" (links will open in browser or disambiguation dialog)",
                        filt.activity_name, hosts
                    ),
                });
            }
        }

        for dom in &ctx.expected_domains {
            let dom_clean = dom.trim().to_ascii_lowercase();
            let covered = verified_https_hosts
                .iter()
                .any(|h| android_host_matches_pattern(&dom_clean, h));
            if !covered {
                issues.push(DeepLinkIssue {
                    severity: DeepLinkSeverity::Error,
                    platform: "android".to_string(),
                    code: "ASSETLINKS_DOMAIN_MISSING_IN_MANIFEST".to_string(),
                    source_file: "AndroidManifest.xml".to_string(),
                    line: None,
                    message: format!(
                        "domain '{dom_clean}' has no valid android:autoVerify=\"true\" HTTPS intent-filter in AndroidManifest.xml"
                    ),
                });
            }
        }
    }

    issues
}

// ---------------------------------------------------------------------------
// 3. Pure-Rust URL Parser & Deep-Link Route Simulator (`--test-url`)
// ---------------------------------------------------------------------------

/// Parse an HTTP/HTTPS (or custom scheme) URL cleanly in pure safe Rust.
pub fn parse_deeplink_url(raw: &str) -> Result<ParsedDeepLinkUrl, FastlaneError> {
    let trimmed = raw.trim();
    let Some((scheme_raw, after_scheme)) = trimmed.split_once("://") else {
        return Err(FastlaneError::DeepLinkError {
            message: format!("invalid test URL '{raw}': missing '://' scheme separator"),
        });
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err(FastlaneError::DeepLinkError {
            message: format!("invalid URL scheme '{scheme_raw}' in '{raw}'"),
        });
    }

    // Split fragment '#'
    let (before_frag, fragment) = match after_scheme.split_once('#') {
        Some((l, r)) => (l, Some(r.to_string())),
        None => (after_scheme, None),
    };

    // Split query '?'
    let (before_query, query) = match before_frag.split_once('?') {
        Some((l, r)) => (l, Some(r.to_string())),
        None => (before_frag, None),
    };

    // Split authority vs path
    let (authority, path) = match before_query.find('/') {
        Some(idx) => (
            before_query.get(..idx).unwrap_or(""),
            before_query.get(idx..).unwrap_or("/").to_string(),
        ),
        None => (before_query, "/".to_string()),
    };

    if authority.is_empty() {
        return Err(FastlaneError::DeepLinkError {
            message: format!("invalid test URL '{raw}': missing host"),
        });
    }

    // Strip optional userinfo (`user@host`) and split optional `:port`
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let (host_str, port) = if let Some((h, p_str)) = host_port.rsplit_once(':') {
        if p_str.bytes().all(|b| b.is_ascii_digit()) && !p_str.is_empty() {
            let parsed_port = p_str
                .parse::<u16>()
                .map_err(|_| FastlaneError::DeepLinkError {
                    message: format!("invalid port '{p_str}' in URL '{raw}'"),
                })?;
            (h, Some(parsed_port))
        } else {
            (host_port, None)
        }
    } else {
        (host_port, None)
    };

    if host_str.is_empty() || host_str.contains(' ') {
        return Err(FastlaneError::DeepLinkError {
            message: format!("invalid host '{host_str}' in URL '{raw}'"),
        });
    }

    let mut query_params: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(ref q) = query {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (k.to_string(), v.to_string()),
                None => (pair.to_string(), String::new()),
            };
            query_params.entry(k).or_default().push(v);
        }
    }

    Ok(ParsedDeepLinkUrl {
        raw: trimmed.to_string(),
        scheme,
        host: host_str.to_ascii_lowercase(),
        port,
        path,
        query,
        query_params,
        fragment,
    })
}

/// Wildcard matcher supporting `*` (0+ chars) and `?` (exactly 1 char) with optional case sensitivity.
pub fn wildcard_match(pattern: &str, text: &str, case_sensitive: bool) -> bool {
    let pat_chars: Vec<char> = if case_sensitive {
        pattern.chars().collect()
    } else {
        pattern.to_lowercase().chars().collect()
    };
    let txt_chars: Vec<char> = if case_sensitive {
        text.chars().collect()
    } else {
        text.to_lowercase().chars().collect()
    };

    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < txt_chars.len() {
        if pi < pat_chars.len()
            && (pat_chars.get(pi) == Some(&'?') || pat_chars.get(pi) == txt_chars.get(ti))
        {
            pi += 1;
            ti += 1;
        } else if pi < pat_chars.len() && pat_chars.get(pi) == Some(&'*') {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < pat_chars.len() && pat_chars.get(pi) == Some(&'*') {
        pi += 1;
    }
    pi == pat_chars.len()
}

fn expand_aasa_pattern(
    pattern: &str,
    vars: &BTreeMap<String, Vec<String>>,
    depth: usize,
) -> Vec<String> {
    if depth >= 6 {
        return vec![pattern.to_string()];
    }
    let Some(start) = pattern.find("$(") else {
        return vec![pattern.to_string()];
    };
    let after = pattern.get(start + 2..).unwrap_or("");
    let Some(end) = after.find(')') else {
        return vec![pattern.to_string()];
    };
    let var_name = after.get(..end).unwrap_or("");
    let prefix = pattern.get(..start).unwrap_or("");
    let suffix = after.get(end + 1..).unwrap_or("");

    let Some(values) = vars.get(var_name) else {
        return vec![pattern.to_string()];
    };
    if values.is_empty() {
        return vec![pattern.to_string()];
    }
    let mut expanded = Vec::new();
    for v in values.iter().take(32) {
        let candidate = format!("{prefix}{v}{suffix}");
        let sub = expand_aasa_pattern(&candidate, vars, depth + 1);
        expanded.extend(sub);
        if expanded.len() >= 128 {
            break;
        }
    }
    expanded
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'%') {
            if let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) {
                let hex_pair = [h1, h2];
                if let Ok(s) = std::str::from_utf8(&hex_pair) {
                    if let Ok(val) = u8::from_str_radix(s, 16) {
                        out.push(val);
                        i += 3;
                        continue;
                    }
                }
            }
        }
        if let Some(&b) = bytes.get(i) {
            out.push(b);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn aasa_pattern_matches(
    pattern: &str,
    value: &str,
    case_sensitive: bool,
    percent_encoded: bool,
    vars: &BTreeMap<String, Vec<String>>,
) -> bool {
    let effective_val = if percent_encoded {
        value.to_string()
    } else {
        percent_decode_simple(value)
    };
    for exp in expand_aasa_pattern(pattern, vars, 0) {
        if wildcard_match(&exp, &effective_val, case_sensitive) {
            return true;
        }
    }
    false
}

/// Simulate Apple Universal Links routing for `url` against a parsed AASA document and optional
/// associated-domains entitlement list.
pub fn simulate_aasa_route(
    aasa: &ParsedAasa,
    url: &ParsedDeepLinkUrl,
    associated_domains: &[String],
) -> IosRouteMatchResult {
    if url.scheme != "https" {
        return IosRouteMatchResult {
            matched: false,
            domain_entitled: None,
            matched_app_ids: Vec::new(),
            matched_rule: None,
            excluded_by_rule: None,
            reason: format!(
                "Apple Universal Links require https:// scheme (got '{}://')",
                url.scheme
            ),
        };
    }

    let domain_entitled = if associated_domains.is_empty() {
        None
    } else {
        let ok = associated_domains.iter().any(|raw| {
            let p = parse_associated_domain_entry(raw);
            p.valid
                && (p.service == "*"
                    || (p.service == "applinks" && apple_host_matches_domain(&url.host, &p.host)))
        });
        Some(ok)
    };

    if domain_entitled == Some(false) {
        return IosRouteMatchResult {
            matched: false,
            domain_entitled: Some(false),
            matched_app_ids: Vec::new(),
            matched_rule: None,
            excluded_by_rule: None,
            reason: format!(
                "host '{}' is not covered by com.apple.developer.associated-domains applinks entitlements",
                url.host
            ),
        };
    }

    let mut matched_app_ids: Vec<String> = Vec::new();
    let mut first_matched_rule: Option<String> = None;
    let mut last_excluded_rule: Option<String> = None;

    for detail in &aasa.details {
        // Per Apple iOS 13+ behavior: if `components` is non-empty, evaluate `components` and ignore v1 `paths`.
        if !detail.components.is_empty() {
            for (c_idx, comp) in detail.components.iter().enumerate() {
                let path_ok = match comp.path.as_deref() {
                    Some(pat) => aasa_pattern_matches(
                        pat,
                        &url.path,
                        comp.case_sensitive,
                        comp.percent_encoded,
                        &aasa.substitution_variables,
                    ),
                    None => true,
                };
                if !path_ok {
                    continue;
                }
                let query_ok = match &comp.query {
                    None => true,
                    Some(AasaQueryMatcher::String(qpat)) => match url.query.as_deref() {
                        Some(q) => aasa_pattern_matches(
                            qpat,
                            q,
                            comp.case_sensitive,
                            comp.percent_encoded,
                            &aasa.substitution_variables,
                        ),
                        None => false,
                    },
                    Some(AasaQueryMatcher::Map(qmap)) => qmap.iter().all(|(k, vpat)| {
                        url.query_params.get(k).is_some_and(|vals| {
                            vals.iter().any(|v| {
                                aasa_pattern_matches(
                                    vpat,
                                    v,
                                    comp.case_sensitive,
                                    comp.percent_encoded,
                                    &aasa.substitution_variables,
                                )
                            })
                        })
                    }),
                };
                if !query_ok {
                    continue;
                }
                let frag_ok = match comp.fragment.as_deref() {
                    None => true,
                    Some(fpat) => match url.fragment.as_deref() {
                        Some(f) => aasa_pattern_matches(
                            fpat,
                            f,
                            comp.case_sensitive,
                            comp.percent_encoded,
                            &aasa.substitution_variables,
                        ),
                        None => false,
                    },
                };
                if !frag_ok {
                    continue;
                }

                // Rule matched! First-match-wins within this detail entry.
                let rule_desc = format!(
                    "v2 components[{c_idx}] (path={:?}, query={:?}, frag={:?}, exclude={})",
                    comp.path, comp.query, comp.fragment, comp.exclude
                );
                if comp.exclude {
                    last_excluded_rule = Some(rule_desc);
                } else {
                    for id in &detail.app_ids {
                        if !matched_app_ids.contains(id) {
                            matched_app_ids.push(id.clone());
                        }
                    }
                    if first_matched_rule.is_none() {
                        first_matched_rule = Some(rule_desc);
                    }
                }
                break;
            }
        } else if !detail.paths.is_empty() {
            // Apple v1 paths match against path (+ "?query" if query exists; never fragment)
            let path_for_v1 = match url.query.as_deref() {
                Some(q) => format!("{}?{q}", url.path),
                None => url.path.clone(),
            };
            for (p_idx, raw_pat) in detail.paths.iter().enumerate() {
                let (is_not, pat) = match raw_pat.strip_prefix("NOT ") {
                    Some(rest) => (true, rest),
                    None => (false, raw_pat.as_str()),
                };
                // v1 patterns match against either path alone (when pattern has no '?') or path?query
                let target_str = if pat.contains('?') {
                    path_for_v1.as_str()
                } else {
                    url.path.as_str()
                };
                if wildcard_match(pat, target_str, true) {
                    let rule_desc = format!("v1 paths[{p_idx}] ('{raw_pat}')");
                    if is_not {
                        last_excluded_rule = Some(rule_desc);
                    } else {
                        for id in &detail.app_ids {
                            if !matched_app_ids.contains(id) {
                                matched_app_ids.push(id.clone());
                            }
                        }
                        if first_matched_rule.is_none() {
                            first_matched_rule = Some(rule_desc);
                        }
                    }
                    break;
                }
            }
        }
    }

    if !matched_app_ids.is_empty() {
        IosRouteMatchResult {
            matched: true,
            domain_entitled,
            matched_app_ids,
            matched_rule: first_matched_rule,
            excluded_by_rule: None,
            reason: "URL matched Apple Universal Links rule".to_string(),
        }
    } else if let Some(excl) = last_excluded_rule {
        IosRouteMatchResult {
            matched: false,
            domain_entitled,
            matched_app_ids: Vec::new(),
            matched_rule: None,
            excluded_by_rule: Some(excl.clone()),
            reason: format!("URL explicitly excluded by {excl}"),
        }
    } else {
        IosRouteMatchResult {
            matched: false,
            domain_entitled,
            matched_app_ids: Vec::new(),
            matched_rule: None,
            excluded_by_rule: None,
            reason: "no AASA rule matched URL".to_string(),
        }
    }
}

/// Match an Android `android:pathPattern` (where `.*` matches 0+ of any char, `x*` matches 0+ of `x`,
/// and `\` escapes the next character).
pub fn android_path_pattern_matches(pattern: &str, path: &str) -> bool {
    let p_chars: Vec<char> = pattern.chars().collect();
    let t_chars: Vec<char> = path.chars().collect();
    android_pat_dp(&p_chars, &t_chars)
}

fn android_pat_dp(pat: &[char], txt: &[char]) -> bool {
    // Parse Android pathPattern into atomic tokens: Literal(c), AnyZeroOrMore (.*), CharZeroOrMore(c)
    #[derive(Clone, Copy)]
    enum Tok {
        Lit(char),
        AnyStar,
        CharStar(char),
    }
    let mut tokens: Vec<Tok> = Vec::new();
    let mut i = 0usize;
    while i < pat.len() {
        let Some(&ch) = pat.get(i) else { break };
        if ch == '\\' && i + 1 < pat.len() {
            let escaped = pat.get(i + 1).copied().unwrap_or('\\');
            if pat.get(i + 2) == Some(&'*') {
                tokens.push(Tok::CharStar(escaped));
                i += 3;
            } else {
                tokens.push(Tok::Lit(escaped));
                i += 2;
            }
        } else if ch == '.' && pat.get(i + 1) == Some(&'*') {
            tokens.push(Tok::AnyStar);
            i += 2;
        } else if pat.get(i + 1) == Some(&'*') {
            tokens.push(Tok::CharStar(ch));
            i += 2;
        } else {
            tokens.push(Tok::Lit(ch));
            i += 1;
        }
    }

    let n = tokens.len();
    let m = txt.len();
    let mut dp = vec![vec![false; m + 1]; n + 1];
    if let Some(row0) = dp.first_mut() {
        if let Some(cell) = row0.first_mut() {
            *cell = true;
        }
    }
    for ti in 1..=n {
        let tok = match tokens.get(ti - 1) {
            Some(&t) => t,
            None => continue,
        };
        if matches!(tok, Tok::AnyStar | Tok::CharStar(_)) {
            let prev_empty = dp
                .get(ti - 1)
                .and_then(|r| r.first())
                .copied()
                .unwrap_or(false);
            if let Some(row) = dp.get_mut(ti) {
                if let Some(cell) = row.first_mut() {
                    *cell = prev_empty;
                }
            }
        }
        for ci in 1..=m {
            let c = txt.get(ci - 1).copied().unwrap_or('\0');
            let matched = match tok {
                Tok::Lit(expected) => {
                    expected == c
                        && dp
                            .get(ti - 1)
                            .and_then(|r| r.get(ci - 1))
                            .copied()
                            .unwrap_or(false)
                }
                Tok::AnyStar => {
                    dp.get(ti - 1)
                        .and_then(|r| r.get(ci))
                        .copied()
                        .unwrap_or(false)
                        || dp
                            .get(ti)
                            .and_then(|r| r.get(ci - 1))
                            .copied()
                            .unwrap_or(false)
                }
                Tok::CharStar(expected) => {
                    dp.get(ti - 1)
                        .and_then(|r| r.get(ci))
                        .copied()
                        .unwrap_or(false)
                        || (expected == c
                            && dp
                                .get(ti)
                                .and_then(|r| r.get(ci - 1))
                                .copied()
                                .unwrap_or(false))
                }
            };
            if let Some(row) = dp.get_mut(ti) {
                if let Some(cell) = row.get_mut(ci) {
                    *cell = matched;
                }
            }
        }
    }

    dp.get(n).and_then(|r| r.get(m)).copied().unwrap_or(false)
}

/// Simulate Android App Links routing for `url` against `assetlinks.json` and `AndroidManifest.xml`.
pub fn simulate_android_route(
    assetlinks: Option<&ParsedAssetLinks>,
    manifest: Option<&ParsedAndroidDeepLinkManifest>,
    expected_package: Option<&str>,
    url: &ParsedDeepLinkUrl,
) -> AndroidRouteMatchResult {
    // Check which packages are validly authorized in assetlinks.json
    let mut authorized_pkgs: BTreeSet<String> = BTreeSet::new();
    if let Some(al) = assetlinks {
        for stmt in &al.statements {
            if stmt.namespace == "android_app"
                && stmt
                    .relation
                    .iter()
                    .any(|r| r == ANDROID_HANDLE_ALL_URLS_RELATION)
            {
                let has_valid_fp = stmt.sha256_cert_fingerprints.iter().any(|fp| {
                    matches!(
                        classify_android_sha256_fingerprint(fp),
                        Sha256FingerprintValidity::ValidUppercase
                            | Sha256FingerprintValidity::ValidLowercaseOrMixed
                    )
                });
                if has_valid_fp {
                    if let Some(ref pkg) = stmt.package_name {
                        if is_valid_android_package_name(pkg) {
                            authorized_pkgs.insert(pkg.clone());
                        }
                    }
                }
            }
        }
    }

    let Some(man) = manifest else {
        // Without AndroidManifest.xml, report whether assetlinks authorizes an Android package on HTTPS
        if url.scheme != "https" && url.scheme != "http" {
            return AndroidRouteMatchResult {
                matched: false,
                verified_app_link: false,
                matched_activity: None,
                matched_package: None,
                matched_rule: None,
                reason: format!(
                    "Android App Links require http/https scheme (got '{}')",
                    url.scheme
                ),
            };
        }
        let target_pkg = expected_package
            .map(String::from)
            .or_else(|| authorized_pkgs.iter().next().cloned());
        if let Some(pkg) = target_pkg {
            if authorized_pkgs.contains(&pkg) {
                return AndroidRouteMatchResult {
                    matched: true,
                    verified_app_link: url.scheme == "https",
                    matched_activity: None,
                    matched_package: Some(pkg),
                    matched_rule: Some("assetlinks.json handle_all_urls".to_string()),
                    reason: "authorized by assetlinks.json (no AndroidManifest.xml provided to filter specific paths)".to_string(),
                };
            }
        }
        return AndroidRouteMatchResult {
            matched: false,
            verified_app_link: false,
            matched_activity: None,
            matched_package: None,
            matched_rule: None,
            reason: "no authorized Android package found in assetlinks.json".to_string(),
        };
    };

    let manifest_pkg = expected_package
        .map(String::from)
        .or_else(|| man.package_name.clone());

    for filt in &man.intent_filters {
        let has_view = filt.actions.iter().any(|a| a == ANDROID_ACTION_VIEW);
        let has_browsable = filt
            .categories
            .iter()
            .any(|c| c == ANDROID_CATEGORY_BROWSABLE);
        let has_default = filt
            .categories
            .iter()
            .any(|c| c == ANDROID_CATEGORY_DEFAULT);
        if !has_view || !has_browsable || !has_default {
            continue;
        }

        // Per Android IntentFilter semantics: schemes, authorities (host+port), and paths across
        // all `<data>` elements within the same `<intent-filter>` are merged as independent sets!
        let schemes: Vec<&str> = filt
            .data_elements
            .iter()
            .filter_map(|d| d.scheme.as_deref())
            .collect();
        if !schemes.is_empty() && !schemes.iter().any(|s| s.eq_ignore_ascii_case(&url.scheme)) {
            continue;
        }

        let authorities: Vec<(&str, Option<&str>)> = filt
            .data_elements
            .iter()
            .filter_map(|d| d.host.as_deref().map(|h| (h, d.port.as_deref())))
            .collect();
        if !authorities.is_empty() {
            let auth_ok = authorities.iter().any(|(h, p_opt)| {
                let host_ok = android_host_matches_pattern(&url.host, h);
                let port_ok = match p_opt {
                    None => true,
                    Some(p_str) => url.port.map(|up| up.to_string() == *p_str).unwrap_or(false),
                };
                host_ok && port_ok
            });
            if !auth_ok {
                continue;
            }
        }

        let mut path_matchers: Vec<(String, bool)> = Vec::new();
        for d in &filt.data_elements {
            if let Some(ref p) = d.path {
                path_matchers.push((format!("path={p}"), url.path == *p));
            }
            if let Some(ref pp) = d.path_prefix {
                path_matchers.push((
                    format!("pathPrefix={pp}"),
                    url.path.starts_with(pp.as_str()),
                ));
            }
            if let Some(ref pat) = d.path_pattern {
                path_matchers.push((
                    format!("pathPattern={pat}"),
                    android_path_pattern_matches(pat, &url.path),
                ));
            }
            if let Some(ref ps) = d.path_suffix {
                path_matchers.push((format!("pathSuffix={ps}"), url.path.ends_with(ps.as_str())));
            }
        }

        let matched_rule = if path_matchers.is_empty() {
            Some(format!(
                "activity={} host={} (all paths)",
                filt.activity_name, url.host
            ))
        } else if let Some((desc, _)) = path_matchers.iter().find(|(_, ok)| *ok) {
            Some(format!("activity={} {desc}", filt.activity_name))
        } else {
            None
        };

        if let Some(rule_str) = matched_rule {
            let pkg_authorized = manifest_pkg
                .as_ref()
                .is_some_and(|p| authorized_pkgs.contains(p));
            let verified_app_link = filt.auto_verify && url.scheme == "https" && pkg_authorized;
            let reason = if verified_app_link {
                "URL matched verified Android App Link intent-filter and assetlinks.json"
                    .to_string()
            } else if !filt.auto_verify {
                "URL matched intent-filter, but android:autoVerify=\"true\" is missing (unverified deep link)".to_string()
            } else if !pkg_authorized {
                "URL matched autoVerify intent-filter, but package is not verified in assetlinks.json".to_string()
            } else {
                "URL matched intent-filter over non-HTTPS scheme (unverified)".to_string()
            };
            return AndroidRouteMatchResult {
                matched: true,
                verified_app_link,
                matched_activity: Some(filt.activity_name.clone()),
                matched_package: manifest_pkg,
                matched_rule: Some(rule_str),
                reason,
            };
        }
    }

    AndroidRouteMatchResult {
        matched: false,
        verified_app_link: false,
        matched_activity: None,
        matched_package: manifest_pkg,
        matched_rule: None,
        reason: "no AndroidManifest.xml intent-filter matched URL".to_string(),
    }
}

// ---------------------------------------------------------------------------
// 4. Unified Deep-Link Verification API (In-Memory & Disk)
// ---------------------------------------------------------------------------

/// Combined in-memory input for verifying Apple AASA, Android `assetlinks.json`, cross-checks,
/// and `--test-url` route simulations.
#[derive(Debug, Clone, Default)]
pub struct DeepLinkVerifyInput {
    pub aasa_bytes: Option<(String, Vec<u8>)>,
    pub assetlinks_bytes: Option<(String, Vec<u8>)>,
    pub mobileprovision_bytes: Option<Vec<u8>>,
    pub entitlements_bytes: Option<Vec<u8>>,
    pub info_plist_bytes: Option<Vec<u8>>,
    pub android_manifest_xml: Option<(String, String)>,
    pub team_id: Option<String>,
    pub bundle_id: Option<String>,
    pub package_name: Option<String>,
    pub expected_domains: Vec<String>,
    pub expected_sha256_fingerprints: Vec<String>,
    pub test_urls: Vec<String>,
    pub fail_on_warnings: bool,
}

/// Filesystem-backed options for `fastlane-rs validate-deeplinks`.
#[derive(Debug, Clone, Default)]
pub struct DeepLinkVerifyPaths {
    pub aasa_path: Option<std::path::PathBuf>,
    pub assetlinks_path: Option<std::path::PathBuf>,
    pub profile_path: Option<std::path::PathBuf>,
    pub entitlements_path: Option<std::path::PathBuf>,
    pub info_plist_path: Option<std::path::PathBuf>,
    pub android_manifest_path: Option<std::path::PathBuf>,
    pub team_id: Option<String>,
    pub bundle_id: Option<String>,
    pub package_name: Option<String>,
    pub expected_domains: Vec<String>,
    pub expected_sha256_fingerprints: Vec<String>,
    pub test_urls: Vec<String>,
    pub fail_on_warnings: bool,
}

/// Run full deep-link verification from in-memory inputs.
pub fn verify_deeplinks_in_memory(
    input: &DeepLinkVerifyInput,
) -> Result<DeepLinkVerificationReport, FastlaneError> {
    if input.aasa_bytes.is_none() && input.assetlinks_bytes.is_none() {
        return Err(FastlaneError::DeepLinkError {
            message: "at least one of --aasa or --assetlinks must be provided".to_string(),
        });
    }

    let mut all_issues: Vec<DeepLinkIssue> = Vec::new();

    // Parse optional iOS cross-check inputs
    let parsed_profile = match input.mobileprovision_bytes.as_deref() {
        Some(bytes) => Some(parse_mobileprovision_cms(bytes)?),
        None => None,
    };

    let mut ent_associated_domains: Vec<String> = Vec::new();
    if let Some(ent_bytes) = input.entitlements_bytes.as_deref() {
        let ent_map = parse_entitlements_bytes(ent_bytes)?;
        if let Some(PlistValue::Array(arr)) = ent_map.get("com.apple.developer.associated-domains")
        {
            for v in arr {
                if let Some(s) = v.as_str() {
                    ent_associated_domains.push(s.to_string());
                }
            }
        }
    }

    let info_bundle_id = match input.info_plist_bytes.as_deref() {
        Some(bytes) => extract_bundle_id_from_info_plist(bytes)?,
        None => None,
    };

    // Parse optional AndroidManifest.xml
    let parsed_manifest = match &input.android_manifest_xml {
        Some((path, xml)) => Some(parse_android_manifest_deeplinks_xml(xml, path)?),
        None => None,
    };

    // 1. Validate AASA
    let parsed_aasa = match &input.aasa_bytes {
        Some((path, bytes)) => {
            let aasa = parse_aasa_bytes(bytes)?;
            let ctx = AasaCrossCheckContext {
                source_file: path.clone(),
                team_id: input.team_id.clone(),
                bundle_id: input.bundle_id.clone().or(info_bundle_id),
                expected_domains: input.expected_domains.clone(),
                associated_domains_entitlement: ent_associated_domains.clone(),
                profile: parsed_profile.clone(),
            };
            all_issues.extend(validate_aasa(&aasa, &ctx));
            Some(aasa)
        }
        None => None,
    };

    // 2. Validate assetlinks.json
    let parsed_assetlinks = match &input.assetlinks_bytes {
        Some((path, bytes)) => {
            let al = parse_assetlinks_bytes(bytes)?;
            let ctx = AssetLinksCrossCheckContext {
                source_file: path.clone(),
                package_name: input.package_name.clone(),
                expected_domains: input.expected_domains.clone(),
                expected_sha256_fingerprints: input.expected_sha256_fingerprints.clone(),
                android_manifest: parsed_manifest.clone(),
            };
            all_issues.extend(validate_assetlinks(&al, &ctx));
            Some(al)
        }
        None => None,
    };

    // 3. Route simulation for `--test-url`
    let effective_ios_domains: Vec<String> = if !ent_associated_domains.is_empty() {
        ent_associated_domains
    } else if let Some(ref prof) = parsed_profile {
        let mut doms = prof.associated_domains.clone();
        if prof
            .entitlements
            .get("com.apple.developer.associated-domains")
            .and_then(PlistValue::as_str)
            == Some("*")
        {
            doms.push("*".to_string());
        }
        doms
    } else {
        Vec::new()
    };

    let mut url_simulations = Vec::with_capacity(input.test_urls.len());
    for raw_url in &input.test_urls {
        let parsed_url = parse_deeplink_url(raw_url)?;
        let ios = parsed_aasa
            .as_ref()
            .map(|a| simulate_aasa_route(a, &parsed_url, &effective_ios_domains));
        let android = if parsed_assetlinks.is_some() || parsed_manifest.is_some() {
            Some(simulate_android_route(
                parsed_assetlinks.as_ref(),
                parsed_manifest.as_ref(),
                input.package_name.as_deref(),
                &parsed_url,
            ))
        } else {
            None
        };
        url_simulations.push(DeepLinkUrlSimulation {
            url: parsed_url.raw,
            ios,
            android,
        });
    }

    // Deterministic sort
    all_issues.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.platform.cmp(&b.platform))
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.source_file.cmp(&b.source_file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.message.cmp(&b.message))
    });

    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut notes = Vec::new();
    for iss in all_issues {
        match iss.severity {
            DeepLinkSeverity::Error => errors.push(iss),
            DeepLinkSeverity::Warning => warnings.push(iss),
            DeepLinkSeverity::Note => notes.push(iss),
        }
    }

    let error_count = errors.len();
    let warning_count = warnings.len();
    let note_count = notes.len();
    let passed = error_count == 0 && (!input.fail_on_warnings || warning_count == 0);

    Ok(DeepLinkVerificationReport {
        passed,
        error_count,
        warning_count,
        note_count,
        aasa: parsed_aasa,
        assetlinks: parsed_assetlinks,
        url_simulations,
        errors,
        warnings,
        notes,
    })
}

/// Run full deep-link verification from disk paths (`fastlane-rs validate-deeplinks`).
pub fn verify_deeplinks_from_paths(
    paths: &DeepLinkVerifyPaths,
) -> Result<DeepLinkVerificationReport, FastlaneError> {
    let read_opt =
        |p: &Option<std::path::PathBuf>| -> Result<Option<(String, Vec<u8>)>, FastlaneError> {
            match p {
                Some(path) => Ok(Some((
                    path.to_string_lossy().replace('\\', "/"),
                    fs::read(path)?,
                ))),
                None => Ok(None),
            }
        };

    let aasa_bytes = read_opt(&paths.aasa_path)?;
    let assetlinks_bytes = read_opt(&paths.assetlinks_path)?;
    let mobileprovision_bytes = match &paths.profile_path {
        Some(p) => Some(fs::read(p)?),
        None => None,
    };
    let entitlements_bytes = match &paths.entitlements_path {
        Some(p) => Some(fs::read(p)?),
        None => None,
    };
    let info_plist_bytes = match &paths.info_plist_path {
        Some(p) => Some(fs::read(p)?),
        None => None,
    };
    let android_manifest_xml = match &paths.android_manifest_path {
        Some(p) => Some((
            p.to_string_lossy().replace('\\', "/"),
            fs::read_to_string(p)?,
        )),
        None => None,
    };

    verify_deeplinks_in_memory(&DeepLinkVerifyInput {
        aasa_bytes,
        assetlinks_bytes,
        mobileprovision_bytes,
        entitlements_bytes,
        info_plist_bytes,
        android_manifest_xml,
        team_id: paths.team_id.clone(),
        bundle_id: paths.bundle_id.clone(),
        package_name: paths.package_name.clone(),
        expected_domains: paths.expected_domains.clone(),
        expected_sha256_fingerprints: paths.expected_sha256_fingerprints.clone(),
        test_urls: paths.test_urls.clone(),
        fail_on_warnings: paths.fail_on_warnings,
    })
}

/// Convenience helper: parse AASA directly from a file path.
pub fn parse_aasa_file(path: &Path) -> Result<ParsedAasa, FastlaneError> {
    let bytes = fs::read(path)?;
    parse_aasa_bytes(&bytes)
}

/// Convenience helper: parse `assetlinks.json` directly from a file path.
pub fn parse_assetlinks_file(path: &Path) -> Result<ParsedAssetLinks, FastlaneError> {
    let bytes = fs::read(path)?;
    parse_assetlinks_bytes(&bytes)
}

// ---------------------------------------------------------------------------
// 5. OASIS SARIF 2.1.0 Projection for Deep-Link Findings
// ---------------------------------------------------------------------------

/// Convert `DeepLinkVerificationReport` findings into normalized `UnifiedAuditFinding`s.
pub fn deeplinks_report_to_unified_findings(
    report: &DeepLinkVerificationReport,
) -> Vec<UnifiedAuditFinding> {
    report
        .errors
        .iter()
        .chain(report.warnings.iter())
        .chain(report.notes.iter())
        .map(|iss| UnifiedAuditFinding {
            domain: "deeplinks".to_string(),
            rule_id: iss.code.clone(),
            level: match iss.severity {
                DeepLinkSeverity::Error => SarifLevel::Error,
                DeepLinkSeverity::Warning => SarifLevel::Warning,
                DeepLinkSeverity::Note => SarifLevel::Note,
            },
            uri: iss.source_file.clone(),
            line: iss.line,
            itms_code: None,
            message: iss.message.clone(),
        })
        .collect()
}

/// Emit a valid OASIS SARIF 2.1.0 log directly from a `DeepLinkVerificationReport`.
pub fn deeplinks_report_to_sarif(
    report: &DeepLinkVerificationReport,
    redactor: Option<&SecretRedactor>,
) -> SarifLog {
    let findings = deeplinks_report_to_unified_findings(report);
    let domains = vec!["deeplinks".to_string()];
    build_sarif_2_1_0(&domains, &findings, report.passed, redactor)
}

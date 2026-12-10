//! Deep Binary `.ipa` & `.apk` Preflight Inspector and Release-to-Release Build Diff Gate.
//!
//! Pure-Rust (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`):
//! - `inspect_ipa_detailed_*`: parses real `.ipa` ZIP archives (`Payload/*.app/Info.plist`,
//!   `embedded.mobileprovision`, `Frameworks/`, `PlugIns/*.appex`, Mach-O slices,
//!   `PrivacyInfo.xcprivacy`, and compressed vs uncompressed size breakdown by component).
//! - `inspect_apk_detailed_*`: parses real `.apk` ZIP archives (compiled binary AXML
//!   `AndroidManifest.xml`, `lib/<abi>/*.so` native ABI inventory, APK Signature Scheme
//!   v1 `META-INF/*.SF`/`*.RSA` integrity and strict v2/v3 APK Signing Block binary parsing,
//!   `minSdk`/`targetSdk`/permissions inventory, and component size breakdown).
//! - `diff_builds_*`: compares two `.ipa`, `.apk`, or `.aab` builds release-to-release,
//!   computing exact binary size deltas by component and gating on `--max-size-delta-mb`,
//!   newly added dangerous permissions, changed `minSdk`/`MinimumOSVersion`, dropped ABIs,
//!   debuggable regressions, and signing downgrades.

use crate::apk_signature::verify_apk_manifest_zip;
use crate::archive::{parse_android_manifest_auto, AndroidManifestFormat};
use crate::axml::{parse_axml_manifest, RES_XML_TYPE};
use crate::bplist::{parse_plist_bytes, PlistFormat};
use crate::crypto::{hex_encode, sha256};
use crate::doctor::DEFAULT_MIN_PLAY_TARGET_SDK;
use crate::error::FastlaneError;
use crate::macho::{parse_macho_bytes, MachoBinaryInfo, MachoKind};
use crate::match_vault::PlistValue;
use crate::pb::inspect_aab_protobuf_bytes;
use crate::privacy_manifest::{
    inspect_zip_privacy_manifests, EmbeddedPrivacyManifest, PrivacyIssueSeverity,
};
use crate::provisioning::{parse_mobileprovision_cms, DistributionChannel};
use crate::zip::{SafeZipArchive, ZipLimits};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// APK Signature Scheme v2 ID-value pair identifier (`0x7109871a`).
pub const APK_SIG_SCHEME_V2_BLOCK_ID: u32 = 0x7109_871a;
/// APK Signature Scheme v3 ID-value pair identifier (`0xf05368c0`).
pub const APK_SIG_SCHEME_V3_BLOCK_ID: u32 = 0xf053_68c0;
/// APK Signature Scheme v3.1 ID-value pair identifier (`0x1b93ad61`).
pub const APK_SIG_SCHEME_V31_BLOCK_ID: u32 = 0x1b93_ad61;
/// APK Source Stamp v1 block ID (`0x2b09189e`).
pub const APK_SOURCE_STAMP_V1_BLOCK_ID: u32 = 0x2b09_189e;
/// APK Source Stamp v2 block ID (`0x6dff800d`).
pub const APK_SOURCE_STAMP_V2_BLOCK_ID: u32 = 0x6dff_800d;

/// 16-byte APK Signing Block magic trailer (`"APK Sig Block 42"`).
pub const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

const MAX_APK_SIG_BLOCK_PAIRS: usize = 256;
const MAX_APK_SIG_BLOCK_BYTES: usize = 16 * 1024 * 1024;
const BYTES_PER_MIB: f64 = 1_048_576.0;

/// Android dangerous runtime & high-privilege special permissions (short suffix names).
pub const ANDROID_DANGEROUS_PERMISSIONS: &[&str] = &[
    "ACCESS_BACKGROUND_LOCATION",
    "ACCESS_COARSE_LOCATION",
    "ACCESS_FINE_LOCATION",
    "ACTIVITY_RECOGNITION",
    "ADD_VOICEMAIL",
    "ANSWER_PHONE_CALLS",
    "BLUETOOTH_ADVERTISE",
    "BLUETOOTH_CONNECT",
    "BLUETOOTH_SCAN",
    "BODY_SENSORS",
    "BODY_SENSORS_BACKGROUND",
    "CALL_PHONE",
    "CAMERA",
    "GET_ACCOUNTS",
    "MANAGE_EXTERNAL_STORAGE",
    "NEARBY_WIFI_DEVICES",
    "PACKAGE_USAGE_STATS",
    "POST_NOTIFICATIONS",
    "PROCESS_OUTGOING_CALLS",
    "QUERY_ALL_PACKAGES",
    "READ_CALENDAR",
    "READ_CALL_LOG",
    "READ_CONTACTS",
    "READ_EXTERNAL_STORAGE",
    "READ_MEDIA_AUDIO",
    "READ_MEDIA_IMAGES",
    "READ_MEDIA_VIDEO",
    "READ_PHONE_NUMBERS",
    "READ_PHONE_STATE",
    "READ_SMS",
    "RECEIVE_MMS",
    "RECEIVE_SMS",
    "RECEIVE_WAP_PUSH",
    "RECORD_AUDIO",
    "REQUEST_INSTALL_PACKAGES",
    "SEND_SMS",
    "SYSTEM_ALERT_WINDOW",
    "USE_SIP",
    "WRITE_CALENDAR",
    "WRITE_CALL_LOG",
    "WRITE_CONTACTS",
    "WRITE_EXTERNAL_STORAGE",
];

/// iOS privacy-sensitive `Info.plist` usage description keys treated as dangerous permissions in diffs.
pub const IOS_SENSITIVE_USAGE_KEYS: &[&str] = &[
    "NFCReaderUsageDescription",
    "NSBluetoothAlwaysUsageDescription",
    "NSBluetoothPeripheralUsageDescription",
    "NSCalendarsFullAccessUsageDescription",
    "NSCalendarsUsageDescription",
    "NSCameraUsageDescription",
    "NSContactsUsageDescription",
    "NSFaceIDUsageDescription",
    "NSHealthShareUsageDescription",
    "NSHealthUpdateUsageDescription",
    "NSLocalNetworkUsageDescription",
    "NSLocationAlwaysAndWhenInUseUsageDescription",
    "NSLocationAlwaysUsageDescription",
    "NSLocationWhenInUseUsageDescription",
    "NSMicrophoneUsageDescription",
    "NSMotionUsageDescription",
    "NSNearbyInteractionUsageDescription",
    "NSPhotoLibraryAddUsageDescription",
    "NSPhotoLibraryUsageDescription",
    "NSRemindersUsageDescription",
    "NSSpeechRecognitionUsageDescription",
    "NSUserTrackingUsageDescription",
];

/// Return true if an Android permission name (e.g. `android.permission.CAMERA` or `CAMERA`)
/// is classified as a dangerous runtime or high-privilege special permission.
pub fn is_dangerous_android_permission(perm: &str) -> bool {
    let trimmed = perm.trim();
    let suffix = trimmed.rsplit('.').next().unwrap_or(trimmed);
    ANDROID_DANGEROUS_PERMISSIONS.binary_search(&suffix).is_ok()
}

/// Return true if an iOS `Info.plist` key is a privacy-sensitive usage description key.
pub fn is_sensitive_ios_permission_key(key: &str) -> bool {
    let trimmed = key.trim();
    IOS_SENSITIVE_USAGE_KEYS.binary_search(&trimmed).is_ok()
}

/// Unified severity for artifact preflight and build-diff diagnostics.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactIssueSeverity {
    Error,
    Warning,
    Info,
}

/// Individual diagnostic emitted by `.ipa`/`.apk` preflight or `diff-builds`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactPreflightIssue {
    pub severity: ArtifactIssueSeverity,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub itms_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    pub message: String,
}

/// Compressed vs uncompressed byte breakdown for a logical binary archive category.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComponentSizeBreakdown {
    pub category: String,
    pub file_count: usize,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
}

/// Summary of an individual Mach-O slice inside an `.ipa` executable, framework, or `.appex`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachoSliceSummary {
    pub arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk: Option<String>,
    pub encrypted: bool,
    pub has_code_signature: bool,
}

/// Embedded framework or dynamic library discovered under `Payload/<App>.app/Frameworks/`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpaFrameworkInfo {
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_os_version: Option<String>,
    pub has_privacy_manifest: bool,
    pub macho_slices: Vec<MachoSliceSummary>,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
}

/// Embedded iOS App Extension discovered under `Payload/<App>.app/PlugIns/*.appex`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpaExtensionSummary {
    pub name: String,
    pub path: String,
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
    pub has_privacy_manifest: bool,
    pub macho_slices: Vec<MachoSliceSummary>,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
}

/// Summary of `embedded.mobileprovision` extracted via strict CMS/PKCS#7 parser.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpaEmbeddedProvisionSummary {
    pub uuid: String,
    pub name: String,
    pub channel: DistributionChannel,
    pub team_identifier: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_identifier: Option<String>,
    pub expiration_date: String,
    pub provisions_all_devices: bool,
    pub provisioned_device_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub get_task_allow: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aps_environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beta_reports_active: Option<bool>,
    pub developer_cert_count: usize,
    pub strict_cms_der: bool,
}

/// Deep preflight inspection report for a binary `.ipa` archive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpaDetailedReport {
    pub valid: bool,
    pub app_bundle_name: String,
    pub info_plist_format: PlistFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_name: Option<String>,
    pub device_families: Vec<i64>,
    pub usage_descriptions: BTreeMap<String, String>,
    pub background_modes: Vec<String>,
    pub ats_allows_arbitrary_loads: bool,
    pub export_compliance_declared: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macho_kind: Option<MachoKind>,
    pub macho_slices: Vec<MachoSliceSummary>,
    pub architectures: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provisioning_profile: Option<IpaEmbeddedProvisionSummary>,
    pub frameworks: Vec<IpaFrameworkInfo>,
    pub extensions: Vec<IpaExtensionSummary>,
    pub privacy_manifests: Vec<EmbeddedPrivacyManifest>,
    pub has_app_privacy_manifest: bool,
    pub entry_count: usize,
    pub archive_bytes: u64,
    pub total_compressed_bytes: u64,
    pub total_uncompressed_bytes: u64,
    pub size_breakdown: Vec<ComponentSizeBreakdown>,
    pub sha256: String,
    pub errors: Vec<ArtifactPreflightIssue>,
    pub warnings: Vec<ArtifactPreflightIssue>,
}

/// Parsed APK Signing Block (v2 / v3 / v3.1) binary structure located before the ZIP Central Directory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApkSigningBlockInfo {
    pub present: bool,
    pub valid_structure: bool,
    pub block_size_bytes: usize,
    pub has_v2: bool,
    pub has_v3: bool,
    pub has_v31: bool,
    pub has_source_stamp: bool,
    pub scheme_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
}

/// Native `.so` library inventory for one Android ABI (`lib/<abi>/*.so`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApkNativeAbiInventory {
    pub abi: String,
    pub library_count: usize,
    pub libraries: Vec<String>,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
}

/// Unified APK signing summary covering v1 JAR signature and v2/v3 APK Signing Block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApkSigningSummary {
    pub is_signed: bool,
    pub schemes: Vec<String>,
    pub has_v1_jar_signature: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v1_integrity_valid: Option<bool>,
    pub v1_signature_files: Vec<String>,
    pub v1_cert_files: Vec<String>,
    pub has_manifest_mf: bool,
    pub apk_signing_block: ApkSigningBlockInfo,
}

/// Deep preflight inspection report for a binary `.apk` archive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApkDetailedReport {
    pub valid: bool,
    pub manifest_format: AndroidManifestFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_sdk_version: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sdk_version: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compile_sdk_version: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debuggable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_backup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses_cleartext_traffic: Option<bool>,
    pub permissions: Vec<String>,
    pub dangerous_permissions: Vec<String>,
    pub dex_files: Vec<String>,
    pub native_abis: Vec<String>,
    pub abi_inventory: Vec<ApkNativeAbiInventory>,
    pub has_64bit_abi: bool,
    pub signing: ApkSigningSummary,
    pub entry_count: usize,
    pub archive_bytes: u64,
    pub total_compressed_bytes: u64,
    pub total_uncompressed_bytes: u64,
    pub size_breakdown: Vec<ComponentSizeBreakdown>,
    pub sha256: String,
    pub errors: Vec<ArtifactPreflightIssue>,
    pub warnings: Vec<ArtifactPreflightIssue>,
}

/// Kind of binary artifact being compared in `diff-builds`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BuildArtifactKind {
    Ipa,
    Apk,
    Aab,
}

impl BuildArtifactKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ipa => "ipa",
            Self::Apk => "apk",
            Self::Aab => "aab",
        }
    }
}

/// Gate options controlling `diff-builds` regression checks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BuildDiffOptions {
    /// Maximum allowed archive size growth in MiB (e.g. `Some(2.0)` fails if delta > +2 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size_delta_mb: Option<f64>,
    /// Fail gate if new dangerous permissions (Android runtime/special or iOS `NS*UsageDescription`) were added.
    #[serde(default = "default_true")]
    pub fail_on_new_dangerous_permissions: bool,
    /// Fail gate if any previously shipped CPU architecture / ABI was dropped.
    #[serde(default = "default_true")]
    pub fail_on_dropped_abis: bool,
    /// Fail gate if `minSdkVersion` or `MinimumOSVersion` changed (emits warning when false).
    #[serde(default)]
    pub fail_on_min_os_bump: bool,
}

fn default_true() -> bool {
    true
}

impl Default for BuildDiffOptions {
    fn default() -> Self {
        Self {
            max_size_delta_mb: None,
            fail_on_new_dangerous_permissions: true,
            fail_on_dropped_abis: true,
            fail_on_min_os_bump: false,
        }
    }
}

/// Exact compressed and uncompressed size delta for a single logical component.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComponentSizeDiff {
    pub category: String,
    pub old_compressed_bytes: u64,
    pub new_compressed_bytes: u64,
    pub compressed_delta_bytes: i64,
    pub old_uncompressed_bytes: u64,
    pub new_uncompressed_bytes: u64,
    pub uncompressed_delta_bytes: i64,
}

/// Complete release-to-release regression diff report for two `.ipa`, `.apk`, or `.aab` builds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BuildDiffReport {
    pub passed: bool,
    pub artifact_kind: BuildArtifactKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_version: Option<String>,
    pub old_archive_bytes: u64,
    pub new_archive_bytes: u64,
    pub archive_delta_bytes: i64,
    pub archive_delta_mb: f64,
    pub old_uncompressed_bytes: u64,
    pub new_uncompressed_bytes: u64,
    pub uncompressed_delta_bytes: i64,
    pub component_diffs: Vec<ComponentSizeDiff>,
    pub added_permissions: Vec<String>,
    pub removed_permissions: Vec<String>,
    pub added_dangerous_permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_min_os_or_sdk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_min_os_or_sdk: Option<String>,
    pub min_os_or_sdk_changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_target_sdk: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_target_sdk: Option<i64>,
    pub added_abis: Vec<String>,
    pub dropped_abis: Vec<String>,
    pub added_components: Vec<String>,
    pub removed_components: Vec<String>,
    pub findings: Vec<ArtifactPreflightIssue>,
    pub error_count: usize,
    pub warning_count: usize,
}

// ---------------------------------------------------------------------------
// Deep `.ipa` Inspection
// ---------------------------------------------------------------------------

/// Inspect an `.ipa` file on disk with full framework, `.appex`, Mach-O, CMS provisioning,
/// privacy manifest, and compressed/uncompressed size breakdown analysis.
pub fn inspect_ipa_detailed_file(
    path: &Path,
    limits: ZipLimits,
) -> Result<IpaDetailedReport, FastlaneError> {
    let bytes = fs::read(path)?;
    inspect_ipa_detailed_bytes(&bytes, limits)
}

/// Inspect raw `.ipa` ZIP archive bytes in memory.
pub fn inspect_ipa_detailed_bytes(
    bytes: &[u8],
    limits: ZipLimits,
) -> Result<IpaDetailedReport, FastlaneError> {
    let zip = SafeZipArchive::open(bytes, limits)?;
    inspect_ipa_detailed_zip(&zip, bytes)
}

/// Inspect an already-opened `.ipa` `SafeZipArchive`.
pub fn inspect_ipa_detailed_zip(
    zip: &SafeZipArchive<'_>,
    raw_bytes: &[u8],
) -> Result<IpaDetailedReport, FastlaneError> {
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
    let (info_plist_format, plist_root) = parse_plist_bytes(&plist_bytes)?;
    let dict = plist_root
        .as_dict()
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "IPA Info.plist root must be a dictionary".to_string(),
        })?;

    let bundle_identifier = dict
        .get("CFBundleIdentifier")
        .and_then(PlistValue::as_str)
        .map(String::from);
    let display_name = dict
        .get("CFBundleDisplayName")
        .or_else(|| dict.get("CFBundleName"))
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
    let executable_name = dict
        .get("CFBundleExecutable")
        .and_then(PlistValue::as_str)
        .map(String::from);
    let platform_name = dict
        .get("DTPlatformName")
        .and_then(PlistValue::as_str)
        .map(String::from);
    let device_families = dict
        .get("UIDeviceFamily")
        .and_then(PlistValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| match v {
                    PlistValue::Integer(n) => Some(*n),
                    PlistValue::String(s) => s.parse::<i64>().ok(),
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let mut usage_descriptions = BTreeMap::new();
    for (k, v) in dict {
        if k.ends_with("UsageDescription") {
            let desc = v.as_str().unwrap_or("").to_string();
            usage_descriptions.insert(k.clone(), desc);
        }
    }

    let background_modes = dict
        .get("UIBackgroundModes")
        .and_then(PlistValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(PlistValue::as_str)
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let ats_allows_arbitrary_loads = dict
        .get("NSAppTransportSecurity")
        .and_then(PlistValue::as_dict)
        .and_then(|ats| ats.get("NSAllowsArbitraryLoads"))
        .and_then(PlistValue::as_bool)
        .unwrap_or(false);

    let export_compliance_declared = dict.contains_key("ITSAppUsesNonExemptEncryption");

    let mut errors: Vec<ArtifactPreflightIssue> = Vec::new();
    let mut warnings: Vec<ArtifactPreflightIssue> = Vec::new();

    if bundle_identifier
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        errors.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "IPA_MISSING_BUNDLE_ID".to_string(),
            itms_code: Some("ITMS-90056".to_string()),
            component: Some(info_entry.name.clone()),
            message: "IPA Info.plist is missing CFBundleIdentifier".to_string(),
        });
    }
    if short_version.as_deref().is_none_or(|s| s.trim().is_empty()) {
        errors.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "IPA_MISSING_SHORT_VERSION".to_string(),
            itms_code: Some("ITMS-90057".to_string()),
            component: Some(info_entry.name.clone()),
            message: "IPA Info.plist is missing CFBundleShortVersionString".to_string(),
        });
    }
    if build_version.as_deref().is_none_or(|s| s.trim().is_empty()) {
        errors.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "IPA_MISSING_BUILD_VERSION".to_string(),
            itms_code: Some("ITMS-90057".to_string()),
            component: Some(info_entry.name.clone()),
            message: "IPA Info.plist is missing CFBundleVersion".to_string(),
        });
    }

    for (key, val) in &usage_descriptions {
        if val.trim().is_empty() {
            errors.push(ArtifactPreflightIssue {
                severity: ArtifactIssueSeverity::Error,
                code: "IPA_EMPTY_USAGE_DESCRIPTION".to_string(),
                itms_code: Some("ITMS-90683".to_string()),
                component: Some(info_entry.name.clone()),
                message: format!("Info.plist purpose string '{key}' is empty"),
            });
        }
    }

    if ats_allows_arbitrary_loads {
        warnings.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Warning,
            code: "IPA_ATS_ARBITRARY_LOADS".to_string(),
            itms_code: None,
            component: Some(info_entry.name.clone()),
            message:
                "NSAppTransportSecurity sets NSAllowsArbitraryLoads=true (unencrypted HTTP allowed)"
                    .to_string(),
        });
    }

    // Parse embedded.mobileprovision via strict CMS parser
    let prov_path = format!("{app_prefix}embedded.mobileprovision");
    let provisioning_profile = if zip.contains(&prov_path) {
        let prov_bytes = zip.read_entry(&prov_path)?;
        match parse_mobileprovision_cms(&prov_bytes) {
            Ok(parsed) => {
                let is_distribution_like = parsed.channel.is_distribution()
                    || parsed.beta_reports_active == Some(true)
                    || parsed.provisions_all_devices
                    || parsed.provisioned_devices.is_empty();
                if is_distribution_like && parsed.get_task_allow == Some(true) {
                    errors.push(ArtifactPreflightIssue {
                        severity: ArtifactIssueSeverity::Error,
                        code: "IPA_DEBUG_GET_TASK_ALLOW".to_string(),
                        itms_code: Some("ITMS-90046".to_string()),
                        component: Some(prov_path.clone()),
                        message:
                            "embedded.mobileprovision has get-task-allow=true on distribution/App Store profile"
                                .to_string(),
                    });
                }
                Some(IpaEmbeddedProvisionSummary {
                    uuid: parsed.uuid,
                    name: parsed.name,
                    channel: parsed.channel,
                    team_identifier: parsed.team_identifier,
                    application_identifier: parsed.application_identifier,
                    expiration_date: parsed.expiration_date,
                    provisions_all_devices: parsed.provisions_all_devices,
                    provisioned_device_count: parsed.provisioned_devices.len(),
                    get_task_allow: parsed.get_task_allow,
                    aps_environment: parsed.aps_environment,
                    beta_reports_active: parsed.beta_reports_active,
                    developer_cert_count: parsed.developer_certificates.len(),
                    strict_cms_der: parsed.cms_envelope.parsed_strict_der,
                })
            }
            Err(err) => {
                errors.push(ArtifactPreflightIssue {
                    severity: ArtifactIssueSeverity::Error,
                    code: "IPA_INVALID_MOBILEPROVISION".to_string(),
                    itms_code: Some("ITMS-90161".to_string()),
                    component: Some(prov_path.clone()),
                    message: format!("failed to parse embedded.mobileprovision: {err}"),
                });
                None
            }
        }
    } else {
        warnings.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Warning,
            code: "IPA_MISSING_MOBILEPROVISION".to_string(),
            itms_code: None,
            component: Some(prov_path.clone()),
            message: "IPA bundle does not contain embedded.mobileprovision".to_string(),
        });
        None
    };

    // Inspect main Mach-O executable
    let exec_rel_path = executable_name
        .as_deref()
        .map(|ex| format!("{app_prefix}{ex}"));
    let mut macho_kind = None;
    let mut macho_slices = Vec::new();
    let mut arch_set = BTreeSet::new();

    if let Some(ref exec_path) = exec_rel_path {
        if zip.contains(exec_path) {
            let exec_bytes = zip.read_entry(exec_path)?;
            if let Ok(info) = parse_macho_bytes(&exec_bytes) {
                macho_kind = Some(info.kind);
                for a in info.architectures() {
                    arch_set.insert(a);
                }
                macho_slices = summarize_macho_slices(&info);
            }
        }
    }

    for slice in &macho_slices {
        if is_simulator_arch(&slice.arch) {
            errors.push(ArtifactPreflightIssue {
                severity: ArtifactIssueSeverity::Error,
                code: "IPA_SIMULATOR_SLICE_PRESENT".to_string(),
                itms_code: Some("ITMS-90087".to_string()),
                component: exec_rel_path.clone(),
                message: format!(
                    "main executable contains simulator architecture slice '{}'",
                    slice.arch
                ),
            });
        }
    }
    if !macho_slices.is_empty() && !arch_set.iter().any(|a| a == "arm64" || a == "arm64e") {
        errors.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "IPA_MISSING_ARM64".to_string(),
            itms_code: Some("ITMS-90502".to_string()),
            component: exec_rel_path.clone(),
            message: "main Mach-O executable is missing required arm64 slice".to_string(),
        });
    }

    // Inspect Frameworks/
    let frameworks_prefix = format!("{app_prefix}Frameworks/");
    let frameworks = inspect_ipa_frameworks(zip, &frameworks_prefix, &mut errors)?;

    // Inspect PlugIns/*.appex/
    let plugins_prefix = format!("{app_prefix}PlugIns/");
    let extensions = inspect_ipa_extensions(
        zip,
        &plugins_prefix,
        bundle_identifier.as_deref(),
        short_version.as_deref(),
        build_version.as_deref(),
        &mut errors,
    )?;

    // Inspect PrivacyInfo.xcprivacy
    let privacy_report = inspect_zip_privacy_manifests(zip, false)?;
    let has_app_privacy_manifest = privacy_report.app_manifest_present;
    if !has_app_privacy_manifest {
        warnings.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Warning,
            code: "IPA_MISSING_PRIVACY_MANIFEST".to_string(),
            itms_code: Some("ITMS-91061".to_string()),
            component: Some(format!("{app_prefix}PrivacyInfo.xcprivacy")),
            message: "app bundle does not contain a top-level PrivacyInfo.xcprivacy".to_string(),
        });
    }
    for pm in &privacy_report.manifests {
        for issue in &pm.issues {
            let target = ArtifactPreflightIssue {
                severity: match issue.severity {
                    PrivacyIssueSeverity::Error => ArtifactIssueSeverity::Error,
                    PrivacyIssueSeverity::Warning => ArtifactIssueSeverity::Warning,
                },
                code: format!("IPA_PRIVACY_{}", issue.code.to_ascii_uppercase()),
                itms_code: Some("ITMS-91053".to_string()),
                component: Some(pm.archive_entry.clone()),
                message: issue.message.clone(),
            };
            match issue.severity {
                PrivacyIssueSeverity::Error => errors.push(target),
                PrivacyIssueSeverity::Warning => warnings.push(target),
            }
        }
    }

    // Compute compressed vs uncompressed size breakdown by component
    let mut size_map: BTreeMap<String, (usize, u64, u64)> = BTreeMap::new();
    let mut total_compressed_bytes = 0u64;
    let mut total_uncompressed_bytes = 0u64;

    for entry in zip.entries() {
        if entry.name.ends_with('/') {
            continue;
        }
        let comp = entry.compressed_size as u64;
        let uncomp = entry.uncompressed_size as u64;
        total_compressed_bytes = total_compressed_bytes.saturating_add(comp);
        total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(uncomp);

        let category = classify_ipa_entry(&entry.name, &app_prefix, exec_rel_path.as_deref());
        let acc = size_map.entry(category.to_string()).or_insert((0, 0, 0));
        acc.0 += 1;
        acc.1 = acc.1.saturating_add(comp);
        acc.2 = acc.2.saturating_add(uncomp);
    }

    let size_breakdown = size_map
        .into_iter()
        .map(
            |(category, (file_count, compressed_bytes, uncompressed_bytes))| {
                ComponentSizeBreakdown {
                    category,
                    file_count,
                    compressed_bytes,
                    uncompressed_bytes,
                }
            },
        )
        .collect();

    let valid = errors.is_empty();

    Ok(IpaDetailedReport {
        valid,
        app_bundle_name,
        info_plist_format,
        bundle_identifier,
        display_name,
        short_version,
        build_version,
        minimum_os_version,
        executable_name,
        platform_name,
        device_families,
        usage_descriptions,
        background_modes,
        ats_allows_arbitrary_loads,
        export_compliance_declared,
        macho_kind,
        macho_slices,
        architectures: arch_set.into_iter().collect(),
        provisioning_profile,
        frameworks,
        extensions,
        privacy_manifests: privacy_report.manifests,
        has_app_privacy_manifest,
        entry_count: zip.entries().len(),
        archive_bytes: raw_bytes.len() as u64,
        total_compressed_bytes,
        total_uncompressed_bytes,
        size_breakdown,
        sha256: hex_encode(&sha256(raw_bytes)),
        errors,
        warnings,
    })
}

fn summarize_macho_slices(info: &MachoBinaryInfo) -> Vec<MachoSliceSummary> {
    let mut slices: Vec<MachoSliceSummary> = info
        .slices
        .iter()
        .map(|s| MachoSliceSummary {
            arch: s.arch.clone(),
            uuid: s.uuid.clone(),
            platform: s.build_version.as_ref().map(|b| b.platform.clone()),
            min_os: s.build_version.as_ref().map(|b| b.minos.clone()),
            sdk: s.build_version.as_ref().map(|b| b.sdk.clone()),
            encrypted: s.encryption.as_ref().is_some_and(|e| e.is_encrypted),
            has_code_signature: s.has_code_signature,
        })
        .collect();
    slices.sort_by(|a, b| a.arch.cmp(&b.arch).then_with(|| a.uuid.cmp(&b.uuid)));
    slices
}

fn is_simulator_arch(arch: &str) -> bool {
    matches!(arch, "x86_64" | "i386")
}

fn inspect_ipa_frameworks(
    zip: &SafeZipArchive<'_>,
    frameworks_prefix: &str,
    errors: &mut Vec<ArtifactPreflightIssue>,
) -> Result<Vec<IpaFrameworkInfo>, FastlaneError> {
    let mut fw_sizes: BTreeMap<String, (u64, u64, bool)> = BTreeMap::new();
    for entry in zip.entries() {
        let Some(rest) = entry.name.strip_prefix(frameworks_prefix) else {
            continue;
        };
        if rest.is_empty() || entry.name.ends_with('/') {
            continue;
        }
        let top = rest.split('/').next().unwrap_or("");
        if top.is_empty() {
            continue;
        }
        let is_priv = rest == format!("{top}/PrivacyInfo.xcprivacy");
        let acc = fw_sizes.entry(top.to_string()).or_insert((0, 0, false));
        acc.0 = acc.0.saturating_add(entry.compressed_size as u64);
        acc.1 = acc.1.saturating_add(entry.uncompressed_size as u64);
        if is_priv {
            acc.2 = true;
        }
    }

    let mut out = Vec::new();
    for (name, (compressed_bytes, uncompressed_bytes, has_privacy_manifest)) in fw_sizes {
        let fw_path = format!("{frameworks_prefix}{name}");
        let mut bundle_identifier = None;
        let mut short_version = None;
        let mut minimum_os_version = None;
        let mut macho_slices = Vec::new();

        if name.ends_with(".framework") {
            let info_path = format!("{fw_path}/Info.plist");
            let mut exec_name = name.strip_suffix(".framework").map(String::from);
            if zip.contains(&info_path) {
                let bytes = zip.read_entry(&info_path)?;
                if let Ok((_, root)) = parse_plist_bytes(&bytes) {
                    if let Some(d) = root.as_dict() {
                        bundle_identifier = d
                            .get("CFBundleIdentifier")
                            .and_then(PlistValue::as_str)
                            .map(String::from);
                        short_version = d
                            .get("CFBundleShortVersionString")
                            .and_then(PlistValue::as_str)
                            .map(String::from);
                        minimum_os_version = d
                            .get("MinimumOSVersion")
                            .and_then(PlistValue::as_str)
                            .map(String::from);
                        if let Some(ex) = d.get("CFBundleExecutable").and_then(PlistValue::as_str) {
                            exec_name = Some(ex.to_string());
                        }
                    }
                }
            }
            if let Some(ex) = exec_name {
                let bin_path = format!("{fw_path}/{ex}");
                if zip.contains(&bin_path) {
                    let bin_bytes = zip.read_entry(&bin_path)?;
                    if let Ok(m) = parse_macho_bytes(&bin_bytes) {
                        macho_slices = summarize_macho_slices(&m);
                    }
                }
            }
        } else if name.ends_with(".dylib") && zip.contains(&fw_path) {
            let bin_bytes = zip.read_entry(&fw_path)?;
            if let Ok(m) = parse_macho_bytes(&bin_bytes) {
                macho_slices = summarize_macho_slices(&m);
            }
        }

        for slice in &macho_slices {
            if is_simulator_arch(&slice.arch) {
                errors.push(ArtifactPreflightIssue {
                    severity: ArtifactIssueSeverity::Error,
                    code: "IPA_SIMULATOR_SLICE_PRESENT".to_string(),
                    itms_code: Some("ITMS-90087".to_string()),
                    component: Some(fw_path.clone()),
                    message: format!(
                        "embedded framework '{name}' contains unsupported simulator slice '{}'",
                        slice.arch
                    ),
                });
            }
        }

        out.push(IpaFrameworkInfo {
            name,
            path: fw_path,
            bundle_identifier,
            short_version,
            minimum_os_version,
            has_privacy_manifest,
            macho_slices,
            compressed_bytes,
            uncompressed_bytes,
        });
    }

    Ok(out)
}

fn inspect_ipa_extensions(
    zip: &SafeZipArchive<'_>,
    plugins_prefix: &str,
    parent_bundle_id: Option<&str>,
    parent_short_version: Option<&str>,
    parent_build_version: Option<&str>,
    errors: &mut Vec<ArtifactPreflightIssue>,
) -> Result<Vec<IpaExtensionSummary>, FastlaneError> {
    let mut ext_sizes: BTreeMap<String, (u64, u64, bool)> = BTreeMap::new();
    for entry in zip.entries() {
        let Some(rest) = entry.name.strip_prefix(plugins_prefix) else {
            continue;
        };
        if rest.is_empty() || entry.name.ends_with('/') {
            continue;
        }
        let top = rest.split('/').next().unwrap_or("");
        if !top.ends_with(".appex") {
            continue;
        }
        let is_priv = rest == format!("{top}/PrivacyInfo.xcprivacy");
        let acc = ext_sizes.entry(top.to_string()).or_insert((0, 0, false));
        acc.0 = acc.0.saturating_add(entry.compressed_size as u64);
        acc.1 = acc.1.saturating_add(entry.uncompressed_size as u64);
        if is_priv {
            acc.2 = true;
        }
    }

    let mut out = Vec::new();
    for (name, (compressed_bytes, uncompressed_bytes, has_privacy_manifest)) in ext_sizes {
        let ext_path = format!("{plugins_prefix}{name}");
        let info_path = format!("{ext_path}/Info.plist");
        let mut bundle_identifier = None;
        let mut short_version = None;
        let mut build_version = None;
        let mut minimum_os_version = None;
        let mut extension_point_identifier = None;
        let mut exec_name = name.strip_suffix(".appex").map(String::from);
        let mut macho_slices = Vec::new();

        if zip.contains(&info_path) {
            let bytes = zip.read_entry(&info_path)?;
            if let Ok((_, root)) = parse_plist_bytes(&bytes) {
                if let Some(d) = root.as_dict() {
                    bundle_identifier = d
                        .get("CFBundleIdentifier")
                        .and_then(PlistValue::as_str)
                        .map(String::from);
                    short_version = d
                        .get("CFBundleShortVersionString")
                        .and_then(PlistValue::as_str)
                        .map(String::from);
                    build_version = d
                        .get("CFBundleVersion")
                        .and_then(PlistValue::as_str)
                        .map(String::from);
                    minimum_os_version = d
                        .get("MinimumOSVersion")
                        .and_then(PlistValue::as_str)
                        .map(String::from);
                    extension_point_identifier = d
                        .get("NSExtension")
                        .and_then(PlistValue::as_dict)
                        .and_then(|ns| ns.get("NSExtensionPointIdentifier"))
                        .and_then(PlistValue::as_str)
                        .map(String::from);
                    if let Some(ex) = d.get("CFBundleExecutable").and_then(PlistValue::as_str) {
                        exec_name = Some(ex.to_string());
                    }
                }
            }
        }

        if let Some(ex) = exec_name {
            let bin_path = format!("{ext_path}/{ex}");
            if zip.contains(&bin_path) {
                let bin_bytes = zip.read_entry(&bin_path)?;
                if let Ok(m) = parse_macho_bytes(&bin_bytes) {
                    macho_slices = summarize_macho_slices(&m);
                }
            }
        }

        // Cross-check extension bundle ID and versions against parent app
        if let (Some(parent_id), Some(ext_id)) = (parent_bundle_id, bundle_identifier.as_deref()) {
            let required_prefix = format!("{parent_id}.");
            if !ext_id.starts_with(&required_prefix) || ext_id.len() <= required_prefix.len() {
                errors.push(ArtifactPreflightIssue {
                    severity: ArtifactIssueSeverity::Error,
                    code: "IPA_APPEX_BUNDLE_ID_MISMATCH".to_string(),
                    itms_code: Some("ITMS-90347".to_string()),
                    component: Some(info_path.clone()),
                    message: format!(
                        "extension '{name}' CFBundleIdentifier '{ext_id}' must start with '{required_prefix}'"
                    ),
                });
            }
        }
        if let (Some(parent_sv), Some(ext_sv)) = (parent_short_version, short_version.as_deref()) {
            if ext_sv != parent_sv {
                errors.push(ArtifactPreflightIssue {
                    severity: ArtifactIssueSeverity::Error,
                    code: "IPA_APPEX_SHORT_VERSION_MISMATCH".to_string(),
                    itms_code: Some("ITMS-90473".to_string()),
                    component: Some(info_path.clone()),
                    message: format!(
                        "extension '{name}' CFBundleShortVersionString '{ext_sv}' != parent '{parent_sv}'"
                    ),
                });
            }
        }
        if let (Some(parent_bv), Some(ext_bv)) = (parent_build_version, build_version.as_deref()) {
            if ext_bv != parent_bv {
                errors.push(ArtifactPreflightIssue {
                    severity: ArtifactIssueSeverity::Error,
                    code: "IPA_APPEX_BUILD_VERSION_MISMATCH".to_string(),
                    itms_code: Some("ITMS-90362".to_string()),
                    component: Some(info_path.clone()),
                    message: format!(
                        "extension '{name}' CFBundleVersion '{ext_bv}' != parent '{parent_bv}'"
                    ),
                });
            }
        }

        for slice in &macho_slices {
            if is_simulator_arch(&slice.arch) {
                errors.push(ArtifactPreflightIssue {
                    severity: ArtifactIssueSeverity::Error,
                    code: "IPA_SIMULATOR_SLICE_PRESENT".to_string(),
                    itms_code: Some("ITMS-90087".to_string()),
                    component: Some(ext_path.clone()),
                    message: format!(
                        "extension '{name}' contains unsupported simulator slice '{}'",
                        slice.arch
                    ),
                });
            }
        }

        out.push(IpaExtensionSummary {
            name,
            path: ext_path,
            bundle_identifier,
            short_version,
            build_version,
            minimum_os_version,
            extension_point_identifier,
            has_privacy_manifest,
            macho_slices,
            compressed_bytes,
            uncompressed_bytes,
        });
    }

    Ok(out)
}

fn classify_ipa_entry(entry_name: &str, app_prefix: &str, exec_path: Option<&str>) -> &'static str {
    if exec_path.is_some_and(|p| p == entry_name) {
        return "executable";
    }
    if let Some(rel) = entry_name.strip_prefix(app_prefix) {
        if rel.starts_with("Frameworks/") {
            return "frameworks";
        }
        if rel.starts_with("PlugIns/") {
            return "plugins";
        }
        if rel == "embedded.mobileprovision" || rel.starts_with("_CodeSignature/") {
            return "provisioning_and_signing";
        }
        if rel.ends_with("PrivacyInfo.xcprivacy") {
            return "privacy_manifests";
        }
        if rel == "Assets.car"
            || rel.ends_with(".nib")
            || rel.ends_with(".storyboardc")
            || rel.ends_with(".png")
            || rel.ends_with(".jpg")
            || rel.ends_with(".jpeg")
            || rel.ends_with(".lproj")
            || rel.contains(".lproj/")
            || rel.ends_with(".json")
            || rel.ends_with(".plist")
            || rel.ends_with(".ttf")
            || rel.ends_with(".otf")
        {
            return "assets_and_resources";
        }
    }
    "other"
}

// ---------------------------------------------------------------------------
// APK Signing Block (v2 / v3 / v3.1) Binary Parser
// ---------------------------------------------------------------------------

/// Strictly parse an Android APK Signing Block located immediately before the ZIP Central Directory.
///
/// Format (Android APK Signature Scheme v2 / v3 specification):
/// ```text
/// [size_of_block: u64 LE]
/// [sequence of ID-value pairs: (pair_len: u64 LE, id: u32 LE, value: [u8; pair_len - 4])]
/// [size_of_block: u64 LE]
/// ["APK Sig Block 42" (16 bytes)]
/// ```
pub fn parse_apk_signing_block(raw_bytes: &[u8], cd_offset: usize) -> ApkSigningBlockInfo {
    let magic_start = match cd_offset.checked_sub(16) {
        Some(s) => s,
        None => return empty_sig_block(),
    };
    if raw_bytes.get(magic_start..cd_offset) != Some(APK_SIG_BLOCK_MAGIC.as_slice()) {
        return empty_sig_block();
    }

    let trailer_size_off = match magic_start.checked_sub(8) {
        Some(o) => o,
        None => {
            return malformed_sig_block("APK Signing Block truncated before trailer size field");
        }
    };
    let Some(size_in_footer) = read_le_u64_opt(raw_bytes, trailer_size_off) else {
        return malformed_sig_block("APK Signing Block failed reading trailer size");
    };
    // Minimum valid size_of_block is 24 (8-byte footer size + 16-byte magic)
    if size_in_footer < 24 || size_in_footer > MAX_APK_SIG_BLOCK_BYTES as u64 {
        return malformed_sig_block(&format!(
            "APK Signing Block trailer size {size_in_footer} out of bounds"
        ));
    }
    let total_block_bytes = match (size_in_footer as usize).checked_add(8) {
        Some(n) => n,
        None => return malformed_sig_block("APK Signing Block total size overflow"),
    };
    let block_start = match cd_offset.checked_sub(total_block_bytes) {
        Some(s) => s,
        None => {
            return malformed_sig_block("APK Signing Block size exceeds Central Directory offset");
        }
    };
    let Some(size_in_header) = read_le_u64_opt(raw_bytes, block_start) else {
        return malformed_sig_block("APK Signing Block failed reading header size");
    };
    if size_in_header != size_in_footer {
        return malformed_sig_block(&format!(
            "APK Signing Block header size ({size_in_header}) != footer size ({size_in_footer})"
        ));
    }

    let pairs_start = block_start + 8;
    let pairs_end = trailer_size_off;
    let mut cursor = pairs_start;
    let mut pair_count = 0usize;
    let mut has_v2 = false;
    let mut has_v3 = false;
    let mut has_v31 = false;
    let mut has_source_stamp = false;
    let mut scheme_ids = BTreeSet::new();

    while cursor < pairs_end {
        pair_count += 1;
        if pair_count > MAX_APK_SIG_BLOCK_PAIRS {
            return malformed_sig_block("APK Signing Block exceeds maximum ID-value pair count");
        }
        let Some(pair_len) = read_le_u64_opt(raw_bytes, cursor) else {
            return malformed_sig_block("APK Signing Block truncated reading ID-value pair length");
        };
        cursor += 8;
        if pair_len < 4 {
            return malformed_sig_block(&format!(
                "APK Signing Block pair length {pair_len} < 4 bytes"
            ));
        }
        let pair_len_usize = match usize::try_from(pair_len) {
            Ok(v) => v,
            Err(_) => return malformed_sig_block("APK Signing Block pair length overflow"),
        };
        let next_cursor = match cursor.checked_add(pair_len_usize) {
            Some(nc) if nc <= pairs_end => nc,
            _ => {
                return malformed_sig_block(
                    "APK Signing Block ID-value pair extends past block payload",
                );
            }
        };
        let Some(id) = read_le_u32_opt(raw_bytes, cursor) else {
            return malformed_sig_block("APK Signing Block truncated reading pair ID");
        };
        match id {
            APK_SIG_SCHEME_V2_BLOCK_ID => has_v2 = true,
            APK_SIG_SCHEME_V3_BLOCK_ID => has_v3 = true,
            APK_SIG_SCHEME_V31_BLOCK_ID => has_v31 = true,
            APK_SOURCE_STAMP_V1_BLOCK_ID | APK_SOURCE_STAMP_V2_BLOCK_ID => {
                has_source_stamp = true;
            }
            _ => {}
        }
        scheme_ids.insert(format!("0x{id:08x}"));
        cursor = next_cursor;
    }

    ApkSigningBlockInfo {
        present: true,
        valid_structure: true,
        block_size_bytes: total_block_bytes,
        has_v2,
        has_v3,
        has_v31,
        has_source_stamp,
        scheme_ids: scheme_ids.into_iter().collect(),
        parse_error: None,
    }
}

fn empty_sig_block() -> ApkSigningBlockInfo {
    ApkSigningBlockInfo {
        present: false,
        valid_structure: false,
        block_size_bytes: 0,
        has_v2: false,
        has_v3: false,
        has_v31: false,
        has_source_stamp: false,
        scheme_ids: Vec::new(),
        parse_error: None,
    }
}

fn malformed_sig_block(reason: &str) -> ApkSigningBlockInfo {
    ApkSigningBlockInfo {
        present: true,
        valid_structure: false,
        block_size_bytes: 0,
        has_v2: false,
        has_v3: false,
        has_v31: false,
        has_source_stamp: false,
        scheme_ids: Vec::new(),
        parse_error: Some(reason.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Deep `.apk` Inspection
// ---------------------------------------------------------------------------

/// Inspect an `.apk` file on disk with compiled binary AXML parsing, native ABI inventory,
/// v1/v2/v3 signature verification, permissions audit, and size breakdown.
pub fn inspect_apk_detailed_file(
    path: &Path,
    min_target_sdk: u32,
    limits: ZipLimits,
) -> Result<ApkDetailedReport, FastlaneError> {
    let bytes = fs::read(path)?;
    inspect_apk_detailed_bytes(&bytes, min_target_sdk, limits)
}

/// Inspect raw `.apk` ZIP archive bytes in memory.
pub fn inspect_apk_detailed_bytes(
    bytes: &[u8],
    min_target_sdk: u32,
    limits: ZipLimits,
) -> Result<ApkDetailedReport, FastlaneError> {
    let zip = SafeZipArchive::open(bytes, limits)?;
    inspect_apk_detailed_zip(&zip, bytes, min_target_sdk)
}

/// Inspect an already-opened `.apk` `SafeZipArchive`.
pub fn inspect_apk_detailed_zip(
    zip: &SafeZipArchive<'_>,
    raw_bytes: &[u8],
    min_target_sdk: u32,
) -> Result<ApkDetailedReport, FastlaneError> {
    if !zip.contains("AndroidManifest.xml") {
        return Err(FastlaneError::ArchiveError {
            message: "APK archive missing root AndroidManifest.xml".to_string(),
        });
    }

    let manifest_bytes = zip.read_entry("AndroidManifest.xml")?;
    let (
        manifest_format,
        package_name,
        version_code,
        version_name,
        min_sdk_version,
        target_sdk_version,
        compile_sdk_version,
        debuggable,
        allow_backup,
        uses_cleartext_traffic,
        raw_permissions,
    ) = if manifest_bytes.len() >= 8 && read_le_u16_opt(&manifest_bytes, 0) == Some(RES_XML_TYPE) {
        let axml = parse_axml_manifest(&manifest_bytes)?;
        (
            AndroidManifestFormat::BinaryAxml,
            axml.package_name,
            axml.version_code,
            axml.version_name,
            axml.min_sdk_version,
            axml.target_sdk_version,
            axml.compile_sdk_version,
            axml.debuggable,
            axml.allow_backup,
            axml.uses_cleartext_traffic,
            axml.permissions,
        )
    } else {
        let (fmt, m) = parse_android_manifest_auto(&manifest_bytes)?;
        (
            fmt,
            m.package_name,
            m.version_code,
            m.version_name,
            m.min_sdk_version,
            m.target_sdk_version,
            None,
            m.debuggable,
            m.allow_backup,
            m.uses_cleartext_traffic,
            m.permissions,
        )
    };

    let permissions_set: BTreeSet<String> = raw_permissions.into_iter().collect();
    let permissions: Vec<String> = permissions_set.iter().cloned().collect();
    let dangerous_permissions: Vec<String> = permissions
        .iter()
        .filter(|p| is_dangerous_android_permission(p))
        .cloned()
        .collect();

    let mut errors: Vec<ArtifactPreflightIssue> = Vec::new();
    let mut warnings: Vec<ArtifactPreflightIssue> = Vec::new();

    if package_name.as_deref().is_none_or(|s| s.trim().is_empty()) {
        errors.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "APK_MISSING_PACKAGE".to_string(),
            itms_code: None,
            component: Some("AndroidManifest.xml".to_string()),
            message: "AndroidManifest.xml is missing package attribute".to_string(),
        });
    }
    if version_code.is_none() {
        errors.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "APK_MISSING_VERSION_CODE".to_string(),
            itms_code: None,
            component: Some("AndroidManifest.xml".to_string()),
            message: "AndroidManifest.xml is missing android:versionCode".to_string(),
        });
    }
    if debuggable == Some(true) {
        errors.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "APK_DEBUGGABLE_ENABLED".to_string(),
            itms_code: None,
            component: Some("AndroidManifest.xml".to_string()),
            message: "APK has android:debuggable=\"true\" (blocked for Play release builds)"
                .to_string(),
        });
    }
    if let Some(target_sdk) = target_sdk_version {
        if target_sdk < min_target_sdk as i64 {
            errors.push(ArtifactPreflightIssue {
                severity: ArtifactIssueSeverity::Error,
                code: "APK_TARGET_SDK_TOO_LOW".to_string(),
                itms_code: None,
                component: Some("AndroidManifest.xml".to_string()),
                message: format!(
                    "targetSdkVersion {target_sdk} is below required minimum {min_target_sdk}"
                ),
            });
        }
    } else {
        warnings.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Warning,
            code: "APK_MISSING_TARGET_SDK".to_string(),
            itms_code: None,
            component: Some("AndroidManifest.xml".to_string()),
            message: "AndroidManifest.xml does not declare targetSdkVersion".to_string(),
        });
    }
    if uses_cleartext_traffic == Some(true) {
        warnings.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Warning,
            code: "APK_CLEARTEXT_TRAFFIC_ENABLED".to_string(),
            itms_code: None,
            component: Some("AndroidManifest.xml".to_string()),
            message: "android:usesCleartextTraffic=\"true\" permits unencrypted HTTP traffic"
                .to_string(),
        });
    }
    if allow_backup == Some(true) {
        warnings.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Warning,
            code: "APK_ALLOW_BACKUP_ENABLED".to_string(),
            itms_code: None,
            component: Some("AndroidManifest.xml".to_string()),
            message: "android:allowBackup=\"true\" exposes application data to ADB backup"
                .to_string(),
        });
    }

    // Inventory DEX files, native ABIs (`lib/<abi>/*.so`), v1 signing files, and component sizes
    let mut dex_files = BTreeSet::new();
    let mut abi_map: BTreeMap<String, (BTreeSet<String>, u64, u64)> = BTreeMap::new();
    let mut v1_sig_files = BTreeSet::new();
    let mut v1_cert_files = BTreeSet::new();
    let mut has_manifest_mf = false;
    let mut size_map: BTreeMap<String, (usize, u64, u64)> = BTreeMap::new();
    let mut total_compressed_bytes = 0u64;
    let mut total_uncompressed_bytes = 0u64;

    for entry in zip.entries() {
        if entry.name.ends_with('/') {
            continue;
        }
        let name = entry.name.as_str();
        let comp = entry.compressed_size as u64;
        let uncomp = entry.uncompressed_size as u64;
        total_compressed_bytes = total_compressed_bytes.saturating_add(comp);
        total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(uncomp);

        let category = classify_apk_entry(name);
        let acc = size_map.entry(category.to_string()).or_insert((0, 0, 0));
        acc.0 += 1;
        acc.1 = acc.1.saturating_add(comp);
        acc.2 = acc.2.saturating_add(uncomp);

        if name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/') {
            dex_files.insert(name.to_string());
        }
        if name.eq_ignore_ascii_case("META-INF/MANIFEST.MF") {
            has_manifest_mf = true;
        } else if name
            .strip_prefix("META-INF/")
            .is_some_and(|rest| !rest.contains('/'))
        {
            let upper = name.to_ascii_uppercase();
            if upper.ends_with(".SF") {
                v1_sig_files.insert(name.to_string());
            } else if upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC") {
                v1_cert_files.insert(name.to_string());
            }
        }

        let parts: Vec<&str> = name.split('/').collect();
        if parts.len() >= 3 && parts.first().copied() == Some("lib") {
            if let (Some(abi), Some(file)) = (parts.get(1), parts.last()) {
                if !abi.is_empty() && file.ends_with(".so") {
                    let abi_entry = abi_map
                        .entry((*abi).to_string())
                        .or_insert_with(|| (BTreeSet::new(), 0, 0));
                    abi_entry.0.insert((*file).to_string());
                    abi_entry.1 = abi_entry.1.saturating_add(comp);
                    abi_entry.2 = abi_entry.2.saturating_add(uncomp);
                }
            }
        }
    }

    let native_abis: Vec<String> = abi_map.keys().cloned().collect();
    let abi_inventory: Vec<ApkNativeAbiInventory> = abi_map
        .into_iter()
        .map(
            |(abi, (libs, compressed_bytes, uncompressed_bytes))| ApkNativeAbiInventory {
                abi,
                library_count: libs.len(),
                libraries: libs.into_iter().collect(),
                compressed_bytes,
                uncompressed_bytes,
            },
        )
        .collect();

    let has_32bit_abi = native_abis
        .iter()
        .any(|a| a == "armeabi-v7a" || a == "armeabi" || a == "x86");
    let has_64bit_abi = native_abis.is_empty()
        || native_abis
            .iter()
            .any(|a| a == "arm64-v8a" || a == "x86_64");
    if has_32bit_abi && !has_64bit_abi {
        errors.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "APK_MISSING_64BIT_ABI".to_string(),
            itms_code: None,
            component: Some("lib/".to_string()),
            message: format!(
                "APK ships 32-bit native libraries ({}) without a 64-bit ABI (arm64-v8a / x86_64)",
                native_abis.join(", ")
            ),
        });
    }

    // Signing analysis: v1 JAR signature + strict v2/v3 APK Signing Block
    let apk_signing_block = parse_apk_signing_block(raw_bytes, zip.central_dir_offset());
    if apk_signing_block.present && !apk_signing_block.valid_structure {
        errors.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "APK_SIGNING_BLOCK_MALFORMED".to_string(),
            itms_code: None,
            component: Some("APK Signing Block".to_string()),
            message: apk_signing_block
                .parse_error
                .clone()
                .unwrap_or_else(|| "malformed APK Signing Block".to_string()),
        });
    }

    let has_v1_jar_signature =
        has_manifest_mf && !v1_sig_files.is_empty() && !v1_cert_files.is_empty();
    let v1_integrity_valid = if has_manifest_mf {
        let v1_rep = verify_apk_manifest_zip(zip)?;
        if !v1_rep.valid {
            for iss in &v1_rep.issues {
                errors.push(ArtifactPreflightIssue {
                    severity: ArtifactIssueSeverity::Error,
                    code: "APK_V1_SIGNATURE_TAMPERED".to_string(),
                    itms_code: None,
                    component: iss.entry.clone(),
                    message: format!("{}: {}", iss.code, iss.message),
                });
            }
        }
        Some(v1_rep.valid)
    } else {
        None
    };

    let mut schemes = Vec::new();
    if has_v1_jar_signature {
        schemes.push("v1".to_string());
    }
    if apk_signing_block.valid_structure && apk_signing_block.has_v2 {
        schemes.push("v2".to_string());
    }
    if apk_signing_block.valid_structure && apk_signing_block.has_v3 {
        schemes.push("v3".to_string());
    }
    if apk_signing_block.valid_structure && apk_signing_block.has_v31 {
        schemes.push("v3.1".to_string());
    }

    let has_v2_or_v3 = apk_signing_block.valid_structure
        && (apk_signing_block.has_v2 || apk_signing_block.has_v3 || apk_signing_block.has_v31);
    let is_signed = has_v1_jar_signature || has_v2_or_v3;

    if !is_signed {
        errors.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "APK_UNSIGNED".to_string(),
            itms_code: None,
            component: Some("META-INF/".to_string()),
            message: "APK has neither valid v1 JAR signatures nor an APK Signing Block v2/v3"
                .to_string(),
        });
    } else if !has_v2_or_v3 && target_sdk_version.is_some_and(|t| t >= 30) {
        errors.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "APK_MISSING_V2_SIGNATURE".to_string(),
            itms_code: None,
            component: Some("APK Signing Block".to_string()),
            message:
                "APK targets API 30+ (Android 11+) but lacks required APK Signature Scheme v2/v3"
                    .to_string(),
        });
    }

    let size_breakdown = size_map
        .into_iter()
        .map(
            |(category, (file_count, compressed_bytes, uncompressed_bytes))| {
                ComponentSizeBreakdown {
                    category,
                    file_count,
                    compressed_bytes,
                    uncompressed_bytes,
                }
            },
        )
        .collect();

    let signing = ApkSigningSummary {
        is_signed,
        schemes,
        has_v1_jar_signature,
        v1_integrity_valid,
        v1_signature_files: v1_sig_files.into_iter().collect(),
        v1_cert_files: v1_cert_files.into_iter().collect(),
        has_manifest_mf,
        apk_signing_block,
    };

    let valid = errors.is_empty();

    Ok(ApkDetailedReport {
        valid,
        manifest_format,
        package_name,
        version_code,
        version_name,
        min_sdk_version,
        target_sdk_version,
        compile_sdk_version,
        debuggable,
        allow_backup,
        uses_cleartext_traffic,
        permissions,
        dangerous_permissions,
        dex_files: dex_files.into_iter().collect(),
        native_abis,
        abi_inventory,
        has_64bit_abi,
        signing,
        entry_count: zip.entries().len(),
        archive_bytes: raw_bytes.len() as u64,
        total_compressed_bytes,
        total_uncompressed_bytes,
        size_breakdown,
        sha256: hex_encode(&sha256(raw_bytes)),
        errors,
        warnings,
    })
}

fn classify_apk_entry(name: &str) -> &'static str {
    if name == "AndroidManifest.xml" {
        return "manifest";
    }
    if name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/') {
        return "dex";
    }
    if name.starts_with("lib/") {
        return "native_libs";
    }
    if name.starts_with("res/") || name == "resources.arsc" {
        return "resources";
    }
    if name.starts_with("assets/") {
        return "assets";
    }
    if name.starts_with("META-INF/") {
        let upper = name.to_ascii_uppercase();
        if upper == "META-INF/MANIFEST.MF"
            || upper.ends_with(".SF")
            || upper.ends_with(".RSA")
            || upper.ends_with(".DSA")
            || upper.ends_with(".EC")
        {
            return "signing";
        }
        return "kotlin_and_meta";
    }
    if name.starts_with("kotlin/") || name.ends_with(".kotlin_builtins") {
        return "kotlin_and_meta";
    }
    "other"
}

// ---------------------------------------------------------------------------
// Release-to-Release Build Regression Diff (`diff-builds`)
// ---------------------------------------------------------------------------

struct BuildSnapshot {
    kind: BuildArtifactKind,
    identifier: Option<String>,
    version: Option<String>,
    archive_bytes: u64,
    total_uncompressed_bytes: u64,
    components_by_category: BTreeMap<String, (u64, u64)>,
    permissions: BTreeSet<String>,
    min_os_or_sdk: Option<String>,
    target_sdk: Option<i64>,
    abis: BTreeSet<String>,
    named_components: BTreeSet<String>,
    debuggable: Option<bool>,
    signing_tier: u8, // 0 = unsigned, 1 = v1 only, 2 = v2/v3 or signed IPA/AAB
}

/// Compare two mobile build archives (`.ipa`, `.apk`, or `.aab`) on disk.
pub fn diff_builds_files(
    old_path: &Path,
    new_path: &Path,
    opts: &BuildDiffOptions,
    limits: ZipLimits,
) -> Result<BuildDiffReport, FastlaneError> {
    let old_bytes = fs::read(old_path)?;
    let new_bytes = fs::read(new_path)?;
    let old_hint = old_path.file_name().and_then(|s| s.to_str());
    let new_hint = new_path.file_name().and_then(|s| s.to_str());
    diff_builds_bytes(&old_bytes, old_hint, &new_bytes, new_hint, opts, limits)
}

/// Compare two raw mobile build archive byte slices (`.ipa`, `.apk`, or `.aab`).
pub fn diff_builds_bytes(
    old_bytes: &[u8],
    old_hint: Option<&str>,
    new_bytes: &[u8],
    new_hint: Option<&str>,
    opts: &BuildDiffOptions,
    limits: ZipLimits,
) -> Result<BuildDiffReport, FastlaneError> {
    if let Some(max_mb) = opts.max_size_delta_mb {
        if !max_mb.is_finite() || max_mb < 0.0 {
            return Err(FastlaneError::ArchiveError {
                message: format!(
                    "invalid --max-size-delta-mb value {max_mb}: expected finite number >= 0"
                ),
            });
        }
    }

    let old_snap = extract_build_snapshot(old_bytes, old_hint, limits)?;
    let new_snap = extract_build_snapshot(new_bytes, new_hint, limits)?;

    if old_snap.kind != new_snap.kind {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "cannot diff mismatched artifact types: old is .{}, new is .{}",
                old_snap.kind.as_str(),
                new_snap.kind.as_str()
            ),
        });
    }

    let archive_delta_bytes = (new_snap.archive_bytes as i64) - (old_snap.archive_bytes as i64);
    let archive_delta_mb =
        ((archive_delta_bytes as f64) / BYTES_PER_MIB * 10_000.0).round() / 10_000.0;
    let uncompressed_delta_bytes =
        (new_snap.total_uncompressed_bytes as i64) - (old_snap.total_uncompressed_bytes as i64);

    let all_categories: BTreeSet<String> = old_snap
        .components_by_category
        .keys()
        .chain(new_snap.components_by_category.keys())
        .cloned()
        .collect();
    let component_diffs: Vec<ComponentSizeDiff> = all_categories
        .into_iter()
        .map(|category| {
            let (old_c, old_u) = old_snap
                .components_by_category
                .get(&category)
                .copied()
                .unwrap_or((0, 0));
            let (new_c, new_u) = new_snap
                .components_by_category
                .get(&category)
                .copied()
                .unwrap_or((0, 0));
            ComponentSizeDiff {
                category,
                old_compressed_bytes: old_c,
                new_compressed_bytes: new_c,
                compressed_delta_bytes: (new_c as i64) - (old_c as i64),
                old_uncompressed_bytes: old_u,
                new_uncompressed_bytes: new_u,
                uncompressed_delta_bytes: (new_u as i64) - (old_u as i64),
            }
        })
        .collect();

    let added_permissions: Vec<String> = new_snap
        .permissions
        .difference(&old_snap.permissions)
        .cloned()
        .collect();
    let removed_permissions: Vec<String> = old_snap
        .permissions
        .difference(&new_snap.permissions)
        .cloned()
        .collect();
    let added_dangerous_permissions: Vec<String> = added_permissions
        .iter()
        .filter(|p| match old_snap.kind {
            BuildArtifactKind::Ipa => is_sensitive_ios_permission_key(p),
            BuildArtifactKind::Apk | BuildArtifactKind::Aab => is_dangerous_android_permission(p),
        })
        .cloned()
        .collect();

    let added_abis: Vec<String> = new_snap.abis.difference(&old_snap.abis).cloned().collect();
    let dropped_abis: Vec<String> = old_snap.abis.difference(&new_snap.abis).cloned().collect();
    let added_components: Vec<String> = new_snap
        .named_components
        .difference(&old_snap.named_components)
        .cloned()
        .collect();
    let removed_components: Vec<String> = old_snap
        .named_components
        .difference(&new_snap.named_components)
        .cloned()
        .collect();

    let min_os_or_sdk_changed = old_snap.min_os_or_sdk != new_snap.min_os_or_sdk;
    let mut findings: Vec<ArtifactPreflightIssue> = Vec::new();

    // 1. Binary size delta budget gate
    if let Some(max_mb) = opts.max_size_delta_mb {
        let budget_bytes = (max_mb * BYTES_PER_MIB).round() as i64;
        if archive_delta_bytes > budget_bytes {
            findings.push(ArtifactPreflightIssue {
                severity: ArtifactIssueSeverity::Error,
                code: "DIFF_SIZE_BUDGET_EXCEEDED".to_string(),
                itms_code: None,
                component: Some("archive".to_string()),
                message: format!(
                    "binary size grew by +{archive_delta_bytes} bytes (+{archive_delta_mb:.4} MiB), exceeding budget +{max_mb:.2} MiB"
                ),
            });
        }
    }

    // 2. Newly added dangerous permissions
    for perm in &added_dangerous_permissions {
        findings.push(ArtifactPreflightIssue {
            severity: if opts.fail_on_new_dangerous_permissions {
                ArtifactIssueSeverity::Error
            } else {
                ArtifactIssueSeverity::Warning
            },
            code: "DIFF_NEW_DANGEROUS_PERMISSION".to_string(),
            itms_code: None,
            component: Some(perm.clone()),
            message: format!("new dangerous/privacy-sensitive permission added: '{perm}'"),
        });
    }

    // Non-dangerous newly added permissions (informational / warning)
    for perm in &added_permissions {
        if !added_dangerous_permissions.contains(perm) {
            findings.push(ArtifactPreflightIssue {
                severity: ArtifactIssueSeverity::Info,
                code: "DIFF_NEW_PERMISSION".to_string(),
                itms_code: None,
                component: Some(perm.clone()),
                message: format!("new permission added: '{perm}'"),
            });
        }
    }

    // 3. Dropped CPU architectures / ABIs
    for abi in &dropped_abis {
        findings.push(ArtifactPreflightIssue {
            severity: if opts.fail_on_dropped_abis {
                ArtifactIssueSeverity::Error
            } else {
                ArtifactIssueSeverity::Warning
            },
            code: "DIFF_DROPPED_ABI".to_string(),
            itms_code: None,
            component: Some(abi.clone()),
            message: format!("previously shipped architecture/ABI '{abi}' was dropped"),
        });
    }

    // 4. Changed minSdkVersion / MinimumOSVersion
    if min_os_or_sdk_changed {
        let code = match old_snap.kind {
            BuildArtifactKind::Ipa => "DIFF_MIN_OS_CHANGED",
            BuildArtifactKind::Apk | BuildArtifactKind::Aab => "DIFF_MIN_SDK_CHANGED",
        };
        let label = match old_snap.kind {
            BuildArtifactKind::Ipa => "MinimumOSVersion",
            BuildArtifactKind::Apk | BuildArtifactKind::Aab => "minSdkVersion",
        };
        findings.push(ArtifactPreflightIssue {
            severity: if opts.fail_on_min_os_bump {
                ArtifactIssueSeverity::Error
            } else {
                ArtifactIssueSeverity::Warning
            },
            code: code.to_string(),
            itms_code: None,
            component: Some(label.to_string()),
            message: format!(
                "{label} changed from '{}' to '{}'",
                old_snap.min_os_or_sdk.as_deref().unwrap_or("none"),
                new_snap.min_os_or_sdk.as_deref().unwrap_or("none")
            ),
        });
    }

    // 5. targetSdkVersion regression
    if let (Some(old_t), Some(new_t)) = (old_snap.target_sdk, new_snap.target_sdk) {
        if new_t < old_t {
            findings.push(ArtifactPreflightIssue {
                severity: ArtifactIssueSeverity::Error,
                code: "DIFF_TARGET_SDK_DECREASED".to_string(),
                itms_code: None,
                component: Some("targetSdkVersion".to_string()),
                message: format!("targetSdkVersion regressed from {old_t} to {new_t}"),
            });
        }
    }

    // 6. Bundle ID / package name changed
    if old_snap.identifier != new_snap.identifier
        && old_snap.identifier.is_some()
        && new_snap.identifier.is_some()
    {
        findings.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "DIFF_IDENTIFIER_CHANGED".to_string(),
            itms_code: None,
            component: Some("identifier".to_string()),
            message: format!(
                "application identifier changed from '{}' to '{}'",
                old_snap.identifier.as_deref().unwrap_or(""),
                new_snap.identifier.as_deref().unwrap_or("")
            ),
        });
    }

    // 7. Debuggable regression (false/None -> true)
    if old_snap.debuggable != Some(true) && new_snap.debuggable == Some(true) {
        findings.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "DIFF_DEBUGGABLE_REGRESSION".to_string(),
            itms_code: None,
            component: Some("AndroidManifest.xml".to_string()),
            message: "new build introduced android:debuggable=\"true\" regression".to_string(),
        });
    }

    // 8. Signing downgrade regression
    if new_snap.signing_tier < old_snap.signing_tier {
        findings.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Error,
            code: "DIFF_SIGNING_DOWNGRADED".to_string(),
            itms_code: None,
            component: Some("signing".to_string()),
            message: format!(
                "build signing level regressed from tier {} to tier {}",
                old_snap.signing_tier, new_snap.signing_tier
            ),
        });
    }

    // 9. Removed frameworks / extensions / dynamic modules (warning)
    for comp in &removed_components {
        findings.push(ArtifactPreflightIssue {
            severity: ArtifactIssueSeverity::Warning,
            code: "DIFF_COMPONENT_REMOVED".to_string(),
            itms_code: None,
            component: Some(comp.clone()),
            message: format!("embedded component '{comp}' was removed in new build"),
        });
    }

    let error_count = findings
        .iter()
        .filter(|f| f.severity == ArtifactIssueSeverity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == ArtifactIssueSeverity::Warning)
        .count();

    Ok(BuildDiffReport {
        passed: error_count == 0,
        artifact_kind: old_snap.kind,
        old_identifier: old_snap.identifier,
        new_identifier: new_snap.identifier,
        old_version: old_snap.version,
        new_version: new_snap.version,
        old_archive_bytes: old_snap.archive_bytes,
        new_archive_bytes: new_snap.archive_bytes,
        archive_delta_bytes,
        archive_delta_mb,
        old_uncompressed_bytes: old_snap.total_uncompressed_bytes,
        new_uncompressed_bytes: new_snap.total_uncompressed_bytes,
        uncompressed_delta_bytes,
        component_diffs,
        added_permissions,
        removed_permissions,
        added_dangerous_permissions,
        old_min_os_or_sdk: old_snap.min_os_or_sdk,
        new_min_os_or_sdk: new_snap.min_os_or_sdk,
        min_os_or_sdk_changed,
        old_target_sdk: old_snap.target_sdk,
        new_target_sdk: new_snap.target_sdk,
        added_abis,
        dropped_abis,
        added_components,
        removed_components,
        findings,
        error_count,
        warning_count,
    })
}

fn extract_build_snapshot(
    bytes: &[u8],
    filename_hint: Option<&str>,
    limits: ZipLimits,
) -> Result<BuildSnapshot, FastlaneError> {
    let zip = SafeZipArchive::open(bytes, limits)?;
    let lower_hint = filename_hint.map(|s| s.to_ascii_lowercase());

    let is_ipa = lower_hint.as_deref().is_some_and(|h| h.ends_with(".ipa"))
        || zip
            .entries()
            .iter()
            .any(|e| e.name.starts_with("Payload/") && e.name.contains(".app/Info.plist"));

    if is_ipa {
        let rep = inspect_ipa_detailed_zip(&zip, bytes)?;
        let mut components_by_category = BTreeMap::new();
        for c in &rep.size_breakdown {
            components_by_category.insert(
                c.category.clone(),
                (c.compressed_bytes, c.uncompressed_bytes),
            );
        }
        let mut named_components = BTreeSet::new();
        for fw in &rep.frameworks {
            named_components.insert(format!("framework:{}", fw.name));
        }
        for ext in &rep.extensions {
            named_components.insert(format!("appex:{}", ext.name));
        }
        let version = match (&rep.short_version, &rep.build_version) {
            (Some(sv), Some(bv)) => Some(format!("{sv} ({bv})")),
            (Some(sv), None) => Some(sv.clone()),
            (None, Some(bv)) => Some(bv.clone()),
            (None, None) => None,
        };
        let signing_tier = if rep.provisioning_profile.is_some() {
            2
        } else {
            0
        };
        return Ok(BuildSnapshot {
            kind: BuildArtifactKind::Ipa,
            identifier: rep.bundle_identifier,
            version,
            archive_bytes: rep.archive_bytes,
            total_uncompressed_bytes: rep.total_uncompressed_bytes,
            components_by_category,
            permissions: rep.usage_descriptions.keys().cloned().collect(),
            min_os_or_sdk: rep.minimum_os_version,
            target_sdk: None,
            abis: rep.architectures.into_iter().collect(),
            named_components,
            debuggable: rep
                .provisioning_profile
                .as_ref()
                .and_then(|p| p.get_task_allow),
            signing_tier,
        });
    }

    let is_aab = lower_hint.as_deref().is_some_and(|h| h.ends_with(".aab"))
        || zip.contains("base/manifest/AndroidManifest.xml")
        || zip.contains("BundleConfig.pb");

    if is_aab {
        let aab = inspect_aab_protobuf_bytes(bytes, limits)?;
        let mut components_by_category: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        let mut total_uncompressed_bytes = 0u64;
        for entry in zip.entries() {
            if entry.name.ends_with('/') {
                continue;
            }
            let comp = entry.compressed_size as u64;
            let uncomp = entry.uncompressed_size as u64;
            total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(uncomp);
            let cat = classify_aab_entry(&entry.name);
            let acc = components_by_category.entry(cat).or_insert((0, 0));
            acc.0 = acc.0.saturating_add(comp);
            acc.1 = acc.1.saturating_add(uncomp);
        }
        let version = match (&aab.manifest.version_name, aab.manifest.version_code) {
            (Some(vn), Some(vc)) => Some(format!("{vn} ({vc})")),
            (Some(vn), None) => Some(vn.clone()),
            (None, Some(vc)) => Some(vc.to_string()),
            (None, None) => None,
        };
        let named_components: BTreeSet<String> =
            aab.modules.iter().map(|m| format!("module:{m}")).collect();
        return Ok(BuildSnapshot {
            kind: BuildArtifactKind::Aab,
            identifier: aab.manifest.package_name,
            version,
            archive_bytes: bytes.len() as u64,
            total_uncompressed_bytes,
            components_by_category,
            permissions: aab.manifest.permissions.into_iter().collect(),
            min_os_or_sdk: aab.manifest.min_sdk_version.map(|v| v.to_string()),
            target_sdk: aab.manifest.target_sdk_version,
            abis: aab.native_abis.into_iter().collect(),
            named_components,
            debuggable: aab.manifest.debuggable,
            signing_tier: if aab.is_signed { 2 } else { 0 },
        });
    }

    let is_apk = lower_hint.as_deref().is_some_and(|h| h.ends_with(".apk"))
        || zip.contains("AndroidManifest.xml");
    if is_apk {
        let apk = inspect_apk_detailed_zip(&zip, bytes, DEFAULT_MIN_PLAY_TARGET_SDK)?;
        let mut components_by_category = BTreeMap::new();
        for c in &apk.size_breakdown {
            components_by_category.insert(
                c.category.clone(),
                (c.compressed_bytes, c.uncompressed_bytes),
            );
        }
        let version = match (&apk.version_name, apk.version_code) {
            (Some(vn), Some(vc)) => Some(format!("{vn} ({vc})")),
            (Some(vn), None) => Some(vn.clone()),
            (None, Some(vc)) => Some(vc.to_string()),
            (None, None) => None,
        };
        let mut named_components = BTreeSet::new();
        for dex in &apk.dex_files {
            named_components.insert(format!("dex:{dex}"));
        }
        for inv in &apk.abi_inventory {
            for lib in &inv.libraries {
                named_components.insert(format!("so:{}/{lib}", inv.abi));
            }
        }
        let has_v2_v3 = apk.signing.apk_signing_block.valid_structure
            && (apk.signing.apk_signing_block.has_v2
                || apk.signing.apk_signing_block.has_v3
                || apk.signing.apk_signing_block.has_v31);
        let signing_tier = if has_v2_v3 {
            2
        } else if apk.signing.has_v1_jar_signature {
            1
        } else {
            0
        };
        return Ok(BuildSnapshot {
            kind: BuildArtifactKind::Apk,
            identifier: apk.package_name,
            version,
            archive_bytes: apk.archive_bytes,
            total_uncompressed_bytes: apk.total_uncompressed_bytes,
            components_by_category,
            permissions: apk.permissions.into_iter().collect(),
            min_os_or_sdk: apk.min_sdk_version.map(|v| v.to_string()),
            target_sdk: apk.target_sdk_version,
            abis: apk.native_abis.into_iter().collect(),
            named_components,
            debuggable: apk.debuggable,
            signing_tier,
        });
    }

    Err(FastlaneError::ArchiveError {
        message: "unable to classify archive for diff-builds: expected .ipa, .apk, or .aab"
            .to_string(),
    })
}

fn classify_aab_entry(name: &str) -> String {
    if name == "BundleConfig.pb" || name.starts_with("BUNDLE-METADATA/") {
        return "bundle_metadata".to_string();
    }
    if name.starts_with("META-INF/") {
        return "signing".to_string();
    }
    let parts: Vec<&str> = name.split('/').collect();
    if parts.len() >= 2 {
        let module = parts.first().copied().unwrap_or("other");
        let subdir = parts.get(1).copied().unwrap_or("other");
        let bucket = match subdir {
            "dex" => "dex",
            "lib" => "native_libs",
            "res" | "resources.pb" => "resources",
            "assets" => "assets",
            "manifest" => "manifest",
            _ => "other",
        };
        return format!("{module}:{bucket}");
    }
    "other".to_string()
}

// ---------------------------------------------------------------------------
// Bounds-Safe Little-Endian Readers
// ---------------------------------------------------------------------------

fn read_le_u16_opt(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    let mut arr = [0u8; 2];
    arr.copy_from_slice(slice);
    Some(u16::from_le_bytes(arr))
}

fn read_le_u32_opt(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(slice);
    Some(u32::from_le_bytes(arr))
}

fn read_le_u64_opt(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(slice);
    Some(u64::from_le_bytes(arr))
}

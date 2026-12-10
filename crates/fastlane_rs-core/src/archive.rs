use crate::axml::{
    encode_axml_manifest, parse_axml_manifest, AxmlManifestSpec, AxmlStringPoolEncoding,
    RES_XML_TYPE,
};
use crate::bplist::{parse_plist_bytes, PlistFormat};
use crate::crypto::{hex_encode, sha256};
use crate::error::FastlaneError;
use crate::ios_preflight::{inspect_zip_app_extensions, AppExtensionInspection};
use crate::match_vault::{parse_mobileprovision, PlistValue, ProvisioningProfileType};
use crate::pb::{
    encode_aapt_manifest, encode_bundle_config_detailed, parse_aapt_manifest,
    parse_bundle_config_detailed, AabManifestSpec, BundleConfigDetails,
};
use crate::privacy_manifest::{inspect_zip_privacy_manifests, EmbeddedPrivacyManifest};
use crate::zip::{SafeZipArchive, ZipLimits};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

// Mach-O magic numbers
const MH_MAGIC: u32 = 0xfeed_face;
const MH_CIGAM: u32 = 0xcefa_edfe;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const FAT_CIGAM_64: u32 = 0xbfba_feca;

// Mach-O CPU types
pub const MACHO_CPU_TYPE_X86: u32 = 7;
pub const MACHO_CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const MACHO_CPU_TYPE_ARM: u32 = 12;
pub const MACHO_CPU_TYPE_ARM64: u32 = 0x0100_000c;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "archive_type", rename_all = "snake_case")]
pub enum MobileArchiveReport {
    Ipa(Box<IpaInspection>),
    Android(Box<AndroidArchiveInspection>),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpaProvisioningSummary {
    pub uuid: String,
    pub name: String,
    pub team_identifier: Vec<String>,
    pub bundle_id: Option<String>,
    pub expiration_date: String,
    pub profile_type: ProvisioningProfileType,
    pub provisioned_devices: Vec<String>,
    pub provisions_all_devices: bool,
    pub entitlements: BTreeMap<String, PlistValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpaInspection {
    pub app_bundle_name: String,
    pub info_plist_format: PlistFormat,
    pub bundle_identifier: Option<String>,
    pub bundle_name: Option<String>,
    pub short_version: Option<String>,
    pub build_version: Option<String>,
    pub minimum_os_version: Option<String>,
    pub executable_name: Option<String>,
    pub platform_name: Option<String>,
    pub device_families: Vec<i64>,
    pub macho_kind: Option<String>,
    pub architectures: Vec<String>,
    pub provisioning_profile: Option<IpaProvisioningSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privacy_manifests: Vec<EmbeddedPrivacyManifest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_extensions: Vec<AppExtensionInspection>,
    pub entry_count: usize,
    pub total_uncompressed_bytes: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AndroidArchiveKind {
    Aab,
    Apk,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AndroidManifestFormat {
    Protobuf,
    BinaryAxml,
    PlainXml,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleConfigSummary {
    pub bundletool_version: Option<String>,
    pub uncompressed_globs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AndroidSigningInfo {
    pub is_signed: bool,
    pub signature_files: Vec<String>,
    pub has_manifest_mf: bool,
    pub has_apk_sig_block_v2: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AndroidArchiveInspection {
    pub kind: AndroidArchiveKind,
    pub manifest_format: AndroidManifestFormat,
    pub package_name: Option<String>,
    pub version_code: Option<i64>,
    pub version_name: Option<String>,
    pub min_sdk_version: Option<i64>,
    pub target_sdk_version: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debuggable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_backup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses_cleartext_traffic: Option<bool>,
    pub bundle_config: Option<BundleConfigSummary>,
    pub signing: AndroidSigningInfo,
    pub native_abis: Vec<String>,
    pub modules: Vec<String>,
    pub entry_count: usize,
    pub total_uncompressed_bytes: usize,
    pub sha256: String,
}

/// Inspect a mobile archive file (`.ipa`, `.aab`, or `.apk`) on disk using safe ZIP limits.
pub fn inspect_archive_file(
    path: &Path,
    limits: ZipLimits,
) -> Result<MobileArchiveReport, FastlaneError> {
    let bytes = fs::read(path)?;
    let hint = path.file_name().and_then(|s| s.to_str());
    inspect_archive_bytes(&bytes, hint, limits)
}

/// Inspect raw bytes of a `.ipa`, `.aab`, or `.apk` ZIP archive.
pub fn inspect_archive_bytes(
    bytes: &[u8],
    filename_hint: Option<&str>,
    limits: ZipLimits,
) -> Result<MobileArchiveReport, FastlaneError> {
    let zip = SafeZipArchive::open(bytes, limits)?;
    let lower_hint = filename_hint.map(|s| s.to_ascii_lowercase());

    let is_ipa = lower_hint.as_deref().is_some_and(|h| h.ends_with(".ipa"))
        || zip
            .entries()
            .iter()
            .any(|e| e.name.starts_with("Payload/") && e.name.contains(".app/Info.plist"));

    if is_ipa {
        return Ok(MobileArchiveReport::Ipa(Box::new(inspect_ipa_from_zip(
            &zip, bytes,
        )?)));
    }

    let is_android = lower_hint
        .as_deref()
        .is_some_and(|h| h.ends_with(".aab") || h.ends_with(".apk"))
        || zip.contains("base/manifest/AndroidManifest.xml")
        || zip.contains("BundleConfig.pb")
        || zip.contains("AndroidManifest.xml");

    if is_android {
        return Ok(MobileArchiveReport::Android(Box::new(
            inspect_android_from_zip(&zip, bytes)?,
        )));
    }

    Err(FastlaneError::ArchiveError {
        message: "unable to classify archive: expected .ipa (Payload/*.app/Info.plist), .aab (base/manifest/AndroidManifest.xml), or .apk (AndroidManifest.xml)".to_string(),
    })
}

/// Inspect a `.ipa` archive directly from bytes.
pub fn inspect_ipa_bytes(bytes: &[u8], limits: ZipLimits) -> Result<IpaInspection, FastlaneError> {
    let zip = SafeZipArchive::open(bytes, limits)?;
    inspect_ipa_from_zip(&zip, bytes)
}

/// Inspect a `.aab` or `.apk` archive directly from bytes.
pub fn inspect_android_archive_bytes(
    bytes: &[u8],
    limits: ZipLimits,
) -> Result<AndroidArchiveInspection, FastlaneError> {
    let zip = SafeZipArchive::open(bytes, limits)?;
    inspect_android_from_zip(&zip, bytes)
}

fn inspect_ipa_from_zip(
    zip: &SafeZipArchive<'_>,
    raw_bytes: &[u8],
) -> Result<IpaInspection, FastlaneError> {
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
            message: "Info.plist root must be a dictionary".to_string(),
        })?;

    let bundle_identifier = dict
        .get("CFBundleIdentifier")
        .and_then(PlistValue::as_str)
        .map(String::from);
    let bundle_name = dict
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

    // Parse embedded.mobileprovision if present
    let prov_path = format!("{app_prefix}embedded.mobileprovision");
    let provisioning_profile = if zip.contains(&prov_path) {
        let prov_bytes = zip.read_entry(&prov_path)?;
        let prof = parse_mobileprovision(&prov_bytes)?;
        let ent_app_id = prof
            .entitlements
            .get("application-identifier")
            .and_then(PlistValue::as_str)
            .map(|full| {
                // Strip leading `<TEAM_ID>.` prefix if present
                if let Some((_, rest)) = full.split_once('.') {
                    rest.to_string()
                } else {
                    full.to_string()
                }
            });
        Some(IpaProvisioningSummary {
            uuid: prof.uuid,
            name: prof.name,
            team_identifier: prof.team_identifier,
            bundle_id: ent_app_id,
            expiration_date: prof.expiration_date,
            profile_type: prof.profile_type,
            provisioned_devices: prof.provisioned_devices,
            provisions_all_devices: prof.provisions_all_devices,
            entitlements: prof.entitlements,
        })
    } else {
        None
    };

    // Inspect Mach-O executable header for architectures
    let mut macho_kind = None;
    let mut architectures = Vec::new();
    let candidate_exec = executable_name
        .as_deref()
        .map(|ex| format!("{app_prefix}{ex}"));
    if let Some(ref exec_path) = candidate_exec {
        if zip.contains(exec_path) {
            let exec_bytes = zip.read_entry(exec_path)?;
            if let Ok((kind, archs)) = parse_macho_architectures(&exec_bytes) {
                macho_kind = Some(kind);
                architectures = archs;
            }
        }
    }

    let privacy_manifests = inspect_zip_privacy_manifests(zip, false)
        .map(|r| r.manifests)
        .unwrap_or_default();
    let app_extensions = inspect_zip_app_extensions(zip, &app_prefix).unwrap_or_default();

    Ok(IpaInspection {
        app_bundle_name,
        info_plist_format,
        bundle_identifier,
        bundle_name,
        short_version,
        build_version,
        minimum_os_version,
        executable_name,
        platform_name,
        device_families,
        macho_kind,
        architectures,
        provisioning_profile,
        privacy_manifests,
        app_extensions,
        entry_count: zip.entries().len(),
        total_uncompressed_bytes: zip.total_declared_uncompressed(),
        sha256: hex_encode(&sha256(raw_bytes)),
    })
}

/// Detect Mach-O Fat or Thin header CPU architectures (`arm64`, `arm64e`, `x86_64`, `armv7`, `i386`).
pub fn parse_macho_architectures(bytes: &[u8]) -> Result<(String, Vec<String>), FastlaneError> {
    if bytes.len() < 12 {
        return Err(FastlaneError::ArchiveError {
            message: "Mach-O binary too short".to_string(),
        });
    }
    let magic_be = read_be_u32(bytes, 0)?;
    let magic_le = read_le_u32(bytes, 0)?;

    // Thin Mach-O (big-endian or little-endian)
    if magic_be == MH_MAGIC || magic_be == MH_MAGIC_64 {
        let cputype = read_be_u32(bytes, 4)?;
        let cpusubtype = read_be_u32(bytes, 8)?;
        return Ok((
            "thin".to_string(),
            vec![macho_arch_name(cputype, cpusubtype)],
        ));
    }
    if magic_le == MH_MAGIC
        || magic_le == MH_MAGIC_64
        || magic_be == MH_CIGAM
        || magic_be == MH_CIGAM_64
    {
        let cputype = read_le_u32(bytes, 4)?;
        let cpusubtype = read_le_u32(bytes, 8)?;
        return Ok((
            "thin".to_string(),
            vec![macho_arch_name(cputype, cpusubtype)],
        ));
    }

    // Fat (Universal) Mach-O (big-endian on disk per Apple spec, also handle swapped)
    let is_fat_32_be = magic_be == FAT_MAGIC;
    let is_fat_64_be = magic_be == FAT_MAGIC_64;
    let is_fat_32_le = magic_be == FAT_CIGAM;
    let is_fat_64_le = magic_be == FAT_CIGAM_64;

    if is_fat_32_be || is_fat_64_be || is_fat_32_le || is_fat_64_le {
        let is_be = is_fat_32_be || is_fat_64_be;
        let stride = if is_fat_64_be || is_fat_64_le { 32 } else { 20 };
        let nfat = if is_be {
            read_be_u32(bytes, 4)?
        } else {
            read_le_u32(bytes, 4)?
        } as usize;
        if nfat == 0 || nfat > 64 {
            return Err(FastlaneError::ArchiveError {
                message: format!("invalid Mach-O fat slice count: {nfat}"),
            });
        }
        let mut arch_set = BTreeSet::new();
        for i in 0..nfat {
            let entry_off = 8usize
                .checked_add(i.saturating_mul(stride))
                .ok_or_else(|| FastlaneError::ArchiveError {
                    message: "Mach-O fat header offset overflow".to_string(),
                })?;
            let (cputype, cpusubtype) = if is_be {
                (
                    read_be_u32(bytes, entry_off)?,
                    read_be_u32(bytes, entry_off + 4)?,
                )
            } else {
                (
                    read_le_u32(bytes, entry_off)?,
                    read_le_u32(bytes, entry_off + 4)?,
                )
            };
            arch_set.insert(macho_arch_name(cputype, cpusubtype));
        }
        return Ok(("fat".to_string(), arch_set.into_iter().collect()));
    }

    Err(FastlaneError::ArchiveError {
        message: format!("unrecognized Mach-O magic 0x{magic_be:08x}"),
    })
}

fn macho_arch_name(cputype: u32, cpusubtype: u32) -> String {
    let sub = cpusubtype & 0x00ff_ffff;
    match cputype {
        MACHO_CPU_TYPE_ARM64 => {
            if sub == 2 {
                "arm64e".to_string()
            } else {
                "arm64".to_string()
            }
        }
        MACHO_CPU_TYPE_X86_64 => "x86_64".to_string(),
        MACHO_CPU_TYPE_ARM => match sub {
            11 => "armv7s".to_string(),
            9 => "armv7".to_string(),
            _ => "arm".to_string(),
        },
        MACHO_CPU_TYPE_X86 => "i386".to_string(),
        other => format!("cpu_{other:#x}"),
    }
}

/// Build a minimal valid little-endian Thin 64-bit Mach-O header (useful for fixtures & tests).
pub fn build_macho_thin(cputype: u32, cpusubtype: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    out.extend_from_slice(&cputype.to_le_bytes());
    out.extend_from_slice(&cpusubtype.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    out.extend_from_slice(&0u32.to_le_bytes()); // ncmds
    out.extend_from_slice(&0u32.to_le_bytes()); // sizeofcmds
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    out
}

/// Build a minimal valid Universal/Fat Mach-O header (big-endian per Apple spec).
pub fn build_macho_fat(slices: &[(u32, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + slices.len() * 20);
    out.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let mut offset = (8 + slices.len() * 20) as u32;
    for &(cputype, cpusubtype) in slices {
        out.extend_from_slice(&cputype.to_be_bytes());
        out.extend_from_slice(&cpusubtype.to_be_bytes());
        out.extend_from_slice(&offset.to_be_bytes());
        out.extend_from_slice(&32u32.to_be_bytes()); // slice size
        out.extend_from_slice(&14u32.to_be_bytes()); // align 2^14
        offset += 32;
    }
    for &(cputype, cpusubtype) in slices {
        out.extend_from_slice(&build_macho_thin(cputype, cpusubtype));
    }
    out
}

// ---------------------------------------------------------------------------
// Android .aab / .apk Inspection
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ParsedAndroidManifest {
    pub package_name: Option<String>,
    pub version_code: Option<i64>,
    pub version_name: Option<String>,
    pub min_sdk_version: Option<i64>,
    pub target_sdk_version: Option<i64>,
    pub permissions: Vec<String>,
    pub debuggable: Option<bool>,
    pub allow_backup: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
}

fn inspect_android_from_zip(
    zip: &SafeZipArchive<'_>,
    raw_bytes: &[u8],
) -> Result<AndroidArchiveInspection, FastlaneError> {
    let is_aab =
        zip.contains("base/manifest/AndroidManifest.xml") || zip.contains("BundleConfig.pb");
    let kind = if is_aab {
        AndroidArchiveKind::Aab
    } else {
        AndroidArchiveKind::Apk
    };

    let manifest_path = if zip.contains("base/manifest/AndroidManifest.xml") {
        "base/manifest/AndroidManifest.xml"
    } else if zip.contains("AndroidManifest.xml") {
        "AndroidManifest.xml"
    } else {
        return Err(FastlaneError::ArchiveError {
            message: "Android archive missing AndroidManifest.xml".to_string(),
        });
    };

    let manifest_bytes = zip.read_entry(manifest_path)?;
    let (manifest_format, manifest) = parse_android_manifest_auto(&manifest_bytes)?;

    let bundle_config = if zip.contains("BundleConfig.pb") {
        let pb_bytes = zip.read_entry("BundleConfig.pb")?;
        Some(parse_bundle_config_pb(&pb_bytes)?)
    } else {
        None
    };

    // Detect signing presence (META-INF/*.RSA|DSA|EC|SF + APK Signing Block v2/v3)
    let mut sig_files = BTreeSet::new();
    let mut has_manifest_mf = false;
    let mut native_abis = BTreeSet::new();
    let mut modules = BTreeSet::new();

    for entry in zip.entries() {
        let name = entry.name.as_str();
        if name == "META-INF/MANIFEST.MF" {
            has_manifest_mf = true;
        }
        if name.starts_with("META-INF/") {
            let upper = name.to_ascii_uppercase();
            if upper.ends_with(".RSA")
                || upper.ends_with(".DSA")
                || upper.ends_with(".EC")
                || upper.ends_with(".SF")
            {
                sig_files.insert(name.to_string());
            }
        }
        // Native ABIs: `lib/<abi>/*.so` (APK) or `<module>/lib/<abi>/*.so` (AAB)
        let parts: Vec<&str> = name.split('/').collect();
        if parts.len() >= 3 && parts.first().copied() == Some("lib") {
            if let Some(abi) = parts.get(1) {
                if !abi.is_empty() {
                    native_abis.insert((*abi).to_string());
                }
            }
        } else if parts.len() >= 4 && parts.get(1).copied() == Some("lib") {
            if let Some(abi) = parts.get(2) {
                if !abi.is_empty() {
                    native_abis.insert((*abi).to_string());
                }
            }
        }
        if parts.len() == 3
            && parts.get(1).copied() == Some("manifest")
            && parts.get(2).copied() == Some("AndroidManifest.xml")
        {
            if let Some(m) = parts.first() {
                modules.insert((*m).to_string());
            }
        }
    }

    let cd_off = zip.central_dir_offset();
    let has_apk_sig_block_v2 = cd_off >= 16
        && zip
            .raw_bytes()
            .get(cd_off - 16..cd_off)
            .is_some_and(|magic| magic == b"APK Sig Block 42");

    let has_cert = sig_files.iter().any(|s| {
        let u = s.to_ascii_uppercase();
        u.ends_with(".RSA") || u.ends_with(".DSA") || u.ends_with(".EC")
    });
    let signing = AndroidSigningInfo {
        is_signed: has_cert || has_apk_sig_block_v2,
        signature_files: sig_files.into_iter().collect(),
        has_manifest_mf,
        has_apk_sig_block_v2,
    };

    Ok(AndroidArchiveInspection {
        kind,
        manifest_format,
        package_name: manifest.package_name,
        version_code: manifest.version_code,
        version_name: manifest.version_name,
        min_sdk_version: manifest.min_sdk_version,
        target_sdk_version: manifest.target_sdk_version,
        permissions: manifest.permissions,
        debuggable: manifest.debuggable,
        allow_backup: manifest.allow_backup,
        uses_cleartext_traffic: manifest.uses_cleartext_traffic,
        bundle_config,
        signing,
        native_abis: native_abis.into_iter().collect(),
        modules: modules.into_iter().collect(),
        entry_count: zip.entries().len(),
        total_uncompressed_bytes: zip.total_declared_uncompressed(),
        sha256: hex_encode(&sha256(raw_bytes)),
    })
}

/// Auto-detect and parse an Android manifest in AXML binary, AAPT2 Protobuf, or plaintext XML format.
pub fn parse_android_manifest_auto(
    bytes: &[u8],
) -> Result<(AndroidManifestFormat, ParsedAndroidManifest), FastlaneError> {
    if bytes.len() >= 8 && read_le_u16(bytes, 0).ok() == Some(RES_XML_TYPE) {
        let parsed = parse_android_axml_manifest(bytes)?;
        return Ok((AndroidManifestFormat::BinaryAxml, parsed));
    }
    let trimmed = bytes
        .iter()
        .copied()
        .skip_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .take(16)
        .collect::<Vec<u8>>();
    if trimmed.starts_with(b"<?xml") || trimmed.starts_with(b"<manifest") {
        let xml = std::str::from_utf8(bytes).map_err(|e| FastlaneError::ArchiveError {
            message: format!("plaintext AndroidManifest.xml is not valid UTF-8: {e}"),
        })?;
        let parsed = parse_android_plain_xml_manifest(xml)?;
        return Ok((AndroidManifestFormat::PlainXml, parsed));
    }
    let parsed = parse_android_proto_manifest(bytes)?;
    Ok((AndroidManifestFormat::Protobuf, parsed))
}

/// Parse an AAPT2 protobuf-encoded `AndroidManifest.xml` (`aapt.pb.XmlNode`) using `pb.rs`.
pub fn parse_android_proto_manifest(bytes: &[u8]) -> Result<ParsedAndroidManifest, FastlaneError> {
    let info = parse_aapt_manifest(bytes)?;
    Ok(ParsedAndroidManifest {
        package_name: info.package_name,
        version_code: info.version_code,
        version_name: info.version_name,
        min_sdk_version: info.min_sdk_version,
        target_sdk_version: info.target_sdk_version,
        permissions: info.permissions,
        debuggable: info.debuggable,
        allow_backup: info.allow_backup,
        uses_cleartext_traffic: info.uses_cleartext_traffic,
    })
}

/// Parse a `BundleConfig.pb` protobuf message from an Android App Bundle (`.aab`).
pub fn parse_bundle_config_pb(bytes: &[u8]) -> Result<BundleConfigSummary, FastlaneError> {
    let details = parse_bundle_config_detailed(bytes)?;
    Ok(BundleConfigSummary {
        bundletool_version: details.bundletool_version,
        uncompressed_globs: details.uncompressed_globs,
    })
}

/// Parse an Android Binary XML (`AXML`, `0x0003`) `AndroidManifest.xml` from an `.apk`.
pub fn parse_android_axml_manifest(bytes: &[u8]) -> Result<ParsedAndroidManifest, FastlaneError> {
    let info = parse_axml_manifest(bytes)?;
    Ok(ParsedAndroidManifest {
        package_name: info.package_name,
        version_code: info.version_code,
        version_name: info.version_name,
        min_sdk_version: info.min_sdk_version,
        target_sdk_version: info.target_sdk_version,
        permissions: info.permissions,
        debuggable: info.debuggable,
        allow_backup: info.allow_backup,
        uses_cleartext_traffic: info.uses_cleartext_traffic,
    })
}

fn parse_android_plain_xml_manifest(xml: &str) -> Result<ParsedAndroidManifest, FastlaneError> {
    let mut out = ParsedAndroidManifest::default();
    if let Some(m_start) = xml.find("<manifest") {
        if let Some(tail) = xml.get(m_start..) {
            if let Some(m_end) = tail.find('>') {
                let tag = tail.get(..m_end).unwrap_or("");
                out.package_name = extract_xml_attr(tag, "package");
                out.version_name = extract_xml_attr(tag, "android:versionName")
                    .or_else(|| extract_xml_attr(tag, "versionName"));
                out.version_code = extract_xml_attr(tag, "android:versionCode")
                    .or_else(|| extract_xml_attr(tag, "versionCode"))
                    .and_then(|s| s.parse::<i64>().ok());
            }
        }
    }
    if let Some(u_start) = xml.find("<uses-sdk") {
        if let Some(tail) = xml.get(u_start..) {
            if let Some(u_end) = tail.find('>') {
                let tag = tail.get(..u_end).unwrap_or("");
                out.min_sdk_version = extract_xml_attr(tag, "android:minSdkVersion")
                    .or_else(|| extract_xml_attr(tag, "minSdkVersion"))
                    .and_then(|s| s.parse::<i64>().ok());
                out.target_sdk_version = extract_xml_attr(tag, "android:targetSdkVersion")
                    .or_else(|| extract_xml_attr(tag, "targetSdkVersion"))
                    .and_then(|s| s.parse::<i64>().ok());
            }
        }
    }
    Ok(out)
}

fn extract_xml_attr(tag: &str, attr_name: &str) -> Option<String> {
    let needle = format!("{attr_name}=\"");
    let idx = tag.find(&needle)?;
    let rest = tag.get(idx + needle.len()..)?;
    let end = rest.find('"')?;
    rest.get(..end).map(String::from)
}

// ---------------------------------------------------------------------------
// Real Binary Encoders for Android Proto Manifest, BundleConfig.pb, and AXML
// ---------------------------------------------------------------------------

/// Encode an `aapt.pb.XmlNode` protobuf `AndroidManifest.xml` (for `.aab` fixtures & tests).
pub fn encode_android_proto_manifest(manifest: &ParsedAndroidManifest) -> Vec<u8> {
    let spec = AabManifestSpec {
        package_name: manifest.package_name.clone(),
        version_code: manifest.version_code,
        version_name: manifest.version_name.clone(),
        min_sdk_version: manifest.min_sdk_version,
        target_sdk_version: manifest.target_sdk_version,
        compile_sdk_version: None,
        debuggable: manifest.debuggable,
        allow_backup: manifest.allow_backup,
        uses_cleartext_traffic: manifest.uses_cleartext_traffic,
        application_name: None,
        permissions: manifest.permissions.clone(),
        components: Vec::new(),
    };
    encode_aapt_manifest(&spec)
}

/// Encode a `BundleConfig.pb` protobuf message (`bundletool` version + compression globs).
pub fn encode_bundle_config_pb(version: &str, uncompressed_globs: &[&str]) -> Vec<u8> {
    let details = BundleConfigDetails {
        bundletool_version: Some(version.to_string()),
        uncompressed_globs: uncompressed_globs
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        ..BundleConfigDetails::default()
    };
    encode_bundle_config_detailed(&details)
}

/// Encode an Android Binary XML (`AXML`, `0x0003`) `AndroidManifest.xml` (for `.apk` fixtures & tests).
pub fn encode_android_axml_manifest(manifest: &ParsedAndroidManifest) -> Vec<u8> {
    let spec = AxmlManifestSpec {
        package_name: manifest.package_name.clone(),
        version_code: manifest.version_code,
        version_name: manifest.version_name.clone(),
        min_sdk_version: manifest.min_sdk_version,
        target_sdk_version: manifest.target_sdk_version,
        compile_sdk_version: None,
        permissions: manifest.permissions.clone(),
        debuggable: manifest.debuggable,
        allow_backup: manifest.allow_backup,
        uses_cleartext_traffic: manifest.uses_cleartext_traffic,
        application_name: None,
    };
    encode_axml_manifest(&spec, AxmlStringPoolEncoding::Utf8)
}

// ---------------------------------------------------------------------------
// Low-level Binary Helpers
// ---------------------------------------------------------------------------

fn read_be_u32(bytes: &[u8], offset: usize) -> Result<u32, FastlaneError> {
    let s = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("unexpected EOF reading be u32 at {offset}"),
        })?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(s);
    Ok(u32::from_be_bytes(arr))
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Result<u32, FastlaneError> {
    let s = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("unexpected EOF reading le u32 at {offset}"),
        })?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(s);
    Ok(u32::from_le_bytes(arr))
}

fn read_le_u16(bytes: &[u8], offset: usize) -> Result<u16, FastlaneError> {
    let s = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("unexpected EOF reading le u16 at {offset}"),
        })?;
    let mut arr = [0u8; 2];
    arr.copy_from_slice(s);
    Ok(u16::from_le_bytes(arr))
}

use crate::bplist::{parse_plist_bytes, PlistFormat};
use crate::crypto::{hex_encode, sha256};
use crate::error::FastlaneError;
use crate::match_vault::{parse_mobileprovision, PlistValue, ProvisioningProfileType};
use crate::privacy_manifest::{inspect_zip_privacy_manifests, EmbeddedPrivacyManifest};
use crate::zip::{SafeZipArchive, ZipLimits};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const MAX_PROTO_DEPTH: usize = 32;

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

// Android Binary XML (AXML) chunk types
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const AXML_UTF8_FLAG: u32 = 1 << 8;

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

/// Parse an AAPT2 protobuf-encoded `AndroidManifest.xml` (`aapt.pb.XmlNode`).
pub fn parse_android_proto_manifest(bytes: &[u8]) -> Result<ParsedAndroidManifest, FastlaneError> {
    if bytes.is_empty() {
        return Err(FastlaneError::ArchiveError {
            message: "empty protobuf AndroidManifest.xml".to_string(),
        });
    }
    let mut out = ParsedAndroidManifest::default();
    parse_proto_xml_node(bytes, 0, &mut out)?;
    if out.package_name.is_none()
        && out.version_code.is_none()
        && out.version_name.is_none()
        && out.min_sdk_version.is_none()
        && out.target_sdk_version.is_none()
    {
        return Err(FastlaneError::ArchiveError {
            message: "protobuf AndroidManifest.xml contained no manifest attributes".to_string(),
        });
    }
    Ok(out)
}

fn parse_proto_xml_node(
    bytes: &[u8],
    depth: usize,
    out: &mut ParsedAndroidManifest,
) -> Result<(), FastlaneError> {
    if depth >= MAX_PROTO_DEPTH {
        return Err(FastlaneError::ArchiveError {
            message: "protobuf AndroidManifest.xml maximum depth exceeded".to_string(),
        });
    }
    let mut pos = 0usize;
    while pos < bytes.len() {
        let (field_num, wire_type) = read_proto_key(bytes, &mut pos)?;
        match (field_num, wire_type) {
            (1, 2) => {
                let elem_bytes = read_proto_bytes(bytes, &mut pos)?;
                parse_proto_xml_element(elem_bytes, depth + 1, out)?;
            }
            _ => skip_proto_field(bytes, wire_type, &mut pos)?,
        }
    }
    Ok(())
}

fn parse_proto_xml_element(
    bytes: &[u8],
    depth: usize,
    out: &mut ParsedAndroidManifest,
) -> Result<(), FastlaneError> {
    if depth >= MAX_PROTO_DEPTH {
        return Err(FastlaneError::ArchiveError {
            message: "protobuf XmlElement maximum depth exceeded".to_string(),
        });
    }
    let mut elem_name = String::new();
    let mut raw_attrs: Vec<&[u8]> = Vec::new();
    let mut children: Vec<&[u8]> = Vec::new();

    let mut pos = 0usize;
    while pos < bytes.len() {
        let (field_num, wire_type) = read_proto_key(bytes, &mut pos)?;
        match (field_num, wire_type) {
            (3, 2) => {
                let name_bytes = read_proto_bytes(bytes, &mut pos)?;
                elem_name = String::from_utf8_lossy(name_bytes).to_string();
            }
            (4, 2) => {
                raw_attrs.push(read_proto_bytes(bytes, &mut pos)?);
            }
            (5, 2) => {
                children.push(read_proto_bytes(bytes, &mut pos)?);
            }
            _ => skip_proto_field(bytes, wire_type, &mut pos)?,
        }
    }

    if elem_name == "manifest" || elem_name == "uses-sdk" {
        for attr_bytes in raw_attrs {
            let (name, str_val, int_val) = parse_proto_xml_attribute(attr_bytes)?;
            apply_manifest_attribute(&elem_name, &name, str_val.as_deref(), int_val, out);
        }
    }

    for child in children {
        parse_proto_xml_node(child, depth + 1, out)?;
    }
    Ok(())
}

fn parse_proto_xml_attribute(
    bytes: &[u8],
) -> Result<(String, Option<String>, Option<i64>), FastlaneError> {
    let mut name = String::new();
    let mut str_val = None;
    let mut int_val = None;

    let mut pos = 0usize;
    while pos < bytes.len() {
        let (field_num, wire_type) = read_proto_key(bytes, &mut pos)?;
        match (field_num, wire_type) {
            (2, 2) => {
                let b = read_proto_bytes(bytes, &mut pos)?;
                name = String::from_utf8_lossy(b).to_string();
            }
            (3, 2) => {
                let b = read_proto_bytes(bytes, &mut pos)?;
                let s = String::from_utf8_lossy(b).to_string();
                if !s.is_empty() {
                    if let Ok(n) = s.parse::<i64>() {
                        int_val.get_or_insert(n);
                    }
                    str_val = Some(s);
                }
            }
            (6, 2) => {
                let item_bytes = read_proto_bytes(bytes, &mut pos)?;
                let (item_str, item_int) = parse_proto_item(item_bytes)?;
                if item_str.is_some() {
                    str_val = item_str;
                }
                if item_int.is_some() {
                    int_val = item_int;
                }
            }
            _ => skip_proto_field(bytes, wire_type, &mut pos)?,
        }
    }
    Ok((name, str_val, int_val))
}

fn parse_proto_item(bytes: &[u8]) -> Result<(Option<String>, Option<i64>), FastlaneError> {
    let mut str_val = None;
    let mut int_val = None;
    let mut pos = 0usize;
    while pos < bytes.len() {
        let (field_num, wire_type) = read_proto_key(bytes, &mut pos)?;
        match (field_num, wire_type) {
            (2, 2) | (3, 2) => {
                // String / RawString message: field 1 = value
                let msg = read_proto_bytes(bytes, &mut pos)?;
                let mut sp = 0usize;
                while sp < msg.len() {
                    let (sf, sw) = read_proto_key(msg, &mut sp)?;
                    if sf == 1 && sw == 2 {
                        let sb = read_proto_bytes(msg, &mut sp)?;
                        str_val = Some(String::from_utf8_lossy(sb).to_string());
                    } else {
                        skip_proto_field(msg, sw, &mut sp)?;
                    }
                }
            }
            (7, 2) => {
                // Primitive message: field 6 = int_decimal_value, field 7 = int_hexadecimal_value
                let prim = read_proto_bytes(bytes, &mut pos)?;
                let mut pp = 0usize;
                while pp < prim.len() {
                    let (pf, pw) = read_proto_key(prim, &mut pp)?;
                    if (pf == 6 || pf == 7) && pw == 0 {
                        let v = read_varint(prim, &mut pp)?;
                        int_val = Some(v as i32 as i64);
                    } else {
                        skip_proto_field(prim, pw, &mut pp)?;
                    }
                }
            }
            _ => skip_proto_field(bytes, wire_type, &mut pos)?,
        }
    }
    Ok((str_val, int_val))
}

/// Parse a `BundleConfig.pb` protobuf message from an Android App Bundle (`.aab`).
pub fn parse_bundle_config_pb(bytes: &[u8]) -> Result<BundleConfigSummary, FastlaneError> {
    let mut bundletool_version = None;
    let mut uncompressed_globs = Vec::new();
    let mut pos = 0usize;

    while pos < bytes.len() {
        let (field_num, wire_type) = read_proto_key(bytes, &mut pos)?;
        match (field_num, wire_type) {
            (1, 2) => {
                // Bundletool { string version = 2; }
                let bt = read_proto_bytes(bytes, &mut pos)?;
                let mut bp = 0usize;
                while bp < bt.len() {
                    let (bf, bw) = read_proto_key(bt, &mut bp)?;
                    if bf == 2 && bw == 2 {
                        let vb = read_proto_bytes(bt, &mut bp)?;
                        bundletool_version = Some(String::from_utf8_lossy(vb).to_string());
                    } else {
                        skip_proto_field(bt, bw, &mut bp)?;
                    }
                }
            }
            (3, 2) => {
                // Compression { repeated string uncompressed_glob = 1; }
                let comp = read_proto_bytes(bytes, &mut pos)?;
                let mut cp = 0usize;
                while cp < comp.len() {
                    let (cf, cw) = read_proto_key(comp, &mut cp)?;
                    if cf == 1 && cw == 2 {
                        let gb = read_proto_bytes(comp, &mut cp)?;
                        uncompressed_globs.push(String::from_utf8_lossy(gb).to_string());
                    } else {
                        skip_proto_field(comp, cw, &mut cp)?;
                    }
                }
            }
            _ => skip_proto_field(bytes, wire_type, &mut pos)?,
        }
    }

    uncompressed_globs.sort();
    Ok(BundleConfigSummary {
        bundletool_version,
        uncompressed_globs,
    })
}

/// Parse an Android Binary XML (`AXML`, `0x0003`) `AndroidManifest.xml` from an `.apk`.
pub fn parse_android_axml_manifest(bytes: &[u8]) -> Result<ParsedAndroidManifest, FastlaneError> {
    if bytes.len() < 8 {
        return Err(FastlaneError::ArchiveError {
            message: "AXML manifest too short".to_string(),
        });
    }
    let root_type = read_le_u16(bytes, 0)?;
    let root_header_size = read_le_u16(bytes, 2)? as usize;
    let total_size = read_le_u32(bytes, 4)? as usize;
    if root_type != RES_XML_TYPE || root_header_size < 8 || total_size > bytes.len() {
        return Err(FastlaneError::ArchiveError {
            message: "invalid AXML manifest header".to_string(),
        });
    }

    let mut strings: Vec<String> = Vec::new();
    let mut out = ParsedAndroidManifest::default();
    let mut pos = root_header_size;

    while pos + 8 <= total_size {
        let chunk_type = read_le_u16(bytes, pos)?;
        let header_size = read_le_u16(bytes, pos + 2)? as usize;
        let chunk_size = read_le_u32(bytes, pos + 4)? as usize;
        if chunk_size < 8 || header_size < 8 || pos.saturating_add(chunk_size) > total_size {
            return Err(FastlaneError::ArchiveError {
                message: format!("corrupt AXML chunk at offset {pos}"),
            });
        }

        if chunk_type == RES_STRING_POOL_TYPE {
            strings =
                parse_axml_string_pool(bytes.get(pos..pos + chunk_size).ok_or_else(|| {
                    FastlaneError::ArchiveError {
                        message: "AXML string pool out of bounds".to_string(),
                    }
                })?)?;
        } else if chunk_type == RES_XML_START_ELEMENT_TYPE && chunk_size >= 36 {
            let body = pos + header_size;
            if body + 20 <= pos + chunk_size {
                let name_idx = read_le_u32(bytes, body + 4)? as usize;
                let attr_start = read_le_u16(bytes, body + 8)? as usize;
                let attr_size = read_le_u16(bytes, body + 10)? as usize;
                let attr_count = read_le_u16(bytes, body + 12)? as usize;
                let elem_name = strings.get(name_idx).map(String::as_str).unwrap_or("");

                if (elem_name == "manifest" || elem_name == "uses-sdk") && attr_size >= 20 {
                    let attrs_base = body.saturating_add(attr_start);
                    for i in 0..attr_count {
                        let a_off = attrs_base.saturating_add(i.saturating_mul(attr_size));
                        if a_off.saturating_add(20) > pos + chunk_size {
                            break;
                        }
                        let attr_name_idx = read_le_u32(bytes, a_off + 4)? as usize;
                        let raw_val_idx = read_le_u32(bytes, a_off + 8)?;
                        let typed_data_type = *bytes.get(a_off + 15).unwrap_or(&0);
                        let typed_data = read_le_u32(bytes, a_off + 16)?;

                        let attr_name =
                            strings.get(attr_name_idx).map(String::as_str).unwrap_or("");
                        let str_val = if raw_val_idx != u32::MAX {
                            strings.get(raw_val_idx as usize).cloned()
                        } else if typed_data_type == 0x03 {
                            strings.get(typed_data as usize).cloned()
                        } else {
                            None
                        };
                        let int_val = if typed_data_type == 0x10 || typed_data_type == 0x11 {
                            Some(typed_data as i32 as i64)
                        } else {
                            str_val.as_deref().and_then(|s| s.parse::<i64>().ok())
                        };
                        apply_manifest_attribute(
                            elem_name,
                            attr_name,
                            str_val.as_deref(),
                            int_val,
                            &mut out,
                        );
                    }
                }
            }
        }

        pos = pos.saturating_add(chunk_size);
    }

    Ok(out)
}

fn parse_axml_string_pool(chunk: &[u8]) -> Result<Vec<String>, FastlaneError> {
    if chunk.len() < 28 {
        return Err(FastlaneError::ArchiveError {
            message: "AXML string pool header too short".to_string(),
        });
    }
    let string_count = read_le_u32(chunk, 8)? as usize;
    let flags = read_le_u32(chunk, 16)?;
    let strings_start = read_le_u32(chunk, 20)? as usize;
    let is_utf8 = (flags & AXML_UTF8_FLAG) != 0;

    if string_count > 65_536 || strings_start > chunk.len() {
        return Err(FastlaneError::ArchiveError {
            message: "AXML string pool metadata out of bounds".to_string(),
        });
    }

    let mut out = Vec::with_capacity(string_count);
    for i in 0..string_count {
        let off_pos = 28usize.checked_add(i.saturating_mul(4)).ok_or_else(|| {
            FastlaneError::ArchiveError {
                message: "AXML string offset table overflow".to_string(),
            }
        })?;
        let rel_off = read_le_u32(chunk, off_pos)? as usize;
        let str_pos =
            strings_start
                .checked_add(rel_off)
                .ok_or_else(|| FastlaneError::ArchiveError {
                    message: "AXML string data offset overflow".to_string(),
                })?;

        if is_utf8 {
            let mut p = str_pos;
            let _char_len = read_axml_utf8_len(chunk, &mut p)?;
            let byte_len = read_axml_utf8_len(chunk, &mut p)?;
            let raw = chunk.get(p..p.saturating_add(byte_len)).ok_or_else(|| {
                FastlaneError::ArchiveError {
                    message: "AXML UTF-8 string out of bounds".to_string(),
                }
            })?;
            out.push(String::from_utf8_lossy(raw).to_string());
        } else {
            let char_len = read_le_u16(chunk, str_pos)? as usize;
            let start = str_pos + 2;
            let byte_len = char_len.saturating_mul(2);
            let raw = chunk
                .get(start..start.saturating_add(byte_len))
                .ok_or_else(|| FastlaneError::ArchiveError {
                    message: "AXML UTF-16 string out of bounds".to_string(),
                })?;
            let mut units = Vec::with_capacity(char_len);
            for &[lo, hi] in raw.as_chunks::<2>().0 {
                units.push(u16::from_le_bytes([lo, hi]));
            }
            out.push(String::from_utf16_lossy(&units));
        }
    }
    Ok(out)
}

fn read_axml_utf8_len(chunk: &[u8], pos: &mut usize) -> Result<usize, FastlaneError> {
    let b0 = *chunk.get(*pos).ok_or_else(|| FastlaneError::ArchiveError {
        message: "AXML UTF-8 length EOF".to_string(),
    })? as usize;
    *pos += 1;
    if (b0 & 0x80) != 0 {
        let b1 = *chunk.get(*pos).ok_or_else(|| FastlaneError::ArchiveError {
            message: "AXML UTF-8 2-byte length EOF".to_string(),
        })? as usize;
        *pos += 1;
        Ok(((b0 & 0x7f) << 8) | b1)
    } else {
        Ok(b0)
    }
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

fn apply_manifest_attribute(
    elem: &str,
    attr: &str,
    str_val: Option<&str>,
    int_val: Option<i64>,
    out: &mut ParsedAndroidManifest,
) {
    match (elem, attr) {
        ("manifest", "package") => {
            if let Some(s) = str_val {
                out.package_name = Some(s.to_string());
            }
        }
        ("manifest", "versionCode") => {
            if let Some(n) = int_val {
                out.version_code = Some(n);
            }
        }
        ("manifest", "versionName") => {
            if let Some(s) = str_val {
                out.version_name = Some(s.to_string());
            }
        }
        ("uses-sdk", "minSdkVersion") => {
            if let Some(n) = int_val {
                out.min_sdk_version = Some(n);
            }
        }
        ("uses-sdk", "targetSdkVersion") => {
            if let Some(n) = int_val {
                out.target_sdk_version = Some(n);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Real Binary Encoders for Android Proto Manifest, BundleConfig.pb, and AXML
// ---------------------------------------------------------------------------

/// Encode an `aapt.pb.XmlNode` protobuf `AndroidManifest.xml` (for `.aab` fixtures & tests).
pub fn encode_android_proto_manifest(manifest: &ParsedAndroidManifest) -> Vec<u8> {
    let mut manifest_elem = Vec::new();
    write_proto_string(3, "manifest", &mut manifest_elem);
    if let Some(ref pkg) = manifest.package_name {
        let attr = encode_proto_attr_string("package", pkg);
        write_proto_bytes(4, &attr, &mut manifest_elem);
    }
    if let Some(vc) = manifest.version_code {
        let attr = encode_proto_attr_int("versionCode", vc);
        write_proto_bytes(4, &attr, &mut manifest_elem);
    }
    if let Some(ref vn) = manifest.version_name {
        let attr = encode_proto_attr_string("versionName", vn);
        write_proto_bytes(4, &attr, &mut manifest_elem);
    }

    if manifest.min_sdk_version.is_some() || manifest.target_sdk_version.is_some() {
        let mut uses_sdk_elem = Vec::new();
        write_proto_string(3, "uses-sdk", &mut uses_sdk_elem);
        if let Some(min_sdk) = manifest.min_sdk_version {
            let attr = encode_proto_attr_int("minSdkVersion", min_sdk);
            write_proto_bytes(4, &attr, &mut uses_sdk_elem);
        }
        if let Some(target_sdk) = manifest.target_sdk_version {
            let attr = encode_proto_attr_int("targetSdkVersion", target_sdk);
            write_proto_bytes(4, &attr, &mut uses_sdk_elem);
        }
        let mut child_node = Vec::new();
        write_proto_bytes(1, &uses_sdk_elem, &mut child_node);
        write_proto_bytes(5, &child_node, &mut manifest_elem);
    }

    let mut root_node = Vec::new();
    write_proto_bytes(1, &manifest_elem, &mut root_node);
    root_node
}

fn encode_proto_attr_string(name: &str, val: &str) -> Vec<u8> {
    let mut attr = Vec::new();
    write_proto_string(2, name, &mut attr);
    write_proto_string(3, val, &mut attr);
    attr
}

fn encode_proto_attr_int(name: &str, val: i64) -> Vec<u8> {
    let mut prim = Vec::new();
    write_proto_varint_field(6, val as u32 as u64, &mut prim);
    let mut item = Vec::new();
    write_proto_bytes(7, &prim, &mut item);
    let mut attr = Vec::new();
    write_proto_string(2, name, &mut attr);
    write_proto_string(3, &val.to_string(), &mut attr);
    write_proto_bytes(6, &item, &mut attr);
    attr
}

/// Encode a `BundleConfig.pb` protobuf message (`bundletool` version + compression globs).
pub fn encode_bundle_config_pb(version: &str, uncompressed_globs: &[&str]) -> Vec<u8> {
    let mut bt = Vec::new();
    write_proto_string(2, version, &mut bt);
    let mut out = Vec::new();
    write_proto_bytes(1, &bt, &mut out);
    if !uncompressed_globs.is_empty() {
        let mut comp = Vec::new();
        for g in uncompressed_globs {
            write_proto_string(1, g, &mut comp);
        }
        write_proto_bytes(3, &comp, &mut out);
    }
    out
}

/// Encode an Android Binary XML (`AXML`, `0x0003`) `AndroidManifest.xml` (for `.apk` fixtures & tests).
pub fn encode_android_axml_manifest(manifest: &ParsedAndroidManifest) -> Vec<u8> {
    let mut pool: Vec<String> = Vec::new();
    let mut intern = |s: &str| -> u32 {
        if let Some(pos) = pool.iter().position(|x| x == s) {
            return pos as u32;
        }
        let idx = pool.len() as u32;
        pool.push(s.to_string());
        idx
    };

    let idx_manifest = intern("manifest");
    let idx_uses_sdk = intern("uses-sdk");
    let idx_package = intern("package");
    let idx_version_code = intern("versionCode");
    let idx_version_name = intern("versionName");
    let idx_min_sdk = intern("minSdkVersion");
    let idx_target_sdk = intern("targetSdkVersion");

    let mut manifest_attrs: Vec<(u32, u32, u8, u32)> = Vec::new();
    if let Some(ref pkg) = manifest.package_name {
        let val_idx = intern(pkg);
        manifest_attrs.push((idx_package, val_idx, 0x03, val_idx));
    }
    if let Some(vc) = manifest.version_code {
        manifest_attrs.push((idx_version_code, u32::MAX, 0x10, vc as u32));
    }
    if let Some(ref vn) = manifest.version_name {
        let val_idx = intern(vn);
        manifest_attrs.push((idx_version_name, val_idx, 0x03, val_idx));
    }

    let mut sdk_attrs: Vec<(u32, u32, u8, u32)> = Vec::new();
    if let Some(min_sdk) = manifest.min_sdk_version {
        sdk_attrs.push((idx_min_sdk, u32::MAX, 0x10, min_sdk as u32));
    }
    if let Some(target_sdk) = manifest.target_sdk_version {
        sdk_attrs.push((idx_target_sdk, u32::MAX, 0x10, target_sdk as u32));
    }

    // Build UTF-8 string pool chunk
    let mut str_data = Vec::new();
    let mut offsets = Vec::with_capacity(pool.len());
    for s in &pool {
        offsets.push(str_data.len() as u32);
        let char_count = s.chars().count();
        let byte_len = s.len();
        write_axml_utf8_len(char_count, &mut str_data);
        write_axml_utf8_len(byte_len, &mut str_data);
        str_data.extend_from_slice(s.as_bytes());
        str_data.push(0); // NUL terminator
    }
    while !str_data.len().is_multiple_of(4) {
        str_data.push(0);
    }

    let strings_start = 28 + offsets.len() * 4;
    let pool_chunk_size = strings_start + str_data.len();
    let mut pool_chunk = Vec::with_capacity(pool_chunk_size);
    pool_chunk.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
    pool_chunk.extend_from_slice(&28u16.to_le_bytes());
    pool_chunk.extend_from_slice(&(pool_chunk_size as u32).to_le_bytes());
    pool_chunk.extend_from_slice(&(pool.len() as u32).to_le_bytes());
    pool_chunk.extend_from_slice(&0u32.to_le_bytes()); // style_count
    pool_chunk.extend_from_slice(&AXML_UTF8_FLAG.to_le_bytes());
    pool_chunk.extend_from_slice(&(strings_start as u32).to_le_bytes());
    pool_chunk.extend_from_slice(&0u32.to_le_bytes()); // styles_start
    for off in offsets {
        pool_chunk.extend_from_slice(&off.to_le_bytes());
    }
    pool_chunk.extend_from_slice(&str_data);

    let elem_manifest = encode_axml_start_element(idx_manifest, &manifest_attrs);
    let elem_uses_sdk = if !sdk_attrs.is_empty() {
        encode_axml_start_element(idx_uses_sdk, &sdk_attrs)
    } else {
        Vec::new()
    };

    let total_size = 8 + pool_chunk.len() + elem_manifest.len() + elem_uses_sdk.len();
    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&(total_size as u32).to_le_bytes());
    out.extend_from_slice(&pool_chunk);
    out.extend_from_slice(&elem_manifest);
    out.extend_from_slice(&elem_uses_sdk);
    out
}

fn encode_axml_start_element(name_idx: u32, attrs: &[(u32, u32, u8, u32)]) -> Vec<u8> {
    let chunk_size = 16 + 20 + attrs.len() * 20;
    let mut out = Vec::with_capacity(chunk_size);
    // ResXMLTree_node header (16 bytes)
    out.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(&(chunk_size as u32).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // line number
    out.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
                                                    // ResXMLTree_attrExt (20 bytes)
    out.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
    out.extend_from_slice(&name_idx.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // attr_start
    out.extend_from_slice(&20u16.to_le_bytes()); // attr_size
    out.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // id_index
    out.extend_from_slice(&0u16.to_le_bytes()); // class_index
    out.extend_from_slice(&0u16.to_le_bytes()); // style_index
    for &(attr_name, raw_val, data_type, data) in attrs {
        out.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
        out.extend_from_slice(&attr_name.to_le_bytes());
        out.extend_from_slice(&raw_val.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes()); // Res_value size
        out.push(0); // res0
        out.push(data_type);
        out.extend_from_slice(&data.to_le_bytes());
    }
    out
}

fn write_axml_utf8_len(len: usize, out: &mut Vec<u8>) {
    if len <= 0x7f {
        out.push(len as u8);
    } else {
        out.push(((len >> 8) as u8) | 0x80);
        out.push((len & 0xff) as u8);
    }
}

// ---------------------------------------------------------------------------
// Low-level Protobuf & Binary Helpers
// ---------------------------------------------------------------------------

fn read_proto_key(bytes: &[u8], pos: &mut usize) -> Result<(u32, u8), FastlaneError> {
    let key = read_varint(bytes, pos)?;
    let wire_type = (key & 0x07) as u8;
    let field_num = (key >> 3) as u32;
    if field_num == 0 {
        return Err(FastlaneError::ArchiveError {
            message: "invalid protobuf field number 0".to_string(),
        });
    }
    Ok((field_num, wire_type))
}

fn read_varint(bytes: &[u8], pos: &mut usize) -> Result<u64, FastlaneError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *bytes.get(*pos).ok_or_else(|| FastlaneError::ArchiveError {
            message: "unexpected EOF reading protobuf varint".to_string(),
        })?;
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(FastlaneError::ArchiveError {
        message: "protobuf varint exceeded 10 bytes".to_string(),
    })
}

fn read_proto_bytes<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<&'a [u8], FastlaneError> {
    let len = read_varint(bytes, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "protobuf length-delimited field overflow".to_string(),
        })?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "protobuf length-delimited field out of bounds".to_string(),
        })?;
    *pos = end;
    Ok(slice)
}

fn skip_proto_field(bytes: &[u8], wire_type: u8, pos: &mut usize) -> Result<(), FastlaneError> {
    match wire_type {
        0 => {
            let _ = read_varint(bytes, pos)?;
            Ok(())
        }
        1 => {
            let end = pos
                .checked_add(8)
                .ok_or_else(|| FastlaneError::ArchiveError {
                    message: "protobuf fixed64 skip overflow".to_string(),
                })?;
            if end > bytes.len() {
                return Err(FastlaneError::ArchiveError {
                    message: "protobuf fixed64 truncated".to_string(),
                });
            }
            *pos = end;
            Ok(())
        }
        2 => {
            let _ = read_proto_bytes(bytes, pos)?;
            Ok(())
        }
        5 => {
            let end = pos
                .checked_add(4)
                .ok_or_else(|| FastlaneError::ArchiveError {
                    message: "protobuf fixed32 skip overflow".to_string(),
                })?;
            if end > bytes.len() {
                return Err(FastlaneError::ArchiveError {
                    message: "protobuf fixed32 truncated".to_string(),
                });
            }
            *pos = end;
            Ok(())
        }
        other => Err(FastlaneError::ArchiveError {
            message: format!("unsupported protobuf wire type {other}"),
        }),
    }
}

fn write_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

fn write_proto_varint_field(field_num: u32, val: u64, out: &mut Vec<u8>) {
    write_varint((field_num as u64) << 3, out);
    write_varint(val, out);
}

fn write_proto_bytes(field_num: u32, data: &[u8], out: &mut Vec<u8>) {
    write_varint(((field_num as u64) << 3) | 2, out);
    write_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn write_proto_string(field_num: u32, s: &str, out: &mut Vec<u8>) {
    write_proto_bytes(field_num, s.as_bytes(), out);
}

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

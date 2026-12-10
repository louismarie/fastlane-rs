//! Binary `.mobileprovision` CMS/PKCS#7 SignedData parser & iOS Signing-Matrix Cross-Verifier.
//!
//! Pure-Rust (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`):
//! - Decodes ASN.1 DER/BER CMS/PKCS#7 `SignedData` envelopes (`1.2.840.113549.1.7.2` wrapping
//!   `1.2.840.113549.1.7.1` `OCTET STRING` XML plist, including BER constructed/indefinite-length
//!   octet strings used by Apple provisioning services) with strict bounds and recursion depth caps.
//! - Extracts `UUID`, `Name`, `AppIDName`, `TeamIdentifier`, `ApplicationIdentifierPrefix`,
//!   `Platform`, `CreationDate`, `ExpirationDate`, `TimeToLive`, `ProvisionedDevices` (UDIDs),
//!   `ProvisionsAllDevices`, `IsXcodeManaged`, full `Entitlements` (`application-identifier`,
//!   `aps-environment`, `get-task-allow`, `beta-reports-active`, `keychain-access-groups`,
//!   `com.apple.developer.associated-domains`, `com.apple.security.application-groups`), and
//!   embedded X.509 `DeveloperCertificates` with SHA-1 / SHA-256 thumbprints and parsed subjects/validity.
//! - Cross-verifies `.mobileprovision` profiles against `.xcarchive`, `Info.plist`, `.entitlements`,
//!   and target distribution channel (`app-store`, `ad-hoc`, `development`, `enterprise`) to catch
//!   expired profiles/certs, `get-task-allow=true` on release builds, missing push/associated-domains/
//!   app-group/keychain entitlements, wildcard vs explicit bundle-ID violations, team mismatches,
//!   and missing device UDIDs offline before Xcode archive/export/upload.

use crate::bplist::parse_plist_bytes;
use crate::crypto::{base64_decode, hex_encode, sha1, sha256};
use crate::error::FastlaneError;
use crate::ios_preflight::parse_entitlements_bytes;
use crate::match_vault::{extract_mobileprovision_plist_xml, parse_xml_plist_value, PlistValue};
use crate::x509::{bundle_id_matches_pattern, parse_iso8601_utc_to_unix, parse_x509_der};
use crate::xcarchive::{
    inspect_xcarchive_dir, inspect_xcarchive_map, inspect_xcarchive_zip_bytes, XcarchiveOptions,
    XcarchiveReport,
};
use crate::zip::{SafeZipArchive, ZipLimits};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub const OID_PKCS7_DATA: &str = "1.2.840.113549.1.7.1";
pub const OID_PKCS7_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub const DEFAULT_EXPIRY_WARNING_DAYS: u32 = 30;

const MAX_CMS_DEPTH: usize = 32;
const MAX_BER_OCTET_CHUNKS: usize = 4096;
const MAX_CMS_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_CONSTRUCTED_OCTET_STRING: u8 = 0x24;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CTX_EXPLICIT_0: u8 = 0xA0;

/// Target iOS distribution channel for signing-matrix verification.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum DistributionChannel {
    AppStore,
    AdHoc,
    Development,
    Enterprise,
    Unknown,
}

impl DistributionChannel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AppStore => "app-store",
            Self::AdHoc => "ad-hoc",
            Self::Development => "development",
            Self::Enterprise => "enterprise",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, FastlaneError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "app-store" | "appstore" | "app_store" | "app-store-connect" => Ok(Self::AppStore),
            "ad-hoc" | "adhoc" | "ad_hoc" => Ok(Self::AdHoc),
            "development" | "dev" | "debugging" => Ok(Self::Development),
            "enterprise" | "in-house" | "inhouse" | "in_house" => Ok(Self::Enterprise),
            other => Err(FastlaneError::SigningError {
                message: format!(
                    "unsupported distribution channel '{other}' (expected app-store, ad-hoc, development, or enterprise)"
                ),
            }),
        }
    }

    pub fn is_distribution(&self) -> bool {
        matches!(self, Self::AppStore | Self::AdHoc | Self::Enterprise)
    }
}

/// Metadata recovered from the ASN.1 DER/BER CMS/PKCS#7 wrapper around `.mobileprovision`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CmsEnvelopeInfo {
    /// True if raw input started with an ASN.1 SEQUENCE (0x30) CMS envelope.
    pub is_cms_der: bool,
    /// True if strict ASN.1 DER/BER `ContentInfo -> SignedData -> encapContentInfo` parsing succeeded.
    pub parsed_strict_der: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encap_content_type_oid: Option<String>,
    pub signer_certificate_count: usize,
    pub payload_byte_len: usize,
    pub payload_sha256: String,
}

/// Parsed X.509 developer/distribution certificate embedded in `DeveloperCertificates`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmbeddedDeveloperCert {
    pub index: usize,
    pub der_byte_len: usize,
    pub sha1_thumbprint: String,
    pub sha256_thumbprint: String,
    pub valid_x509: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_cn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_ou: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_cn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
}

/// Complete structured representation of a parsed Apple `.mobileprovision` CMS/PKCS#7 profile.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedMobileProvision {
    pub uuid: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id_name: Option<String>,
    pub team_identifier: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_name: Option<String>,
    pub application_identifier_prefix: Vec<String>,
    pub platform: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_date_unix: Option<i64>,
    pub expiration_date: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration_date_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_to_live_days: Option<i64>,
    pub provisioned_devices: Vec<String>,
    pub provisions_all_devices: bool,
    pub is_xcode_managed: bool,
    pub channel: DistributionChannel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id_pattern: Option<String>,
    pub is_wildcard_app_id: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aps_environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub get_task_allow: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beta_reports_active: Option<bool>,
    pub keychain_access_groups: Vec<String>,
    pub associated_domains: Vec<String>,
    pub application_groups: Vec<String>,
    pub entitlements: BTreeMap<String, PlistValue>,
    pub developer_certificates: Vec<EmbeddedDeveloperCert>,
    pub cms_envelope: CmsEnvelopeInfo,
}

/// Severity for signing-matrix validation diagnostics.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SigningMatrixSeverity {
    Error,
    Warning,
}

/// Individual diagnostic produced by signing-matrix cross-verification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SigningMatrixIssue {
    pub severity: SigningMatrixSeverity,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub itms_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub message: String,
}

/// Target build parameters against which a `.mobileprovision` is cross-checked.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SigningMatrixTarget {
    /// Expected distribution channel (`app-store`, `ad-hoc`, `development`, `enterprise`).
    pub channel: DistributionChannel,
    /// Evaluation timestamp in UTC Unix epoch seconds.
    pub now_unix: i64,
    /// Emit warning when profile or cert expires within this many days (default 30).
    #[serde(default = "default_expiry_warning_days")]
    pub expiry_warning_days: u32,
    /// Expected `CFBundleIdentifier` (from `Info.plist`, `.xcarchive`, or CLI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    /// Expected Apple Team ID (from `.xcarchive`, `ExportOptions.plist`, or CLI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    /// Target app entitlements (from `.entitlements`, `.xcent`, or `.xcarchive`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_entitlements: Option<BTreeMap<String, PlistValue>>,
    /// Required device UDIDs for `ad-hoc` or `development` builds.
    #[serde(default)]
    pub required_devices: Vec<String>,
    /// Require an explicit (non-wildcard) App ID even if no explicit-only capabilities are requested.
    #[serde(default)]
    pub require_explicit_app_id: bool,
    /// Optional required `aps-environment` (`"production"` or `"development"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_aps_environment: Option<String>,
    /// Optional required associated domains (e.g. `applinks:example.com`).
    #[serde(default)]
    pub required_associated_domains: Vec<String>,
    /// Optional required application groups (e.g. `group.com.example.shared`).
    #[serde(default)]
    pub required_app_groups: Vec<String>,
    /// Optional required keychain access groups (supports `$(AppIdentifierPrefix)`).
    #[serde(default)]
    pub required_keychain_groups: Vec<String>,
    /// Optional expected signing certificate SHA-1 or SHA-256 hex thumbprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_cert_thumbprint: Option<String>,
    /// Optional target label (e.g. `"MyApp.app"` or `"WidgetExtension.appex"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
}

fn default_expiry_warning_days() -> u32 {
    DEFAULT_EXPIRY_WARNING_DAYS
}

impl Default for SigningMatrixTarget {
    fn default() -> Self {
        Self {
            channel: DistributionChannel::AppStore,
            now_unix: 1_760_000_000,
            expiry_warning_days: DEFAULT_EXPIRY_WARNING_DAYS,
            bundle_id: None,
            team_id: None,
            app_entitlements: None,
            required_devices: Vec::new(),
            require_explicit_app_id: false,
            required_aps_environment: None,
            required_associated_domains: Vec::new(),
            required_app_groups: Vec::new(),
            required_keychain_groups: Vec::new(),
            expected_cert_thumbprint: None,
            target_name: None,
        }
    }
}

/// Complete report emitted by signing-matrix cross-verification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SigningMatrixReport {
    pub valid: bool,
    pub target_channel: DistributionChannel,
    pub profile: ParsedMobileProvision,
    pub bundle_id_matched: Option<bool>,
    pub team_id_matched: Option<bool>,
    pub matched_cert_thumbprints: Vec<String>,
    pub missing_device_udids: Vec<String>,
    pub errors: Vec<SigningMatrixIssue>,
    pub warnings: Vec<SigningMatrixIssue>,
}

// ---------------------------------------------------------------------------
// Pure-Rust ASN.1 DER/BER CMS/PKCS#7 SignedData Parser & Builder
// ---------------------------------------------------------------------------

struct BerTlv<'a> {
    tag: u8,
    value: &'a [u8],
    rest: &'a [u8],
    indefinite: bool,
}

fn read_ber_tlv(input: &[u8], depth: usize) -> Result<BerTlv<'_>, FastlaneError> {
    if depth >= MAX_CMS_DEPTH {
        return Err(FastlaneError::ProvisioningProfileError {
            message: format!("CMS ASN.1 nesting depth exceeded limit ({MAX_CMS_DEPTH})"),
        });
    }
    let &tag = input
        .first()
        .ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "unexpected EOF reading ASN.1 tag in CMS envelope".to_string(),
        })?;
    let &len_byte = input
        .get(1)
        .ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "unexpected EOF reading ASN.1 length in CMS envelope".to_string(),
        })?;

    if len_byte == 0x80 {
        // Indefinite-length BER constructed element (common in Apple CMS envelopes)
        let is_constructed = (tag & 0x20) != 0;
        if !is_constructed {
            return Err(FastlaneError::ProvisioningProfileError {
                message: format!(
                    "invalid BER indefinite length on primitive tag 0x{tag:02x} in CMS envelope"
                ),
            });
        }
        let body = input
            .get(2..)
            .ok_or_else(|| FastlaneError::ProvisioningProfileError {
                message: "truncated indefinite-length BER element".to_string(),
            })?;
        let mut cursor = body;
        let mut consumed = 0usize;
        let mut items = 0usize;
        loop {
            if cursor.len() >= 2 && cursor.first() == Some(&0x00) && cursor.get(1) == Some(&0x00) {
                let value = body.get(..consumed).unwrap_or(&[]);
                let rest = cursor.get(2..).unwrap_or(&[]);
                return Ok(BerTlv {
                    tag,
                    value,
                    rest,
                    indefinite: true,
                });
            }
            if cursor.is_empty() {
                return Err(FastlaneError::ProvisioningProfileError {
                    message: "unterminated BER indefinite-length element (missing 0x00 0x00 EOC)"
                        .to_string(),
                });
            }
            items += 1;
            if items > MAX_BER_OCTET_CHUNKS {
                return Err(FastlaneError::ProvisioningProfileError {
                    message: "BER indefinite-length element exceeded maximum child count"
                        .to_string(),
                });
            }
            let child = read_ber_tlv(cursor, depth + 1)?;
            let step = cursor.len().saturating_sub(child.rest.len());
            if step == 0 {
                return Err(FastlaneError::ProvisioningProfileError {
                    message: "stalled while parsing BER indefinite-length element".to_string(),
                });
            }
            consumed = consumed.saturating_add(step);
            cursor = child.rest;
        }
    }

    let (header_len, value_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 {
            return Err(FastlaneError::ProvisioningProfileError {
                message: format!("unsupported ASN.1 length encoding ({num_octets} octets)"),
            });
        }
        let len_slice = input.get(2..2 + num_octets).ok_or_else(|| {
            FastlaneError::ProvisioningProfileError {
                message: "truncated ASN.1 multi-byte length in CMS envelope".to_string(),
            }
        })?;
        let mut len = 0usize;
        for &b in len_slice {
            len = (len << 8) | (b as usize);
        }
        (2 + num_octets, len)
    };

    let end = header_len.checked_add(value_len).ok_or_else(|| {
        FastlaneError::ProvisioningProfileError {
            message: "ASN.1 length overflow in CMS envelope".to_string(),
        }
    })?;
    let value =
        input
            .get(header_len..end)
            .ok_or_else(|| FastlaneError::ProvisioningProfileError {
                message: format!(
                    "CMS ASN.1 element length {value_len} exceeds remaining {} bytes",
                    input.len().saturating_sub(header_len)
                ),
            })?;
    let rest = input.get(end..).unwrap_or(&[]);
    Ok(BerTlv {
        tag,
        value,
        rest,
        indefinite: false,
    })
}

fn decode_ber_oid(bytes: &[u8]) -> Result<String, FastlaneError> {
    let &first = bytes
        .first()
        .ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "empty ASN.1 OID in CMS envelope".to_string(),
        })?;
    let (arc0, arc1) = if first < 40 {
        (0u64, u64::from(first))
    } else if first < 80 {
        (1u64, u64::from(first - 40))
    } else {
        (2u64, u64::from(first - 80))
    };
    let mut arcs = vec![arc0.to_string(), arc1.to_string()];
    let mut idx = 1usize;
    while idx < bytes.len() {
        let mut val: u64 = 0;
        let mut consumed = 0usize;
        loop {
            let &b = bytes
                .get(idx)
                .ok_or_else(|| FastlaneError::ProvisioningProfileError {
                    message: "truncated ASN.1 OID subidentifier in CMS envelope".to_string(),
                })?;
            idx += 1;
            consumed += 1;
            if consumed > 9 {
                return Err(FastlaneError::ProvisioningProfileError {
                    message: "ASN.1 OID subidentifier overflow in CMS envelope".to_string(),
                });
            }
            val = (val << 7) | u64::from(b & 0x7F);
            if (b & 0x80) == 0 {
                break;
            }
        }
        arcs.push(val.to_string());
    }
    Ok(arcs.join("."))
}

fn collect_octet_string_bytes(
    tlv: &BerTlv<'_>,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), FastlaneError> {
    if depth >= MAX_CMS_DEPTH {
        return Err(FastlaneError::ProvisioningProfileError {
            message: "OCTET STRING recursion depth exceeded".to_string(),
        });
    }
    match tlv.tag {
        TAG_OCTET_STRING => {
            if out.len().saturating_add(tlv.value.len()) > MAX_CMS_PAYLOAD_BYTES {
                return Err(FastlaneError::ProvisioningProfileError {
                    message: format!("CMS payload exceeded limit ({MAX_CMS_PAYLOAD_BYTES} bytes)"),
                });
            }
            out.extend_from_slice(tlv.value);
            Ok(())
        }
        TAG_CONSTRUCTED_OCTET_STRING => {
            let mut cursor = tlv.value;
            let mut chunks = 0usize;
            while !cursor.is_empty() {
                chunks += 1;
                if chunks > MAX_BER_OCTET_CHUNKS {
                    return Err(FastlaneError::ProvisioningProfileError {
                        message: "BER constructed OCTET STRING exceeded chunk limit".to_string(),
                    });
                }
                let child = read_ber_tlv(cursor, depth + 1)?;
                collect_octet_string_bytes(&child, out, depth + 1)?;
                cursor = child.rest;
            }
            Ok(())
        }
        other => Err(FastlaneError::ProvisioningProfileError {
            message: format!(
                "expected OCTET STRING (0x04/0x24) for CMS eContent, got tag 0x{other:02x}"
            ),
        }),
    }
}

struct ParsedCmsPayload {
    payload_bytes: Vec<u8>,
    info: CmsEnvelopeInfo,
}

fn try_parse_strict_cms_signed_data(raw: &[u8]) -> Result<ParsedCmsPayload, FastlaneError> {
    let outer = read_ber_tlv(raw, 0)?;
    if outer.tag != TAG_SEQUENCE {
        return Err(FastlaneError::ProvisioningProfileError {
            message: format!(
                "CMS ContentInfo must start with SEQUENCE (0x30), got 0x{:02x}",
                outer.tag
            ),
        });
    }
    let content_type_tlv = read_ber_tlv(outer.value, 1)?;
    if content_type_tlv.tag != TAG_OID {
        return Err(FastlaneError::ProvisioningProfileError {
            message: "CMS ContentInfo missing contentType OID".to_string(),
        });
    }
    let content_type_oid = decode_ber_oid(content_type_tlv.value)?;
    if content_type_oid != OID_PKCS7_SIGNED_DATA {
        return Err(FastlaneError::ProvisioningProfileError {
            message: format!(
                "unexpected CMS contentType OID '{content_type_oid}' (expected {OID_PKCS7_SIGNED_DATA})"
            ),
        });
    }

    let content_ctx = read_ber_tlv(content_type_tlv.rest, 1)?;
    if content_ctx.tag != TAG_CTX_EXPLICIT_0 {
        return Err(FastlaneError::ProvisioningProfileError {
            message: format!(
                "CMS ContentInfo missing [0] EXPLICIT SignedData wrapper (got 0x{:02x})",
                content_ctx.tag
            ),
        });
    }

    let signed_data = read_ber_tlv(content_ctx.value, 2)?;
    if signed_data.tag != TAG_SEQUENCE {
        return Err(FastlaneError::ProvisioningProfileError {
            message: "CMS SignedData must be a SEQUENCE".to_string(),
        });
    }

    // 1. version INTEGER
    let version_tlv = read_ber_tlv(signed_data.value, 3)?;
    if version_tlv.tag != TAG_INTEGER {
        return Err(FastlaneError::ProvisioningProfileError {
            message: "CMS SignedData missing version INTEGER".to_string(),
        });
    }
    // 2. digestAlgorithms SET
    let digest_algs_tlv = read_ber_tlv(version_tlv.rest, 3)?;
    if digest_algs_tlv.tag != TAG_SET {
        return Err(FastlaneError::ProvisioningProfileError {
            message: "CMS SignedData missing digestAlgorithms SET".to_string(),
        });
    }
    // 3. encapContentInfo SEQUENCE
    let encap_tlv = read_ber_tlv(digest_algs_tlv.rest, 3)?;
    if encap_tlv.tag != TAG_SEQUENCE {
        return Err(FastlaneError::ProvisioningProfileError {
            message: "CMS SignedData missing encapContentInfo SEQUENCE".to_string(),
        });
    }

    let e_oid_tlv = read_ber_tlv(encap_tlv.value, 4)?;
    if e_oid_tlv.tag != TAG_OID {
        return Err(FastlaneError::ProvisioningProfileError {
            message: "CMS encapContentInfo missing eContentType OID".to_string(),
        });
    }
    let encap_content_type_oid = decode_ber_oid(e_oid_tlv.value)?;
    if encap_content_type_oid != OID_PKCS7_DATA {
        return Err(FastlaneError::ProvisioningProfileError {
            message: format!(
                "unexpected CMS encapContentInfo OID '{encap_content_type_oid}' (expected {OID_PKCS7_DATA})"
            ),
        });
    }

    let e_content_ctx = read_ber_tlv(e_oid_tlv.rest, 4)?;
    if e_content_ctx.tag != TAG_CTX_EXPLICIT_0 {
        return Err(FastlaneError::ProvisioningProfileError {
            message: "CMS encapContentInfo missing [0] EXPLICIT eContent".to_string(),
        });
    }
    let e_content_octet = read_ber_tlv(e_content_ctx.value, 5)?;
    let mut payload_bytes = Vec::new();
    collect_octet_string_bytes(&e_content_octet, &mut payload_bytes, 5)?;
    let _indef_flag = outer.indefinite;

    // 4. Optional [0] IMPLICIT certificates SET/SEQUENCE of X.509 certs
    let mut signer_certificate_count = 0usize;
    let mut tail = encap_tlv.rest;
    while !tail.is_empty() {
        let next = read_ber_tlv(tail, 3)?;
        if next.tag == TAG_CTX_EXPLICIT_0 {
            let mut cert_cursor = next.value;
            while !cert_cursor.is_empty() {
                let cert_tlv = read_ber_tlv(cert_cursor, 4)?;
                if cert_tlv.tag == TAG_SEQUENCE {
                    signer_certificate_count += 1;
                }
                cert_cursor = cert_tlv.rest;
            }
            break;
        }
        tail = next.rest;
    }

    let payload_sha256 = hex_encode(&sha256(&payload_bytes));
    let payload_byte_len = payload_bytes.len();
    Ok(ParsedCmsPayload {
        payload_bytes,
        info: CmsEnvelopeInfo {
            is_cms_der: true,
            parsed_strict_der: true,
            content_type_oid: Some(content_type_oid),
            encap_content_type_oid: Some(encap_content_type_oid),
            signer_certificate_count,
            payload_byte_len,
            payload_sha256,
        },
    })
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    } else if len <= 0x00FF_FFFF {
        out.push(0x83);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x84);
        out.push(((len >> 24) & 0xFF) as u8);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_oid(arcs: &[u64]) -> Vec<u8> {
    let mut val = Vec::new();
    let a0 = arcs.first().copied().unwrap_or(0);
    let a1 = arcs.get(1).copied().unwrap_or(0);
    val.push((a0 * 40 + a1) as u8);
    for &arc in arcs.iter().skip(2) {
        let mut chunks = Vec::new();
        let mut rem = arc;
        chunks.push((rem & 0x7F) as u8);
        rem >>= 7;
        while rem > 0 {
            chunks.push(((rem & 0x7F) as u8) | 0x80);
            rem >>= 7;
        }
        chunks.reverse();
        val.extend_from_slice(&chunks);
    }
    der_tlv(TAG_OID, &val)
}

/// Build a valid RFC 5652 / PKCS#7 ASN.1 DER CMS `SignedData` `.mobileprovision` binary payload
/// wrapping `plist_xml` and optional DER-encoded CMS signer certificates.
pub fn build_cms_signed_mobileprovision(plist_xml: &str, signer_certs_der: &[Vec<u8>]) -> Vec<u8> {
    // version INTEGER 1
    let version = der_tlv(TAG_INTEGER, &[0x01]);

    // digestAlgorithms SET OF AlgorithmIdentifier (sha256: 2.16.840.1.101.3.4.2.1 + NULL)
    let mut sha256_alg = der_oid(&[2, 16, 840, 1, 101, 3, 4, 2, 1]);
    sha256_alg.extend_from_slice(&der_tlv(TAG_NULL, &[]));
    let digest_algs = der_tlv(TAG_SET, &der_tlv(TAG_SEQUENCE, &sha256_alg));

    // encapContentInfo SEQUENCE { OID pkcs7-data, [0] EXPLICIT OCTET STRING(plist_xml) }
    let mut encap_inner = der_oid(&[1, 2, 840, 113_549, 1, 7, 1]);
    let octet = der_tlv(TAG_OCTET_STRING, plist_xml.as_bytes());
    encap_inner.extend_from_slice(&der_tlv(TAG_CTX_EXPLICIT_0, &octet));
    let encap_content_info = der_tlv(TAG_SEQUENCE, &encap_inner);

    let mut signed_data_inner = Vec::new();
    signed_data_inner.extend_from_slice(&version);
    signed_data_inner.extend_from_slice(&digest_algs);
    signed_data_inner.extend_from_slice(&encap_content_info);

    if !signer_certs_der.is_empty() {
        let mut certs_concat = Vec::new();
        for cert in signer_certs_der {
            certs_concat.extend_from_slice(cert);
        }
        signed_data_inner.extend_from_slice(&der_tlv(TAG_CTX_EXPLICIT_0, &certs_concat));
    }

    // signerInfos SET (empty or deterministic digest marker)
    signed_data_inner.extend_from_slice(&der_tlv(TAG_SET, &[]));

    let signed_data = der_tlv(TAG_SEQUENCE, &signed_data_inner);

    let mut content_info_inner = der_oid(&[1, 2, 840, 113_549, 1, 7, 2]);
    content_info_inner.extend_from_slice(&der_tlv(TAG_CTX_EXPLICIT_0, &signed_data));
    der_tlv(TAG_SEQUENCE, &content_info_inner)
}

// ---------------------------------------------------------------------------
// Binary .mobileprovision Parser
// ---------------------------------------------------------------------------

/// Parse a raw `.mobileprovision` CMS/PKCS#7 binary (or raw XML plist) into a detailed
/// `ParsedMobileProvision`, decoding ASN.1 DER/BER `SignedData`, XML plist fields, entitlements,
/// and embedded X.509 `DeveloperCertificates` SHA-1 & SHA-256 thumbprints.
pub fn parse_mobileprovision_cms(raw_bytes: &[u8]) -> Result<ParsedMobileProvision, FastlaneError> {
    if raw_bytes.is_empty() {
        return Err(FastlaneError::ProvisioningProfileError {
            message: "empty .mobileprovision input".to_string(),
        });
    }

    let (xml, cms_envelope) = if raw_bytes.first() == Some(&TAG_SEQUENCE) {
        match try_parse_strict_cms_signed_data(raw_bytes) {
            Ok(parsed) => {
                let xml_str = std::str::from_utf8(&parsed.payload_bytes).map_err(|e| {
                    FastlaneError::ProvisioningProfileError {
                        message: format!("CMS eContent payload is not valid UTF-8 XML plist: {e}"),
                    }
                })?;
                (xml_str.to_string(), parsed.info)
            }
            Err(_) => {
                // Fallback for simplified/non-standard CMS envelopes that still embed a valid XML plist
                let xml_str = extract_mobileprovision_plist_xml(raw_bytes)?;
                let payload_sha256 = hex_encode(&sha256(xml_str.as_bytes()));
                let info = CmsEnvelopeInfo {
                    is_cms_der: true,
                    parsed_strict_der: false,
                    content_type_oid: None,
                    encap_content_type_oid: None,
                    signer_certificate_count: 0,
                    payload_byte_len: xml_str.len(),
                    payload_sha256,
                };
                (xml_str, info)
            }
        }
    } else {
        let xml_str = extract_mobileprovision_plist_xml(raw_bytes)?;
        let payload_sha256 = hex_encode(&sha256(xml_str.as_bytes()));
        let info = CmsEnvelopeInfo {
            is_cms_der: false,
            parsed_strict_der: false,
            content_type_oid: None,
            encap_content_type_oid: None,
            signer_certificate_count: 0,
            payload_byte_len: xml_str.len(),
            payload_sha256,
        };
        (xml_str, info)
    };

    let root = parse_xml_plist_value(&xml)?;
    let dict = root
        .as_dict()
        .ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "provisioning profile plist root must be a <dict>".to_string(),
        })?;

    let uuid = dict
        .get("UUID")
        .and_then(PlistValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "missing required key 'UUID' in provisioning profile".to_string(),
        })?
        .to_string();

    let name = dict
        .get("Name")
        .and_then(PlistValue::as_str)
        .unwrap_or("")
        .to_string();

    let app_id_name = dict
        .get("AppIDName")
        .and_then(PlistValue::as_str)
        .map(String::from);

    let team_identifier = extract_string_array(dict.get("TeamIdentifier"));
    let team_name = dict
        .get("TeamName")
        .and_then(PlistValue::as_str)
        .map(String::from);
    let application_identifier_prefix =
        extract_string_array(dict.get("ApplicationIdentifierPrefix"));
    let platform = extract_string_array(dict.get("Platform"));

    let creation_date = dict
        .get("CreationDate")
        .and_then(PlistValue::as_str)
        .map(String::from);
    let creation_date_unix = creation_date
        .as_deref()
        .and_then(|s| parse_iso8601_utc_to_unix(s).ok());

    let expiration_date = dict
        .get("ExpirationDate")
        .and_then(PlistValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "missing required key 'ExpirationDate' in provisioning profile".to_string(),
        })?
        .to_string();
    let expiration_date_unix = parse_iso8601_utc_to_unix(&expiration_date).ok();

    let time_to_live_days = match dict.get("TimeToLive") {
        Some(PlistValue::Integer(n)) => Some(*n),
        _ => None,
    };

    let provisioned_devices = extract_string_array(dict.get("ProvisionedDevices"));
    let provisions_all_devices = dict
        .get("ProvisionsAllDevices")
        .and_then(PlistValue::as_bool)
        .unwrap_or(false);
    let is_xcode_managed = dict
        .get("IsXcodeManaged")
        .and_then(PlistValue::as_bool)
        .unwrap_or(false);

    let entitlements = dict
        .get("Entitlements")
        .and_then(PlistValue::as_dict)
        .cloned()
        .unwrap_or_default();

    let application_identifier = entitlements
        .get("application-identifier")
        .and_then(PlistValue::as_str)
        .map(String::from);
    let bundle_id_pattern = application_identifier
        .as_deref()
        .and_then(|aid| aid.split_once('.'))
        .map(|(_, pat)| pat.to_string());
    let is_wildcard_app_id = bundle_id_pattern
        .as_deref()
        .is_some_and(|p| p.contains('*'));

    let aps_environment = entitlements
        .get("aps-environment")
        .and_then(PlistValue::as_str)
        .map(String::from);
    let get_task_allow = entitlements
        .get("get-task-allow")
        .and_then(PlistValue::as_bool);
    let beta_reports_active = entitlements
        .get("beta-reports-active")
        .and_then(PlistValue::as_bool);
    let keychain_access_groups = extract_string_array(entitlements.get("keychain-access-groups"));
    let associated_domains =
        extract_string_array(entitlements.get("com.apple.developer.associated-domains"));
    let application_groups =
        extract_string_array(entitlements.get("com.apple.security.application-groups"));

    let channel = if provisions_all_devices {
        DistributionChannel::Enterprise
    } else if !provisioned_devices.is_empty() {
        if get_task_allow == Some(true) {
            DistributionChannel::Development
        } else {
            DistributionChannel::AdHoc
        }
    } else if get_task_allow == Some(true) {
        DistributionChannel::Development
    } else if application_identifier.is_some() || get_task_allow == Some(false) {
        DistributionChannel::AppStore
    } else {
        DistributionChannel::Unknown
    };

    let mut developer_certificates = Vec::new();
    if let Some(arr) = dict
        .get("DeveloperCertificates")
        .and_then(PlistValue::as_array)
    {
        for (index, item) in arr.iter().enumerate() {
            let Some(b64) = item.as_str() else {
                developer_certificates.push(EmbeddedDeveloperCert {
                    index,
                    der_byte_len: 0,
                    sha1_thumbprint: String::new(),
                    sha256_thumbprint: String::new(),
                    valid_x509: false,
                    subject_cn: None,
                    subject_ou: None,
                    issuer_cn: None,
                    serial_number: None,
                    not_before: None,
                    not_after: None,
                    not_before_unix: None,
                    not_after_unix: None,
                    parse_error: Some("DeveloperCertificates entry is not <data>".to_string()),
                });
                continue;
            };
            match base64_decode(b64) {
                Ok(der) => {
                    let sha1_thumbprint = hex_encode(&sha1(&der));
                    let sha256_thumbprint = hex_encode(&sha256(&der));
                    match parse_x509_der(&der) {
                        Ok(cert) => {
                            developer_certificates.push(EmbeddedDeveloperCert {
                                index,
                                der_byte_len: der.len(),
                                sha1_thumbprint,
                                sha256_thumbprint,
                                valid_x509: true,
                                subject_cn: cert.subject_cn,
                                subject_ou: cert.subject_ou,
                                issuer_cn: cert.issuer_cn,
                                serial_number: Some(cert.serial_number),
                                not_before: Some(cert.not_before),
                                not_after: Some(cert.not_after),
                                not_before_unix: Some(cert.not_before_unix),
                                not_after_unix: Some(cert.not_after_unix),
                                parse_error: None,
                            });
                        }
                        Err(e) => {
                            developer_certificates.push(EmbeddedDeveloperCert {
                                index,
                                der_byte_len: der.len(),
                                sha1_thumbprint,
                                sha256_thumbprint,
                                valid_x509: false,
                                subject_cn: None,
                                subject_ou: None,
                                issuer_cn: None,
                                serial_number: None,
                                not_before: None,
                                not_after: None,
                                not_before_unix: None,
                                not_after_unix: None,
                                parse_error: Some(e.to_string()),
                            });
                        }
                    }
                }
                Err(e) => {
                    developer_certificates.push(EmbeddedDeveloperCert {
                        index,
                        der_byte_len: 0,
                        sha1_thumbprint: String::new(),
                        sha256_thumbprint: String::new(),
                        valid_x509: false,
                        subject_cn: None,
                        subject_ou: None,
                        issuer_cn: None,
                        serial_number: None,
                        not_before: None,
                        not_after: None,
                        not_before_unix: None,
                        not_after_unix: None,
                        parse_error: Some(format!("invalid base64 certificate data: {e}")),
                    });
                }
            }
        }
    }

    Ok(ParsedMobileProvision {
        uuid,
        name,
        app_id_name,
        team_identifier,
        team_name,
        application_identifier_prefix,
        platform,
        creation_date,
        creation_date_unix,
        expiration_date,
        expiration_date_unix,
        time_to_live_days,
        provisioned_devices,
        provisions_all_devices,
        is_xcode_managed,
        channel,
        application_identifier,
        bundle_id_pattern,
        is_wildcard_app_id,
        aps_environment,
        get_task_allow,
        beta_reports_active,
        keychain_access_groups,
        associated_domains,
        application_groups,
        entitlements,
        developer_certificates,
        cms_envelope,
    })
}

/// Read and parse a `.mobileprovision` file from disk.
pub fn parse_mobileprovision_file(path: &Path) -> Result<ParsedMobileProvision, FastlaneError> {
    let bytes = fs::read(path)?;
    parse_mobileprovision_cms(&bytes)
}

fn extract_string_array(val: Option<&PlistValue>) -> Vec<String> {
    val.and_then(PlistValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(PlistValue::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Signing-Matrix Cross-Verifier
// ---------------------------------------------------------------------------

/// Normalize a hex thumbprint (strip colons/spaces, lowercase) for reliable comparison.
pub fn normalize_thumbprint(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn normalize_udid(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn associated_domain_allowed(profile_entry: &str, requested_entry: &str) -> bool {
    let prof = profile_entry.trim();
    let req = requested_entry.trim();
    if prof == "*" || prof == req {
        return true;
    }
    let Some((p_svc, p_host_raw)) = prof.split_once(':') else {
        return false;
    };
    let Some((r_svc, r_host_raw)) = req.split_once(':') else {
        return false;
    };
    if p_svc != r_svc {
        return false;
    }
    let p_host = p_host_raw.split('?').next().unwrap_or(p_host_raw);
    let r_host = r_host_raw.split('?').next().unwrap_or(r_host_raw);
    if p_host == "*" || p_host == r_host {
        return true;
    }
    if let Some(suffix) = p_host.strip_prefix("*.") {
        r_host.ends_with(&format!(".{suffix}")) && r_host.len() > suffix.len() + 1
    } else {
        false
    }
}

fn expand_entitlement_vars(
    raw: &str,
    app_id_prefix: Option<&str>,
    bundle_id: Option<&str>,
) -> String {
    let mut out = raw.to_string();
    if let Some(prefix) = app_id_prefix {
        let dotted = if prefix.ends_with('.') {
            prefix.to_string()
        } else {
            format!("{prefix}.")
        };
        out = out
            .replace("$(AppIdentifierPrefix)", &dotted)
            .replace("$(TeamIdentifierPrefix)", &dotted);
    }
    if let Some(bid) = bundle_id {
        out = out.replace("$(PRODUCT_BUNDLE_IDENTIFIER)", bid);
    }
    out
}

fn push_issue(
    errors: &mut Vec<SigningMatrixIssue>,
    warnings: &mut Vec<SigningMatrixIssue>,
    severity: SigningMatrixSeverity,
    code: &str,
    itms_code: Option<&str>,
    target: Option<&str>,
    message: String,
) {
    let issue = SigningMatrixIssue {
        severity,
        code: code.to_string(),
        itms_code: itms_code.map(String::from),
        target: target.map(String::from),
        message,
    };
    match severity {
        SigningMatrixSeverity::Error => errors.push(issue),
        SigningMatrixSeverity::Warning => warnings.push(issue),
    }
}

/// Cross-verify a parsed `.mobileprovision` against target distribution channel, bundle ID,
/// Team ID, app entitlements, required capabilities, device UDIDs, and signing certificates.
pub fn validate_signing_matrix(
    profile: &ParsedMobileProvision,
    target: &SigningMatrixTarget,
) -> SigningMatrixReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let tgt_name = target.target_name.as_deref();

    // 1. Creation & Expiration validity window
    if let Some(created_unix) = profile.creation_date_unix {
        if target.now_unix < created_unix {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Error,
                "profile_not_yet_valid",
                None,
                tgt_name,
                format!(
                    "provisioning profile '{}' is not valid until {}",
                    profile.name,
                    profile.creation_date.as_deref().unwrap_or("unknown")
                ),
            );
        }
    }

    match profile.expiration_date_unix {
        Some(exp_unix) => {
            if target.now_unix > exp_unix {
                push_issue(
                    &mut errors,
                    &mut warnings,
                    SigningMatrixSeverity::Error,
                    "profile_expired",
                    Some("ITMS-90161"),
                    tgt_name,
                    format!(
                        "provisioning profile '{}' (UUID {}) expired on {}",
                        profile.name, profile.uuid, profile.expiration_date
                    ),
                );
            } else {
                let warn_window_secs = i64::from(target.expiry_warning_days).saturating_mul(86_400);
                let remaining = exp_unix.saturating_sub(target.now_unix);
                if warn_window_secs > 0 && remaining <= warn_window_secs {
                    let days_left = remaining / 86_400;
                    push_issue(
                        &mut errors,
                        &mut warnings,
                        SigningMatrixSeverity::Warning,
                        "profile_expiring_soon",
                        None,
                        tgt_name,
                        format!(
                            "provisioning profile '{}' expires in {days_left} day(s) ({})",
                            profile.name, profile.expiration_date
                        ),
                    );
                }
            }
        }
        None => {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Error,
                "profile_expiration_unparseable",
                None,
                tgt_name,
                format!(
                    "unable to parse ExpirationDate '{}' in profile '{}'",
                    profile.expiration_date, profile.name
                ),
            );
        }
    }

    // 2. Distribution channel compatibility & get-task-allow checks
    let expected_channel = target.channel;
    if expected_channel != DistributionChannel::Unknown && profile.channel != expected_channel {
        push_issue(
            &mut errors,
            &mut warnings,
            SigningMatrixSeverity::Error,
            "channel_mismatch",
            Some("ITMS-90161"),
            tgt_name,
            format!(
                "provisioning profile '{}' is classified as '{}' but target distribution channel is '{}'",
                profile.name,
                profile.channel.as_str(),
                expected_channel.as_str()
            ),
        );
    }

    if expected_channel == DistributionChannel::AppStore && !profile.provisioned_devices.is_empty()
    {
        push_issue(
            &mut errors,
            &mut warnings,
            SigningMatrixSeverity::Error,
            "appstore_has_provisioned_devices",
            Some("ITMS-90161"),
            tgt_name,
            format!(
                "App Store profile '{}' must not contain ProvisionedDevices (found {} device UDID(s))",
                profile.name,
                profile.provisioned_devices.len()
            ),
        );
    }

    if expected_channel == DistributionChannel::Enterprise && !profile.provisions_all_devices {
        push_issue(
            &mut errors,
            &mut warnings,
            SigningMatrixSeverity::Error,
            "enterprise_missing_provisions_all_devices",
            None,
            tgt_name,
            format!(
                "Enterprise In-House profile '{}' must set ProvisionsAllDevices=true",
                profile.name
            ),
        );
    }

    if expected_channel == DistributionChannel::AppStore
        && profile.beta_reports_active != Some(true)
    {
        push_issue(
            &mut errors,
            &mut warnings,
            SigningMatrixSeverity::Warning,
            "appstore_missing_beta_reports_active",
            None,
            tgt_name,
            format!(
                "App Store profile '{}' does not set beta-reports-active=true (required for TestFlight)",
                profile.name
            ),
        );
    }

    // Check `get-task-allow` on both profile and app entitlements
    let app_get_task_allow = target
        .app_entitlements
        .as_ref()
        .and_then(|e| e.get("get-task-allow"))
        .and_then(PlistValue::as_bool);

    if expected_channel.is_distribution() {
        if profile.get_task_allow == Some(true) {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Error,
                "appstore_get_task_allow_enabled",
                Some("ITMS-90046"),
                tgt_name,
                format!(
                    "ITMS-90046: provisioning profile '{}' has get-task-allow=true, forbidden for '{}' distribution",
                    profile.name,
                    expected_channel.as_str()
                ),
            );
        }
        if app_get_task_allow == Some(true) {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Error,
                "appstore_get_task_allow_enabled",
                Some("ITMS-90046"),
                tgt_name,
                format!(
                    "ITMS-90046: app entitlements set get-task-allow=true, forbidden for '{}' distribution",
                    expected_channel.as_str()
                ),
            );
        }
    } else if expected_channel == DistributionChannel::Development
        && profile.get_task_allow != Some(true)
    {
        push_issue(
            &mut errors,
            &mut warnings,
            SigningMatrixSeverity::Warning,
            "development_missing_get_task_allow",
            None,
            tgt_name,
            format!(
                "Development profile '{}' does not enable get-task-allow=true (debugger attach will fail)",
                profile.name
            ),
        );
    }

    if app_get_task_allow == Some(true) && profile.get_task_allow != Some(true) {
        push_issue(
            &mut errors,
            &mut warnings,
            SigningMatrixSeverity::Error,
            "entitlement_get_task_allow_mismatch",
            Some("ITMS-90046"),
            tgt_name,
            format!(
                "ITMS-90046: app entitlements request get-task-allow=true, which is disallowed by profile '{}'",
                profile.name
            ),
        );
    }

    // 3. Team ID & ApplicationIdentifierPrefix consistency
    let mut team_id_matched = None;
    let effective_prefix = profile
        .application_identifier_prefix
        .first()
        .or_else(|| profile.team_identifier.first())
        .map(String::as_str);

    if let Some(ref app_id) = profile.application_identifier {
        if let Some((prefix, _)) = app_id.split_once('.') {
            if !profile.application_identifier_prefix.is_empty()
                && !profile
                    .application_identifier_prefix
                    .iter()
                    .any(|p| p == prefix)
            {
                push_issue(
                    &mut errors,
                    &mut warnings,
                    SigningMatrixSeverity::Error,
                    "application_identifier_prefix_mismatch",
                    Some("ITMS-90046"),
                    tgt_name,
                    format!(
                        "application-identifier prefix '{prefix}' does not match ApplicationIdentifierPrefix {:?}",
                        profile.application_identifier_prefix
                    ),
                );
            }
            if !profile.team_identifier.is_empty()
                && !profile.team_identifier.iter().any(|t| t == prefix)
                && !profile
                    .application_identifier_prefix
                    .iter()
                    .any(|p| p == prefix)
            {
                push_issue(
                    &mut errors,
                    &mut warnings,
                    SigningMatrixSeverity::Error,
                    "team_id_mismatch",
                    Some("ITMS-90046"),
                    tgt_name,
                    format!(
                        "application-identifier prefix '{prefix}' does not match TeamIdentifier {:?}",
                        profile.team_identifier
                    ),
                );
            }
        }
    }

    if let Some(ref expected_team) = target.team_id {
        let matched = profile.team_identifier.iter().any(|t| t == expected_team)
            || profile
                .application_identifier_prefix
                .iter()
                .any(|p| p == expected_team);
        team_id_matched = Some(matched);
        if !matched {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Error,
                "team_id_mismatch",
                Some("ITMS-90046"),
                tgt_name,
                format!(
                    "expected Team ID '{expected_team}' does not match profile TeamIdentifier {:?} / ApplicationIdentifierPrefix {:?}",
                    profile.team_identifier, profile.application_identifier_prefix
                ),
            );
        }
    }

    // 4. Bundle ID & Wildcard vs Explicit App ID check
    let mut bundle_id_matched = None;
    match profile.bundle_id_pattern.as_deref() {
        Some(pattern) => {
            if let Some(ref bid) = target.bundle_id {
                let matched = bundle_id_matches_pattern(pattern, bid);
                bundle_id_matched = Some(matched);
                if !matched {
                    push_issue(
                        &mut errors,
                        &mut warnings,
                        SigningMatrixSeverity::Error,
                        "bundle_id_mismatch",
                        Some("ITMS-90046"),
                        tgt_name,
                        format!(
                            "ITMS-90046: bundle identifier '{bid}' does not match profile pattern '{pattern}' (application-identifier='{}')",
                            profile.application_identifier.as_deref().unwrap_or("")
                        ),
                    );
                }
            }
        }
        None => {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Error,
                "missing_application_identifier",
                Some("ITMS-90046"),
                tgt_name,
                format!(
                    "provisioning profile '{}' is missing Entitlements['application-identifier']",
                    profile.name
                ),
            );
            if target.bundle_id.is_some() {
                bundle_id_matched = Some(false);
            }
        }
    }

    // Detect explicit-only capabilities that Apple forbids on wildcard App IDs
    let app_ent = target.app_entitlements.as_ref();
    let app_requests_push = target.required_aps_environment.is_some()
        || app_ent.is_some_and(|e| e.contains_key("aps-environment"));
    let app_requests_assoc = !target.required_associated_domains.is_empty()
        || app_ent.is_some_and(|e| e.contains_key("com.apple.developer.associated-domains"));
    let app_requests_groups = !target.required_app_groups.is_empty()
        || app_ent.is_some_and(|e| e.contains_key("com.apple.security.application-groups"));
    let needs_explicit = target.require_explicit_app_id
        || app_requests_push
        || app_requests_assoc
        || app_requests_groups;

    if profile.is_wildcard_app_id && needs_explicit {
        push_issue(
            &mut errors,
            &mut warnings,
            SigningMatrixSeverity::Error,
            "wildcard_profile_disallowed",
            Some("ITMS-90046"),
            tgt_name,
            format!(
                "ITMS-90046: wildcard provisioning profile '{}' (pattern '{}') cannot be used when an explicit App ID or Push/Associated Domains/App Groups capability is required",
                profile.name,
                profile.bundle_id_pattern.as_deref().unwrap_or("*")
            ),
        );
    } else if profile.is_wildcard_app_id && expected_channel == DistributionChannel::AppStore {
        push_issue(
            &mut errors,
            &mut warnings,
            SigningMatrixSeverity::Warning,
            "wildcard_profile_on_appstore",
            None,
            tgt_name,
            format!(
                "App Store build uses wildcard profile '{}' ('{}'); an explicit App ID profile is strongly recommended",
                profile.name,
                profile.bundle_id_pattern.as_deref().unwrap_or("*")
            ),
        );
    }

    // 5. Entitlements Cross-Check (Push, Associated Domains, App Groups, Keychain Access Groups, Generic)
    let expected_aps = target.required_aps_environment.as_deref().or_else(|| {
        app_ent
            .and_then(|e| e.get("aps-environment"))
            .and_then(PlistValue::as_str)
    });

    if let Some(req_aps) = expected_aps {
        match profile.aps_environment.as_deref() {
            None => {
                push_issue(
                    &mut errors,
                    &mut warnings,
                    SigningMatrixSeverity::Error,
                    "missing_aps_environment",
                    Some("ITMS-90046"),
                    tgt_name,
                    format!(
                        "ITMS-90046: app requires Push Notifications (aps-environment='{req_aps}') but profile '{}' omits aps-environment",
                        profile.name
                    ),
                );
            }
            Some(prof_aps) if prof_aps != req_aps => {
                push_issue(
                    &mut errors,
                    &mut warnings,
                    SigningMatrixSeverity::Error,
                    "aps_environment_mismatch",
                    Some("ITMS-90046"),
                    tgt_name,
                    format!(
                        "ITMS-90046: app requests aps-environment='{req_aps}' but profile '{}' grants '{prof_aps}'",
                        profile.name
                    ),
                );
            }
            Some(_) => {}
        }
    }

    // Validate aps-environment matches distribution channel (even if app entitlements weren't supplied)
    if let Some(prof_aps) = profile.aps_environment.as_deref() {
        if expected_channel.is_distribution() && prof_aps == "development" {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Error,
                "aps_environment_channel_mismatch",
                Some("ITMS-90046"),
                tgt_name,
                format!(
                    "ITMS-90046: '{}' profile '{}' cannot set aps-environment='development' (expected 'production')",
                    expected_channel.as_str(),
                    profile.name
                ),
            );
        } else if expected_channel == DistributionChannel::Development && prof_aps == "production" {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Error,
                "aps_environment_channel_mismatch",
                Some("ITMS-90046"),
                tgt_name,
                format!(
                    "Development profile '{}' should not set aps-environment='production'",
                    profile.name
                ),
            );
        }
    }

    // Associated Domains (`com.apple.developer.associated-domains`)
    let mut all_req_domains: BTreeSet<String> =
        target.required_associated_domains.iter().cloned().collect();
    if let Some(ent) = app_ent {
        for d in extract_string_array(ent.get("com.apple.developer.associated-domains")) {
            all_req_domains.insert(d);
        }
    }
    if !all_req_domains.is_empty() {
        let prof_allows_wildcard_domains = profile
            .entitlements
            .get("com.apple.developer.associated-domains")
            .and_then(PlistValue::as_str)
            == Some("*")
            || profile.associated_domains.iter().any(|d| d == "*");
        if !prof_allows_wildcard_domains && profile.associated_domains.is_empty() {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Error,
                "missing_associated_domains_entitlement",
                Some("ITMS-90046"),
                tgt_name,
                format!(
                    "ITMS-90046: app requires com.apple.developer.associated-domains {:?}, which is not enabled in profile '{}'",
                    all_req_domains, profile.name
                ),
            );
        } else if !prof_allows_wildcard_domains {
            for domain in &all_req_domains {
                let allowed = profile
                    .associated_domains
                    .iter()
                    .any(|p| associated_domain_allowed(p, domain));
                if !allowed {
                    push_issue(
                        &mut errors,
                        &mut warnings,
                        SigningMatrixSeverity::Error,
                        "associated_domain_not_in_profile",
                        Some("ITMS-90046"),
                        tgt_name,
                        format!(
                            "ITMS-90046: associated domain '{domain}' is not allowed by profile '{}' ({:?})",
                            profile.name, profile.associated_domains
                        ),
                    );
                }
            }
        }
    }

    // Application Groups (`com.apple.security.application-groups`)
    let mut all_req_groups: BTreeSet<String> = target.required_app_groups.iter().cloned().collect();
    if let Some(ent) = app_ent {
        for g in extract_string_array(ent.get("com.apple.security.application-groups")) {
            all_req_groups.insert(g);
        }
    }
    if !all_req_groups.is_empty() {
        let allows_any = profile.application_groups.iter().any(|g| g == "*");
        if !allows_any && profile.application_groups.is_empty() {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Error,
                "missing_app_group_entitlement",
                Some("ITMS-90046"),
                tgt_name,
                format!(
                    "ITMS-90046: app requires com.apple.security.application-groups {:?}, which is not enabled in profile '{}'",
                    all_req_groups, profile.name
                ),
            );
        } else if !allows_any {
            for grp in &all_req_groups {
                if !profile.application_groups.iter().any(|g| g == grp) {
                    push_issue(
                        &mut errors,
                        &mut warnings,
                        SigningMatrixSeverity::Error,
                        "app_group_not_in_profile",
                        Some("ITMS-90046"),
                        tgt_name,
                        format!(
                            "ITMS-90046: application group '{grp}' is not provisioned in profile '{}' (allowed: {:?})",
                            profile.name, profile.application_groups
                        ),
                    );
                }
            }
        }
    }

    // Keychain Access Groups (`keychain-access-groups`)
    let mut all_req_keychain: BTreeSet<String> =
        target.required_keychain_groups.iter().cloned().collect();
    if let Some(ent) = app_ent {
        for k in extract_string_array(ent.get("keychain-access-groups")) {
            all_req_keychain.insert(k);
        }
    }
    if !all_req_keychain.is_empty() {
        if profile.keychain_access_groups.is_empty() {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Error,
                "missing_keychain_access_groups",
                Some("ITMS-90046"),
                tgt_name,
                format!(
                    "ITMS-90046: app requests keychain-access-groups {:?}, absent in profile '{}'",
                    all_req_keychain, profile.name
                ),
            );
        } else {
            for raw_kag in &all_req_keychain {
                let resolved =
                    expand_entitlement_vars(raw_kag, effective_prefix, target.bundle_id.as_deref());
                let matched = profile
                    .keychain_access_groups
                    .iter()
                    .any(|pat| bundle_id_matches_pattern(pat, &resolved));
                if !matched {
                    push_issue(
                        &mut errors,
                        &mut warnings,
                        SigningMatrixSeverity::Error,
                        "keychain_access_group_mismatch",
                        Some("ITMS-90046"),
                        tgt_name,
                        format!(
                            "ITMS-90046: keychain-access-group '{raw_kag}' (resolved: '{resolved}') is not matched by profile '{}' patterns {:?}",
                            profile.name, profile.keychain_access_groups
                        ),
                    );
                }
            }
        }
    }

    // Check any other app entitlements against profile
    if let Some(ent) = app_ent {
        for (key, req_val) in ent {
            if matches!(
                key.as_str(),
                "application-identifier"
                    | "com.apple.developer.team-identifier"
                    | "aps-environment"
                    | "get-task-allow"
                    | "beta-reports-active"
                    | "com.apple.developer.associated-domains"
                    | "com.apple.security.application-groups"
                    | "keychain-access-groups"
            ) {
                continue;
            }
            match profile.entitlements.get(key) {
                None => {
                    push_issue(
                        &mut errors,
                        &mut warnings,
                        SigningMatrixSeverity::Error,
                        "entitlement_not_in_profile",
                        Some("ITMS-90046"),
                        tgt_name,
                        format!(
                            "ITMS-90046: entitlement '{key}' requested by app is missing from profile '{}'",
                            profile.name
                        ),
                    );
                }
                Some(allowed_val) if allowed_val.as_str() != Some("*") => {
                    if let (PlistValue::Array(req_arr), PlistValue::Array(prof_arr)) =
                        (req_val, allowed_val)
                    {
                        let allows_any = prof_arr.iter().any(|v| v.as_str() == Some("*"));
                        if !allows_any {
                            for item in req_arr {
                                if !prof_arr.contains(item) {
                                    push_issue(
                                        &mut errors,
                                        &mut warnings,
                                        SigningMatrixSeverity::Error,
                                        "entitlement_value_not_in_profile",
                                        Some("ITMS-90046"),
                                        tgt_name,
                                        format!(
                                            "ITMS-90046: value {:?} for entitlement '{key}' is not permitted by profile '{}'",
                                            item, profile.name
                                        ),
                                    );
                                }
                            }
                        }
                    }
                }
                Some(_) => {}
            }
        }
    }

    // 6. Provisioned Device UDIDs (Ad-Hoc & Development)
    let mut missing_device_udids = Vec::new();
    if matches!(
        expected_channel,
        DistributionChannel::AdHoc | DistributionChannel::Development
    ) {
        if profile.provisioned_devices.is_empty() {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Error,
                "missing_provisioned_devices_list",
                None,
                tgt_name,
                format!(
                    "'{}' profile '{}' contains zero ProvisionedDevices UDIDs",
                    expected_channel.as_str(),
                    profile.name
                ),
            );
        }
        let provisioned_norm: BTreeSet<String> = profile
            .provisioned_devices
            .iter()
            .map(|u| normalize_udid(u))
            .collect();
        let mut req_sorted: BTreeSet<String> = BTreeSet::new();
        for udid in &target.required_devices {
            let trimmed = udid.trim();
            if !trimmed.is_empty() {
                req_sorted.insert(trimmed.to_string());
            }
        }
        for udid in req_sorted {
            if !provisioned_norm.contains(&normalize_udid(&udid)) {
                missing_device_udids.push(udid.clone());
                push_issue(
                    &mut errors,
                    &mut warnings,
                    SigningMatrixSeverity::Error,
                    "missing_device_udid",
                    None,
                    tgt_name,
                    format!(
                        "required device UDID '{udid}' is not present in profile '{}' ProvisionedDevices ({} registered)",
                        profile.name,
                        profile.provisioned_devices.len()
                    ),
                );
            }
        }
    }

    // 7. Embedded X.509 DeveloperCertificates Thumbprints, Validity & Channel Alignment
    let mut matched_cert_thumbprints = Vec::new();
    if profile.developer_certificates.is_empty() {
        push_issue(
            &mut errors,
            &mut warnings,
            SigningMatrixSeverity::Error,
            "missing_developer_certificates",
            Some("ITMS-90161"),
            tgt_name,
            format!(
                "provisioning profile '{}' contains no embedded DeveloperCertificates",
                profile.name
            ),
        );
    } else {
        let mut valid_unexpired_certs = 0usize;
        let mut expired_certs = 0usize;
        let expected_fp = target
            .expected_cert_thumbprint
            .as_deref()
            .map(normalize_thumbprint)
            .filter(|s| !s.is_empty());

        for cert in &profile.developer_certificates {
            if !cert.valid_x509 {
                push_issue(
                    &mut errors,
                    &mut warnings,
                    SigningMatrixSeverity::Error,
                    "developer_cert_parse_error",
                    None,
                    tgt_name,
                    format!(
                        "DeveloperCertificates[{}] in profile '{}' is not a valid X.509 DER certificate: {}",
                        cert.index,
                        profile.name,
                        cert.parse_error.as_deref().unwrap_or("decode failed")
                    ),
                );
                continue;
            }

            if let Some(ref want) = expected_fp {
                if cert.sha256_thumbprint == *want || cert.sha1_thumbprint == *want {
                    matched_cert_thumbprints.push(cert.sha256_thumbprint.clone());
                }
            }

            let is_expired = cert.not_after_unix.is_some_and(|exp| target.now_unix > exp);
            let is_not_yet = cert.not_before_unix.is_some_and(|nb| target.now_unix < nb);

            if is_expired || is_not_yet {
                expired_certs += 1;
            } else {
                valid_unexpired_certs += 1;
                if let Some(exp) = cert.not_after_unix {
                    let warn_window_secs =
                        i64::from(target.expiry_warning_days).saturating_mul(86_400);
                    if warn_window_secs > 0
                        && exp.saturating_sub(target.now_unix) <= warn_window_secs
                    {
                        push_issue(
                            &mut errors,
                            &mut warnings,
                            SigningMatrixSeverity::Warning,
                            "developer_cert_expiring_soon",
                            None,
                            tgt_name,
                            format!(
                                "embedded certificate '{}' (SHA-1 {}) expires on {}",
                                cert.subject_cn.as_deref().unwrap_or("<unknown>"),
                                cert.sha1_thumbprint,
                                cert.not_after.as_deref().unwrap_or("unknown")
                            ),
                        );
                    }
                }
            }

            if let Some(ref cn) = cert.subject_cn {
                let is_dist_cert = cn.starts_with("Apple Distribution")
                    || cn.starts_with("iPhone Distribution")
                    || cn.starts_with("Mac Installer Distribution");
                let is_dev_cert =
                    cn.starts_with("Apple Development") || cn.starts_with("iPhone Developer");

                if is_dev_cert && expected_channel.is_distribution() {
                    push_issue(
                        &mut errors,
                        &mut warnings,
                        SigningMatrixSeverity::Error,
                        "developer_cert_channel_mismatch",
                        Some("ITMS-90161"),
                        tgt_name,
                        format!(
                            "development certificate '{cn}' cannot sign a '{}' build",
                            expected_channel.as_str()
                        ),
                    );
                }
                if is_dist_cert && expected_channel == DistributionChannel::Development {
                    push_issue(
                        &mut errors,
                        &mut warnings,
                        SigningMatrixSeverity::Error,
                        "developer_cert_channel_mismatch",
                        None,
                        tgt_name,
                        format!(
                            "distribution certificate '{cn}' cannot be used with a Development profile"
                        ),
                    );
                }
            }

            if let Some(ref cert_ou) = cert.subject_ou {
                if !profile.team_identifier.is_empty() && !profile.team_identifier.contains(cert_ou)
                {
                    push_issue(
                        &mut errors,
                        &mut warnings,
                        SigningMatrixSeverity::Error,
                        "developer_cert_team_mismatch",
                        Some("ITMS-90046"),
                        tgt_name,
                        format!(
                            "embedded certificate OU '{cert_ou}' does not match profile TeamIdentifier {:?}",
                            profile.team_identifier
                        ),
                    );
                }
            }
        }

        if valid_unexpired_certs == 0 && expired_certs > 0 {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Error,
                "all_developer_certs_expired",
                Some("ITMS-90161"),
                tgt_name,
                format!(
                    "all {expired_certs} embedded DeveloperCertificates in profile '{}' are expired or not yet valid",
                    profile.name
                ),
            );
        } else if expired_certs > 0 {
            push_issue(
                &mut errors,
                &mut warnings,
                SigningMatrixSeverity::Warning,
                "some_developer_certs_expired",
                None,
                tgt_name,
                format!(
                    "{expired_certs} of {} embedded DeveloperCertificates in profile '{}' are expired",
                    profile.developer_certificates.len(),
                    profile.name
                ),
            );
        }

        if let Some(ref want) = expected_fp {
            if matched_cert_thumbprints.is_empty() {
                push_issue(
                    &mut errors,
                    &mut warnings,
                    SigningMatrixSeverity::Error,
                    "expected_cert_thumbprint_not_found",
                    Some("ITMS-90161"),
                    tgt_name,
                    format!(
                        "signing certificate thumbprint '{want}' was not found among {} embedded DeveloperCertificates in profile '{}'",
                        profile.developer_certificates.len(),
                        profile.name
                    ),
                );
            }
        }
    }

    SigningMatrixReport {
        valid: errors.is_empty(),
        target_channel: expected_channel,
        profile: profile.clone(),
        bundle_id_matched,
        team_id_matched,
        matched_cert_thumbprints,
        missing_device_udids,
        errors,
        warnings,
    }
}

/// Extract `CFBundleIdentifier` from an XML or binary `bplist00` `Info.plist`.
pub fn extract_bundle_id_from_info_plist(bytes: &[u8]) -> Result<Option<String>, FastlaneError> {
    let (_, val) = parse_plist_bytes(bytes)?;
    Ok(val
        .as_dict()
        .and_then(|d| d.get("CFBundleIdentifier"))
        .and_then(PlistValue::as_str)
        .map(String::from))
}

/// Populate `SigningMatrixTarget` defaults (`bundle_id`, `team_id`, `app_entitlements`, `target_name`)
/// from an inspected `XcarchiveReport` without overriding any fields already explicitly set on `base`.
pub fn enrich_signing_target_from_xcarchive(
    base: &SigningMatrixTarget,
    xcarchive: &XcarchiveReport,
) -> SigningMatrixTarget {
    let mut out = base.clone();
    if out.bundle_id.is_none() {
        out.bundle_id = xcarchive
            .app
            .bundle_identifier
            .clone()
            .or_else(|| xcarchive.root_info.bundle_identifier.clone());
    }
    if out.team_id.is_none() {
        out.team_id = xcarchive
            .app
            .entitlements
            .team_identifier
            .clone()
            .or_else(|| xcarchive.root_info.team.clone());
    }
    if out.target_name.is_none() {
        out.target_name = Some(xcarchive.app.bundle_name.clone());
    }
    if out.app_entitlements.is_none() {
        let mut ent = BTreeMap::new();
        if let Some(ref aid) = xcarchive.app.entitlements.application_identifier {
            ent.insert(
                "application-identifier".to_string(),
                PlistValue::String(aid.clone()),
            );
        }
        if let Some(ref tid) = xcarchive.app.entitlements.team_identifier {
            ent.insert(
                "com.apple.developer.team-identifier".to_string(),
                PlistValue::String(tid.clone()),
            );
        }
        if let Some(ref aps) = xcarchive.app.entitlements.aps_environment {
            ent.insert(
                "aps-environment".to_string(),
                PlistValue::String(aps.clone()),
            );
        }
        if let Some(gta) = xcarchive.app.entitlements.get_task_allow {
            ent.insert("get-task-allow".to_string(), PlistValue::Bool(gta));
        }
        if !xcarchive.app.entitlements.app_groups.is_empty() {
            ent.insert(
                "com.apple.security.application-groups".to_string(),
                PlistValue::Array(
                    xcarchive
                        .app
                        .entitlements
                        .app_groups
                        .iter()
                        .cloned()
                        .map(PlistValue::String)
                        .collect(),
                ),
            );
        }
        if !xcarchive.app.entitlements.associated_domains.is_empty() {
            ent.insert(
                "com.apple.developer.associated-domains".to_string(),
                PlistValue::Array(
                    xcarchive
                        .app
                        .entitlements
                        .associated_domains
                        .iter()
                        .cloned()
                        .map(PlistValue::String)
                        .collect(),
                ),
            );
        }
        if !ent.is_empty() {
            out.app_entitlements = Some(ent);
        }
    }
    out
}

/// Cross-verify a `.mobileprovision` (explicit bytes or embedded inside the `.xcarchive`) against
/// an in-memory `.xcarchive` file map and target signing policy.
pub fn validate_xcarchive_map_signing(
    xcarchive_files: &BTreeMap<String, Vec<u8>>,
    explicit_profile_bytes: Option<&[u8]>,
    base_target: &SigningMatrixTarget,
) -> Result<SigningMatrixReport, FastlaneError> {
    let xc_opts = XcarchiveOptions {
        require_app_privacy_manifest: false,
        require_appex_privacy_manifest: false,
        require_dsym_match: false,
        allow_get_task_allow: true,
    };
    let xc_report = inspect_xcarchive_map(xcarchive_files, &xc_opts)?;
    let profile_bytes: &[u8] = match explicit_profile_bytes {
        Some(b) => b,
        None => {
            let embedded_path = format!("{}/embedded.mobileprovision", xc_report.app.bundle_path);
            xcarchive_files
                .get(&embedded_path)
                .map(Vec::as_slice)
                .ok_or_else(|| FastlaneError::ProvisioningProfileError {
                    message: format!(
                        "no --profile provided and '{embedded_path}' not found inside .xcarchive"
                    ),
                })?
        }
    };
    let profile = parse_mobileprovision_cms(profile_bytes)?;
    let mut target = enrich_signing_target_from_xcarchive(base_target, &xc_report);

    // If an explicit .xcent or .entitlements exists in the .app bundle, parse full entitlements map
    // so keychain-access-groups & custom capabilities are also verified.
    let xcent_path = format!(
        "{}/archived-expanded-entitlements.xcent",
        xc_report.app.bundle_path
    );
    if base_target.app_entitlements.is_none() {
        if let Some(xcent_bytes) = xcarchive_files.get(&xcent_path) {
            if let Ok(full_ent) = parse_entitlements_bytes(xcent_bytes) {
                target.app_entitlements = Some(full_ent);
            }
        }
    }

    Ok(validate_signing_matrix(&profile, &target))
}

/// Cross-verify signing from disk paths (`.mobileprovision`, optional `.xcarchive` dir or `.zip`,
/// optional `Info.plist`, optional `.entitlements`/`.xcent`).
pub fn validate_signing_paths(
    profile_path: Option<&Path>,
    xcarchive_path: Option<&Path>,
    info_plist_path: Option<&Path>,
    entitlements_path: Option<&Path>,
    base_target: &SigningMatrixTarget,
) -> Result<SigningMatrixReport, FastlaneError> {
    let mut target = base_target.clone();
    let mut embedded_profile_bytes: Option<Vec<u8>> = None;

    if let Some(xc_path) = xcarchive_path {
        let xc_opts = XcarchiveOptions {
            require_app_privacy_manifest: false,
            require_appex_privacy_manifest: false,
            require_dsym_match: false,
            allow_get_task_allow: true,
        };
        let xc_report = if xc_path.is_dir() {
            let rep = inspect_xcarchive_dir(xc_path, &xc_opts)?;
            if profile_path.is_none() {
                let emb = xc_path
                    .join(&rep.app.bundle_path)
                    .join("embedded.mobileprovision");
                if emb.is_file() {
                    embedded_profile_bytes = Some(fs::read(&emb)?);
                }
            }
            if entitlements_path.is_none() && target.app_entitlements.is_none() {
                let xcent = xc_path
                    .join(&rep.app.bundle_path)
                    .join("archived-expanded-entitlements.xcent");
                if xcent.is_file() {
                    let bytes = fs::read(&xcent)?;
                    if let Ok(ent) = parse_entitlements_bytes(&bytes) {
                        target.app_entitlements = Some(ent);
                    }
                }
            }
            rep
        } else {
            let zip_bytes = fs::read(xc_path)?;
            let rep = inspect_xcarchive_zip_bytes(&zip_bytes, ZipLimits::default(), &xc_opts)?;
            if profile_path.is_none()
                || (entitlements_path.is_none() && target.app_entitlements.is_none())
            {
                if let Ok(zip) = SafeZipArchive::open(&zip_bytes, ZipLimits::default()) {
                    let emb_suffix = format!("{}/embedded.mobileprovision", rep.app.bundle_path);
                    let xcent_suffix = format!(
                        "{}/archived-expanded-entitlements.xcent",
                        rep.app.bundle_path
                    );
                    for entry in zip.entries() {
                        if profile_path.is_none()
                            && embedded_profile_bytes.is_none()
                            && (entry.name == emb_suffix
                                || entry.name.ends_with(&format!("/{emb_suffix}")))
                        {
                            if let Ok(bytes) = zip.read_entry(&entry.name) {
                                embedded_profile_bytes = Some(bytes);
                            }
                        }
                        if entitlements_path.is_none()
                            && target.app_entitlements.is_none()
                            && (entry.name == xcent_suffix
                                || entry.name.ends_with(&format!("/{xcent_suffix}")))
                        {
                            if let Ok(bytes) = zip.read_entry(&entry.name) {
                                if let Ok(ent) = parse_entitlements_bytes(&bytes) {
                                    target.app_entitlements = Some(ent);
                                }
                            }
                        }
                    }
                }
            }
            rep
        };
        target = enrich_signing_target_from_xcarchive(&target, &xc_report);
    }

    if let Some(plist_path) = info_plist_path {
        let plist_bytes = fs::read(plist_path)?;
        if let Some(bid) = extract_bundle_id_from_info_plist(&plist_bytes)? {
            if target.bundle_id.is_none() {
                target.bundle_id = Some(bid);
            }
        }
    }

    if let Some(ent_path) = entitlements_path {
        let ent_bytes = fs::read(ent_path)?;
        let ent = parse_entitlements_bytes(&ent_bytes)?;
        target.app_entitlements = Some(ent);
    }

    let profile_bytes = match profile_path {
        Some(p) => fs::read(p)?,
        None => embedded_profile_bytes.ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "missing provisioning profile: pass --profile <path> or --xcarchive with embedded.mobileprovision".to_string(),
        })?,
    };
    let profile = parse_mobileprovision_cms(&profile_bytes)?;
    Ok(validate_signing_matrix(&profile, &target))
}

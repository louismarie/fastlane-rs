use crate::bplist::{parse_plist_bytes, PlistFormat};
use crate::error::FastlaneError;
use crate::match_vault::PlistValue;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Official Xcode `ExportOptions.plist` export methods.
pub const VALID_EXPORT_METHODS: &[&str] = &[
    "app-store-connect",
    "app-store",
    "ad-hoc",
    "development",
    "enterprise",
    "release-testing",
    "debugging",
    "validation",
    "package",
    "developer-id",
    "mac-application",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ExportOptionsSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExportOptionsIssue {
    pub severity: ExportOptionsSeverity,
    pub code: String,
    pub message: String,
}

/// Structured representation of Xcode's `ExportOptions.plist` used by `xcodebuild -exportArchive` / `gym`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExportOptions {
    pub method: Option<String>,
    pub team_id: Option<String>,
    pub signing_style: Option<String>,
    pub signing_certificate: Option<String>,
    #[serde(default)]
    pub provisioning_profiles: BTreeMap<String, String>,
    pub strip_swift_symbols: Option<bool>,
    pub upload_symbols: Option<bool>,
    pub compile_bitcode: Option<bool>,
    pub destination: Option<String>,
    pub thinning: Option<String>,
    pub manage_app_version_and_build_number: Option<bool>,
    pub testflight_internal_testing_only: Option<bool>,
    pub icloud_container_environment: Option<String>,
    #[serde(default)]
    pub extra: BTreeMap<String, PlistValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExportOptionsReport {
    pub valid: bool,
    pub format: PlistFormat,
    pub options: ExportOptions,
    pub issues: Vec<ExportOptionsIssue>,
}

/// Parse & validate an `ExportOptions.plist` from raw XML or `bplist00` bytes.
pub fn parse_export_options_plist_bytes(
    bytes: &[u8],
) -> Result<ExportOptionsReport, FastlaneError> {
    let (format, root) = parse_plist_bytes(bytes)?;
    let dict = root.as_dict().ok_or_else(|| FastlaneError::PlistError {
        message: "ExportOptions.plist root must be a dictionary".to_string(),
    })?;

    let mut opts = ExportOptions::default();
    let mut issues = Vec::new();

    for (k, v) in dict {
        match k.as_str() {
            "method" => match v {
                PlistValue::String(s) => opts.method = Some(s.trim().to_string()),
                _ => issues.push(ExportOptionsIssue {
                    severity: ExportOptionsSeverity::Error,
                    code: "EXPORT_OPTIONS_INVALID_METHOD_TYPE".to_string(),
                    message: "ExportOptions.plist 'method' must be a string".to_string(),
                }),
            },
            "teamID" => match v {
                PlistValue::String(s) => opts.team_id = Some(s.trim().to_string()),
                _ => issues.push(ExportOptionsIssue {
                    severity: ExportOptionsSeverity::Error,
                    code: "EXPORT_OPTIONS_INVALID_TEAM_ID_TYPE".to_string(),
                    message: "ExportOptions.plist 'teamID' must be a string".to_string(),
                }),
            },
            "signingStyle" => match v {
                PlistValue::String(s) => opts.signing_style = Some(s.trim().to_string()),
                _ => issues.push(ExportOptionsIssue {
                    severity: ExportOptionsSeverity::Error,
                    code: "EXPORT_OPTIONS_INVALID_SIGNING_STYLE_TYPE".to_string(),
                    message: "ExportOptions.plist 'signingStyle' must be a string".to_string(),
                }),
            },
            "signingCertificate" => {
                opts.signing_certificate = v.as_str().map(|s| s.trim().to_string());
            }
            "provisioningProfiles" => match v.as_dict() {
                Some(profs) => {
                    for (bundle_id, prof_val) in profs {
                        if let Some(prof_name) = prof_val.as_str() {
                            opts.provisioning_profiles
                                .insert(bundle_id.clone(), prof_name.to_string());
                        } else {
                            issues.push(ExportOptionsIssue {
                                severity: ExportOptionsSeverity::Error,
                                code: "EXPORT_OPTIONS_INVALID_PROFILE_VALUE".to_string(),
                                message: format!(
                                    "provisioningProfiles['{bundle_id}'] must be a string profile name or UUID"
                                ),
                            });
                        }
                    }
                }
                None => issues.push(ExportOptionsIssue {
                    severity: ExportOptionsSeverity::Error,
                    code: "EXPORT_OPTIONS_INVALID_PROFILES_TYPE".to_string(),
                    message: "ExportOptions.plist 'provisioningProfiles' must be a dictionary"
                        .to_string(),
                }),
            },
            "stripSwiftSymbols" => opts.strip_swift_symbols = v.as_bool(),
            "uploadSymbols" => opts.upload_symbols = v.as_bool(),
            "compileBitcode" => opts.compile_bitcode = v.as_bool(),
            "destination" => opts.destination = v.as_str().map(|s| s.trim().to_string()),
            "thinning" => opts.thinning = v.as_str().map(|s| s.trim().to_string()),
            "manageAppVersionAndBuildNumber" => {
                opts.manage_app_version_and_build_number = v.as_bool();
            }
            "testFlightInternalTestingOnly" => {
                opts.testflight_internal_testing_only = v.as_bool();
            }
            "iCloudContainerEnvironment" => {
                opts.icloud_container_environment = v.as_str().map(|s| s.trim().to_string());
            }
            other => {
                opts.extra.insert(other.to_string(), v.clone());
            }
        }
    }

    issues.extend(validate_export_options(&opts));
    let valid = !issues
        .iter()
        .any(|i| i.severity == ExportOptionsSeverity::Error);

    Ok(ExportOptionsReport {
        valid,
        format,
        options: opts,
        issues,
    })
}

/// Parse & validate an `ExportOptions.plist` file on disk.
pub fn parse_export_options_plist_file(path: &Path) -> Result<ExportOptionsReport, FastlaneError> {
    let bytes = fs::read(path)?;
    parse_export_options_plist_bytes(&bytes)
}

/// Validate structured `ExportOptions` against Xcode & App Store Connect export rules.
pub fn validate_export_options(opts: &ExportOptions) -> Vec<ExportOptionsIssue> {
    let mut issues = Vec::new();

    match opts.method.as_deref() {
        None | Some("") => {
            issues.push(ExportOptionsIssue {
                severity: ExportOptionsSeverity::Error,
                code: "EXPORT_OPTIONS_MISSING_METHOD".to_string(),
                message: "ExportOptions.plist is missing required 'method' key".to_string(),
            });
        }
        Some(m) if !VALID_EXPORT_METHODS.contains(&m) => {
            issues.push(ExportOptionsIssue {
                severity: ExportOptionsSeverity::Error,
                code: "EXPORT_OPTIONS_INVALID_METHOD".to_string(),
                message: format!(
                    "unsupported export method '{m}'; expected one of: {}",
                    VALID_EXPORT_METHODS.join(", ")
                ),
            });
        }
        Some("app-store") => {
            issues.push(ExportOptionsIssue {
                severity: ExportOptionsSeverity::Warning,
                code: "EXPORT_OPTIONS_LEGACY_METHOD".to_string(),
                message: "export method 'app-store' is deprecated in Xcode 15.4+; prefer 'app-store-connect'".to_string(),
            });
        }
        _ => {}
    }

    if let Some(ref style) = opts.signing_style {
        if style != "automatic" && style != "manual" {
            issues.push(ExportOptionsIssue {
                severity: ExportOptionsSeverity::Error,
                code: "EXPORT_OPTIONS_INVALID_SIGNING_STYLE".to_string(),
                message: format!(
                    "invalid signingStyle '{style}'; expected 'automatic' or 'manual'"
                ),
            });
        }
        if style == "manual" && opts.provisioning_profiles.is_empty() {
            issues.push(ExportOptionsIssue {
                severity: ExportOptionsSeverity::Error,
                code: "EXPORT_OPTIONS_MANUAL_MISSING_PROFILES".to_string(),
                message: "signingStyle is 'manual' but provisioningProfiles map is empty"
                    .to_string(),
            });
        }
    }

    if opts.team_id.as_deref().unwrap_or("").is_empty() {
        if opts.signing_style.as_deref() == Some("manual")
            || matches!(
                opts.method.as_deref(),
                Some("app-store-connect" | "app-store" | "ad-hoc" | "enterprise")
            )
        {
            issues.push(ExportOptionsIssue {
                severity: ExportOptionsSeverity::Error,
                code: "EXPORT_OPTIONS_MISSING_TEAM_ID".to_string(),
                message: "ExportOptions.plist is missing 'teamID' for distribution export"
                    .to_string(),
            });
        }
    } else if let Some(ref tid) = opts.team_id {
        if tid.len() != 10 || !tid.bytes().all(|b| b.is_ascii_alphanumeric()) {
            issues.push(ExportOptionsIssue {
                severity: ExportOptionsSeverity::Warning,
                code: "EXPORT_OPTIONS_UNUSUAL_TEAM_ID".to_string(),
                message: format!(
                    "teamID '{tid}' does not match standard 10-character Apple Developer Team ID format"
                ),
            });
        }
    }

    if opts.compile_bitcode == Some(true) {
        issues.push(ExportOptionsIssue {
            severity: ExportOptionsSeverity::Warning,
            code: "EXPORT_OPTIONS_BITCODE_DEPRECATED".to_string(),
            message: "compileBitcode=true is deprecated and ignored/rejected in Xcode 14+"
                .to_string(),
        });
    }

    if let Some(ref dest) = opts.destination {
        if dest != "export" && dest != "upload" {
            issues.push(ExportOptionsIssue {
                severity: ExportOptionsSeverity::Error,
                code: "EXPORT_OPTIONS_INVALID_DESTINATION".to_string(),
                message: format!("invalid destination '{dest}'; expected 'export' or 'upload'"),
            });
        }
    }

    issues
}

/// Deterministically generate a valid Apple XML `ExportOptions.plist` string with sorted keys.
pub fn generate_export_options_plist(opts: &ExportOptions) -> String {
    let mut entries: BTreeMap<String, PlistValue> = opts.extra.clone();

    if let Some(ref m) = opts.method {
        entries.insert("method".to_string(), PlistValue::String(m.clone()));
    }
    if let Some(ref tid) = opts.team_id {
        entries.insert("teamID".to_string(), PlistValue::String(tid.clone()));
    }
    if let Some(ref style) = opts.signing_style {
        entries.insert(
            "signingStyle".to_string(),
            PlistValue::String(style.clone()),
        );
    }
    if let Some(ref cert) = opts.signing_certificate {
        entries.insert(
            "signingCertificate".to_string(),
            PlistValue::String(cert.clone()),
        );
    }
    if !opts.provisioning_profiles.is_empty() {
        let mut pmap = BTreeMap::new();
        for (bundle_id, prof) in &opts.provisioning_profiles {
            pmap.insert(bundle_id.clone(), PlistValue::String(prof.clone()));
        }
        entries.insert("provisioningProfiles".to_string(), PlistValue::Dict(pmap));
    }
    if let Some(b) = opts.strip_swift_symbols {
        entries.insert("stripSwiftSymbols".to_string(), PlistValue::Bool(b));
    }
    if let Some(b) = opts.upload_symbols {
        entries.insert("uploadSymbols".to_string(), PlistValue::Bool(b));
    }
    if let Some(b) = opts.compile_bitcode {
        entries.insert("compileBitcode".to_string(), PlistValue::Bool(b));
    }
    if let Some(ref dest) = opts.destination {
        entries.insert("destination".to_string(), PlistValue::String(dest.clone()));
    }
    if let Some(ref thin) = opts.thinning {
        entries.insert("thinning".to_string(), PlistValue::String(thin.clone()));
    }
    if let Some(b) = opts.manage_app_version_and_build_number {
        entries.insert(
            "manageAppVersionAndBuildNumber".to_string(),
            PlistValue::Bool(b),
        );
    }
    if let Some(b) = opts.testflight_internal_testing_only {
        entries.insert(
            "testFlightInternalTestingOnly".to_string(),
            PlistValue::Bool(b),
        );
    }
    if let Some(ref icloud) = opts.icloud_container_environment {
        entries.insert(
            "iCloudContainerEnvironment".to_string(),
            PlistValue::String(icloud.clone()),
        );
    }

    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n",
    );
    write_plist_value_xml(&PlistValue::Dict(entries), 0, &mut out);
    out.push_str("</plist>\n");
    out
}

fn write_plist_value_xml(val: &PlistValue, indent: usize, out: &mut String) {
    let pad = "\t".repeat(indent);
    match val {
        PlistValue::String(s) => {
            out.push_str(&format!("{pad}<string>{}</string>\n", escape_xml(s)));
        }
        PlistValue::Integer(n) => {
            out.push_str(&format!("{pad}<integer>{n}</integer>\n"));
        }
        PlistValue::Real(r) => {
            out.push_str(&format!("{pad}<real>{}</real>\n", escape_xml(r)));
        }
        PlistValue::Bool(true) => {
            out.push_str(&format!("{pad}<true/>\n"));
        }
        PlistValue::Bool(false) => {
            out.push_str(&format!("{pad}<false/>\n"));
        }
        PlistValue::Date(d) => {
            out.push_str(&format!("{pad}<date>{}</date>\n", escape_xml(d)));
        }
        PlistValue::Data(b64) => {
            out.push_str(&format!("{pad}<data>{}</data>\n", escape_xml(b64)));
        }
        PlistValue::Array(items) => {
            if items.is_empty() {
                out.push_str(&format!("{pad}<array/>\n"));
            } else {
                out.push_str(&format!("{pad}<array>\n"));
                for item in items {
                    write_plist_value_xml(item, indent + 1, out);
                }
                out.push_str(&format!("{pad}</array>\n"));
            }
        }
        PlistValue::Dict(map) => {
            if map.is_empty() {
                out.push_str(&format!("{pad}<dict/>\n"));
            } else {
                out.push_str(&format!("{pad}<dict>\n"));
                let child_pad = "\t".repeat(indent + 1);
                for (k, v) in map {
                    out.push_str(&format!("{child_pad}<key>{}</key>\n", escape_xml(k)));
                    write_plist_value_xml(v, indent + 1, out);
                }
                out.push_str(&format!("{pad}</dict>\n"));
            }
        }
    }
}

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

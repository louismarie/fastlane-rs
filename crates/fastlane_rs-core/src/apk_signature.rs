use crate::crypto::{base64_encode, sha1, sha256};
use crate::error::FastlaneError;
use crate::zip::{SafeZipArchive, ZipLimits};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ApkIntegritySeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApkIntegrityIssue {
    pub severity: ApkIntegritySeverity,
    pub code: String,
    pub entry: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestSection {
    /// Raw exact bytes of this section including its trailing blank line separator (used for `.SF` hashing).
    #[serde(skip)]
    pub raw_bytes: Vec<u8>,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedJarManifest {
    pub main_section: ManifestSection,
    pub entries: BTreeMap<String, ManifestSection>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignatureFileVerification {
    pub sf_entry: String,
    pub cert_block_entry: Option<String>,
    pub manifest_digest_valid: bool,
    pub main_attributes_digest_valid: Option<bool>,
    pub verified_sf_entries: usize,
    pub mismatched_sf_entries: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApkManifestVerificationReport {
    pub valid: bool,
    pub has_manifest_mf: bool,
    pub has_apk_sig_block_v2: bool,
    pub verified_entries: usize,
    pub tampered_entries: Vec<String>,
    pub unsigned_entries: Vec<String>,
    pub missing_entries: Vec<String>,
    pub signature_files: Vec<SignatureFileVerification>,
    pub issues: Vec<ApkIntegrityIssue>,
}

/// Parse a JAR/APK `META-INF/MANIFEST.MF` or `META-INF/*.SF` file, properly unfolding
/// 72-byte continuation lines (`\r\n ` or `\n `) while retaining exact per-section raw bytes
/// for cryptographic `.SF` digest verification.
pub fn parse_jar_manifest(bytes: &[u8]) -> Result<ParsedJarManifest, FastlaneError> {
    if bytes.is_empty() {
        return Err(FastlaneError::ArchiveError {
            message: "empty JAR/APK manifest".to_string(),
        });
    }
    let sections = split_manifest_sections(bytes);
    let Some(first_raw) = sections.first() else {
        return Err(FastlaneError::ArchiveError {
            message: "JAR/APK manifest contains no main section".to_string(),
        });
    };
    let main_headers = parse_section_headers(first_raw)?;
    let main_section = ManifestSection {
        raw_bytes: first_raw.clone(),
        headers: main_headers,
    };

    let mut entries = BTreeMap::new();
    for raw in sections.into_iter().skip(1) {
        let headers = parse_section_headers(&raw)?;
        if headers.is_empty() {
            continue;
        }
        let Some(name) = headers.get("Name").cloned() else {
            return Err(FastlaneError::ArchiveError {
                message: "JAR/APK manifest entry section is missing 'Name' header".to_string(),
            });
        };
        entries.insert(
            name,
            ManifestSection {
                raw_bytes: raw,
                headers,
            },
        );
    }

    Ok(ParsedJarManifest {
        main_section,
        entries,
    })
}

/// Verify JAR/APK v1 `META-INF/MANIFEST.MF` and `META-INF/*.SF` SHA-256/SHA-1 entry digests
/// on a `.apk` or `.aab` archive file on disk.
pub fn verify_apk_manifest_file(
    path: &Path,
    limits: ZipLimits,
) -> Result<ApkManifestVerificationReport, FastlaneError> {
    let bytes = fs::read(path)?;
    verify_apk_manifest_bytes(&bytes, limits)
}

/// Verify JAR/APK v1 `META-INF/MANIFEST.MF` and `META-INF/*.SF` SHA-256/SHA-1 entry digests
/// on raw `.apk` / `.aab` ZIP archive bytes.
pub fn verify_apk_manifest_bytes(
    archive_bytes: &[u8],
    limits: ZipLimits,
) -> Result<ApkManifestVerificationReport, FastlaneError> {
    let zip = SafeZipArchive::open(archive_bytes, limits)?;
    verify_apk_manifest_zip(&zip)
}

/// Verify JAR/APK v1 `META-INF/MANIFEST.MF` and `META-INF/*.SF` SHA-256/SHA-1 entry digests
/// inside an already-opened `SafeZipArchive`.
pub fn verify_apk_manifest_zip(
    zip: &SafeZipArchive<'_>,
) -> Result<ApkManifestVerificationReport, FastlaneError> {
    let mut issues = Vec::new();
    let cd_off = zip.central_dir_offset();
    let has_apk_sig_block_v2 = cd_off >= 16
        && zip
            .raw_bytes()
            .get(cd_off - 16..cd_off)
            .is_some_and(|magic| magic == b"APK Sig Block 42");

    let manifest_entry_name = zip
        .entries()
        .iter()
        .find(|e| e.name.eq_ignore_ascii_case("META-INF/MANIFEST.MF"))
        .map(|e| e.name.clone());

    let Some(mf_name) = manifest_entry_name else {
        issues.push(ApkIntegrityIssue {
            severity: ApkIntegritySeverity::Error,
            code: "APK_MISSING_MANIFEST_MF".to_string(),
            entry: Some("META-INF/MANIFEST.MF".to_string()),
            message: "archive is missing META-INF/MANIFEST.MF".to_string(),
        });
        return Ok(ApkManifestVerificationReport {
            valid: false,
            has_manifest_mf: false,
            has_apk_sig_block_v2,
            verified_entries: 0,
            tampered_entries: Vec::new(),
            unsigned_entries: Vec::new(),
            missing_entries: Vec::new(),
            signature_files: Vec::new(),
            issues,
        });
    };

    let mf_raw = zip.read_entry(&mf_name)?;
    let parsed_mf = match parse_jar_manifest(&mf_raw) {
        Ok(m) => m,
        Err(err) => {
            issues.push(ApkIntegrityIssue {
                severity: ApkIntegritySeverity::Error,
                code: "APK_INVALID_MANIFEST_MF".to_string(),
                entry: Some(mf_name),
                message: format!("failed parsing META-INF/MANIFEST.MF: {err}"),
            });
            return Ok(ApkManifestVerificationReport {
                valid: false,
                has_manifest_mf: true,
                has_apk_sig_block_v2,
                verified_entries: 0,
                tampered_entries: Vec::new(),
                unsigned_entries: Vec::new(),
                missing_entries: Vec::new(),
                signature_files: Vec::new(),
                issues,
            });
        }
    };

    // Collect all ZIP entries (deterministic sorted order)
    let mut zip_entry_names = BTreeSet::new();
    let mut sf_entries = Vec::new();
    let mut cert_blocks = BTreeMap::new();

    for meta in zip.entries() {
        zip_entry_names.insert(meta.name.clone());
        if meta.name.starts_with("META-INF/") {
            let upper = meta.name.to_ascii_uppercase();
            if upper.ends_with(".SF") {
                sf_entries.push(meta.name.clone());
            } else if upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC") {
                if let Some(stem) = meta
                    .name
                    .strip_prefix("META-INF/")
                    .and_then(|s| s.rsplit_once('.'))
                    .map(|(st, _)| st.to_ascii_uppercase())
                {
                    cert_blocks.insert(stem, meta.name.clone());
                }
            }
        }
    }
    sf_entries.sort();

    // 1. Verify every non-META-INF file entry in ZIP against MANIFEST.MF
    let mut verified_entries = 0usize;
    let mut tampered_entries = Vec::new();
    let mut unsigned_entries = Vec::new();
    let mut missing_entries = Vec::new();

    for name in &zip_entry_names {
        if is_jar_signing_metadata_entry(name) || name.ends_with('/') {
            continue;
        }
        let Some(section) = parsed_mf.entries.get(name) else {
            unsigned_entries.push(name.clone());
            issues.push(ApkIntegrityIssue {
                severity: ApkIntegritySeverity::Error,
                code: "APK_UNSIGNED_ENTRY".to_string(),
                entry: Some(name.clone()),
                message: format!("archive entry '{name}' is not listed in META-INF/MANIFEST.MF"),
            });
            continue;
        };

        let content = zip.read_entry(name)?;
        match verify_section_digests(&section.headers, &content) {
            DigestCheck::Valid => {
                verified_entries += 1;
            }
            DigestCheck::MissingDigest => {
                unsigned_entries.push(name.clone());
                issues.push(ApkIntegrityIssue {
                    severity: ApkIntegritySeverity::Error,
                    code: "APK_ENTRY_MISSING_DIGEST".to_string(),
                    entry: Some(name.clone()),
                    message: format!(
                        "MANIFEST.MF section for '{name}' contains no supported SHA-256/SHA-1 digest"
                    ),
                });
            }
            DigestCheck::Mismatch {
                algorithm,
                expected,
                actual,
            } => {
                tampered_entries.push(name.clone());
                issues.push(ApkIntegrityIssue {
                    severity: ApkIntegritySeverity::Error,
                    code: "APK_TAMPERED_ENTRY".to_string(),
                    entry: Some(name.clone()),
                    message: format!(
                        "digest mismatch ({algorithm}) for '{name}': expected {expected}, computed {actual}"
                    ),
                });
            }
        }
    }

    // 2. Check for entries declared in MANIFEST.MF that are missing from the ZIP
    for mf_entry in parsed_mf.entries.keys() {
        if !zip_entry_names.contains(mf_entry) {
            missing_entries.push(mf_entry.clone());
            issues.push(ApkIntegrityIssue {
                severity: ApkIntegritySeverity::Error,
                code: "APK_MISSING_SIGNED_ENTRY".to_string(),
                entry: Some(mf_entry.clone()),
                message: format!(
                    "entry '{mf_entry}' is declared in META-INF/MANIFEST.MF but missing from archive"
                ),
            });
        }
    }

    // 3. Verify META-INF/*.SF signature files
    let mut signature_files = Vec::new();
    if sf_entries.is_empty() {
        issues.push(ApkIntegrityIssue {
            severity: ApkIntegritySeverity::Error,
            code: "APK_MISSING_SF_SIGNATURE".to_string(),
            entry: Some("META-INF/*.SF".to_string()),
            message: "archive contains META-INF/MANIFEST.MF but no META-INF/*.SF signature file"
                .to_string(),
        });
    }

    for sf_name in sf_entries {
        let stem = sf_name
            .strip_prefix("META-INF/")
            .and_then(|s| s.rsplit_once('.'))
            .map(|(st, _)| st.to_ascii_uppercase())
            .unwrap_or_default();
        let cert_block_entry = cert_blocks.get(&stem).cloned();
        if cert_block_entry.is_none() {
            issues.push(ApkIntegrityIssue {
                severity: ApkIntegritySeverity::Error,
                code: "APK_MISSING_CERT_BLOCK".to_string(),
                entry: Some(sf_name.clone()),
                message: format!(
                    "signature file '{sf_name}' has no matching META-INF/{stem}.RSA/.DSA/.EC certificate block"
                ),
            });
        }

        let sf_raw = zip.read_entry(&sf_name)?;
        let parsed_sf = match parse_jar_manifest(&sf_raw) {
            Ok(sf) => sf,
            Err(err) => {
                issues.push(ApkIntegrityIssue {
                    severity: ApkIntegritySeverity::Error,
                    code: "APK_INVALID_SF_FILE".to_string(),
                    entry: Some(sf_name.clone()),
                    message: format!("failed parsing signature file '{sf_name}': {err}"),
                });
                signature_files.push(SignatureFileVerification {
                    sf_entry: sf_name,
                    cert_block_entry,
                    manifest_digest_valid: false,
                    main_attributes_digest_valid: None,
                    verified_sf_entries: 0,
                    mismatched_sf_entries: Vec::new(),
                });
                continue;
            }
        };

        // Verify SHA-256-Digest-Manifest / SHA1-Digest-Manifest against full raw MANIFEST.MF
        let mf_check = verify_named_digest(
            &parsed_sf.main_section.headers,
            &mf_raw,
            &[
                ("SHA-256-Digest-Manifest", DigestAlg::Sha256),
                ("SHA-1-Digest-Manifest", DigestAlg::Sha1),
                ("SHA1-Digest-Manifest", DigestAlg::Sha1),
            ],
        );
        let manifest_digest_valid = match mf_check {
            DigestCheck::Valid => true,
            DigestCheck::MissingDigest => {
                issues.push(ApkIntegrityIssue {
                    severity: ApkIntegritySeverity::Error,
                    code: "APK_SF_MISSING_MANIFEST_DIGEST".to_string(),
                    entry: Some(sf_name.clone()),
                    message: format!(
                        "signature file '{sf_name}' missing SHA-256-Digest-Manifest / SHA1-Digest-Manifest"
                    ),
                });
                false
            }
            DigestCheck::Mismatch {
                algorithm,
                expected,
                actual,
            } => {
                issues.push(ApkIntegrityIssue {
                    severity: ApkIntegritySeverity::Error,
                    code: "APK_SF_MANIFEST_DIGEST_MISMATCH".to_string(),
                    entry: Some(sf_name.clone()),
                    message: format!(
                        "'{sf_name}' {algorithm} manifest digest mismatch (MANIFEST.MF tampered): expected {expected}, computed {actual}"
                    ),
                });
                false
            }
        };

        // Optional SHA-256-Digest-Manifest-Main-Attributes check
        let main_attr_check = verify_named_digest(
            &parsed_sf.main_section.headers,
            &parsed_mf.main_section.raw_bytes,
            &[
                ("SHA-256-Digest-Manifest-Main-Attributes", DigestAlg::Sha256),
                ("SHA-1-Digest-Manifest-Main-Attributes", DigestAlg::Sha1),
                ("SHA1-Digest-Manifest-Main-Attributes", DigestAlg::Sha1),
            ],
        );
        let main_attributes_digest_valid = match main_attr_check {
            DigestCheck::Valid => Some(true),
            DigestCheck::MissingDigest => None,
            DigestCheck::Mismatch {
                algorithm,
                expected,
                actual,
            } => {
                issues.push(ApkIntegrityIssue {
                    severity: ApkIntegritySeverity::Error,
                    code: "APK_SF_MAIN_ATTRS_MISMATCH".to_string(),
                    entry: Some(sf_name.clone()),
                    message: format!(
                        "'{sf_name}' {algorithm} main-attributes digest mismatch: expected {expected}, computed {actual}"
                    ),
                });
                Some(false)
            }
        };

        // Per-entry .SF digests against raw MANIFEST.MF sections
        let mut verified_sf_entries = 0usize;
        let mut mismatched_sf_entries = Vec::new();
        for (entry_name, sf_sec) in &parsed_sf.entries {
            let Some(mf_sec) = parsed_mf.entries.get(entry_name) else {
                mismatched_sf_entries.push(entry_name.clone());
                issues.push(ApkIntegrityIssue {
                    severity: ApkIntegritySeverity::Error,
                    code: "APK_SF_ENTRY_MISSING_IN_MANIFEST".to_string(),
                    entry: Some(entry_name.clone()),
                    message: format!(
                        "'{sf_name}' references '{entry_name}' which is absent from MANIFEST.MF"
                    ),
                });
                continue;
            };
            match verify_section_digests(&sf_sec.headers, &mf_sec.raw_bytes) {
                DigestCheck::Valid => {
                    verified_sf_entries += 1;
                }
                DigestCheck::MissingDigest => {
                    mismatched_sf_entries.push(entry_name.clone());
                    issues.push(ApkIntegrityIssue {
                        severity: ApkIntegritySeverity::Error,
                        code: "APK_SF_ENTRY_MISSING_DIGEST".to_string(),
                        entry: Some(entry_name.clone()),
                        message: format!(
                            "'{sf_name}' section for '{entry_name}' missing SHA-256/SHA-1 digest"
                        ),
                    });
                }
                DigestCheck::Mismatch {
                    algorithm,
                    expected,
                    actual,
                } => {
                    mismatched_sf_entries.push(entry_name.clone());
                    issues.push(ApkIntegrityIssue {
                        severity: ApkIntegritySeverity::Error,
                        code: "APK_SF_ENTRY_DIGEST_MISMATCH".to_string(),
                        entry: Some(entry_name.clone()),
                        message: format!(
                            "'{sf_name}' {algorithm} section digest mismatch for '{entry_name}': expected {expected}, computed {actual}"
                        ),
                    });
                }
            }
        }

        signature_files.push(SignatureFileVerification {
            sf_entry: sf_name,
            cert_block_entry,
            manifest_digest_valid,
            main_attributes_digest_valid,
            verified_sf_entries,
            mismatched_sf_entries,
        });
    }

    let valid = !issues
        .iter()
        .any(|i| i.severity == ApkIntegritySeverity::Error);

    Ok(ApkManifestVerificationReport {
        valid,
        has_manifest_mf: true,
        has_apk_sig_block_v2,
        verified_entries,
        tampered_entries,
        unsigned_entries,
        missing_entries,
        signature_files,
        issues,
    })
}

/// Build valid JAR/APK v1 `META-INF/MANIFEST.MF` and `META-INF/<SIGNER>.SF` bytes
/// using SHA-256 (or SHA-1 when `use_sha1` is true) with proper 72-byte JAR line folding.
pub fn build_jar_manifest_and_sf(entries: &[(&str, &[u8])], use_sha1: bool) -> (Vec<u8>, Vec<u8>) {
    let mut mf = String::new();
    let main_header = "Manifest-Version: 1.0\r\nCreated-By: fastlane-rs\r\n\r\n";
    mf.push_str(main_header);

    let mut section_bytes_list: Vec<(String, Vec<u8>)> = Vec::with_capacity(entries.len());
    for &(name, data) in entries {
        let mut sec = String::new();
        sec.push_str(&fold_jar_header("Name", name));
        if use_sha1 {
            let dig = base64_encode(&sha1(data));
            sec.push_str(&fold_jar_header("SHA1-Digest", &dig));
        } else {
            let dig = base64_encode(&sha256(data));
            sec.push_str(&fold_jar_header("SHA-256-Digest", &dig));
        }
        sec.push_str("\r\n");
        mf.push_str(&sec);
        section_bytes_list.push((name.to_string(), sec.into_bytes()));
    }

    let mf_bytes = mf.into_bytes();

    let mut sf = String::new();
    sf.push_str("Signature-Version: 1.0\r\n");
    sf.push_str("Created-By: fastlane-rs\r\n");
    if use_sha1 {
        let mf_dig = base64_encode(&sha1(&mf_bytes));
        let main_dig = base64_encode(&sha1(main_header.as_bytes()));
        sf.push_str(&fold_jar_header("SHA1-Digest-Manifest", &mf_dig));
        sf.push_str(&fold_jar_header(
            "SHA1-Digest-Manifest-Main-Attributes",
            &main_dig,
        ));
    } else {
        let mf_dig = base64_encode(&sha256(&mf_bytes));
        let main_dig = base64_encode(&sha256(main_header.as_bytes()));
        sf.push_str(&fold_jar_header("SHA-256-Digest-Manifest", &mf_dig));
        sf.push_str(&fold_jar_header(
            "SHA-256-Digest-Manifest-Main-Attributes",
            &main_dig,
        ));
    }
    sf.push_str("\r\n");

    for (name, sec_bytes) in &section_bytes_list {
        sf.push_str(&fold_jar_header("Name", name));
        if use_sha1 {
            let dig = base64_encode(&sha1(sec_bytes));
            sf.push_str(&fold_jar_header("SHA1-Digest", &dig));
        } else {
            let dig = base64_encode(&sha256(sec_bytes));
            sf.push_str(&fold_jar_header("SHA-256-Digest", &dig));
        }
        sf.push_str("\r\n");
    }

    (mf_bytes, sf.into_bytes())
}

fn fold_jar_header(key: &str, value: &str) -> String {
    let full = format!("{key}: {value}");
    let bytes = full.as_bytes();
    if bytes.len() <= 70 {
        return format!("{full}\r\n");
    }
    let mut out = String::new();
    let mut start = 0usize;
    let mut max_chunk = 70usize;
    while start < full.len() {
        let mut end = (start + max_chunk).min(full.len());
        while end > start && !full.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            break;
        }
        if start > 0 {
            out.push(' ');
        }
        if let Some(chunk) = full.get(start..end) {
            out.push_str(chunk);
        }
        out.push_str("\r\n");
        start = end;
        max_chunk = 69; // 1 leading space + 69 bytes = 70 bytes
    }
    out
}

fn is_jar_signing_metadata_entry(name: &str) -> bool {
    if !name.starts_with("META-INF/") {
        return false;
    }
    let rest = name.strip_prefix("META-INF/").unwrap_or("");
    if rest.contains('/') {
        return false;
    }
    let upper = rest.to_ascii_uppercase();
    upper == "MANIFEST.MF"
        || upper.ends_with(".SF")
        || upper.ends_with(".RSA")
        || upper.ends_with(".DSA")
        || upper.ends_with(".EC")
        || upper.starts_with("SIG-")
}

#[derive(Debug, Clone, Copy)]
enum DigestAlg {
    Sha256,
    Sha1,
}

enum DigestCheck {
    Valid,
    MissingDigest,
    Mismatch {
        algorithm: &'static str,
        expected: String,
        actual: String,
    },
}

fn verify_section_digests(headers: &BTreeMap<String, String>, data: &[u8]) -> DigestCheck {
    verify_named_digest(
        headers,
        data,
        &[
            ("SHA-256-Digest", DigestAlg::Sha256),
            ("SHA-1-Digest", DigestAlg::Sha1),
            ("SHA1-Digest", DigestAlg::Sha1),
        ],
    )
}

fn verify_named_digest(
    headers: &BTreeMap<String, String>,
    data: &[u8],
    candidates: &[(&str, DigestAlg)],
) -> DigestCheck {
    let mut checked_any = false;
    for &(header_name, alg) in candidates {
        let found = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(header_name))
            .map(|(_, v)| v.trim());
        if let Some(expected) = found {
            checked_any = true;
            let (alg_name, actual) = match alg {
                DigestAlg::Sha256 => ("SHA-256", base64_encode(&sha256(data))),
                DigestAlg::Sha1 => ("SHA-1", base64_encode(&sha1(data))),
            };
            if expected != actual {
                return DigestCheck::Mismatch {
                    algorithm: alg_name,
                    expected: expected.to_string(),
                    actual,
                };
            }
        }
    }
    if checked_any {
        DigestCheck::Valid
    } else {
        DigestCheck::MissingDigest
    }
}

/// Split raw JAR manifest bytes into sections separated by blank lines (`\r\n\r\n` or `\n\n`),
/// keeping the exact raw bytes of each section (including its trailing blank line) so that
/// `.SF` entry digests match the JAR specification exactly.
fn split_manifest_sections(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut sections = Vec::new();
    let mut sec_start = 0usize;
    let mut i = 0usize;
    let len = bytes.len();

    while i < len {
        // Find end of current line
        let line_start = i;
        while i < len && bytes.get(i) != Some(&b'\n') {
            i += 1;
        }
        let line_end_excl_lf = i;
        if i < len && bytes.get(i) == Some(&b'\n') {
            i += 1;
        }
        let line_content = bytes.get(line_start..line_end_excl_lf).unwrap_or(&[]);
        let is_blank = line_content.is_empty() || line_content == b"\r";
        if is_blank {
            if line_start > sec_start {
                if let Some(slice) = bytes.get(sec_start..i) {
                    sections.push(slice.to_vec());
                }
            }
            sec_start = i;
        }
    }
    if sec_start < len {
        if let Some(slice) = bytes.get(sec_start..len) {
            if slice.iter().any(|b| !b.is_ascii_whitespace()) {
                sections.push(slice.to_vec());
            }
        }
    }
    sections
}

fn parse_section_headers(raw: &[u8]) -> Result<BTreeMap<String, String>, FastlaneError> {
    let text = std::str::from_utf8(raw).map_err(|e| FastlaneError::ArchiveError {
        message: format!("JAR/APK manifest is not valid UTF-8: {e}"),
    })?;

    let mut logical_lines: Vec<String> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(last) = logical_lines.last_mut() {
                last.push_str(cont);
            } else {
                return Err(FastlaneError::ArchiveError {
                    message: "unexpected continuation line at start of manifest section"
                        .to_string(),
                });
            }
        } else {
            logical_lines.push(line.to_string());
        }
    }

    let mut headers = BTreeMap::new();
    for line in logical_lines {
        let Some((k, v)) = line.split_once(':') else {
            return Err(FastlaneError::ArchiveError {
                message: format!("malformed manifest header line (missing ':'): '{line}'"),
            });
        };
        headers.insert(k.trim().to_string(), v.trim().to_string());
    }
    Ok(headers)
}

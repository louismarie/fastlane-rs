//! Mobile Supply-Chain Dependency Auditor (`audit-deps`) & CycloneDX 1.5 SBOM Generator (`sbom`).
//!
//! Pure-Rust parsers (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`):
//! - iOS SwiftPM `Package.resolved` (schema v1, v2, and v3)
//! - iOS CocoaPods `Podfile.lock` (PODS, subspecs, transitive deps, EXTERNAL SOURCES, CHECKOUT OPTIONS, SPEC CHECKSUMS)
//! - Android Gradle Version Catalog `gradle/libs.versions.toml` (`[versions]`, `[libraries]`, `[plugins]`)
//! - Android Gradle `gradle.lockfile` (`group:artifact:version=config1,config2`)
//!
//! Audits unpinned/branch/dynamic/local dependencies, insecure `http://` URLs,
//! denied SPDX/copyleft licenses (`--deny-licenses`), and duplicate conflicting versions,
//! and emits deterministic, schema-validated CycloneDX 1.5 JSON SBOMs with canonical PURLs
//! (`pkg:swift/...`, `pkg:cocoapods/...`, `pkg:maven/...`).

use crate::ci_helpers::{
    format_ci_annotations, format_gitlab_code_quality_json, AnnotationSeverity, CiAnnotation,
    CiProvider,
};
use crate::crypto::{hex_encode, sha256};
use crate::error::FastlaneError;
use crate::redact::SecretRedactor;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Core Dependency Data Model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DependencyEcosystem {
    SwiftPm,
    CocoaPods,
    GradleCatalog,
    GradleLockfile,
}

impl DependencyEcosystem {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SwiftPm => "swiftpm",
            Self::CocoaPods => "cocoapods",
            Self::GradleCatalog => "gradle-catalog",
            Self::GradleLockfile => "gradle-lockfile",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum PinningKind {
    ExactVersion,
    Branch,
    RevisionOnly,
    DynamicVersion,
    LocalPath,
    Unpinned,
}

impl PinningKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ExactVersion => "exact_version",
            Self::Branch => "branch",
            Self::RevisionOnly => "revision_only",
            Self::DynamicVersion => "dynamic_version",
            Self::LocalPath => "local_path",
            Self::Unpinned => "unpinned",
        }
    }

    pub fn is_pinned(&self) -> bool {
        matches!(self, Self::ExactVersion)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MobileDependency {
    pub ecosystem: DependencyEcosystem,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    pub canonical_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_sha256: Option<String>,
    pub pinning: PinningKind,
    pub purl: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configurations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
    pub source_file: String,
}

// ---------------------------------------------------------------------------
// PURL Builders (Package URL spec: pkg:swift, pkg:cocoapods, pkg:maven)
// ---------------------------------------------------------------------------

fn purl_percent_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Build a canonical Swift Package URL (`pkg:swift/<host>/<owner>/<repo>@<version>`).
pub fn build_swift_purl(
    location: Option<&str>,
    fallback_name: &str,
    version_or_rev: Option<&str>,
) -> (Option<String>, String, String) {
    let mut group_out: Option<String> = None;
    let mut name_out = fallback_name.trim().to_string();

    if let Some(raw_loc) = location {
        let loc = raw_loc.trim().trim_end_matches('/');
        let normalized = if let Some(rest) = loc.strip_prefix("https://") {
            Some(rest.to_string())
        } else if let Some(rest) = loc.strip_prefix("http://") {
            Some(rest.to_string())
        } else if let Some(rest) = loc.strip_prefix("ssh://") {
            let after_at = rest.split('@').next_back().unwrap_or(rest);
            Some(after_at.to_string())
        } else if loc.contains('@') && loc.contains(':') && !loc.contains("://") {
            // SCP-style git@github.com:org/repo.git
            let after_at = loc.split('@').next_back().unwrap_or(loc);
            Some(after_at.replacen(':', "/", 1))
        } else {
            None
        };

        if let Some(path) = normalized {
            let clean = path.strip_suffix(".git").unwrap_or(&path);
            let segs: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
            if segs.len() >= 3 {
                let host = segs.first().copied().unwrap_or("");
                let repo = segs.last().copied().unwrap_or(fallback_name);
                let ns_parts = segs.get(1..segs.len() - 1).unwrap_or(&[]);
                let mut namespace = host.to_ascii_lowercase();
                for p in ns_parts {
                    namespace.push('/');
                    namespace.push_str(p);
                }
                group_out = Some(namespace);
                name_out = repo.to_string();
            } else if segs.len() == 2 {
                group_out = segs.first().map(|s| s.to_ascii_lowercase());
                if let Some(r) = segs.get(1) {
                    name_out = (*r).to_string();
                }
            }
        }
    }

    let mut purl = String::from("pkg:swift/");
    if let Some(ref g) = group_out {
        let encoded_ns: Vec<String> = g.split('/').map(purl_percent_encode_segment).collect();
        purl.push_str(&encoded_ns.join("/"));
        purl.push('/');
    }
    purl.push_str(&purl_percent_encode_segment(&name_out));
    if let Some(ver) = version_or_rev.filter(|v| !v.trim().is_empty()) {
        purl.push('@');
        purl.push_str(&purl_percent_encode_segment(ver.trim()));
    }
    (group_out, name_out, purl)
}

/// Build a canonical CocoaPods Package URL (`pkg:cocoapods/<pod>@<version>[#<subspec>]`).
pub fn build_cocoapods_purl(
    root_pod: &str,
    version: Option<&str>,
    subspec: Option<&str>,
) -> String {
    let mut purl = format!("pkg:cocoapods/{}", purl_percent_encode_segment(root_pod));
    if let Some(ver) = version.filter(|v| !v.trim().is_empty()) {
        purl.push('@');
        purl.push_str(&purl_percent_encode_segment(ver.trim()));
    }
    if let Some(sub) = subspec.filter(|s| !s.trim().is_empty()) {
        let encoded_sub: Vec<String> = sub.split('/').map(purl_percent_encode_segment).collect();
        purl.push('#');
        purl.push_str(&encoded_sub.join("/"));
    }
    purl
}

/// Build a canonical Maven Package URL (`pkg:maven/<group>/<artifact>@<version>`).
pub fn build_maven_purl(group: &str, artifact: &str, version: Option<&str>) -> String {
    let mut purl = format!(
        "pkg:maven/{}/{}",
        purl_percent_encode_segment(group),
        purl_percent_encode_segment(artifact)
    );
    if let Some(ver) = version.filter(|v| !v.trim().is_empty()) {
        purl.push('@');
        purl.push_str(&purl_percent_encode_segment(ver.trim()));
    }
    purl
}

// ---------------------------------------------------------------------------
// 1. SwiftPM `Package.resolved` (v1, v2, v3) Parser
// ---------------------------------------------------------------------------

/// Parse a SwiftPM `Package.resolved` JSON file (supports schema versions 1, 2, and 3).
pub fn parse_package_resolved(
    content: &str,
    source_file: &str,
) -> Result<Vec<MobileDependency>, FastlaneError> {
    let root: serde_json::Value =
        serde_json::from_str(content).map_err(|e| FastlaneError::SupplyChainError {
            message: format!("invalid Package.resolved JSON in '{source_file}': {e}"),
        })?;

    let schema_version = root
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| FastlaneError::SupplyChainError {
            message: format!("Package.resolved '{source_file}' missing integer 'version' field"),
        })?;

    let pins = match schema_version {
        1 => root
            .pointer("/object/pins")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| FastlaneError::SupplyChainError {
                message: format!("Package.resolved v1 '{source_file}' missing 'object.pins' array"),
            })?,
        2 | 3 => root
            .get("pins")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| FastlaneError::SupplyChainError {
                message: format!(
                    "Package.resolved v{schema_version} '{source_file}' missing 'pins' array"
                ),
            })?,
        other => {
            return Err(FastlaneError::SupplyChainError {
                message: format!(
                    "unsupported Package.resolved schema version {other} in '{source_file}' (supported: 1, 2, 3)"
                ),
            });
        }
    };

    let mut out = Vec::with_capacity(pins.len());
    for (idx, pin) in pins.iter().enumerate() {
        let identity = if schema_version == 1 {
            pin.get("package")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        } else {
            pin.get("identity")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        }
        .ok_or_else(|| FastlaneError::SupplyChainError {
            message: format!(
                "Package.resolved pin[{idx}] in '{source_file}' missing package/identity"
            ),
        })?;

        let kind = pin
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("remoteSourceControl");

        let location = if schema_version == 1 {
            pin.get("repositoryURL")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        } else {
            pin.get("location")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };

        let state = pin
            .get("state")
            .ok_or_else(|| FastlaneError::SupplyChainError {
                message: format!(
                    "Package.resolved pin '{identity}' in '{source_file}' missing 'state' object"
                ),
            })?;

        let version = state
            .get("version")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let branch = state
            .get("branch")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let revision = state
            .get("revision")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);

        let pinning = if kind.eq_ignore_ascii_case("localSourceControl") {
            PinningKind::LocalPath
        } else if branch.is_some() {
            PinningKind::Branch
        } else if version.is_some() {
            PinningKind::ExactVersion
        } else if revision.is_some() {
            PinningKind::RevisionOnly
        } else {
            PinningKind::Unpinned
        };

        let purl_ver = version.as_deref().or(revision.as_deref());
        let (group, name, purl) = if kind.eq_ignore_ascii_case("registry") {
            let mut parts = identity.splitn(2, '.');
            let scope = parts.next().unwrap_or("");
            let pkg = parts.next().unwrap_or(identity);
            let p = if !scope.is_empty() && pkg != identity {
                let mut s = format!(
                    "pkg:swift/{}/{}",
                    purl_percent_encode_segment(scope),
                    purl_percent_encode_segment(pkg)
                );
                if let Some(v) = purl_ver {
                    s.push('@');
                    s.push_str(&purl_percent_encode_segment(v));
                }
                (Some(scope.to_string()), pkg.to_string(), s)
            } else {
                build_swift_purl(None, identity, purl_ver)
            };
            p
        } else {
            build_swift_purl(location, identity, purl_ver)
        };

        let canonical_id = format!("swift:{}", identity.to_ascii_lowercase());
        let license = infer_known_license(&name, &canonical_id);

        out.push(MobileDependency {
            ecosystem: DependencyEcosystem::SwiftPm,
            name,
            group,
            subpath: None,
            canonical_id,
            version,
            revision,
            branch,
            source_url: location.map(String::from),
            checksum_sha1: None,
            checksum_sha256: None,
            pinning,
            purl,
            license,
            configurations: Vec::new(),
            dependencies: Vec::new(),
            source_file: source_file.to_string(),
        });
    }

    out.sort_by(|a, b| a.purl.cmp(&b.purl).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

// ---------------------------------------------------------------------------
// 2. CocoaPods `Podfile.lock` Parser
// ---------------------------------------------------------------------------

fn strip_yaml_quotes(s: &str) -> &str {
    let t = s.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t.get(1..t.len() - 1).unwrap_or(t)
    } else {
        t
    }
}

fn parse_pod_spec_entry(raw: &str) -> (String, Option<String>) {
    let clean = strip_yaml_quotes(raw.trim().trim_end_matches(':'));
    if let Some(open) = clean.rfind(" (") {
        if clean.ends_with(')') {
            let name = clean.get(..open).unwrap_or(clean).trim().to_string();
            let ver = clean
                .get(open + 2..clean.len() - 1)
                .unwrap_or("")
                .trim()
                .to_string();
            return (name, if ver.is_empty() { None } else { Some(ver) });
        }
    }
    (clean.to_string(), None)
}

#[derive(Debug, Default)]
struct PodExternalMeta {
    git: Option<String>,
    branch: Option<String>,
    commit: Option<String>,
    tag: Option<String>,
    path: Option<String>,
}

/// Parse a CocoaPods `Podfile.lock` file in pure Rust.
pub fn parse_podfile_lock(
    content: &str,
    source_file: &str,
) -> Result<Vec<MobileDependency>, FastlaneError> {
    if content.trim().is_empty() {
        return Err(FastlaneError::SupplyChainError {
            message: format!("Podfile.lock '{source_file}' is empty"),
        });
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Pods,
        Dependencies,
        ExternalSources,
        CheckoutOptions,
        SpecChecksums,
        Other,
    }

    let mut section = Section::None;
    let mut saw_pods_section = false;
    let mut raw_pods: Vec<(String, Option<String>, Vec<String>)> = Vec::new();
    let mut external_meta: BTreeMap<String, PodExternalMeta> = BTreeMap::new();
    let mut checksums: BTreeMap<String, String> = BTreeMap::new();
    let mut current_ext_pod: Option<String> = None;

    for raw_line in content.lines() {
        let line_no_cr = raw_line.trim_end_matches('\r');
        let trimmed = line_no_cr.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line_no_cr.bytes().take_while(|&b| b == b' ').count();

        if indent == 0 {
            current_ext_pod = None;
            if trimmed == "PODS:" {
                section = Section::Pods;
                saw_pods_section = true;
            } else if trimmed == "DEPENDENCIES:" {
                section = Section::Dependencies;
            } else if trimmed == "EXTERNAL SOURCES:" {
                section = Section::ExternalSources;
            } else if trimmed == "CHECKOUT OPTIONS:" {
                section = Section::CheckoutOptions;
            } else if trimmed == "SPEC CHECKSUMS:" {
                section = Section::SpecChecksums;
            } else if trimmed.contains(':') {
                section = Section::Other;
            }
            continue;
        }

        match section {
            Section::Pods => {
                if indent <= 2 {
                    if let Some(after_dash) = trimmed.strip_prefix("- ") {
                        let (pod_full, ver) = parse_pod_spec_entry(after_dash);
                        if !pod_full.is_empty() {
                            raw_pods.push((pod_full, ver, Vec::new()));
                        }
                    }
                } else if let Some(after_dash) = trimmed.strip_prefix("- ") {
                    let (dep_name, _) = parse_pod_spec_entry(after_dash);
                    if !dep_name.is_empty() {
                        if let Some(last) = raw_pods.last_mut() {
                            last.2.push(dep_name);
                        }
                    }
                }
            }
            Section::ExternalSources | Section::CheckoutOptions => {
                if indent <= 2 {
                    let key = strip_yaml_quotes(trimmed.trim_end_matches(':')).to_string();
                    current_ext_pod = Some(key);
                } else if let Some(ref pod_key) = current_ext_pod {
                    let without_lead_colon = trimmed.trim_start_matches(':');
                    if let Some((k, v)) = without_lead_colon.split_once(':') {
                        let k_clean = k.trim();
                        let v_clean = strip_yaml_quotes(v.trim()).to_string();
                        let entry = external_meta.entry(pod_key.clone()).or_default();
                        match k_clean {
                            "git" => entry.git = Some(v_clean),
                            "branch" => entry.branch = Some(v_clean),
                            "commit" => entry.commit = Some(v_clean),
                            "tag" => entry.tag = Some(v_clean),
                            "path" => entry.path = Some(v_clean),
                            _ => {}
                        }
                    }
                }
            }
            Section::SpecChecksums => {
                if let Some((k, v)) = trimmed.split_once(':') {
                    let pod_name = strip_yaml_quotes(k.trim()).to_string();
                    let sha = strip_yaml_quotes(v.trim()).to_ascii_lowercase();
                    if !pod_name.is_empty() && !sha.is_empty() {
                        checksums.insert(pod_name, sha);
                    }
                }
            }
            Section::Dependencies | Section::Other | Section::None => {}
        }
    }

    if !saw_pods_section {
        return Err(FastlaneError::SupplyChainError {
            message: format!("Podfile.lock '{source_file}' missing required 'PODS:' section"),
        });
    }

    // Build lookup map from pod_full_name -> purl so transitive dependencies resolve to PURLs
    let mut pod_to_purl: BTreeMap<String, String> = BTreeMap::new();
    for (pod_full, ver, _) in &raw_pods {
        let (root_pod, subspec) = match pod_full.split_once('/') {
            Some((r, s)) => (r, Some(s)),
            None => (pod_full.as_str(), None),
        };
        let purl = build_cocoapods_purl(root_pod, ver.as_deref(), subspec);
        pod_to_purl.insert(pod_full.clone(), purl);
    }

    let mut out = Vec::with_capacity(raw_pods.len());
    for (pod_full, ver, raw_deps) in raw_pods {
        let (root_pod, subspec) = match pod_full.split_once('/') {
            Some((r, s)) => (r.to_string(), Some(s.to_string())),
            None => (pod_full.clone(), None),
        };

        let ext = external_meta
            .get(&pod_full)
            .or_else(|| external_meta.get(&root_pod));

        let (pinning, source_url, branch, revision) = if let Some(em) = ext {
            if em.path.is_some() {
                (PinningKind::LocalPath, em.path.clone(), None, None)
            } else if em.branch.is_some() {
                (
                    PinningKind::Branch,
                    em.git.clone(),
                    em.branch.clone(),
                    em.commit.clone(),
                )
            } else if em.git.is_some() && em.tag.is_none() && em.commit.is_some() {
                (
                    PinningKind::RevisionOnly,
                    em.git.clone(),
                    None,
                    em.commit.clone(),
                )
            } else if em.git.is_some() && em.tag.is_none() {
                (PinningKind::Branch, em.git.clone(), None, None)
            } else {
                (
                    if ver.is_some() {
                        PinningKind::ExactVersion
                    } else {
                        PinningKind::Unpinned
                    },
                    em.git.clone(),
                    None,
                    em.commit.clone(),
                )
            }
        } else if ver.is_some() {
            (PinningKind::ExactVersion, None, None, None)
        } else {
            (PinningKind::Unpinned, None, None, None)
        };

        let purl = build_cocoapods_purl(&root_pod, ver.as_deref(), subspec.as_deref());
        let sha1 = checksums.get(&root_pod).cloned();
        let canonical_id = format!("cocoapods:{}", root_pod.to_ascii_lowercase());
        let license = infer_known_license(&root_pod, &canonical_id);

        let mut resolved_deps = BTreeSet::new();
        for d in raw_deps {
            if let Some(dpurl) = pod_to_purl.get(&d) {
                if dpurl != &purl {
                    resolved_deps.insert(dpurl.clone());
                }
            }
        }

        out.push(MobileDependency {
            ecosystem: DependencyEcosystem::CocoaPods,
            name: root_pod,
            group: None,
            subpath: subspec,
            canonical_id,
            version: ver,
            revision,
            branch,
            source_url,
            checksum_sha1: sha1,
            checksum_sha256: None,
            pinning,
            purl,
            license,
            configurations: Vec::new(),
            dependencies: resolved_deps.into_iter().collect(),
            source_file: source_file.to_string(),
        });
    }

    out.sort_by(|a, b| a.purl.cmp(&b.purl).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

// ---------------------------------------------------------------------------
// 3. Android Gradle `gradle/libs.versions.toml` Parser
// ---------------------------------------------------------------------------

fn strip_toml_comment(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            out.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            out.push(ch);
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            out.push(ch);
            continue;
        }
        if ch == '#' && !in_double && !in_single {
            break;
        }
        out.push(ch);
    }
    out
}

fn parse_toml_string(raw: &str) -> Result<String, FastlaneError> {
    let t = raw.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        let inner = t.get(1..t.len() - 1).unwrap_or("");
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => {
                        return Err(FastlaneError::SupplyChainError {
                            message: "unterminated escape sequence in TOML string".to_string(),
                        });
                    }
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else if t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2 {
        Ok(t.get(1..t.len() - 1).unwrap_or("").to_string())
    } else {
        Err(FastlaneError::SupplyChainError {
            message: format!("expected quoted TOML string, found '{t}'"),
        })
    }
}

fn split_top_level_commas(inner: &str) -> Result<Vec<String>, FastlaneError> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for ch in inner.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            current.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            current.push(ch);
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            current.push(ch);
            continue;
        }
        if !in_double && !in_single {
            match ch {
                '{' => brace_depth += 1,
                '}' => {
                    if brace_depth == 0 {
                        return Err(FastlaneError::SupplyChainError {
                            message: "unbalanced '}' in TOML inline table".to_string(),
                        });
                    }
                    brace_depth -= 1;
                }
                '[' => bracket_depth += 1,
                ']' => {
                    if bracket_depth == 0 {
                        return Err(FastlaneError::SupplyChainError {
                            message: "unbalanced ']' in TOML inline array".to_string(),
                        });
                    }
                    bracket_depth -= 1;
                }
                ',' if brace_depth == 0 && bracket_depth == 0 => {
                    let s = current.trim().to_string();
                    if !s.is_empty() {
                        parts.push(s);
                    }
                    current.clear();
                    continue;
                }
                _ => {}
            }
        }
        current.push(ch);
    }

    if in_double || in_single || brace_depth != 0 || bracket_depth != 0 {
        return Err(FastlaneError::SupplyChainError {
            message: "unterminated string, array, or inline table in TOML".to_string(),
        });
    }
    let tail = current.trim().to_string();
    if !tail.is_empty() {
        parts.push(tail);
    }
    Ok(parts)
}

fn parse_toml_inline_table(raw: &str) -> Result<BTreeMap<String, String>, FastlaneError> {
    let t = raw.trim();
    if !t.starts_with('{') || !t.ends_with('}') {
        return Err(FastlaneError::SupplyChainError {
            message: format!("expected TOML inline table '{{...}}', got '{t}'"),
        });
    }
    let inner = t.get(1..t.len() - 1).unwrap_or("");
    let entries = split_top_level_commas(inner)?;
    let mut map = BTreeMap::new();
    for entry in entries {
        let Some((k, v)) = entry.split_once('=') else {
            return Err(FastlaneError::SupplyChainError {
                message: format!("malformed key=value inside TOML inline table: '{entry}'"),
            });
        };
        let key = k.trim().to_string();
        let val = v.trim();
        if val.starts_with('{') && val.ends_with('}') {
            let nested = parse_toml_inline_table(val)?;
            for (nk, nv) in nested {
                map.insert(format!("{key}.{nk}"), nv);
            }
        } else {
            map.insert(key, parse_toml_string(val)?);
        }
    }
    Ok(map)
}

/// Classify a Gradle/Maven version string as pinned or dynamic (`+`, `-SNAPSHOT`, `latest.*`, range).
pub fn classify_gradle_version(version: Option<&str>) -> PinningKind {
    let Some(v) = version.map(str::trim).filter(|s| !s.is_empty()) else {
        return PinningKind::Unpinned;
    };
    let lower = v.to_ascii_lowercase();
    if v.contains('+')
        || lower.contains("snapshot")
        || lower.starts_with("latest.")
        || v.starts_with('[')
        || v.starts_with('(')
        || v.ends_with(']')
        || v.ends_with(')')
        || v.contains(',')
    {
        PinningKind::DynamicVersion
    } else {
        PinningKind::ExactVersion
    }
}

/// Parse an Android Gradle Version Catalog (`gradle/libs.versions.toml`) in pure Rust.
pub fn parse_gradle_libs_versions_toml(
    content: &str,
    source_file: &str,
) -> Result<Vec<MobileDependency>, FastlaneError> {
    if content.trim().is_empty() {
        return Err(FastlaneError::SupplyChainError {
            message: format!("libs.versions.toml '{source_file}' is empty"),
        });
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Versions,
        Libraries,
        Bundles,
        Plugins,
    }

    let mut section = Section::None;
    let mut versions: BTreeMap<String, String> = BTreeMap::new();
    let mut lib_entries: Vec<(String, String)> = Vec::new();
    let mut plugin_entries: Vec<(String, String)> = Vec::new();
    let mut saw_known_section = false;

    // Accumulate multiline values if braces/brackets are unclosed across lines
    let mut pending_key: Option<String> = None;
    let mut pending_val = String::new();
    let mut pending_section = Section::None;

    let flush_pending = |sec: Section,
                         k: String,
                         v: String,
                         versions: &mut BTreeMap<String, String>,
                         libs: &mut Vec<(String, String)>,
                         plugins: &mut Vec<(String, String)>|
     -> Result<(), FastlaneError> {
        let vt = v.trim();
        match sec {
            Section::Versions => {
                if vt.starts_with('{') {
                    let tbl = parse_toml_inline_table(vt)?;
                    let resolved = tbl
                        .get("strictly")
                        .or_else(|| tbl.get("require"))
                        .or_else(|| tbl.get("prefer"))
                        .cloned()
                        .unwrap_or_default();
                    versions.insert(k, resolved);
                } else {
                    versions.insert(k, parse_toml_string(vt)?);
                }
            }
            Section::Libraries => libs.push((k, vt.to_string())),
            Section::Plugins => plugins.push((k, vt.to_string())),
            Section::Bundles | Section::None => {}
        }
        Ok(())
    };

    for (line_idx, raw_line) in content.lines().enumerate() {
        let stripped = strip_toml_comment(raw_line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(pk) = pending_key.take() {
            pending_val.push(' ');
            pending_val.push_str(trimmed);
            let open_b = pending_val.matches('{').count() + pending_val.matches('[').count();
            let close_b = pending_val.matches('}').count() + pending_val.matches(']').count();
            if close_b >= open_b {
                flush_pending(
                    pending_section,
                    pk,
                    std::mem::take(&mut pending_val),
                    &mut versions,
                    &mut lib_entries,
                    &mut plugin_entries,
                )?;
            } else {
                pending_key = Some(pk);
            }
            continue;
        }

        if trimmed.starts_with('[') {
            if !trimmed.ends_with(']') {
                return Err(FastlaneError::SupplyChainError {
                    message: format!(
                        "malformed TOML section header at line {} in '{source_file}': {trimmed}",
                        line_idx + 1
                    ),
                });
            }
            let sec_name = trimmed.get(1..trimmed.len() - 1).unwrap_or("").trim();
            section = match sec_name {
                "versions" => {
                    saw_known_section = true;
                    Section::Versions
                }
                "libraries" => {
                    saw_known_section = true;
                    Section::Libraries
                }
                "bundles" => {
                    saw_known_section = true;
                    Section::Bundles
                }
                "plugins" => {
                    saw_known_section = true;
                    Section::Plugins
                }
                other => {
                    return Err(FastlaneError::SupplyChainError {
                        message: format!(
                            "unknown Gradle catalog section '[{other}]' in '{source_file}'"
                        ),
                    });
                }
            };
            continue;
        }

        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(FastlaneError::SupplyChainError {
                message: format!(
                    "malformed TOML line {} in '{source_file}': '{trimmed}'",
                    line_idx + 1
                ),
            });
        };
        let key = k.trim().to_string();
        let val = v.trim();
        let open_b = val.matches('{').count() + val.matches('[').count();
        let close_b = val.matches('}').count() + val.matches(']').count();
        if open_b > close_b {
            pending_key = Some(key);
            pending_val = val.to_string();
            pending_section = section;
        } else {
            flush_pending(
                section,
                key,
                val.to_string(),
                &mut versions,
                &mut lib_entries,
                &mut plugin_entries,
            )?;
        }
    }

    if pending_key.is_some() {
        return Err(FastlaneError::SupplyChainError {
            message: format!("unterminated multiline TOML value in '{source_file}'"),
        });
    }

    if !saw_known_section {
        return Err(FastlaneError::SupplyChainError {
            message: format!(
                "libs.versions.toml '{source_file}' missing [versions]/[libraries]/[plugins] sections"
            ),
        });
    }

    let mut out = Vec::new();

    for (alias, val) in lib_entries {
        let (group, artifact, version) = if val.starts_with('{') {
            let tbl = parse_toml_inline_table(&val)?;
            let (g, a) =
                if let Some(module) = tbl.get("module") {
                    let Some((g, a)) = module.split_once(':') else {
                        return Err(FastlaneError::SupplyChainError {
                            message: format!(
                                "library '{alias}' module '{module}' must be 'group:artifact'"
                            ),
                        });
                    };
                    (g.to_string(), a.to_string())
                } else {
                    let g = tbl.get("group").cloned().ok_or_else(|| {
                        FastlaneError::SupplyChainError {
                            message: format!("library '{alias}' missing 'group' or 'module'"),
                        }
                    })?;
                    let a = tbl.get("name").cloned().ok_or_else(|| {
                        FastlaneError::SupplyChainError {
                            message: format!("library '{alias}' missing 'name'"),
                        }
                    })?;
                    (g, a)
                };
            let ver = if let Some(vref) = tbl.get("version.ref") {
                versions.get(vref).cloned()
            } else {
                tbl.get("version")
                    .or_else(|| tbl.get("version.strictly"))
                    .or_else(|| tbl.get("version.require"))
                    .or_else(|| tbl.get("version.prefer"))
                    .cloned()
            };
            (g, a, ver)
        } else {
            let s = parse_toml_string(&val)?;
            let parts: Vec<&str> = s.split(':').collect();
            if parts.len() < 2 {
                return Err(FastlaneError::SupplyChainError {
                    message: format!(
                        "library '{alias}' shorthand '{s}' must be 'group:artifact[:version]'"
                    ),
                });
            }
            let g = parts.first().copied().unwrap_or("").to_string();
            let a = parts.get(1).copied().unwrap_or("").to_string();
            let v = parts
                .get(2)
                .copied()
                .filter(|x| !x.is_empty())
                .map(String::from);
            (g, a, v)
        };

        let pinning = classify_gradle_version(version.as_deref());
        let purl = build_maven_purl(&group, &artifact, version.as_deref());
        let canonical_id = format!("maven:{group}:{artifact}");
        let license = infer_known_license(&artifact, &canonical_id);

        out.push(MobileDependency {
            ecosystem: DependencyEcosystem::GradleCatalog,
            name: artifact,
            group: Some(group),
            subpath: None,
            canonical_id,
            version,
            revision: None,
            branch: None,
            source_url: None,
            checksum_sha1: None,
            checksum_sha256: None,
            pinning,
            purl,
            license,
            configurations: vec![format!("catalog:{alias}")],
            dependencies: Vec::new(),
            source_file: source_file.to_string(),
        });
    }

    for (alias, val) in plugin_entries {
        let (plugin_id, version) = if val.starts_with('{') {
            let tbl = parse_toml_inline_table(&val)?;
            let pid = tbl
                .get("id")
                .cloned()
                .ok_or_else(|| FastlaneError::SupplyChainError {
                    message: format!("plugin '{alias}' missing 'id'"),
                })?;
            let ver = if let Some(vref) = tbl.get("version.ref") {
                versions.get(vref).cloned()
            } else {
                tbl.get("version")
                    .or_else(|| tbl.get("version.require"))
                    .cloned()
            };
            (pid, ver)
        } else {
            let s = parse_toml_string(&val)?;
            let Some((pid, v)) = s.split_once(':') else {
                return Err(FastlaneError::SupplyChainError {
                    message: format!("plugin '{alias}' shorthand '{s}' must be 'id:version'"),
                });
            };
            (pid.to_string(), Some(v.to_string()))
        };

        let artifact = format!("{plugin_id}.gradle.plugin");
        let pinning = classify_gradle_version(version.as_deref());
        let purl = build_maven_purl(&plugin_id, &artifact, version.as_deref());
        let canonical_id = format!("maven:{plugin_id}:{artifact}");
        let license = infer_known_license(&artifact, &canonical_id);

        out.push(MobileDependency {
            ecosystem: DependencyEcosystem::GradleCatalog,
            name: artifact,
            group: Some(plugin_id),
            subpath: None,
            canonical_id,
            version,
            revision: None,
            branch: None,
            source_url: None,
            checksum_sha1: None,
            checksum_sha256: None,
            pinning,
            purl,
            license,
            configurations: vec![format!("plugin:{alias}")],
            dependencies: Vec::new(),
            source_file: source_file.to_string(),
        });
    }

    out.sort_by(|a, b| a.purl.cmp(&b.purl).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

// ---------------------------------------------------------------------------
// 4. Android `gradle.lockfile` Parser
// ---------------------------------------------------------------------------

/// Parse a Gradle `gradle.lockfile` (`group:artifact:version=config1,config2`).
pub fn parse_gradle_lockfile(
    content: &str,
    source_file: &str,
) -> Result<Vec<MobileDependency>, FastlaneError> {
    if content.trim().is_empty() {
        return Err(FastlaneError::SupplyChainError {
            message: format!("gradle.lockfile '{source_file}' is empty"),
        });
    }

    let mut out = Vec::new();
    let mut saw_entry_or_empty_marker = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("empty=") {
            saw_entry_or_empty_marker = true;
            continue;
        }
        let Some((coord, configs_raw)) = line.split_once('=') else {
            return Err(FastlaneError::SupplyChainError {
                message: format!(
                    "malformed gradle.lockfile line {} in '{source_file}': missing '='",
                    idx + 1
                ),
            });
        };
        let parts: Vec<&str> = coord.split(':').collect();
        if parts.len() != 3
            || parts.first().copied().unwrap_or("").is_empty()
            || parts.get(1).copied().unwrap_or("").is_empty()
            || parts.get(2).copied().unwrap_or("").is_empty()
        {
            return Err(FastlaneError::SupplyChainError {
                message: format!(
                    "malformed Maven coordinate '{coord}' at line {} in '{source_file}' (expected group:artifact:version)",
                    idx + 1
                ),
            });
        }
        saw_entry_or_empty_marker = true;
        let group = parts.first().copied().unwrap_or("").to_string();
        let artifact = parts.get(1).copied().unwrap_or("").to_string();
        let version = parts.get(2).copied().unwrap_or("").to_string();
        let mut configs: Vec<String> = configs_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        configs.sort();
        configs.dedup();

        let pinning = classify_gradle_version(Some(&version));
        let purl = build_maven_purl(&group, &artifact, Some(&version));
        let canonical_id = format!("maven:{group}:{artifact}");
        let license = infer_known_license(&artifact, &canonical_id);

        out.push(MobileDependency {
            ecosystem: DependencyEcosystem::GradleLockfile,
            name: artifact,
            group: Some(group),
            subpath: None,
            canonical_id,
            version: Some(version),
            revision: None,
            branch: None,
            source_url: None,
            checksum_sha1: None,
            checksum_sha256: None,
            pinning,
            purl,
            license,
            configurations: configs,
            dependencies: Vec::new(),
            source_file: source_file.to_string(),
        });
    }

    if !saw_entry_or_empty_marker {
        return Err(FastlaneError::SupplyChainError {
            message: format!(
                "gradle.lockfile '{source_file}' contains no dependency entries or 'empty=' marker"
            ),
        });
    }

    out.sort_by(|a, b| a.purl.cmp(&b.purl).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

/// Auto-detect and parse a mobile lockfile by file name (`Package.resolved`, `Podfile.lock`, `libs.versions.toml`, `gradle.lockfile`).
pub fn parse_lockfile_auto(
    path: &Path,
    content: &str,
) -> Result<Vec<MobileDependency>, FastlaneError> {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let display = path.display().to_string();
    if fname.ends_with("package.resolved") || fname.ends_with(".resolved") {
        parse_package_resolved(content, &display)
    } else if fname == "podfile.lock" || fname.ends_with(".podfile.lock") {
        parse_podfile_lock(content, &display)
    } else if fname.ends_with(".versions.toml") || fname.ends_with(".toml") {
        parse_gradle_libs_versions_toml(content, &display)
    } else if fname.ends_with(".lockfile") {
        parse_gradle_lockfile(content, &display)
    } else {
        Err(FastlaneError::SupplyChainError {
            message: format!(
                "unsupported mobile lockfile format '{}' (supported: Package.resolved, Podfile.lock, libs.versions.toml, gradle.lockfile)",
                display
            ),
        })
    }
}

/// Discover standard mobile lockfiles inside a project directory deterministically.
pub fn discover_mobile_lockfiles(root: &Path) -> Vec<PathBuf> {
    let candidates = [
        "Package.resolved",
        "ios/Package.resolved",
        "Podfile.lock",
        "ios/Podfile.lock",
        "gradle/libs.versions.toml",
        "android/gradle/libs.versions.toml",
        "gradle.lockfile",
        "android/gradle.lockfile",
        "android/app/gradle.lockfile",
    ];
    let mut found = BTreeSet::new();
    for rel in candidates {
        let p = root.join(rel);
        if p.is_file() {
            found.insert(p);
        }
    }
    found.into_iter().collect()
}

/// Load and parse all discovered or explicitly provided mobile lockfiles.
pub fn load_mobile_dependencies(
    root: Option<&Path>,
    explicit_files: &[PathBuf],
) -> Result<Vec<MobileDependency>, FastlaneError> {
    let mut paths: BTreeSet<PathBuf> = BTreeSet::new();
    if explicit_files.is_empty() {
        if let Some(r) = root {
            for p in discover_mobile_lockfiles(r) {
                paths.insert(p);
            }
        }
    } else {
        for p in explicit_files {
            paths.insert(p.clone());
        }
    }

    let mut all = Vec::new();
    for p in paths {
        let content = fs::read_to_string(&p)?;
        let mut parsed = parse_lockfile_auto(&p, &content)?;
        all.append(&mut parsed);
    }
    all.sort_by(|a, b| {
        a.purl
            .cmp(&b.purl)
            .then_with(|| a.source_file.cmp(&b.source_file))
    });
    Ok(all)
}

// ---------------------------------------------------------------------------
// Built-in Known Mobile License Inference & SPDX Policy Matching
// ---------------------------------------------------------------------------

fn infer_known_license(name: &str, canonical_id: &str) -> Option<String> {
    let n = name.to_ascii_lowercase();
    let cid = canonical_id.to_ascii_lowercase();

    if matches!(
        n.as_str(),
        "alamofire"
            | "kingfisher"
            | "sdwebimage"
            | "snapkit"
            | "swiftyjson"
            | "realm"
            | "moya"
            | "lottie-ios"
            | "lottie"
    ) {
        return Some("MIT".to_string());
    }
    if n.starts_with("firebase")
        || n.starts_with("google")
        || n.starts_with("swift-")
        || n.starts_with("okhttp")
        || n.starts_with("retrofit")
        || n.starts_with("kotlin")
        || n.starts_with("kotlinx")
        || n.starts_with("compose")
        || n.starts_with("androidx")
        || n.starts_with("coil")
        || n.starts_with("ktor")
        || n.starts_with("grpc")
        || cid.contains("com.squareup.")
        || cid.contains("androidx.")
        || cid.contains("org.jetbrains.kotlin")
        || cid.contains("com.google.")
    {
        return Some("Apache-2.0".to_string());
    }
    None
}

/// Check if an SPDX license ID or expression violates a denied license list.
///
/// Supports exact SPDX matches (`GPL-3.0-only`), family tokens (`GPL`, `AGPL`, `LGPL`),
/// and compound SPDX expressions (`MIT AND GPL-3.0-only` -> denied; `MIT OR GPL-3.0-only` ->
/// allowed if at least one branch is NOT denied!).
pub fn license_matches_denied(spdx_expr: &str, denied: &[String]) -> Option<String> {
    if denied.is_empty() {
        return None;
    }
    let denied_upper: Vec<String> = denied
        .iter()
        .map(|d| d.trim().to_ascii_uppercase())
        .filter(|d| !d.is_empty())
        .collect();
    if denied_upper.is_empty() {
        return None;
    }

    let token_is_denied = |tok: &str| -> Option<String> {
        let clean = tok
            .trim()
            .trim_matches(|c| c == '(' || c == ')')
            .to_ascii_uppercase();
        if clean.is_empty() {
            return None;
        }
        for d in &denied_upper {
            if clean == *d {
                return Some(d.clone());
            }
            // Family matching: "GPL" matches "GPL-2.0-ONLY", "GPL-3.0-OR-LATER", etc.
            // (but NOT "LGPL-*" unless "LGPL" is denied, and NOT "AGPL-*" unless "AGPL" is denied)
            if clean.starts_with(&format!("{d}-")) {
                return Some(d.clone());
            }
        }
        None
    };

    // Dual-license OR: allowed if ANY alternative is clean
    if spdx_expr.contains(" OR ") {
        let mut first_hit = None;
        for branch in spdx_expr.split(" OR ") {
            let hit = license_matches_denied(branch, denied)?;
            if first_hit.is_none() {
                first_hit = Some(hit);
            }
        }
        return first_hit;
    }

    // Conjunction AND: denied if ANY clause is denied
    if spdx_expr.contains(" AND ") {
        for clause in spdx_expr.split(" AND ") {
            if let Some(hit) = license_matches_denied(clause, denied) {
                return Some(hit);
            }
        }
        return None;
    }

    token_is_denied(spdx_expr)
}

// ---------------------------------------------------------------------------
// 5. Dependency Auditor (`audit-deps`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DependencyAuditOptions {
    #[serde(default)]
    pub deny_licenses: Vec<String>,
    #[serde(default)]
    pub license_overrides: BTreeMap<String, String>,
    #[serde(default)]
    pub allow_unpinned: bool,
    #[serde(default)]
    pub allow_local_paths: bool,
    #[serde(default)]
    pub fail_on_unknown_license: bool,
    #[serde(default)]
    pub fail_on_warnings: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DependencyAuditFinding {
    pub severity: AuditSeverity,
    pub code: String,
    pub dependency: String,
    pub purl: String,
    pub source_file: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DependencyAuditReport {
    pub passed: bool,
    pub total_dependencies: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub unpinned_count: usize,
    pub license_violation_count: usize,
    pub duplicate_conflict_count: usize,
    pub by_ecosystem: BTreeMap<String, usize>,
    pub dependencies: Vec<MobileDependency>,
    pub findings: Vec<DependencyAuditFinding>,
}

fn resolve_effective_license(
    dep: &MobileDependency,
    overrides: &BTreeMap<String, String>,
) -> Option<String> {
    overrides
        .get(&dep.purl)
        .or_else(|| overrides.get(&dep.canonical_id))
        .or_else(|| overrides.get(&dep.name))
        .or_else(|| overrides.get(&dep.name.to_ascii_lowercase()))
        .cloned()
        .or_else(|| dep.license.clone())
}

/// Audit parsed mobile dependencies for unpinned/branch/dynamic/local pins, insecure URLs,
/// denied/copyleft licenses, and duplicate conflicting library versions.
pub fn audit_dependencies(
    raw_deps: &[MobileDependency],
    opts: &DependencyAuditOptions,
) -> DependencyAuditReport {
    let mut deps: Vec<MobileDependency> = raw_deps
        .iter()
        .cloned()
        .map(|mut d| {
            d.license = resolve_effective_license(&d, &opts.license_overrides);
            d
        })
        .collect();
    deps.sort_by(|a, b| {
        a.purl
            .cmp(&b.purl)
            .then_with(|| a.source_file.cmp(&b.source_file))
    });

    let mut findings = Vec::new();
    let mut by_ecosystem: BTreeMap<String, usize> = BTreeMap::new();
    let mut unpinned_count = 0usize;
    let mut license_violation_count = 0usize;

    // Group versions by canonical_id to detect conflicting duplicate versions
    let mut versions_by_id: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut first_source_by_id: BTreeMap<String, (String, String)> = BTreeMap::new();

    for dep in &deps {
        *by_ecosystem
            .entry(dep.ecosystem.as_str().to_string())
            .or_insert(0) += 1;

        if let Some(ref ver) = dep.version {
            versions_by_id
                .entry(dep.canonical_id.clone())
                .or_default()
                .insert(ver.clone());
            first_source_by_id
                .entry(dep.canonical_id.clone())
                .or_insert_with(|| (dep.name.clone(), dep.source_file.clone()));
        }

        // 1. Pinning checks
        match dep.pinning {
            PinningKind::ExactVersion => {}
            PinningKind::Branch => {
                unpinned_count += 1;
                findings.push(DependencyAuditFinding {
                    severity: if opts.allow_unpinned {
                        AuditSeverity::Warning
                    } else {
                        AuditSeverity::Error
                    },
                    code: "UNPINNED_BRANCH_DEPENDENCY".to_string(),
                    dependency: dep.name.clone(),
                    purl: dep.purl.clone(),
                    source_file: dep.source_file.clone(),
                    message: format!(
                        "dependency '{}' tracks mutable branch '{}' instead of a pinned release version",
                        dep.name,
                        dep.branch.as_deref().unwrap_or("<git-branch>")
                    ),
                });
            }
            PinningKind::DynamicVersion => {
                unpinned_count += 1;
                findings.push(DependencyAuditFinding {
                    severity: if opts.allow_unpinned {
                        AuditSeverity::Warning
                    } else {
                        AuditSeverity::Error
                    },
                    code: "UNPINNED_DYNAMIC_VERSION".to_string(),
                    dependency: dep.name.clone(),
                    purl: dep.purl.clone(),
                    source_file: dep.source_file.clone(),
                    message: format!(
                        "dependency '{}' uses non-reproducible dynamic/SNAPSHOT version '{}'",
                        dep.name,
                        dep.version.as_deref().unwrap_or("<dynamic>")
                    ),
                });
            }
            PinningKind::RevisionOnly => {
                unpinned_count += 1;
                findings.push(DependencyAuditFinding {
                    severity: if opts.allow_unpinned {
                        AuditSeverity::Info
                    } else {
                        AuditSeverity::Warning
                    },
                    code: "UNPINNED_REVISION_ONLY".to_string(),
                    dependency: dep.name.clone(),
                    purl: dep.purl.clone(),
                    source_file: dep.source_file.clone(),
                    message: format!(
                        "dependency '{}' is pinned to raw commit '{}' without a semantic release version",
                        dep.name,
                        dep.revision.as_deref().unwrap_or("<rev>")
                    ),
                });
            }
            PinningKind::LocalPath => {
                unpinned_count += 1;
                findings.push(DependencyAuditFinding {
                    severity: if opts.allow_local_paths {
                        AuditSeverity::Warning
                    } else {
                        AuditSeverity::Error
                    },
                    code: "LOCAL_PATH_DEPENDENCY".to_string(),
                    dependency: dep.name.clone(),
                    purl: dep.purl.clone(),
                    source_file: dep.source_file.clone(),
                    message: format!(
                        "dependency '{}' points to a local filesystem path ('{}') which breaks hermetic CI builds",
                        dep.name,
                        dep.source_url.as_deref().unwrap_or("<local>")
                    ),
                });
            }
            PinningKind::Unpinned => {
                unpinned_count += 1;
                findings.push(DependencyAuditFinding {
                    severity: if opts.allow_unpinned {
                        AuditSeverity::Warning
                    } else {
                        AuditSeverity::Error
                    },
                    code: "UNPINNED_VERSION".to_string(),
                    dependency: dep.name.clone(),
                    purl: dep.purl.clone(),
                    source_file: dep.source_file.clone(),
                    message: format!(
                        "dependency '{}' has no resolved version constraint",
                        dep.name
                    ),
                });
            }
        }

        // 2. Insecure HTTP source URL check
        if let Some(ref url) = dep.source_url {
            if url.trim().to_ascii_lowercase().starts_with("http://") {
                findings.push(DependencyAuditFinding {
                    severity: AuditSeverity::Error,
                    code: "INSECURE_HTTP_SOURCE".to_string(),
                    dependency: dep.name.clone(),
                    purl: dep.purl.clone(),
                    source_file: dep.source_file.clone(),
                    message: format!(
                        "dependency '{}' uses plaintext HTTP source URL '{}' (require HTTPS/SSH)",
                        dep.name, url
                    ),
                });
            }
        }

        // 3. License policy check
        match &dep.license {
            Some(lic) => {
                if let Some(matched_rule) = license_matches_denied(lic, &opts.deny_licenses) {
                    license_violation_count += 1;
                    findings.push(DependencyAuditFinding {
                        severity: AuditSeverity::Error,
                        code: "DENIED_LICENSE".to_string(),
                        dependency: dep.name.clone(),
                        purl: dep.purl.clone(),
                        source_file: dep.source_file.clone(),
                        message: format!(
                            "dependency '{}' declares denied license '{}' (matched policy rule '{}')",
                            dep.name, lic, matched_rule
                        ),
                    });
                }
            }
            None => {
                if opts.fail_on_unknown_license {
                    license_violation_count += 1;
                    findings.push(DependencyAuditFinding {
                        severity: AuditSeverity::Error,
                        code: "UNKNOWN_LICENSE".to_string(),
                        dependency: dep.name.clone(),
                        purl: dep.purl.clone(),
                        source_file: dep.source_file.clone(),
                        message: format!(
                            "dependency '{}' has no declared/known SPDX license",
                            dep.name
                        ),
                    });
                }
            }
        }
    }

    // 4. Duplicate conflicting versions check
    let mut duplicate_conflict_count = 0usize;
    for (cid, vers) in &versions_by_id {
        if vers.len() > 1 {
            duplicate_conflict_count += 1;
            let ver_list: Vec<String> = vers.iter().cloned().collect();
            let (dep_name, src) = first_source_by_id
                .get(cid)
                .cloned()
                .unwrap_or_else(|| (cid.clone(), String::new()));
            findings.push(DependencyAuditFinding {
                severity: AuditSeverity::Error,
                code: "CONFLICTING_DUPLICATE_VERSION".to_string(),
                dependency: dep_name,
                purl: cid.clone(),
                source_file: src,
                message: format!(
                    "conflicting duplicate versions detected for '{}': [{}]",
                    cid,
                    ver_list.join(", ")
                ),
            });
        }
    }

    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.purl.cmp(&b.purl))
    });

    let error_count = findings
        .iter()
        .filter(|f| f.severity == AuditSeverity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == AuditSeverity::Warning)
        .count();
    let passed = error_count == 0 && (!opts.fail_on_warnings || warning_count == 0);

    DependencyAuditReport {
        passed,
        total_dependencies: deps.len(),
        error_count,
        warning_count,
        unpinned_count,
        license_violation_count,
        duplicate_conflict_count,
        by_ecosystem,
        dependencies: deps,
        findings,
    }
}

/// Convert dependency audit findings to secret-redacted CI annotations.
pub fn audit_report_to_annotations(report: &DependencyAuditReport) -> Vec<CiAnnotation> {
    report
        .findings
        .iter()
        .map(|f| CiAnnotation {
            severity: match f.severity {
                AuditSeverity::Error => AnnotationSeverity::Error,
                AuditSeverity::Warning => AnnotationSeverity::Warning,
                AuditSeverity::Info => AnnotationSeverity::Notice,
            },
            title: Some(format!("audit-deps: {}", f.code)),
            message: format!("{} ({})", f.message, f.purl),
            file: if f.source_file.is_empty() {
                None
            } else {
                Some(f.source_file.clone())
            },
            line: None,
            col: None,
            code: Some(f.code.clone()),
        })
        .collect()
}

/// Format dependency audit findings as native CI annotations.
pub fn format_audit_annotations(
    report: &DependencyAuditReport,
    provider: CiProvider,
    redactor: &SecretRedactor,
) -> String {
    let anns = audit_report_to_annotations(report);
    format_ci_annotations(&anns, provider, Some(redactor))
}

/// Format dependency audit findings as GitLab CI Code Quality JSON.
pub fn format_audit_gitlab_code_quality(
    report: &DependencyAuditReport,
    redactor: &SecretRedactor,
) -> Result<String, FastlaneError> {
    let anns = audit_report_to_annotations(report);
    let val = format_gitlab_code_quality_json(&anns, Some(redactor));
    Ok(serde_json::to_string_pretty(&val)?)
}

// ---------------------------------------------------------------------------
// 6. CycloneDX 1.5 JSON SBOM Generator & Validator (`sbom`)
// ---------------------------------------------------------------------------

pub const CYCLONEDX_1_5_SCHEMA: &str = "http://cyclonedx.org/schema/bom-1.5.schema.json";
pub const CYCLONEDX_BOM_FORMAT: &str = "CycloneDX";
pub const CYCLONEDX_SPEC_VERSION: &str = "1.5";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycloneDxSbomOptions {
    pub app_name: String,
    pub app_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(default)]
    pub license_overrides: BTreeMap<String, String>,
}

impl Default for CycloneDxSbomOptions {
    fn default() -> Self {
        Self {
            app_name: "mobile-app".to_string(),
            app_version: "1.0.0".to_string(),
            timestamp: Some("2026-01-01T00:00:00Z".to_string()),
            serial_number: None,
            license_overrides: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycloneDxToolComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycloneDxTools {
    pub components: Vec<CycloneDxToolComponent>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycloneDxRootComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycloneDxMetadata {
    pub timestamp: String,
    pub tools: CycloneDxTools,
    pub component: CycloneDxRootComponent,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycloneDxHash {
    pub alg: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycloneDxLicenseInner {
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycloneDxLicenseEntry {
    pub license: CycloneDxLicenseInner,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycloneDxProperty {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycloneDxComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub purl: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<CycloneDxHash>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub licenses: Vec<CycloneDxLicenseEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CycloneDxProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycloneDxDependencyNode {
    #[serde(rename = "ref")]
    pub bom_ref: String,
    #[serde(rename = "dependsOn", default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycloneDxBom {
    #[serde(rename = "$schema")]
    pub schema: String,
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    #[serde(rename = "serialNumber")]
    pub serial_number: String,
    pub version: u32,
    pub metadata: CycloneDxMetadata,
    pub components: Vec<CycloneDxComponent>,
    pub dependencies: Vec<CycloneDxDependencyNode>,
}

/// Derive a deterministic RFC 4122 UUID v5-shaped `urn:uuid:...` from canonical SBOM inputs.
pub fn deterministic_cyclonedx_serial_number(
    app_name: &str,
    app_version: &str,
    sorted_purls: &[String],
) -> String {
    let mut material = String::new();
    material.push_str("cyclonedx-1.5:");
    material.push_str(app_name);
    material.push('@');
    material.push_str(app_version);
    for p in sorted_purls {
        material.push('\n');
        material.push_str(p);
    }
    let mut digest = sha256(material.as_bytes());
    // Set RFC 4122 version 5 & variant bits on the first 16 bytes
    if let Some(b) = digest.get_mut(6) {
        *b = (*b & 0x0f) | 0x50;
    }
    if let Some(b) = digest.get_mut(8) {
        *b = (*b & 0x3f) | 0x80;
    }
    let hex = hex_encode(digest.get(..16).unwrap_or(&[]));
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        hex.get(0..8).unwrap_or(""),
        hex.get(8..12).unwrap_or(""),
        hex.get(12..16).unwrap_or(""),
        hex.get(16..20).unwrap_or(""),
        hex.get(20..32).unwrap_or(""),
    )
}

/// Generate a deterministic CycloneDX 1.5 JSON SBOM from parsed mobile dependencies.
pub fn generate_cyclonedx_1_5_sbom(
    raw_deps: &[MobileDependency],
    opts: &CycloneDxSbomOptions,
) -> CycloneDxBom {
    // Deduplicate by canonical PURL in a BTreeMap for total byte-for-byte determinism
    let mut merged: BTreeMap<String, MobileDependency> = BTreeMap::new();
    for dep in raw_deps {
        let mut d = dep.clone();
        d.license = resolve_effective_license(&d, &opts.license_overrides);
        merged
            .entry(d.purl.clone())
            .and_modify(|existing| {
                // Canonical order-independent merge so SBOM output is byte-for-byte deterministic
                if d.ecosystem < existing.ecosystem {
                    existing.ecosystem = d.ecosystem;
                }
                if d.pinning < existing.pinning {
                    existing.pinning = d.pinning;
                }
                if existing.checksum_sha1.is_none()
                    || (d.checksum_sha1.is_some() && d.checksum_sha1 < existing.checksum_sha1)
                {
                    existing.checksum_sha1 = d.checksum_sha1.clone();
                }
                if existing.checksum_sha256.is_none()
                    || (d.checksum_sha256.is_some() && d.checksum_sha256 < existing.checksum_sha256)
                {
                    existing.checksum_sha256 = d.checksum_sha256.clone();
                }
                if existing.revision.is_none()
                    || (d.revision.is_some() && d.revision < existing.revision)
                {
                    existing.revision = d.revision.clone();
                }
                if existing.branch.is_none() || (d.branch.is_some() && d.branch < existing.branch) {
                    existing.branch = d.branch.clone();
                }
                if existing.license.is_none()
                    || (d.license.is_some() && d.license < existing.license)
                {
                    existing.license = d.license.clone();
                }
                let mut dep_set: BTreeSet<String> = existing.dependencies.iter().cloned().collect();
                for sub in &d.dependencies {
                    dep_set.insert(sub.clone());
                }
                existing.dependencies = dep_set.into_iter().collect();
            })
            .or_insert(d);
    }

    let sorted_purls: Vec<String> = merged.keys().cloned().collect();
    let serial_number = opts.serial_number.clone().unwrap_or_else(|| {
        deterministic_cyclonedx_serial_number(&opts.app_name, &opts.app_version, &sorted_purls)
    });

    let root_ref = format!(
        "pkg:generic/{}@{}",
        purl_percent_encode_segment(&opts.app_name),
        purl_percent_encode_segment(&opts.app_version)
    );

    let mut components = Vec::with_capacity(merged.len());
    let mut dependency_nodes = Vec::with_capacity(merged.len() + 1);
    let mut valid_refs: BTreeSet<String> = BTreeSet::new();
    valid_refs.insert(root_ref.clone());
    for purl in merged.keys() {
        valid_refs.insert(purl.clone());
    }

    for (purl, dep) in &merged {
        let mut hashes = Vec::new();
        if let Some(ref s1) = dep.checksum_sha1 {
            hashes.push(CycloneDxHash {
                alg: "SHA-1".to_string(),
                content: s1.clone(),
            });
        }
        if let Some(ref s256) = dep.checksum_sha256 {
            hashes.push(CycloneDxHash {
                alg: "SHA-256".to_string(),
                content: s256.clone(),
            });
        }

        let mut licenses = Vec::new();
        if let Some(ref lic) = dep.license {
            licenses.push(CycloneDxLicenseEntry {
                license: CycloneDxLicenseInner { id: lic.clone() },
            });
        }

        let mut properties = vec![
            CycloneDxProperty {
                name: "fastlane-rs:ecosystem".to_string(),
                value: dep.ecosystem.as_str().to_string(),
            },
            CycloneDxProperty {
                name: "fastlane-rs:pinning".to_string(),
                value: dep.pinning.as_str().to_string(),
            },
        ];
        if let Some(ref rev) = dep.revision {
            properties.push(CycloneDxProperty {
                name: "fastlane-rs:revision".to_string(),
                value: rev.clone(),
            });
        }
        if let Some(ref br) = dep.branch {
            properties.push(CycloneDxProperty {
                name: "fastlane-rs:branch".to_string(),
                value: br.clone(),
            });
        }

        components.push(CycloneDxComponent {
            component_type: "library".to_string(),
            bom_ref: purl.clone(),
            group: dep.group.clone(),
            name: dep.name.clone(),
            version: dep.version.clone(),
            purl: purl.clone(),
            hashes,
            licenses,
            properties,
        });
    }

    // Root application depends on all top-level components deterministically
    dependency_nodes.push(CycloneDxDependencyNode {
        bom_ref: root_ref.clone(),
        depends_on: sorted_purls.clone(),
    });

    for (purl, dep) in &merged {
        let deps_filtered: Vec<String> = dep
            .dependencies
            .iter()
            .filter(|r| valid_refs.contains(*r) && *r != purl)
            .cloned()
            .collect();
        dependency_nodes.push(CycloneDxDependencyNode {
            bom_ref: purl.clone(),
            depends_on: deps_filtered,
        });
    }

    CycloneDxBom {
        schema: CYCLONEDX_1_5_SCHEMA.to_string(),
        bom_format: CYCLONEDX_BOM_FORMAT.to_string(),
        spec_version: CYCLONEDX_SPEC_VERSION.to_string(),
        serial_number,
        version: 1,
        metadata: CycloneDxMetadata {
            timestamp: opts
                .timestamp
                .clone()
                .unwrap_or_else(|| "2026-01-01T00:00:00Z".to_string()),
            tools: CycloneDxTools {
                components: vec![CycloneDxToolComponent {
                    component_type: "application".to_string(),
                    name: "fastlane-rs".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                }],
            },
            component: CycloneDxRootComponent {
                component_type: "application".to_string(),
                bom_ref: root_ref,
                name: opts.app_name.clone(),
                version: opts.app_version.clone(),
            },
        },
        components,
        dependencies: dependency_nodes,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycloneDxValidationReport {
    pub valid: bool,
    pub component_count: usize,
    pub dependency_edge_count: usize,
    pub issues: Vec<String>,
}

fn is_valid_urn_uuid(s: &str) -> bool {
    let Some(uuid) = s.strip_prefix("urn:uuid:") else {
        return false;
    };
    let parts: Vec<&str> = uuid.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    let expected = [8usize, 4, 4, 4, 12];
    for (p, exp_len) in parts.iter().zip(expected.iter()) {
        if p.len() != *exp_len || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
    }
    true
}

/// Validate a Package URL (`pkg:<type>/<name>...`).
pub fn is_valid_purl(purl: &str) -> bool {
    let Some(rest) = purl.strip_prefix("pkg:") else {
        return false;
    };
    let Some((ptype, remainder)) = rest.split_once('/') else {
        return false;
    };
    if ptype.is_empty()
        || !ptype.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'+' | b'-')
        })
    {
        return false;
    }
    !remainder.trim().is_empty() && !remainder.contains(' ')
}

/// Validate a CycloneDX 1.5 JSON SBOM string for schema compliance, PURL validity, unique `bom-ref`s,
/// and dependency graph referential integrity.
pub fn validate_cyclonedx_1_5_sbom(bom_json: &str) -> CycloneDxValidationReport {
    let mut issues = Vec::new();
    let root: serde_json::Value = match serde_json::from_str(bom_json) {
        Ok(v) => v,
        Err(e) => {
            return CycloneDxValidationReport {
                valid: false,
                component_count: 0,
                dependency_edge_count: 0,
                issues: vec![format!("invalid JSON: {e}")],
            };
        }
    };

    if root.get("bomFormat").and_then(serde_json::Value::as_str) != Some(CYCLONEDX_BOM_FORMAT) {
        issues.push("bomFormat must equal 'CycloneDX'".to_string());
    }
    if root.get("specVersion").and_then(serde_json::Value::as_str) != Some(CYCLONEDX_SPEC_VERSION) {
        issues.push("specVersion must equal '1.5'".to_string());
    }
    if root
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
        < 1
    {
        issues.push("version must be an integer >= 1".to_string());
    }
    match root.get("serialNumber").and_then(serde_json::Value::as_str) {
        Some(sn) if is_valid_urn_uuid(sn) => {}
        Some(sn) => issues.push(format!(
            "invalid serialNumber '{sn}' (expected urn:uuid:<uuid>)"
        )),
        None => issues.push("missing serialNumber".to_string()),
    }

    let mut known_refs = BTreeSet::new();
    if let Some(root_ref) = root
        .pointer("/metadata/component/bom-ref")
        .and_then(serde_json::Value::as_str)
    {
        known_refs.insert(root_ref.to_string());
    }

    let mut component_count = 0usize;
    if let Some(comps) = root.get("components").and_then(serde_json::Value::as_array) {
        component_count = comps.len();
        for (i, c) in comps.iter().enumerate() {
            let name = c
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if name.trim().is_empty() {
                issues.push(format!("components[{i}] missing non-empty 'name'"));
            }
            let bom_ref = c
                .get("bom-ref")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if bom_ref.is_empty() {
                issues.push(format!("components[{i}] missing 'bom-ref'"));
            } else if !known_refs.insert(bom_ref.to_string()) {
                issues.push(format!("duplicate bom-ref '{bom_ref}' in components"));
            }
            match c.get("purl").and_then(serde_json::Value::as_str) {
                Some(p) if is_valid_purl(p) => {}
                Some(p) => issues.push(format!("components[{i}] has invalid purl '{p}'")),
                None => issues.push(format!("components[{i}] missing 'purl'")),
            }
        }
    } else {
        issues.push("missing 'components' array".to_string());
    }

    let mut dependency_edge_count = 0usize;
    if let Some(deps) = root
        .get("dependencies")
        .and_then(serde_json::Value::as_array)
    {
        for (i, node) in deps.iter().enumerate() {
            let nref = node
                .get("ref")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if !known_refs.contains(nref) {
                issues.push(format!(
                    "dependencies[{i}].ref '{nref}' does not match any component bom-ref"
                ));
            }
            if let Some(on) = node.get("dependsOn").and_then(serde_json::Value::as_array) {
                for target in on {
                    let tref = target.as_str().unwrap_or("");
                    dependency_edge_count += 1;
                    if !known_refs.contains(tref) {
                        issues.push(format!(
                            "dependencies[{i}].dependsOn '{tref}' does not match any component bom-ref"
                        ));
                    }
                }
            }
        }
    }

    CycloneDxValidationReport {
        valid: issues.is_empty(),
        component_count,
        dependency_edge_count,
        issues,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parse_swiftpm_v1_v2_v3_and_purls() {
        let v1 = r#"{
          "object": {
            "pins": [
              {
                "package": "Alamofire",
                "repositoryURL": "https://github.com/Alamofire/Alamofire.git",
                "state": { "branch": null, "revision": "f455c2975872ccd2d9c81594c658af65716e9b9a", "version": "5.9.1" }
              }
            ]
          },
          "version": 1
        }"#;
        let deps1 = parse_package_resolved(v1, "Package.resolved").unwrap();
        assert_eq!(deps1.len(), 1);
        assert_eq!(
            deps1[0].purl,
            "pkg:swift/github.com/Alamofire/Alamofire@5.9.1"
        );
        assert_eq!(deps1[0].pinning, PinningKind::ExactVersion);

        let v2 = r#"{
          "pins": [
            {
              "identity": "swift-nio",
              "kind": "remoteSourceControl",
              "location": "https://github.com/apple/swift-nio.git",
              "state": { "revision": "abc123", "version": "2.65.0" }
            },
            {
              "identity": "internal-sdk",
              "kind": "remoteSourceControl",
              "location": "http://git.internal.local/mobile/internal-sdk.git",
              "state": { "branch": "main", "revision": "deadbeef" }
            }
          ],
          "version": 2
        }"#;
        let deps2 = parse_package_resolved(v2, "Package.resolved").unwrap();
        assert_eq!(deps2.len(), 2);
        let audit = audit_dependencies(&deps2, &DependencyAuditOptions::default());
        assert!(!audit.passed);
        assert!(audit
            .findings
            .iter()
            .any(|f| f.code == "UNPINNED_BRANCH_DEPENDENCY"));
        assert!(audit
            .findings
            .iter()
            .any(|f| f.code == "INSECURE_HTTP_SOURCE"));
    }

    #[test]
    fn parse_podfile_lock_and_cyclonedx_sbom_determinism() {
        let podfile_lock = r#"PODS:
  - Alamofire (5.9.1)
  - FirebaseAnalytics/Core (10.24.0):
    - FirebaseCore (= 10.24.0)
  - FirebaseCore (10.24.0)

DEPENDENCIES:
  - Alamofire (= 5.9.1)
  - FirebaseAnalytics/Core (= 10.24.0)

SPEC CHECKSUMS:
  Alamofire: 111122223333444455556666777788889999aaaa
  FirebaseAnalytics: aaaabbbbccccddddeeeeffff0000111122223333
  FirebaseCore: 9999888877776666555544443333222211110000

COCOAPODS: 1.15.2
"#;
        let deps = parse_podfile_lock(podfile_lock, "Podfile.lock").unwrap();
        assert_eq!(deps.len(), 3);
        let fa = deps
            .iter()
            .find(|d| d.subpath.as_deref() == Some("Core"))
            .unwrap();
        assert_eq!(fa.purl, "pkg:cocoapods/FirebaseAnalytics@10.24.0#Core");
        assert_eq!(fa.dependencies, vec!["pkg:cocoapods/FirebaseCore@10.24.0"]);

        let mut rev_deps = deps.clone();
        rev_deps.reverse();
        let sbom_a = generate_cyclonedx_1_5_sbom(&deps, &CycloneDxSbomOptions::default());
        let sbom_b = generate_cyclonedx_1_5_sbom(&rev_deps, &CycloneDxSbomOptions::default());
        let json_a = serde_json::to_string_pretty(&sbom_a).unwrap();
        let json_b = serde_json::to_string_pretty(&sbom_b).unwrap();
        assert_eq!(
            json_a, json_b,
            "CycloneDX 1.5 SBOM must be byte-for-byte deterministic"
        );

        let val = validate_cyclonedx_1_5_sbom(&json_a);
        assert!(val.valid, "issues: {:?}", val.issues);
        assert_eq!(val.component_count, 3);
    }

    #[test]
    fn parse_gradle_catalog_and_lockfile_duplicate_detection() {
        let toml = r#"
[versions]
okhttp = "4.12.0"
retrofit = "2.11.0"
agp = "8.5.0"

[libraries]
okhttp = { group = "com.squareup.okhttp3", name = "okhttp", version.ref = "okhttp" }
retrofit = { module = "com.squareup.retrofit2:retrofit", version.ref = "retrofit" }

[plugins]
android-application = { id = "com.android.application", version.ref = "agp" }
"#;
        let cat_deps = parse_gradle_libs_versions_toml(toml, "gradle/libs.versions.toml").unwrap();
        assert_eq!(cat_deps.len(), 3);

        let lockfile = r#"# Gradle lockfile
com.squareup.okhttp3:okhttp:4.11.0=debugCompileClasspath
com.squareup.okhttp3:okhttp:4.12.0=releaseCompileClasspath
empty=
"#;
        let lock_deps = parse_gradle_lockfile(lockfile, "gradle.lockfile").unwrap();
        let audit = audit_dependencies(&lock_deps, &DependencyAuditOptions::default());
        assert!(!audit.passed);
        assert_eq!(audit.duplicate_conflict_count, 1);
        assert!(audit
            .findings
            .iter()
            .any(|f| f.code == "CONFLICTING_DUPLICATE_VERSION"));
    }

    proptest! {
        #[test]
        fn prop_lockfile_parsers_never_panic_on_arbitrary_input(s in "\\PC{0,300}") {
            let _ = parse_package_resolved(&s, "Package.resolved");
            let _ = parse_podfile_lock(&s, "Podfile.lock");
            let _ = parse_gradle_libs_versions_toml(&s, "libs.versions.toml");
            let _ = parse_gradle_lockfile(&s, "gradle.lockfile");
            let _ = validate_cyclonedx_1_5_sbom(&s);
        }

        #[test]
        fn prop_cyclonedx_sbom_order_invariant_and_always_valid(
            names in proptest::collection::vec("[a-z][a-z0-9_-]{1,12}", 1..8),
            vers in proptest::collection::vec("[0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2}", 1..8),
        ) {
            let mut deps = Vec::new();
            for (n, v) in names.iter().zip(vers.iter()) {
                let purl = build_maven_purl("com.example", n, Some(v));
                deps.push(MobileDependency {
                    ecosystem: DependencyEcosystem::GradleLockfile,
                    name: n.clone(),
                    group: Some("com.example".to_string()),
                    subpath: None,
                    canonical_id: format!("maven:com.example:{n}"),
                    version: Some(v.clone()),
                    revision: None,
                    branch: None,
                    source_url: None,
                    checksum_sha1: None,
                    checksum_sha256: None,
                    pinning: PinningKind::ExactVersion,
                    purl,
                    license: Some("MIT".to_string()),
                    configurations: Vec::new(),
                    dependencies: Vec::new(),
                    source_file: "gradle.lockfile".to_string(),
                });
            }
            let mut rev = deps.clone();
            rev.reverse();
            let j1 = serde_json::to_string(&generate_cyclonedx_1_5_sbom(&deps, &CycloneDxSbomOptions::default())).unwrap();
            let j2 = serde_json::to_string(&generate_cyclonedx_1_5_sbom(&rev, &CycloneDxSbomOptions::default())).unwrap();
            prop_assert_eq!(&j1, &j2);
            let val = validate_cyclonedx_1_5_sbom(&j1);
            prop_assert!(val.valid, "SBOM validation failed: {:?}", val.issues);
        }

        #[test]
        fn prop_purls_and_spdx_license_policy_invariants(
            owner in "[A-Za-z0-9_-]{1,12}",
            repo in "[A-Za-z0-9._-]{1,12}",
            ver in "[0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2}",
            subspec in proptest::option::of("[A-Za-z0-9_]{1,10}"),
        ) {
            let url = format!("https://github.com/{owner}/{repo}.git");
            let (_, _, swift_purl) = build_swift_purl(Some(&url), &repo, Some(&ver));
            prop_assert!(is_valid_purl(&swift_purl));
            prop_assert!(swift_purl.starts_with("pkg:swift/github.com/"));

            let pod_purl = build_cocoapods_purl(&repo, Some(&ver), subspec.as_deref());
            prop_assert!(is_valid_purl(&pod_purl));
            prop_assert!(pod_purl.starts_with("pkg:cocoapods/"));

            let maven_purl = build_maven_purl(&format!("com.{owner}"), &repo, Some(&ver));
            prop_assert!(is_valid_purl(&maven_purl));
            prop_assert!(maven_purl.starts_with("pkg:maven/"));

            let denied = vec!["GPL".to_string(), "AGPL-3.0-only".to_string()];
            prop_assert!(license_matches_denied("MIT OR GPL-3.0-only", &denied).is_none());
            prop_assert!(license_matches_denied("MIT AND GPL-3.0-only", &denied).is_some());
            prop_assert!(license_matches_denied("LGPL-3.0-only", &denied).is_none());
        }
    }
}

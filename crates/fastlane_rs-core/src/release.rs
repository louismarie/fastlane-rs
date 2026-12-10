//! Conventional Commits SemVer calculator, grouped Markdown changelog generator,
//! and GitHub (`set_github_release`) / GitLab (`create_release`) release publishers.
//!
//! Features:
//! - Strict Conventional Commits v1.0.0 parser (`<type>[optional (<scope>)][!]: <description>` +
//!   `BREAKING CHANGE:` / `BREAKING-CHANGE:` footers)
//! - Deterministic SemVer 2.0.0 parser & next-version calculator (Major/Minor/Patch, `0.x.y`
//!   breaking-is-minor option, prerelease tag bumping e.g. `rc.1 -> rc.2`)
//! - Grouped Markdown changelog generator (Breaking Changes, Features, Bug Fixes, Performance,
//!   Refactoring, Documentation, Other Changes) with deterministic ordering & compare URLs
//! - GitHub `set_github_release` & GitLab `create_release` payload builders + live HTTP publishers
//!   with binary release asset upload, SHA-256 checksum verification, 422 upsert, 429/503 retries,
//!   and secret redaction.

use crate::api::TransientFault;
use crate::ci_helpers::GitCommit;
use crate::crypto::{hex_encode, sha256};
use crate::error::FastlaneError;
use crate::http::{
    send_http_request_binary_with_retry, send_http_request_with_retry, split_http_url, HttpRequest,
    MockRouteResponse, RecordingMockServer, RetryPolicy,
};
use crate::redact::SecretRedactor;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// SemVer 2.0.0 Parser & Bump Calculator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerelease: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_metadata: Option<String>,
}

impl SemVer {
    pub fn format_core(&self) -> String {
        format!("{}.{}.{}", self.major, self.minor, self.patch)
    }

    pub fn format_full(&self) -> String {
        let mut s = self.format_core();
        if let Some(ref pre) = self.prerelease {
            s.push('-');
            s.push_str(pre);
        }
        if let Some(ref bm) = self.build_metadata {
            s.push('+');
            s.push_str(bm);
        }
        s
    }
}

/// Parse a SemVer string (with optional leading `v`, optional `-prerelease`, optional `+build`).
pub fn parse_semver(raw: &str) -> Result<SemVer, FastlaneError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if stripped.is_empty() {
        return Err(FastlaneError::ActionFailed {
            action: "semver".to_string(),
            message: "empty version string".to_string(),
        });
    }
    let (without_build, build_metadata) = match stripped.split_once('+') {
        Some((left, right)) if !right.is_empty() => (left, Some(right.to_string())),
        Some(_) => {
            return Err(FastlaneError::ActionFailed {
                action: "semver".to_string(),
                message: format!("empty build metadata in version '{raw}'"),
            });
        }
        None => (stripped, None),
    };
    let (core, prerelease) = match without_build.split_once('-') {
        Some((left, right)) if !right.is_empty() => (left, Some(right.to_string())),
        Some(_) => {
            return Err(FastlaneError::ActionFailed {
                action: "semver".to_string(),
                message: format!("empty prerelease tag in version '{raw}'"),
            });
        }
        None => (without_build, None),
    };

    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(FastlaneError::ActionFailed {
            action: "semver".to_string(),
            message: format!("invalid SemVer '{raw}': expected MAJOR.MINOR.PATCH"),
        });
    }
    let major = parts[0]
        .parse::<u64>()
        .map_err(|_| FastlaneError::ActionFailed {
            action: "semver".to_string(),
            message: format!("invalid major version in '{raw}'"),
        })?;
    let minor = parts[1]
        .parse::<u64>()
        .map_err(|_| FastlaneError::ActionFailed {
            action: "semver".to_string(),
            message: format!("invalid minor version in '{raw}'"),
        })?;
    let patch = parts[2]
        .parse::<u64>()
        .map_err(|_| FastlaneError::ActionFailed {
            action: "semver".to_string(),
            message: format!("invalid patch version in '{raw}'"),
        })?;

    Ok(SemVer {
        major,
        minor,
        patch,
        prerelease,
        build_metadata,
    })
}

// ---------------------------------------------------------------------------
// Conventional Commits v1.0.0 Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum CommitCategory {
    Feat,
    Fix,
    Perf,
    Refactor,
    Docs,
    Test,
    Build,
    Ci,
    Chore,
    Style,
    Revert,
    Other,
}

impl CommitCategory {
    pub fn from_type_str(t: &str) -> Self {
        match t.to_ascii_lowercase().as_str() {
            "feat" | "feature" => Self::Feat,
            "fix" | "bugfix" => Self::Fix,
            "perf" => Self::Perf,
            "refactor" => Self::Refactor,
            "docs" | "doc" => Self::Docs,
            "test" | "tests" => Self::Test,
            "build" => Self::Build,
            "ci" => Self::Ci,
            "chore" => Self::Chore,
            "style" => Self::Style,
            "revert" => Self::Revert,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedConventionalCommit {
    pub commit_type: CommitCategory,
    pub raw_type: Option<String>,
    pub scope: Option<String>,
    pub description: String,
    pub breaking: bool,
    pub breaking_notes: Vec<String>,
    pub short_hash: String,
    pub author: String,
    pub is_merge: bool,
}

/// Parse a `GitCommit` according to Conventional Commits v1.0.0.
pub fn parse_conventional_commit(commit: &GitCommit) -> ParsedConventionalCommit {
    let subject = commit.subject.trim();
    let mut commit_type = CommitCategory::Other;
    let mut raw_type = None;
    let mut scope = None;
    let mut description = subject.to_string();
    let mut breaking = false;

    if let Some((prefix, rest)) = subject.split_once(':') {
        let rest_trimmed = rest.trim();
        if !prefix.is_empty() && !rest_trimmed.is_empty() && !prefix.contains(' ') {
            let (prefix_no_bang, has_bang) = match prefix.strip_suffix('!') {
                Some(p) => (p, true),
                None => (prefix, false),
            };
            let (ty_part, sc_part) = if let Some(open) = prefix_no_bang.find('(') {
                if prefix_no_bang.ends_with(')') && open > 0 {
                    let ty = &prefix_no_bang[..open];
                    let sc = &prefix_no_bang[open + 1..prefix_no_bang.len() - 1];
                    (
                        ty,
                        if sc.trim().is_empty() {
                            None
                        } else {
                            Some(sc.trim().to_string())
                        },
                    )
                } else {
                    (prefix_no_bang, None)
                }
            } else {
                (prefix_no_bang, None)
            };

            if !ty_part.is_empty()
                && ty_part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                let cat = CommitCategory::from_type_str(ty_part);
                if cat != CommitCategory::Other {
                    commit_type = cat;
                    raw_type = Some(ty_part.to_ascii_lowercase());
                    scope = sc_part;
                    description = rest_trimmed.to_string();
                    breaking = has_bang;
                }
            }
        }
    }

    let mut breaking_notes = Vec::new();
    for line in commit.body.lines() {
        let l = line.trim();
        if let Some(note) = l
            .strip_prefix("BREAKING CHANGE:")
            .or_else(|| l.strip_prefix("BREAKING-CHANGE:"))
        {
            breaking = true;
            let trimmed_note = note.trim();
            if !trimmed_note.is_empty() {
                breaking_notes.push(trimmed_note.to_string());
            }
        }
    }

    ParsedConventionalCommit {
        commit_type,
        raw_type,
        scope,
        description,
        breaking,
        breaking_notes,
        short_hash: commit.short_hash.clone(),
        author: commit.author.clone(),
        is_merge: commit.is_merge,
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SemVerBumpLevel {
    None,
    Patch,
    Minor,
    Major,
    Prerelease,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SemVerCalculationOptions {
    /// Per SemVer 0.x convention: breaking changes on `0.y.z` bump minor instead of major (default `true`).
    pub pre_1_0_breaking_is_minor: bool,
    /// Optional prerelease channel (e.g. `"rc"`, `"beta"`, `"alpha"`).
    pub prerelease_tag: Option<String>,
    /// Ignore merge commits when determining bump level.
    pub exclude_merges: bool,
    /// Force at least a patch bump even if only chore/docs commits exist.
    pub force_patch: bool,
}

impl Default for SemVerCalculationOptions {
    fn default() -> Self {
        Self {
            pre_1_0_breaking_is_minor: true,
            prerelease_tag: None,
            exclude_merges: true,
            force_patch: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SemVerCalculation {
    pub current_version: String,
    pub next_version: String,
    pub bump_level: SemVerBumpLevel,
    pub breaking_count: usize,
    pub feat_count: usize,
    pub fix_count: usize,
    pub perf_count: usize,
    pub parsed_commits: Vec<ParsedConventionalCommit>,
}

/// Calculate the next SemVer version from a current version and a slice of commits.
pub fn calculate_next_semver(
    current_version: &str,
    commits: &[GitCommit],
    opts: &SemVerCalculationOptions,
) -> Result<SemVerCalculation, FastlaneError> {
    let cur = parse_semver(current_version)?;
    let parsed_commits: Vec<ParsedConventionalCommit> = commits
        .iter()
        .filter(|c| !opts.exclude_merges || !c.is_merge)
        .map(parse_conventional_commit)
        .collect();

    let mut breaking_count = 0usize;
    let mut feat_count = 0usize;
    let mut fix_count = 0usize;
    let mut perf_count = 0usize;
    let mut revert_count = 0usize;

    for pc in &parsed_commits {
        if pc.breaking {
            breaking_count += 1;
        }
        match pc.commit_type {
            CommitCategory::Feat => feat_count += 1,
            CommitCategory::Fix => fix_count += 1,
            CommitCategory::Perf => perf_count += 1,
            CommitCategory::Revert => revert_count += 1,
            _ => {}
        }
    }

    let raw_bump = if breaking_count > 0 {
        if cur.major == 0 && opts.pre_1_0_breaking_is_minor {
            SemVerBumpLevel::Minor
        } else {
            SemVerBumpLevel::Major
        }
    } else if feat_count > 0 {
        SemVerBumpLevel::Minor
    } else if fix_count > 0 || perf_count > 0 || revert_count > 0 || opts.force_patch {
        SemVerBumpLevel::Patch
    } else {
        SemVerBumpLevel::None
    };

    let (next, effective_bump) = if let Some(ref pre_tag) = opts.prerelease_tag {
        // If current version already carries `<pre_tag>.<N>`, increment `<N>`
        if let Some(ref cur_pre) = cur.prerelease {
            if let Some((tag_part, num_part)) = cur_pre.rsplit_once('.') {
                if tag_part == pre_tag {
                    if let Ok(n) = num_part.parse::<u64>() {
                        let next_v = SemVer {
                            major: cur.major,
                            minor: cur.minor,
                            patch: cur.patch,
                            prerelease: Some(format!("{pre_tag}.{}", n + 1)),
                            build_metadata: None,
                        };
                        return Ok(SemVerCalculation {
                            current_version: cur.format_full(),
                            next_version: next_v.format_full(),
                            bump_level: SemVerBumpLevel::Prerelease,
                            breaking_count,
                            feat_count,
                            fix_count,
                            perf_count,
                            parsed_commits,
                        });
                    }
                }
            }
        }
        // Starting a new prerelease on the bumped core version
        let bumped_core = apply_core_bump(
            &cur,
            if raw_bump == SemVerBumpLevel::None {
                SemVerBumpLevel::Patch
            } else {
                raw_bump
            },
        );
        let next_v = SemVer {
            major: bumped_core.major,
            minor: bumped_core.minor,
            patch: bumped_core.patch,
            prerelease: Some(format!("{pre_tag}.1")),
            build_metadata: None,
        };
        (next_v, SemVerBumpLevel::Prerelease)
    } else if cur.prerelease.is_some() && raw_bump != SemVerBumpLevel::None {
        // Graduate prerelease to stable core version
        let next_v = SemVer {
            major: cur.major,
            minor: cur.minor,
            patch: cur.patch,
            prerelease: None,
            build_metadata: None,
        };
        (next_v, raw_bump)
    } else {
        (apply_core_bump(&cur, raw_bump), raw_bump)
    };

    Ok(SemVerCalculation {
        current_version: cur.format_full(),
        next_version: next.format_full(),
        bump_level: effective_bump,
        breaking_count,
        feat_count,
        fix_count,
        perf_count,
        parsed_commits,
    })
}

fn apply_core_bump(cur: &SemVer, bump: SemVerBumpLevel) -> SemVer {
    match bump {
        SemVerBumpLevel::Major => SemVer {
            major: cur.major + 1,
            minor: 0,
            patch: 0,
            prerelease: None,
            build_metadata: None,
        },
        SemVerBumpLevel::Minor => SemVer {
            major: cur.major,
            minor: cur.minor + 1,
            patch: 0,
            prerelease: None,
            build_metadata: None,
        },
        SemVerBumpLevel::Patch => SemVer {
            major: cur.major,
            minor: cur.minor,
            patch: cur.patch + 1,
            prerelease: None,
            build_metadata: None,
        },
        SemVerBumpLevel::None | SemVerBumpLevel::Prerelease => cur.clone(),
    }
}

// ---------------------------------------------------------------------------
// Grouped Markdown Changelog Generator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupedChangelogOptions {
    pub version_tag: String,
    pub previous_tag: Option<String>,
    pub release_date: Option<String>,
    pub repo_url: Option<String>,
    pub include_misc_sections: bool,
    pub include_authors: bool,
}

impl Default for GroupedChangelogOptions {
    fn default() -> Self {
        Self {
            version_tag: "v0.1.0".to_string(),
            previous_tag: None,
            release_date: None,
            repo_url: None,
            include_misc_sections: false,
            include_authors: false,
        }
    }
}

/// Generate a deterministic, grouped Markdown changelog from parsed conventional commits.
pub fn generate_grouped_changelog(
    commits: &[ParsedConventionalCommit],
    opts: &GroupedChangelogOptions,
) -> String {
    let mut breaking_items = Vec::new();
    let mut feat_items = Vec::new();
    let mut fix_items = Vec::new();
    let mut perf_items = Vec::new();
    let mut refactor_items = Vec::new();
    let mut docs_items = Vec::new();
    let mut other_items = Vec::new();

    for c in commits {
        let formatted = format_changelog_bullet(c, opts);
        if c.breaking {
            if c.breaking_notes.is_empty() {
                breaking_items.push(formatted.clone());
            } else {
                for note in &c.breaking_notes {
                    let prefix = c
                        .scope
                        .as_deref()
                        .map(|s| format!("**{s}**: "))
                        .unwrap_or_default();
                    let hash_suffix = if c.short_hash.is_empty() {
                        String::new()
                    } else {
                        format!(" (`{}`)", c.short_hash)
                    };
                    breaking_items.push(format!("- {prefix}{note}{hash_suffix}"));
                }
            }
        }
        match c.commit_type {
            CommitCategory::Feat => feat_items.push(formatted),
            CommitCategory::Fix => fix_items.push(formatted),
            CommitCategory::Perf => perf_items.push(formatted),
            CommitCategory::Refactor => refactor_items.push(formatted),
            CommitCategory::Docs => docs_items.push(formatted),
            CommitCategory::Revert | CommitCategory::Other => other_items.push(formatted),
            CommitCategory::Chore
            | CommitCategory::Ci
            | CommitCategory::Build
            | CommitCategory::Test
            | CommitCategory::Style => {
                if opts.include_misc_sections {
                    other_items.push(formatted);
                }
            }
        }
    }

    let mut md = String::new();
    let heading = match (&opts.repo_url, &opts.previous_tag) {
        (Some(repo), Some(prev)) => {
            let clean_repo = repo.trim_end_matches('/');
            format!(
                "## [{}]({clean_repo}/compare/{prev}...{})",
                opts.version_tag, opts.version_tag
            )
        }
        _ => format!("## {}", opts.version_tag),
    };
    md.push_str(&heading);
    if let Some(ref date) = opts.release_date {
        md.push_str(&format!(" ({date})"));
    }
    md.push('\n');

    let sections: [(&str, &[String]); 7] = [
        ("Breaking Changes", &breaking_items),
        ("Features", &feat_items),
        ("Bug Fixes", &fix_items),
        ("Performance Improvements", &perf_items),
        (
            "Refactoring",
            if opts.include_misc_sections {
                &refactor_items
            } else {
                &[]
            },
        ),
        (
            "Documentation",
            if opts.include_misc_sections {
                &docs_items
            } else {
                &[]
            },
        ),
        ("Other Changes", &other_items),
    ];

    let mut wrote_any = false;
    for (title, items) in sections {
        if items.is_empty() {
            continue;
        }
        wrote_any = true;
        md.push_str(&format!("\n### {title}\n\n"));
        for line in items {
            md.push_str(line);
            md.push('\n');
        }
    }

    if !wrote_any {
        md.push_str("\nNo user-facing changes.\n");
    }

    md
}

fn format_changelog_bullet(c: &ParsedConventionalCommit, opts: &GroupedChangelogOptions) -> String {
    let mut line = String::from("- ");
    if let Some(ref sc) = c.scope {
        line.push_str(&format!("**{sc}**: "));
    }
    line.push_str(&c.description);
    if !c.short_hash.is_empty() {
        line.push_str(&format!(" (`{}`)", c.short_hash));
    }
    if opts.include_authors && !c.author.is_empty() {
        line.push_str(&format!(" — {}", c.author));
    }
    line
}

// ---------------------------------------------------------------------------
// GitHub (`set_github_release`) & GitLab (`create_release`) Payload Builders & Publishers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseAsset {
    pub name: String,
    pub content_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bytes: Vec<u8>,
    pub sha256: String,
}

impl ReleaseAsset {
    pub fn from_bytes(
        name: impl Into<String>,
        content_type: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Self {
        let digest = hex_encode(&sha256(&bytes));
        Self {
            name: name.into(),
            content_type: content_type.into(),
            bytes,
            sha256: digest,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitHubReleaseParams {
    pub owner: String,
    pub repo: String,
    pub tag_name: String,
    #[serde(default)]
    pub target_commitish: Option<String>,
    pub name: String,
    pub body: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub generate_release_notes: bool,
    /// When `true` and release creation returns HTTP 422 (already_exists), look up tag and PATCH it.
    #[serde(default)]
    pub upsert: bool,
}

/// Build a deterministic GitHub REST API `POST /repos/{owner}/{repo}/releases` JSON payload,
/// scrubbing any embedded secrets via `SecretRedactor`.
pub fn build_github_release_payload(
    params: &GitHubReleaseParams,
    redactor: Option<&SecretRedactor>,
) -> serde_json::Value {
    let scrub = |s: &str| -> String {
        match redactor {
            Some(r) => r.redact_str(s),
            None => SecretRedactor::new().redact_str(s),
        }
    };
    let mut obj = serde_json::Map::new();
    obj.insert("tag_name".to_string(), json!(params.tag_name));
    if let Some(ref commitish) = params.target_commitish {
        obj.insert("target_commitish".to_string(), json!(commitish));
    }
    obj.insert("name".to_string(), json!(scrub(&params.name)));
    obj.insert("body".to_string(), json!(scrub(&params.body)));
    obj.insert("draft".to_string(), json!(params.draft));
    obj.insert("prerelease".to_string(), json!(params.prerelease));
    obj.insert(
        "generate_release_notes".to_string(),
        json!(params.generate_release_notes),
    );
    serde_json::Value::Object(obj)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitHubReleaseResult {
    pub release_id: u64,
    pub tag_name: String,
    pub html_url: String,
    pub updated_existing: bool,
    pub uploaded_assets: Vec<String>,
    pub total_retries: usize,
}

/// Publish a GitHub Release (`set_github_release`) over live HTTP and upload all attached binary assets.
pub fn publish_github_release(
    base_url: &str,
    bearer_token: &str,
    params: &GitHubReleaseParams,
    assets: &[ReleaseAsset],
    retry_policy: &RetryPolicy,
) -> Result<GitHubReleaseResult, FastlaneError> {
    let base = base_url.trim_end_matches('/');
    let mut redactor = SecretRedactor::new();
    redactor.register_secret(bearer_token);
    let payload = build_github_release_payload(params, Some(&redactor));

    let mut headers = BTreeMap::new();
    headers.insert(
        "Authorization".to_string(),
        format!("Bearer {bearer_token}"),
    );
    headers.insert(
        "Accept".to_string(),
        "application/vnd.github+json".to_string(),
    );
    headers.insert("Content-Type".to_string(), "application/json".to_string());
    headers.insert("X-GitHub-Api-Version".to_string(), "2022-11-28".to_string());

    let create_req = HttpRequest {
        method: "POST".to_string(),
        path: format!("/repos/{}/{}/releases", params.owner, params.repo),
        headers: headers.clone(),
        body: payload.to_string(),
    };
    let out = send_http_request_with_retry(base, &create_req, retry_policy)?;
    let mut total_retries = out.retries;
    let mut updated_existing = false;

    let release_json: serde_json::Value = if out.response.status_code == 422 && params.upsert {
        // Fetch existing release by tag, then PATCH it
        let get_req = HttpRequest {
            method: "GET".to_string(),
            path: format!(
                "/repos/{}/{}/releases/tags/{}",
                params.owner, params.repo, params.tag_name
            ),
            headers: headers.clone(),
            body: String::new(),
        };
        let get_out = send_http_request_with_retry(base, &get_req, retry_policy)?;
        total_retries += get_out.retries;
        if get_out.response.status_code >= 400 {
            return Err(FastlaneError::ApiError {
                message: format!(
                    "GitHub get release by tag '{}' failed: HTTP {}",
                    params.tag_name, get_out.response.status_code
                ),
            });
        }
        let existing: serde_json::Value = serde_json::from_str(&get_out.response.body)?;
        let existing_id = existing
            .get("id")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| FastlaneError::ApiError {
                message: "GitHub existing release missing numeric id".to_string(),
            })?;
        let patch_req = HttpRequest {
            method: "PATCH".to_string(),
            path: format!(
                "/repos/{}/{}/releases/{existing_id}",
                params.owner, params.repo
            ),
            headers: headers.clone(),
            body: payload.to_string(),
        };
        let patch_out = send_http_request_with_retry(base, &patch_req, retry_policy)?;
        total_retries += patch_out.retries;
        if patch_out.response.status_code >= 400 {
            return Err(FastlaneError::ApiError {
                message: format!(
                    "GitHub patch release {existing_id} failed: HTTP {}",
                    patch_out.response.status_code
                ),
            });
        }
        updated_existing = true;
        serde_json::from_str(&patch_out.response.body)?
    } else if out.response.status_code >= 400 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "GitHub create release failed: HTTP {} ({})",
                out.response.status_code,
                redactor.redact_str(&out.response.body)
            ),
        });
    } else {
        serde_json::from_str(&out.response.body)?
    };

    let release_id = release_json
        .get("id")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| FastlaneError::ApiError {
            message: "GitHub release response missing numeric id".to_string(),
        })?;
    let html_url = release_json
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let upload_url_template = release_json
        .get("upload_url")
        .and_then(serde_json::Value::as_str)
        .map(String::from)
        .unwrap_or_else(|| {
            format!(
                "{base}/uploads/repos/{}/{}/releases/{release_id}/assets{{?name,label}}",
                params.owner, params.repo
            )
        });
    let upload_prefix = upload_url_template
        .split('{')
        .next()
        .unwrap_or(&upload_url_template);

    let mut uploaded_assets = Vec::new();
    for asset in assets {
        let full_url = format!("{upload_prefix}?name={}", percent_encode(&asset.name));
        let (up_base, up_path) = split_http_url(&full_url)?;
        let mut asset_headers = BTreeMap::new();
        asset_headers.insert(
            "Authorization".to_string(),
            format!("Bearer {bearer_token}"),
        );
        asset_headers.insert("Content-Type".to_string(), asset.content_type.clone());
        asset_headers.insert("X-Checksum-SHA256".to_string(), asset.sha256.clone());
        let up_out = send_http_request_binary_with_retry(
            &up_base,
            "POST",
            &up_path,
            &asset_headers,
            &asset.bytes,
            retry_policy,
        )?;
        total_retries += up_out.retries;
        if up_out.response.status_code >= 400 {
            return Err(FastlaneError::ApiError {
                message: format!(
                    "GitHub upload asset '{}' failed: HTTP {}",
                    asset.name, up_out.response.status_code
                ),
            });
        }
        uploaded_assets.push(asset.name.clone());
    }

    Ok(GitHubReleaseResult {
        release_id,
        tag_name: params.tag_name.clone(),
        html_url,
        updated_existing,
        uploaded_assets,
        total_retries,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitLabAssetLink {
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_asset_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitLabReleaseParams {
    /// Project ID or namespace path (e.g. `"acme/mobile-app"` — URL-encoded automatically).
    pub project: String,
    pub name: String,
    pub tag_name: String,
    #[serde(default)]
    pub ref_name: Option<String>,
    pub description: String,
    #[serde(default)]
    pub milestones: Vec<String>,
    #[serde(default)]
    pub asset_links: Vec<GitLabAssetLink>,
}

/// Build a deterministic GitLab REST API `POST /api/v4/projects/:id/releases` JSON payload.
pub fn build_gitlab_release_payload(
    params: &GitLabReleaseParams,
    redactor: Option<&SecretRedactor>,
) -> serde_json::Value {
    let scrub = |s: &str| -> String {
        match redactor {
            Some(r) => r.redact_str(s),
            None => SecretRedactor::new().redact_str(s),
        }
    };
    let mut obj = serde_json::Map::new();
    obj.insert("name".to_string(), json!(scrub(&params.name)));
    obj.insert("tag_name".to_string(), json!(params.tag_name));
    if let Some(ref r) = params.ref_name {
        obj.insert("ref".to_string(), json!(r));
    }
    obj.insert("description".to_string(), json!(scrub(&params.description)));
    if !params.milestones.is_empty() {
        obj.insert("milestones".to_string(), json!(params.milestones));
    }
    if !params.asset_links.is_empty() {
        let links: Vec<serde_json::Value> = params
            .asset_links
            .iter()
            .map(|l| {
                let mut m = serde_json::Map::new();
                m.insert("name".to_string(), json!(l.name));
                m.insert("url".to_string(), json!(l.url));
                if let Some(ref lt) = l.link_type {
                    m.insert("link_type".to_string(), json!(lt));
                }
                if let Some(ref dp) = l.direct_asset_path {
                    m.insert("direct_asset_path".to_string(), json!(dp));
                }
                serde_json::Value::Object(m)
            })
            .collect();
        obj.insert("assets".to_string(), json!({ "links": links }));
    }
    serde_json::Value::Object(obj)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitLabReleaseResult {
    pub tag_name: String,
    pub name: String,
    pub web_url: String,
    pub asset_links_count: usize,
    pub total_retries: usize,
}

/// Publish a GitLab Release (`create_release`) over live HTTP.
pub fn publish_gitlab_release(
    base_url: &str,
    private_token: &str,
    params: &GitLabReleaseParams,
    retry_policy: &RetryPolicy,
) -> Result<GitLabReleaseResult, FastlaneError> {
    let base = base_url.trim_end_matches('/');
    let mut redactor = SecretRedactor::new();
    redactor.register_secret(private_token);
    let payload = build_gitlab_release_payload(params, Some(&redactor));

    let encoded_project = percent_encode(&params.project);
    let mut headers = BTreeMap::new();
    headers.insert("PRIVATE-TOKEN".to_string(), private_token.to_string());
    headers.insert("Content-Type".to_string(), "application/json".to_string());

    let req = HttpRequest {
        method: "POST".to_string(),
        path: format!("/api/v4/projects/{encoded_project}/releases"),
        headers,
        body: payload.to_string(),
    };
    let out = send_http_request_with_retry(base, &req, retry_policy)?;
    if out.response.status_code >= 400 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "GitLab create_release failed: HTTP {} ({})",
                out.response.status_code,
                redactor.redact_str(&out.response.body)
            ),
        });
    }
    let resp: serde_json::Value = serde_json::from_str(&out.response.body)?;
    let web_url = resp
        .pointer("/_links/self")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();

    Ok(GitLabReleaseResult {
        tag_name: params.tag_name.clone(),
        name: params.name.clone(),
        web_url,
        asset_links_count: params.asset_links.len(),
        total_retries: out.retries,
    })
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Stateful Local HTTP Mock Servers for GitHub & GitLab Releases
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct ReleaseMockConfig {
    pub existing_tags: Vec<(u64, String)>,
    pub transient_faults: Vec<TransientFault>,
}

/// Start a stateful local HTTP mock server implementing GitHub Releases REST API
/// (`POST /repos/:o/:r/releases`, `GET .../tags/:tag`, `PATCH .../releases/:id`,
/// and `POST /uploads/repos/:o/:r/releases/:id/assets?name=...` with SHA-256 verification).
pub fn start_stateful_github_release_mock(
    config: ReleaseMockConfig,
) -> Result<RecordingMockServer, FastlaneError> {
    let mut releases_by_tag: BTreeMap<String, (u64, serde_json::Value)> = BTreeMap::new();
    for (id, tag) in config.existing_tags {
        releases_by_tag.insert(
            tag.clone(),
            (id, json!({ "id": id, "tag_name": tag, "name": tag })),
        );
    }
    let mut next_id = 1000u64;
    let mut faults = config.transient_faults;

    RecordingMockServer::start_with_handler(move |rec| {
        for f in faults.iter_mut() {
            if f.remaining > 0 && f.method == rec.method && rec.path.contains(&f.path_contains) {
                f.remaining -= 1;
                let mut resp = MockRouteResponse::status_json(
                    f.status_code,
                    json!({ "message": format!("transient HTTP {}", f.status_code) }),
                );
                if let Some(ref ra) = f.retry_after {
                    resp = resp.with_header("Retry-After", ra.clone());
                }
                return resp;
            }
        }

        let has_auth = rec
            .headers
            .get("authorization")
            .is_some_and(|v| v.starts_with("Bearer "));
        if !has_auth {
            return MockRouteResponse::status_json(401, json!({ "message": "Bad credentials" }));
        }

        let host = rec
            .headers
            .get("host")
            .cloned()
            .unwrap_or_else(|| "127.0.0.1".to_string());

        // Asset upload: POST /uploads/repos/{owner}/{repo}/releases/{id}/assets?name=...
        if rec.method == "POST" && rec.path.starts_with("/uploads/") {
            let actual_sha = hex_encode(&sha256(&rec.raw_body));
            if let Some(claimed) = rec.headers.get("x-checksum-sha256") {
                if !claimed.eq_ignore_ascii_case(&actual_sha) {
                    return MockRouteResponse::status_json(
                        409,
                        json!({ "message": "asset checksum mismatch" }),
                    );
                }
            }
            let name = rec
                .path
                .split_once("name=")
                .map(|(_, v)| v.to_string())
                .unwrap_or_else(|| "asset.bin".to_string());
            next_id += 1;
            return MockRouteResponse::created_json(json!({
                "id": next_id,
                "name": name,
                "size": rec.raw_body.len(),
                "sha256": actual_sha
            }));
        }

        // POST /repos/{owner}/{repo}/releases
        if rec.method == "POST" && rec.path.ends_with("/releases") {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&rec.body) else {
                return MockRouteResponse::status_json(400, json!({ "message": "invalid json" }));
            };
            let tag = v
                .get("tag_name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            if releases_by_tag.contains_key(&tag) {
                return MockRouteResponse::status_json(
                    422,
                    json!({
                        "message": "Validation Failed",
                        "errors": [{ "resource": "Release", "code": "already_exists", "field": "tag_name" }]
                    }),
                );
            }
            next_id += 1;
            let id = next_id;
            let base_repo_path = rec.path.trim_end_matches("/releases");
            let resp = json!({
                "id": id,
                "tag_name": tag,
                "name": v.get("name").cloned().unwrap_or(json!("")),
                "body": v.get("body").cloned().unwrap_or(json!("")),
                "html_url": format!("https://github.com{base_repo_path}/releases/tag/{tag}"),
                "upload_url": format!("http://{host}/uploads{base_repo_path}/releases/{id}/assets{{?name,label}}")
            });
            releases_by_tag.insert(tag, (id, resp.clone()));
            return MockRouteResponse::created_json(resp);
        }

        // GET /repos/{owner}/{repo}/releases/tags/{tag}
        if rec.method == "GET" && rec.path.contains("/releases/tags/") {
            let tag = rec
                .path
                .split_once("/releases/tags/")
                .map(|(_, t)| t)
                .unwrap_or("");
            if let Some((id, _)) = releases_by_tag.get(tag) {
                return MockRouteResponse::ok_json(json!({ "id": id, "tag_name": tag }));
            }
            return MockRouteResponse::status_json(404, json!({ "message": "Not Found" }));
        }

        // PATCH /repos/{owner}/{repo}/releases/{id}
        if rec.method == "PATCH" && rec.path.contains("/releases/") {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&rec.body) else {
                return MockRouteResponse::status_json(400, json!({ "message": "invalid json" }));
            };
            let id_str = rec.path.rsplit('/').next().unwrap_or("0");
            let id = id_str.parse::<u64>().unwrap_or(0);
            let tag = v
                .get("tag_name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("v0.0.0")
                .to_string();
            let base_repo_path = rec
                .path
                .split_once("/releases/")
                .map(|(p, _)| p)
                .unwrap_or("/repos/o/r");
            let resp = json!({
                "id": id,
                "tag_name": tag,
                "name": v.get("name").cloned().unwrap_or(json!("")),
                "body": v.get("body").cloned().unwrap_or(json!("")),
                "html_url": format!("https://github.com{base_repo_path}/releases/tag/{tag}"),
                "upload_url": format!("http://{host}/uploads{base_repo_path}/releases/{id}/assets{{?name,label}}")
            });
            releases_by_tag.insert(tag, (id, resp.clone()));
            return MockRouteResponse::ok_json(resp);
        }

        MockRouteResponse::status_json(
            404,
            json!({ "message": format!("unhandled GitHub route {} {}", rec.method, rec.path) }),
        )
    })
}

/// Start a stateful local HTTP mock server implementing GitLab Releases REST API
/// (`POST /api/v4/projects/:id/releases`).
pub fn start_stateful_gitlab_release_mock(
    config: ReleaseMockConfig,
) -> Result<RecordingMockServer, FastlaneError> {
    let mut existing: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for (_, tag) in config.existing_tags {
        existing.insert(tag.clone(), json!({ "tag_name": tag }));
    }
    let mut faults = config.transient_faults;

    RecordingMockServer::start_with_handler(move |rec| {
        for f in faults.iter_mut() {
            if f.remaining > 0 && f.method == rec.method && rec.path.contains(&f.path_contains) {
                f.remaining -= 1;
                let mut resp = MockRouteResponse::status_json(
                    f.status_code,
                    json!({ "message": format!("transient HTTP {}", f.status_code) }),
                );
                if let Some(ref ra) = f.retry_after {
                    resp = resp.with_header("Retry-After", ra.clone());
                }
                return resp;
            }
        }

        let has_token = rec
            .headers
            .get("private-token")
            .is_some_and(|v| !v.is_empty());
        if !has_token {
            return MockRouteResponse::status_json(401, json!({ "message": "401 Unauthorized" }));
        }

        if rec.method == "POST"
            && rec.path.starts_with("/api/v4/projects/")
            && rec.path.ends_with("/releases")
        {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&rec.body) else {
                return MockRouteResponse::status_json(400, json!({ "message": "invalid json" }));
            };
            let tag = v
                .get("tag_name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            if existing.contains_key(&tag) {
                return MockRouteResponse::status_json(
                    409,
                    json!({ "message": "Release already exists" }),
                );
            }
            let encoded_proj = rec
                .path
                .trim_start_matches("/api/v4/projects/")
                .trim_end_matches("/releases");
            let resp = json!({
                "tag_name": tag,
                "name": v.get("name").cloned().unwrap_or(json!("")),
                "description": v.get("description").cloned().unwrap_or(json!("")),
                "_links": {
                    "self": format!("https://gitlab.example.com/{encoded_proj}/-/releases/{tag}")
                }
            });
            existing.insert(tag, resp.clone());
            return MockRouteResponse::created_json(resp);
        }

        MockRouteResponse::status_json(
            404,
            json!({ "message": format!("unhandled GitLab route {} {}", rec.method, rec.path) }),
        )
    })
}

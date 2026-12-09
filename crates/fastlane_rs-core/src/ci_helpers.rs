use crate::crypto::{hex_encode, sha256};
use crate::error::FastlaneError;
use crate::http::{send_http_request, split_http_url, HttpRequest, HttpResponse};
use crate::redact::SecretRedactor;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

// ---------------------------------------------------------------------------
// CI Environment Detection (`is_ci`)
// ---------------------------------------------------------------------------

const CI_ENV_VARS: &[&str] = &[
    "CI",
    "CONTINUOUS_INTEGRATION",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "CIRCLECI",
    "JENKINS_URL",
    "BITRISE_IO",
    "TRAVIS",
    "BUILDKITE",
    "TF_BUILD",
    "TEAMCITY_VERSION",
    "APPVEYOR",
];

/// Matches Fastlane's `Helper.ci?` / `is_ci` detection across major CI providers.
pub fn is_ci_env(env: &BTreeMap<String, String>) -> bool {
    for &key in CI_ENV_VARS {
        if let Some(val) = env.get(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("false") && trimmed != "0" {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// `changelog_from_git_commits`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum MergeCommitFiltering {
    #[default]
    IncludeMerges,
    ExcludeMerges,
    OnlyIncludeMerges,
}

impl MergeCommitFiltering {
    pub fn from_str_opt(raw: &str) -> Self {
        match raw.trim() {
            "exclude_merges" => Self::ExcludeMerges,
            "only_include_merges" => Self::OnlyIncludeMerges,
            _ => Self::IncludeMerges,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitCommit {
    pub hash: String,
    pub short_hash: String,
    pub author: String,
    pub date: String,
    pub subject: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub is_merge: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangelogOptions {
    pub between: Option<(String, String)>,
    pub commits_count: Option<usize>,
    pub pretty: String,
    pub merge_commit_filtering: MergeCommitFiltering,
}

impl Default for ChangelogOptions {
    fn default() -> Self {
        Self {
            between: None,
            commits_count: None,
            pretty: "- %s".to_string(),
            merge_commit_filtering: MergeCommitFiltering::IncludeMerges,
        }
    }
}

/// Format structured git commits into a Fastlane `changelog_from_git_commits` string.
pub fn format_changelog_from_commits(commits: &[GitCommit], opts: &ChangelogOptions) -> String {
    let mut lines = Vec::new();
    for c in commits {
        let keep = match opts.merge_commit_filtering {
            MergeCommitFiltering::IncludeMerges => true,
            MergeCommitFiltering::ExcludeMerges => !c.is_merge,
            MergeCommitFiltering::OnlyIncludeMerges => c.is_merge,
        };
        if !keep {
            continue;
        }
        let line = opts
            .pretty
            .replace("%H", &c.hash)
            .replace("%h", &c.short_hash)
            .replace("%an", &c.author)
            .replace("%ad", &c.date)
            .replace("%s", &c.subject)
            .replace("%b", &c.body);
        lines.push(line);
        if let Some(limit) = opts.commits_count {
            if lines.len() >= limit {
                break;
            }
        }
    }
    lines.join("\n")
}

/// Parse structured git log output produced with `%H\x1f%h\x1f%an\x1f%ad\x1f%P\x1f%s\x1e` delimiters.
pub fn parse_git_log_records(raw: &str) -> Vec<GitCommit> {
    let mut commits = Vec::new();
    for record in raw.split('\x1e') {
        let trimmed = record.trim();
        if trimmed.is_empty() {
            continue;
        }
        let fields: Vec<&str> = trimmed.split('\x1f').collect();
        let hash = fields.first().copied().unwrap_or("").trim().to_string();
        let short_hash = fields.get(1).copied().unwrap_or("").trim().to_string();
        let author = fields.get(2).copied().unwrap_or("").trim().to_string();
        let date = fields.get(3).copied().unwrap_or("").trim().to_string();
        let parents = fields.get(4).copied().unwrap_or("").trim();
        let subject = fields.get(5).copied().unwrap_or("").trim().to_string();
        let body = fields.get(6).copied().unwrap_or("").trim().to_string();
        let is_merge = parents.split_whitespace().count() > 1
            || subject.starts_with("Merge pull request ")
            || subject.starts_with("Merge branch ");
        if !hash.is_empty() || !subject.is_empty() {
            commits.push(GitCommit {
                hash,
                short_hash,
                author,
                date,
                subject,
                body,
                is_merge,
            });
        }
    }
    commits
}

/// Collect git commits from a real repository on disk using `git log` and format the changelog.
pub fn changelog_from_git_repo(
    repo_dir: &Path,
    opts: &ChangelogOptions,
) -> Result<String, FastlaneError> {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_dir)
        .arg("log")
        .arg("--date=short")
        .arg("--pretty=format:%H%x1f%h%x1f%an%x1f%ad%x1f%P%x1f%s%x1f%b%x1e");

    match opts.merge_commit_filtering {
        MergeCommitFiltering::ExcludeMerges => {
            cmd.arg("--no-merges");
        }
        MergeCommitFiltering::OnlyIncludeMerges => {
            cmd.arg("--merges");
        }
        MergeCommitFiltering::IncludeMerges => {}
    }

    if let Some(count) = opts.commits_count {
        cmd.arg(format!("-n{count}"));
    }
    if let Some((ref from, ref to)) = opts.between {
        cmd.arg(format!("{from}..{to}"));
    }

    let output = cmd.output().map_err(|e| FastlaneError::ActionFailed {
        action: "changelog_from_git_commits".to_string(),
        message: format!("failed executing git log: {e}"),
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(FastlaneError::ActionFailed {
            action: "changelog_from_git_commits".to_string(),
            message: format!("git log failed: {}", stderr.trim()),
        });
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let commits = parse_git_log_records(&stdout);
    Ok(format_changelog_from_commits(&commits, opts))
}

// ---------------------------------------------------------------------------
// `slack` Block Kit Webhook Payload Builder & Live Sender
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlackNotificationParams {
    pub message: String,
    pub channel: Option<String>,
    pub username: Option<String>,
    pub icon_url: Option<String>,
    pub success: bool,
    #[serde(default)]
    pub payload: BTreeMap<String, String>,
    #[serde(default)]
    pub lane: Option<String>,
    #[serde(default)]
    pub git_branch: Option<String>,
    #[serde(default)]
    pub use_webhook_configured_username_and_icon: bool,
}

impl Default for SlackNotificationParams {
    fn default() -> Self {
        Self {
            message: String::new(),
            channel: None,
            username: Some("fastlane".to_string()),
            icon_url: None,
            success: true,
            payload: BTreeMap::new(),
            lane: None,
            git_branch: None,
            use_webhook_configured_username_and_icon: false,
        }
    }
}

/// Build a deterministic Slack Block Kit + Fastlane-compatible attachments JSON payload,
/// scrubbing any secrets via `redactor` before serializing.
pub fn build_slack_block_kit_payload(
    params: &SlackNotificationParams,
    redactor: Option<&SecretRedactor>,
) -> serde_json::Value {
    let scrub = |s: &str| -> String {
        match redactor {
            Some(r) => r.redact_str(s),
            None => SecretRedactor::new().redact_str(s),
        }
    };

    let clean_message = scrub(&params.message);
    let color = if params.success { "#36a64f" } else { "#d00000" };
    let status_badge = if params.success { "SUCCESS" } else { "FAILED" };

    let mut blocks: Vec<serde_json::Value> = vec![
        serde_json::json!({
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": format!("fastlane-rs [{status_badge}]"),
                "emoji": true
            }
        }),
        serde_json::json!({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": clean_message
            }
        }),
    ];

    let mut fields: Vec<serde_json::Value> = Vec::new();
    let mut attachment_fields: Vec<serde_json::Value> = Vec::new();

    for (k, v) in &params.payload {
        let ck = scrub(k);
        let cv = scrub(v);
        fields.push(serde_json::json!({
            "type": "mrkdwn",
            "text": format!("*{ck}:*\n{cv}")
        }));
        attachment_fields.push(serde_json::json!({
            "title": ck,
            "value": cv,
            "short": true
        }));
    }

    if let Some(ref lane) = params.lane {
        let cl = scrub(lane);
        fields.push(serde_json::json!({
            "type": "mrkdwn",
            "text": format!("*Lane:*\n`{cl}`")
        }));
        attachment_fields.push(serde_json::json!({
            "title": "Lane",
            "value": cl,
            "short": true
        }));
    }

    if let Some(ref branch) = params.git_branch {
        let cb = scrub(branch);
        fields.push(serde_json::json!({
            "type": "mrkdwn",
            "text": format!("*Git Branch:*\n`{cb}`")
        }));
        attachment_fields.push(serde_json::json!({
            "title": "Git Branch",
            "value": cb,
            "short": true
        }));
    }

    if !fields.is_empty() {
        blocks.push(serde_json::json!({
            "type": "section",
            "fields": fields
        }));
    }

    blocks.push(serde_json::json!({
        "type": "context",
        "elements": [
            {
                "type": "mrkdwn",
                "text": format!("Status: *{status_badge}* | Sent by fastlane-rs")
            }
        ]
    }));

    let mut root = serde_json::Map::new();
    root.insert(
        "text".to_string(),
        serde_json::Value::String(clean_message.clone()),
    );
    if let Some(ref ch) = params.channel {
        root.insert("channel".to_string(), serde_json::Value::String(scrub(ch)));
    }
    if !params.use_webhook_configured_username_and_icon {
        if let Some(ref user) = params.username {
            root.insert(
                "username".to_string(),
                serde_json::Value::String(scrub(user)),
            );
        }
        if let Some(ref icon) = params.icon_url {
            root.insert(
                "icon_url".to_string(),
                serde_json::Value::String(scrub(icon)),
            );
        }
    }
    root.insert("blocks".to_string(), serde_json::Value::Array(blocks));
    root.insert(
        "attachments".to_string(),
        serde_json::json!([
            {
                "fallback": clean_message,
                "color": color,
                "fields": attachment_fields
            }
        ]),
    );

    serde_json::Value::Object(root)
}

/// Send a Slack Block Kit webhook notification over HTTP POST (tested live against local mock server).
pub fn send_slack_notification(
    webhook_url: &str,
    params: &SlackNotificationParams,
    redactor: Option<&SecretRedactor>,
) -> Result<HttpResponse, FastlaneError> {
    let (base_url, path) = split_http_url(webhook_url).map_err(|e| {
        let scrubbed = match redactor {
            Some(r) => r.redact_str(&e.to_string()),
            None => SecretRedactor::new().redact_str(&e.to_string()),
        };
        FastlaneError::ActionFailed {
            action: "slack".to_string(),
            message: scrubbed,
        }
    })?;
    let payload = build_slack_block_kit_payload(params, redactor);
    let body = serde_json::to_string(&payload)?;
    let mut headers = BTreeMap::new();
    headers.insert("Content-Type".to_string(), "application/json".to_string());
    let req = HttpRequest {
        method: "POST".to_string(),
        path,
        headers,
        body,
    };
    let resp = send_http_request(&base_url, &req).map_err(|e| {
        let scrubbed = match redactor {
            Some(r) => r.redact_str(&e.to_string()),
            None => SecretRedactor::new().redact_str(&e.to_string()),
        };
        FastlaneError::ActionFailed {
            action: "slack".to_string(),
            message: scrubbed,
        }
    })?;
    if resp.status_code >= 400 {
        let scrubbed_body = match redactor {
            Some(r) => r.redact_str(&resp.body),
            None => SecretRedactor::new().redact_str(&resp.body),
        };
        return Err(FastlaneError::ActionFailed {
            action: "slack".to_string(),
            message: format!(
                "Slack webhook returned HTTP {}: {scrubbed_body}",
                resp.status_code
            ),
        });
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Native CI Provider Detection & Secret-Redacted Annotations
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CiProvider {
    GitHubActions,
    GitLabCi,
    Bitrise,
    CircleCi,
    Generic,
}

impl CiProvider {
    pub fn parse_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "github" | "github_actions" | "gha" => Some(Self::GitHubActions),
            "gitlab" | "gitlab_ci" => Some(Self::GitLabCi),
            "bitrise" | "bitrise_io" => Some(Self::Bitrise),
            "circleci" | "circle_ci" | "circle" => Some(Self::CircleCi),
            "generic" | "text" => Some(Self::Generic),
            _ => None,
        }
    }
}

/// Detect the active CI provider from environment variables.
pub fn detect_ci_provider(env: &BTreeMap<String, String>) -> CiProvider {
    let is_truthy = |key: &str| -> bool {
        env.get(key).is_some_and(|v| {
            let t = v.trim();
            !t.is_empty() && !t.eq_ignore_ascii_case("false") && t != "0"
        })
    };
    if is_truthy("GITHUB_ACTIONS") {
        CiProvider::GitHubActions
    } else if is_truthy("GITLAB_CI") {
        CiProvider::GitLabCi
    } else if is_truthy("BITRISE_IO") {
        CiProvider::Bitrise
    } else if is_truthy("CIRCLECI") {
        CiProvider::CircleCi
    } else {
        CiProvider::Generic
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AnnotationSeverity {
    Error,
    Warning,
    Notice,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CiAnnotation {
    pub severity: AnnotationSeverity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub col: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub message: String,
}

/// Emit native CI annotations for GitHub Actions, GitLab CI, Bitrise, CircleCI, or generic CLI,
/// enforcing global secret redaction on every emitted field.
pub fn format_ci_annotations(
    annotations: &[CiAnnotation],
    provider: CiProvider,
    redactor: Option<&SecretRedactor>,
) -> String {
    let default_redactor = SecretRedactor::new();
    let red = redactor.unwrap_or(&default_redactor);

    match provider {
        CiProvider::GitHubActions => {
            let mut lines = Vec::with_capacity(annotations.len());
            for ann in annotations {
                let cmd = match ann.severity {
                    AnnotationSeverity::Error => "error",
                    AnnotationSeverity::Warning => "warning",
                    AnnotationSeverity::Notice => "notice",
                };
                let mut props = Vec::new();
                if let Some(ref f) = ann.file {
                    props.push(format!("file={}", escape_gha_property(&red.redact_str(f))));
                }
                if let Some(l) = ann.line {
                    props.push(format!("line={l}"));
                }
                if let Some(c) = ann.col {
                    props.push(format!("col={c}"));
                }
                let title_str = match (&ann.title, &ann.code) {
                    (Some(t), Some(c)) => Some(format!("{t} [{c}]")),
                    (Some(t), None) => Some(t.clone()),
                    (None, Some(c)) => Some(c.clone()),
                    (None, None) => None,
                };
                if let Some(t) = title_str {
                    props.push(format!(
                        "title={}",
                        escape_gha_property(&red.redact_str(&t))
                    ));
                }
                let msg = escape_gha_data(&red.redact_str(&ann.message));
                if props.is_empty() {
                    lines.push(format!("::{cmd}::{msg}"));
                } else {
                    lines.push(format!("::{cmd} {}::{msg}", props.join(",")));
                }
            }
            lines.join("\n")
        }
        CiProvider::GitLabCi => {
            let mut lines = Vec::with_capacity(annotations.len());
            for ann in annotations {
                let sev = match ann.severity {
                    AnnotationSeverity::Error => "ERROR",
                    AnnotationSeverity::Warning => "WARNING",
                    AnnotationSeverity::Notice => "INFO",
                };
                let loc = format_annotation_location(ann, red);
                let code_part = ann
                    .code
                    .as_deref()
                    .map(|c| format!("[{}] ", red.redact_str(c)))
                    .unwrap_or_default();
                let msg = red.redact_str(&ann.message).replace(['\r', '\n'], " ");
                lines.push(format!("[gitlab-ci:{sev}] {code_part}{loc}{msg}"));
            }
            lines.join("\n")
        }
        CiProvider::Bitrise => {
            let mut lines = Vec::with_capacity(annotations.len());
            for ann in annotations {
                let sev = match ann.severity {
                    AnnotationSeverity::Error => "ERROR",
                    AnnotationSeverity::Warning => "WARN",
                    AnnotationSeverity::Notice => "INFO",
                };
                let loc = format_annotation_location(ann, red);
                let code_part = ann
                    .code
                    .as_deref()
                    .map(|c| format!("[{}] ", red.redact_str(c)))
                    .unwrap_or_default();
                let msg = red.redact_str(&ann.message).replace(['\r', '\n'], " ");
                lines.push(format!("[BITRISE {sev}] {code_part}{loc}{msg}"));
            }
            lines.join("\n")
        }
        CiProvider::CircleCi => {
            let mut lines = Vec::with_capacity(annotations.len());
            for ann in annotations {
                let sev = match ann.severity {
                    AnnotationSeverity::Error => "ERROR",
                    AnnotationSeverity::Warning => "WARNING",
                    AnnotationSeverity::Notice => "INFO",
                };
                let loc = format_annotation_location(ann, red);
                let code_part = ann
                    .code
                    .as_deref()
                    .map(|c| format!("[{}] ", red.redact_str(c)))
                    .unwrap_or_default();
                let msg = red.redact_str(&ann.message).replace(['\r', '\n'], " ");
                lines.push(format!("[CircleCI {sev}] {code_part}{loc}{msg}"));
            }
            lines.join("\n")
        }
        CiProvider::Generic => {
            let mut lines = Vec::with_capacity(annotations.len());
            for ann in annotations {
                let sev = match ann.severity {
                    AnnotationSeverity::Error => "error",
                    AnnotationSeverity::Warning => "warning",
                    AnnotationSeverity::Notice => "notice",
                };
                let loc = format_annotation_location(ann, red);
                let code_part = ann
                    .code
                    .as_deref()
                    .map(|c| format!("[{}] ", red.redact_str(c)))
                    .unwrap_or_default();
                let msg = red.redact_str(&ann.message).replace(['\r', '\n'], " ");
                lines.push(format!("{sev}: {code_part}{loc}{msg}"));
            }
            lines.join("\n")
        }
    }
}

/// Generate a GitLab CI Code Quality JSON report (`gl-code-quality-report.json`) with
/// deterministic SHA-256 fingerprints and mandatory secret redaction.
pub fn format_gitlab_code_quality_json(
    annotations: &[CiAnnotation],
    redactor: Option<&SecretRedactor>,
) -> serde_json::Value {
    let default_redactor = SecretRedactor::new();
    let red = redactor.unwrap_or(&default_redactor);

    let items: Vec<serde_json::Value> = annotations
        .iter()
        .map(|ann| {
            let check_name = ann
                .code
                .as_deref()
                .map(|c| red.redact_str(c))
                .unwrap_or_else(|| "fastlane-rs".to_string());
            let path = ann
                .file
                .as_deref()
                .map(|f| red.redact_str(f))
                .unwrap_or_else(|| "fastlane/Fastfile".to_string());
            let begin_line = ann.line.unwrap_or(1);
            let description = red.redact_str(&ann.message);
            let severity = match ann.severity {
                AnnotationSeverity::Error => "major",
                AnnotationSeverity::Warning => "minor",
                AnnotationSeverity::Notice => "info",
            };
            let fp_input = format!("{check_name}|{path}|{begin_line}|{description}");
            let fp = hex_encode(&sha256(fp_input.as_bytes()));
            let fingerprint = fp.get(..32).unwrap_or(&fp).to_string();

            serde_json::json!({
                "description": description,
                "check_name": check_name,
                "fingerprint": fingerprint,
                "severity": severity,
                "location": {
                    "path": path,
                    "lines": {
                        "begin": begin_line
                    }
                }
            })
        })
        .collect();

    serde_json::Value::Array(items)
}

fn format_annotation_location(ann: &CiAnnotation, red: &SecretRedactor) -> String {
    match (&ann.file, ann.line) {
        (Some(f), Some(l)) => format!("{}:{l}: ", red.redact_str(f)),
        (Some(f), None) => format!("{}: ", red.redact_str(f)),
        (None, _) => String::new(),
    }
}

fn escape_gha_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn escape_gha_property(s: &str) -> String {
    escape_gha_data(s).replace(':', "%3A").replace(',', "%2C")
}

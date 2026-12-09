use crate::ast::Value;
use crate::engine::ExecutionTrace;
use std::collections::{BTreeMap, BTreeSet};

pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";
pub const REDACTED_PRIVATE_KEY: &str = "[REDACTED:PRIVATE_KEY]";
pub const REDACTED_SLACK_WEBHOOK: &str = "[REDACTED:SLACK_WEBHOOK]";
pub const REDACTED_SLACK_TOKEN: &str = "[REDACTED:SLACK_TOKEN]";

/// Global secret redactor that prevents `MATCH_PASSWORD`, PEM private keys,
/// `APP_STORE_CONNECT_API_KEY`, `SLACK_URL`, OAuth/Bearer tokens, and other sensitive
/// credentials from ever leaking into stdout, error messages, Slack notifications, or JSON traces.
#[derive(Debug, Clone, Default)]
pub struct SecretRedactor {
    /// Exact secret strings sorted longest-first for greedy replacement.
    secrets: Vec<String>,
}

impl SecretRedactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a redactor from an environment map, automatically registering values of sensitive keys.
    pub fn from_env_map(env: &BTreeMap<String, String>) -> Self {
        let mut r = Self::new();
        for (k, v) in env {
            if is_sensitive_key(k) {
                r.register_secret(v);
            }
        }
        r
    }

    /// Build a redactor from current process environment variables.
    pub fn from_process_env() -> Self {
        let map: BTreeMap<String, String> = std::env::vars().collect();
        Self::from_env_map(&map)
    }

    /// Register an explicit secret value to be scrubbed wherever it appears.
    /// Values shorter than 4 bytes are ignored to avoid corrupting trivial flags like `"1"`.
    pub fn register_secret(&mut self, secret: &str) {
        let trimmed = secret.trim();
        if trimmed.len() < 4 {
            return;
        }
        if !self.secrets.iter().any(|s| s == trimmed) {
            self.secrets.push(trimmed.to_string());
            self.secrets
                .sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        }
    }

    /// Register all sensitive entries from an env map into an existing redactor.
    pub fn register_env_map(&mut self, env: &BTreeMap<String, String>) {
        for (k, v) in env {
            if is_sensitive_key(k) {
                self.register_secret(v);
            }
        }
    }

    pub fn secret_count(&self) -> usize {
        self.secrets.len()
    }

    /// Scrub all registered secrets and recognized credential patterns from `input`.
    pub fn redact_str(&self, input: &str) -> String {
        if input.is_empty() {
            return String::new();
        }
        let mut out = input.to_string();

        // 1. Scrub PEM private key blocks first (multi-line or escaped `\n`)
        out = redact_pem_private_keys(&out);

        // 2. Scrub exact registered secrets (longest first)
        for secret in &self.secrets {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), REDACTED_PLACEHOLDER);
            }
        }

        // 3. Scrub Slack incoming webhook URLs
        out = redact_slack_webhooks(&out);

        // 4. Scrub Slack bot/user/app tokens (`xoxb-...`, `xoxp-...`, `xoxa-...`, `xoxr-...`, `xoxs-...`)
        out = redact_prefixed_tokens(
            &out,
            &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"],
            REDACTED_SLACK_TOKEN,
        );

        // 5. Scrub Google OAuth access tokens (`ya29.<token>`)
        out = redact_prefixed_tokens(&out, &["ya29."], REDACTED_PLACEHOLDER);

        // 6. Scrub `Bearer <token>` header values
        out = redact_bearer_tokens(&out);

        out
    }

    /// Recursively scrub all string values inside a Fastfile `Value`, also redacting
    /// map values whose keys are sensitive (e.g. `slack_url`, `api_key`, `password`).
    pub fn redact_value(&self, value: &Value) -> Value {
        match value {
            Value::Null | Value::Bool(_) | Value::Int(_) => value.clone(),
            Value::String(s) => Value::String(self.redact_str(s)),
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| self.redact_value(v)).collect())
            }
            Value::Map(map) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    if is_sensitive_key(k) {
                        out.insert(k.clone(), Value::String(REDACTED_PLACEHOLDER.to_string()));
                    } else {
                        out.insert(k.clone(), self.redact_value(v));
                    }
                }
                Value::Map(out)
            }
        }
    }

    /// Recursively scrub all string values inside a `serde_json::Value`.
    pub fn redact_json(&self, value: &serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
                value.clone()
            }
            serde_json::Value::String(s) => serde_json::Value::String(self.redact_str(s)),
            serde_json::Value::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(|v| self.redact_json(v)).collect())
            }
            serde_json::Value::Object(obj) => {
                let mut out = serde_json::Map::new();
                for (k, v) in obj {
                    if is_sensitive_key(k) {
                        out.insert(
                            k.clone(),
                            serde_json::Value::String(REDACTED_PLACEHOLDER.to_string()),
                        );
                    } else {
                        out.insert(k.clone(), self.redact_json(v));
                    }
                }
                serde_json::Value::Object(out)
            }
        }
    }

    /// Scrub an entire `ExecutionTrace` in-place so no secret appears in steps, kwargs,
    /// lane_context, return_value, or error messages.
    pub fn redact_trace(&self, trace: &mut ExecutionTrace) {
        if let Some(ref err) = trace.error {
            trace.error = Some(self.redact_str(err));
        }
        if let Some(ref ret) = trace.return_value {
            trace.return_value = Some(self.redact_value(ret));
        }
        for step in &mut trace.steps {
            step.positional = step
                .positional
                .iter()
                .map(|v| self.redact_value(v))
                .collect();
            let mut clean_kwargs = BTreeMap::new();
            for (k, v) in &step.kwargs {
                if is_sensitive_key(k) {
                    clean_kwargs.insert(k.clone(), Value::String(REDACTED_PLACEHOLDER.to_string()));
                } else {
                    clean_kwargs.insert(k.clone(), self.redact_value(v));
                }
            }
            step.kwargs = clean_kwargs;
            if let Some(ref det) = step.detail {
                step.detail = Some(self.redact_str(det));
            }
        }
        let mut clean_ctx = BTreeMap::new();
        for (k, v) in &trace.lane_context {
            if is_sensitive_key(k) {
                clean_ctx.insert(k.clone(), Value::String(REDACTED_PLACEHOLDER.to_string()));
            } else {
                clean_ctx.insert(k.clone(), self.redact_value(v));
            }
        }
        trace.lane_context = clean_ctx;
    }

    /// Audit helper: check whether any registered secret appears in `text`.
    pub fn find_leaked_secrets(&self, text: &str) -> Vec<String> {
        let mut leaked = BTreeSet::new();
        for s in &self.secrets {
            if text.contains(s.as_str()) {
                leaked.insert(s.clone());
            }
        }
        leaked.into_iter().collect()
    }
}

/// Returns `true` if an environment variable or kwarg name represents a secret credential.
pub fn is_sensitive_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();

    // Non-secret public identifiers that happen to contain "KEY"
    if matches!(
        upper.as_str(),
        "ASC_KEY_ID"
            | "KEY_ID"
            | "ISSUER_ID"
            | "ASC_ISSUER_ID"
            | "KEYCHAIN_NAME"
            | "PUBLIC_KEY"
            | "JSON_KEY"
            | "JSON_KEY_FILE"
    ) {
        return false;
    }

    if matches!(
        upper.as_str(),
        "MATCH_PASSWORD"
            | "FASTLANE_PASSWORD"
            | "FASTLANE_APPLE_APPLICATION_SPECIFIC_PASSWORD"
            | "FASTLANE_SESSION"
            | "APP_STORE_CONNECT_API_KEY"
            | "APP_STORE_CONNECT_API_KEY_KEY"
            | "ASC_PRIVATE_KEY"
            | "ASC_PRIVATE_KEY_PEM"
            | "ASC_KEY_CONTENT"
            | "SLACK_URL"
            | "SLACK_WEBHOOK_URL"
            | "GPLAY_ACCESS_TOKEN"
            | "SUPPLY_JSON_KEY_DATA"
            | "GOOGLE_PLAY_JSON_KEY_DATA"
            | "JSON_KEY_DATA"
            | "API_KEY"
            | "PRIVATE_KEY"
            | "PASSPHRASE"
            | "PASSWORD"
    ) {
        return true;
    }

    upper.contains("PASSWORD")
        || upper.contains("PASSPHRASE")
        || upper.contains("SECRET")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("API_KEY")
        || upper.contains("ACCESS_TOKEN")
        || upper.contains("AUTH_TOKEN")
        || upper.contains("BEARER_TOKEN")
        || upper.contains("WEBHOOK_URL")
        || upper.ends_with("_TOKEN")
        || upper == "TOKEN"
}

fn redact_pem_private_keys(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin_idx) = rest.find("-----BEGIN ") {
        let after_begin = rest.get(begin_idx..).unwrap_or("");
        let Some(header_end_rel) = after_begin.find("-----") else {
            break;
        };
        // Find closing dashes of BEGIN line (`-----BEGIN ... PRIVATE KEY-----`)
        let after_prefix = after_begin.get(11..).unwrap_or("");
        let Some(end_dashes_rel) = after_prefix.find("-----") else {
            break;
        };
        let label = after_prefix.get(..end_dashes_rel).unwrap_or("");
        if label.contains("PRIVATE KEY") {
            let _ = header_end_rel;
            out.push_str(rest.get(..begin_idx).unwrap_or(""));
            let end_marker = format!("-----END {label}-----");
            let search_from = begin_idx + 11 + end_dashes_rel + 5;
            if let Some(end_rel) = rest.get(search_from..).and_then(|s| s.find(&end_marker)) {
                out.push_str(REDACTED_PRIVATE_KEY);
                let next = search_from + end_rel + end_marker.len();
                rest = rest.get(next..).unwrap_or("");
            } else {
                // Truncated private key: still redact everything from BEGIN onward
                out.push_str(REDACTED_PRIVATE_KEY);
                rest = "";
                break;
            }
        } else {
            let advance = begin_idx + 11;
            out.push_str(rest.get(..advance).unwrap_or(""));
            rest = rest.get(advance..).unwrap_or("");
        }
    }
    out.push_str(rest);
    out
}

fn redact_slack_webhooks(input: &str) -> String {
    const PREFIX: &str = concat!("https://hooks.", "slack.com", "/services/");
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(PREFIX) {
        out.push_str(rest.get(..idx).unwrap_or(""));
        out.push_str(PREFIX);
        out.push_str(REDACTED_SLACK_WEBHOOK);
        let after = rest.get(idx + PREFIX.len()..).unwrap_or("");
        let token_len = after
            .bytes()
            .take_while(|b| {
                !matches!(
                    b,
                    b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b')' | b'>' | b','
                )
            })
            .count();
        rest = after.get(token_len..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

fn redact_prefixed_tokens(input: &str, prefixes: &[&str], replacement: &str) -> String {
    let mut current = input.to_string();
    for prefix in prefixes {
        let mut out = String::with_capacity(current.len());
        let mut rest = current.as_str();
        while let Some(idx) = rest.find(prefix) {
            out.push_str(rest.get(..idx).unwrap_or(""));
            out.push_str(replacement);
            let after = rest.get(idx + prefix.len()..).unwrap_or("");
            let tok_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                .count();
            rest = after.get(tok_len..).unwrap_or("");
        }
        out.push_str(rest);
        current = out;
    }
    current
}

fn redact_bearer_tokens(input: &str) -> String {
    const MARKER: &str = "Bearer ";
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(MARKER) {
        out.push_str(rest.get(..idx + MARKER.len()).unwrap_or(""));
        let after = rest.get(idx + MARKER.len()..).unwrap_or("");
        let tok_len = after
            .bytes()
            .take_while(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
            })
            .count();
        if tok_len >= 8 {
            out.push_str(REDACTED_PLACEHOLDER);
            rest = after.get(tok_len..).unwrap_or("");
        } else {
            out.push_str(after.get(..tok_len).unwrap_or(""));
            rest = after.get(tok_len..).unwrap_or("");
        }
    }
    out.push_str(rest);
    out
}

use crate::api::AppStoreConnectClient;
use crate::error::FastlaneError;
use crate::http::{send_http_request_with_retry, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// TestFlight Bulk Tester RFC 4180 CSV Parser, Validator & Deduplicator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BetaTesterRecord {
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TesterCsvRowError {
    pub row: usize,
    pub raw_email: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TesterCsvParseReport {
    pub total_rows: usize,
    pub valid_count: usize,
    pub duplicates_merged: usize,
    pub invalid_count: usize,
    pub testers: Vec<BetaTesterRecord>,
    pub row_errors: Vec<TesterCsvRowError>,
}

/// Validate an email address according to strict practical RFC 5322/5321 rules:
/// - Single `@` separator
/// - Local part: 1..=64 ASCII printable non-whitespace chars, no leading/trailing/consecutive `.`
/// - Domain part: 1..=255 chars, at least two dot-separated ASCII labels `[a-zA-Z0-9-]`,
///   no empty/leading-hyphen/trailing-hyphen labels, TLD >= 2 alphabetic chars.
pub fn is_valid_email(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 254 {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    if domain.contains('@') {
        return false;
    }
    if local.is_empty() || local.len() > 64 {
        return false;
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    for ch in local.chars() {
        let ok = ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                '.' | '!'
                    | '#'
                    | '$'
                    | '%'
                    | '&'
                    | '\''
                    | '*'
                    | '+'
                    | '-'
                    | '/'
                    | '='
                    | '?'
                    | '^'
                    | '_'
                    | '`'
                    | '{'
                    | '|'
                    | '}'
                    | '~'
            );
        if !ok {
            return false;
        }
    }
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
    }
    if let Some(tld) = labels.last() {
        if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
            return false;
        }
    }
    true
}

/// Parse an RFC 4180 CSV document into rows of `(1-based start line, fields)`.
/// Handles UTF-8 BOM, `\r\n` & `\n`, quoted fields with escaped `""`, and embedded commas/newlines.
pub fn parse_rfc4180_csv(input: &str) -> Result<Vec<(usize, Vec<String>)>, FastlaneError> {
    let text = input.strip_prefix('\u{feff}').unwrap_or(input);
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len();
    let mut pos = 0usize;
    let mut line = 1usize;
    let mut rows: Vec<(usize, Vec<String>)> = Vec::new();

    while pos < len {
        let row_line = line;
        let mut fields: Vec<String> = Vec::new();

        loop {
            let mut field = String::new();
            let quoted = chars.get(pos).copied() == Some('"');
            if quoted {
                pos += 1;
                let mut closed = false;
                while pos < len {
                    let ch = chars.get(pos).copied().unwrap_or('\0');
                    if ch == '"' {
                        if chars.get(pos + 1).copied() == Some('"') {
                            field.push('"');
                            pos += 2;
                        } else {
                            pos += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        if ch == '\n' {
                            line += 1;
                        }
                        field.push(ch);
                        pos += 1;
                    }
                }
                if !closed {
                    return Err(FastlaneError::MetadataError {
                        message: format!(
                            "unterminated RFC 4180 quoted CSV field starting at line {row_line}"
                        ),
                    });
                }
                // Consume trailing spaces after closing quote before comma/newline
                while matches!(chars.get(pos).copied(), Some(' ' | '\t')) {
                    pos += 1;
                }
                match chars.get(pos).copied() {
                    Some(',') => {
                        fields.push(field);
                        pos += 1;
                        continue;
                    }
                    Some('\r') => {
                        fields.push(field);
                        pos += 1;
                        if chars.get(pos).copied() == Some('\n') {
                            pos += 1;
                        }
                        line += 1;
                        break;
                    }
                    Some('\n') => {
                        fields.push(field);
                        pos += 1;
                        line += 1;
                        break;
                    }
                    None => {
                        fields.push(field);
                        break;
                    }
                    Some(other) => {
                        return Err(FastlaneError::MetadataError {
                            message: format!(
                                "unexpected character '{other}' after closing quote in CSV at line {line}"
                            ),
                        });
                    }
                }
            } else {
                while pos < len {
                    let ch = chars.get(pos).copied().unwrap_or('\0');
                    if ch == ',' || ch == '\r' || ch == '\n' {
                        break;
                    }
                    if ch == '"' {
                        return Err(FastlaneError::MetadataError {
                            message: format!(
                                "unexpected quote inside unquoted CSV field at line {line}"
                            ),
                        });
                    }
                    field.push(ch);
                    pos += 1;
                }
                fields.push(field);
                match chars.get(pos).copied() {
                    Some(',') => {
                        pos += 1;
                        continue;
                    }
                    Some('\r') => {
                        pos += 1;
                        if chars.get(pos).copied() == Some('\n') {
                            pos += 1;
                        }
                        line += 1;
                        break;
                    }
                    Some('\n') => {
                        pos += 1;
                        line += 1;
                        break;
                    }
                    None => break,
                    Some(_) => break,
                }
            }
        }

        // Skip completely empty lines
        let all_blank = fields.iter().all(|f| f.trim().is_empty());
        if !all_blank {
            rows.push((row_line, fields));
        }
    }

    Ok(rows)
}

#[derive(Debug, Clone, Copy)]
struct CsvColumnMap {
    first_name: Option<usize>,
    last_name: Option<usize>,
    email: usize,
    groups: Option<usize>,
}

fn detect_header_columns(first_row: &[String]) -> Option<CsvColumnMap> {
    let normalized: Vec<String> = first_row
        .iter()
        .map(|s| s.trim().to_ascii_lowercase().replace([' ', '-'], "_"))
        .collect();

    let email = normalized.iter().position(|h| {
        matches!(
            h.as_str(),
            "email" | "email_address" | "e_mail" | "tester_email"
        )
    })?;
    let first_name = normalized
        .iter()
        .position(|h| matches!(h.as_str(), "first_name" | "firstname" | "first"));
    let last_name = normalized
        .iter()
        .position(|h| matches!(h.as_str(), "last_name" | "lastname" | "last"));
    let groups = normalized.iter().position(|h| {
        matches!(
            h.as_str(),
            "groups" | "group" | "beta_groups" | "beta_group"
        )
    });

    Some(CsvColumnMap {
        first_name,
        last_name,
        email,
        groups,
    })
}

fn split_group_list(raw: &str) -> Vec<String> {
    raw.split([';', '|', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// Parse a TestFlight beta testers CSV file (RFC 4180), validate emails, deduplicate
/// case-insensitively (merging group sets deterministically), and apply optional default groups.
pub fn parse_testers_csv(
    csv_src: &str,
    default_groups: &[String],
) -> Result<TesterCsvParseReport, FastlaneError> {
    let rows = parse_rfc4180_csv(csv_src)?;
    if rows.is_empty() {
        return Ok(TesterCsvParseReport {
            total_rows: 0,
            valid_count: 0,
            duplicates_merged: 0,
            invalid_count: 0,
            testers: Vec::new(),
            row_errors: Vec::new(),
        });
    }

    let first_fields = &rows.first().map(|(_, f)| f.as_slice()).unwrap_or(&[]);
    let (col_map, data_rows) = if let Some(map) = detect_header_columns(first_fields) {
        (map, rows.get(1..).unwrap_or(&[]))
    } else if first_fields.len() == 1 {
        (
            CsvColumnMap {
                first_name: None,
                last_name: None,
                email: 0,
                groups: None,
            },
            rows.as_slice(),
        )
    } else {
        // Apple / Fastlane `pilot` headerless CSV convention: First,Last,Email[,Groups]
        (
            CsvColumnMap {
                first_name: Some(0),
                last_name: Some(1),
                email: 2,
                groups: (first_fields.len() >= 4).then_some(3),
            },
            rows.as_slice(),
        )
    };

    struct DedupEntry {
        first_name: Option<String>,
        last_name: Option<String>,
        groups: BTreeSet<String>,
    }

    let mut dedup: BTreeMap<String, DedupEntry> = BTreeMap::new();
    let mut row_errors: Vec<TesterCsvRowError> = Vec::new();
    let mut duplicates_merged = 0usize;

    for (line_num, fields) in data_rows {
        let raw_email = fields.get(col_map.email).map(|s| s.trim()).unwrap_or("");
        if raw_email.is_empty() {
            row_errors.push(TesterCsvRowError {
                row: *line_num,
                raw_email: String::new(),
                reason: "missing email address".to_string(),
            });
            continue;
        }
        if !is_valid_email(raw_email) {
            row_errors.push(TesterCsvRowError {
                row: *line_num,
                raw_email: raw_email.to_string(),
                reason: format!("invalid email address '{raw_email}'"),
            });
            continue;
        }

        let canonical_email = raw_email.to_ascii_lowercase();
        let first_name = col_map
            .first_name
            .and_then(|i| fields.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(String::from);
        let last_name = col_map
            .last_name
            .and_then(|i| fields.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(String::from);

        let mut row_groups: BTreeSet<String> = default_groups
            .iter()
            .map(|g| g.trim())
            .filter(|g| !g.is_empty())
            .map(String::from)
            .collect();
        if let Some(g_idx) = col_map.groups {
            if let Some(raw_g) = fields.get(g_idx) {
                for g in split_group_list(raw_g) {
                    row_groups.insert(g);
                }
            }
        }

        if let Some(existing) = dedup.get_mut(&canonical_email) {
            duplicates_merged += 1;
            if existing.first_name.is_none() && first_name.is_some() {
                existing.first_name = first_name;
            }
            if existing.last_name.is_none() && last_name.is_some() {
                existing.last_name = last_name;
            }
            for g in row_groups {
                existing.groups.insert(g);
            }
        } else {
            dedup.insert(
                canonical_email,
                DedupEntry {
                    first_name,
                    last_name,
                    groups: row_groups,
                },
            );
        }
    }

    let testers: Vec<BetaTesterRecord> = dedup
        .into_iter()
        .map(|(email, entry)| BetaTesterRecord {
            email,
            first_name: entry.first_name,
            last_name: entry.last_name,
            groups: entry.groups.into_iter().collect(),
        })
        .collect();

    Ok(TesterCsvParseReport {
        total_rows: data_rows.len(),
        valid_count: testers.len(),
        duplicates_merged,
        invalid_count: row_errors.len(),
        testers,
        row_errors,
    })
}

// ---------------------------------------------------------------------------
// App Store Connect Live Bulk Tester Sync (`POST /v1/betaTesters`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestFlightBulkSyncParams {
    pub bundle_id: String,
    pub csv_source: String,
    #[serde(default)]
    pub default_groups: Vec<String>,
    /// If true, abort before any HTTP requests if any CSV row has an invalid email.
    #[serde(default)]
    pub fail_on_invalid_rows: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TesterSyncStatus {
    Created,
    AlreadyExists,
    AlreadyExistsGroupsUpdated,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TesterSyncOutcome {
    pub email: String,
    pub status: TesterSyncStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tester_id: Option<String>,
    pub group_ids: Vec<String>,
    pub http_status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestFlightBulkSyncResult {
    pub app_id: String,
    pub csv_report: TesterCsvParseReport,
    pub resolved_groups: BTreeMap<String, String>,
    pub created_count: usize,
    pub already_exists_count: usize,
    pub groups_updated_count: usize,
    pub failed_count: usize,
    pub total_retries: usize,
    pub outcomes: Vec<TesterSyncOutcome>,
}

fn asc_auth_headers(client: &AppStoreConnectClient) -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert("Accept".to_string(), "application/json".to_string());
    h.insert(
        "Authorization".to_string(),
        format!("Bearer {}", client.bearer_token),
    );
    h.insert("Content-Type".to_string(), "application/json".to_string());
    h.insert(
        "User-Agent".to_string(),
        format!("fastlane-rs/{}", env!("CARGO_PKG_VERSION")),
    );
    h
}

fn send_asc_json(
    client: &AppStoreConnectClient,
    req: &HttpRequest,
) -> Result<(HttpResponse, usize), FastlaneError> {
    let outcome = send_http_request_with_retry(&client.base_url, req, &client.retry_policy)?;
    Ok((outcome.response, outcome.retries))
}

/// Parse a TestFlight tester CSV, resolve target `betaGroups` on App Store Connect (with
/// `links.next` pagination), and batch-sync testers via `POST /v1/betaTesters`:
/// - Automatically retries `429 Retry-After` and `503` transient errors via `client.retry_policy`
/// - Cleanly handles `409 Conflict` (tester already exists) without failing the batch, looking up
///   the existing tester via `GET /v1/betaTesters?filter[email]=...` and adding them to any
///   requested beta groups via `POST /v1/betaGroups/{group_id}/relationships/betaTesters`
pub fn sync_testflight_testers_csv(
    client: &AppStoreConnectClient,
    params: &TestFlightBulkSyncParams,
) -> Result<TestFlightBulkSyncResult, FastlaneError> {
    let csv_report = parse_testers_csv(&params.csv_source, &params.default_groups)?;
    if params.fail_on_invalid_rows && csv_report.invalid_count > 0 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "TestFlight CSV contains {} invalid row(s); aborting before API sync",
                csv_report.invalid_count
            ),
        });
    }

    let mut total_retries = 0usize;

    // 1. Resolve app_id by bundle_id
    let app_req = client.lookup_app_request(&params.bundle_id);
    let (app_resp, r) = send_asc_json(client, &app_req)?;
    total_retries += r;
    if !(200..300).contains(&app_resp.status_code) {
        return Err(FastlaneError::ApiError {
            message: format!(
                "lookup app '{}' failed with HTTP {}: {}",
                params.bundle_id, app_resp.status_code, app_resp.body
            ),
        });
    }
    let app_json: serde_json::Value = serde_json::from_str(&app_resp.body)?;
    let app_id = app_json
        .pointer("/data/0/id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| FastlaneError::ApiError {
            message: format!("app '{}' not found in App Store Connect", params.bundle_id),
        })?
        .to_string();

    // 2. Collect all distinct requested group names and resolve them via paginated betaGroups
    let mut needed_groups: BTreeSet<String> = BTreeSet::new();
    for t in &csv_report.testers {
        for g in &t.groups {
            needed_groups.insert(g.clone());
        }
    }

    let mut resolved_groups: BTreeMap<String, String> = BTreeMap::new();
    if !needed_groups.is_empty() {
        let mut catalog: BTreeMap<String, String> = BTreeMap::new();
        let mut next_path = Some(format!("/v1/apps/{app_id}/betaGroups"));
        let mut guard = 0usize;
        while let Some(path) = next_path.take() {
            guard += 1;
            if guard > 100 {
                break;
            }
            let req = HttpRequest {
                method: "GET".to_string(),
                path,
                headers: asc_auth_headers(client),
                body: String::new(),
            };
            let (resp, r) = send_asc_json(client, &req)?;
            total_retries += r;
            if !(200..300).contains(&resp.status_code) {
                return Err(FastlaneError::ApiError {
                    message: format!(
                        "list betaGroups failed with HTTP {}: {}",
                        resp.status_code, resp.body
                    ),
                });
            }
            let body_json: serde_json::Value = serde_json::from_str(&resp.body)?;
            if let Some(arr) = body_json.get("data").and_then(serde_json::Value::as_array) {
                for item in arr {
                    if let (Some(id), Some(name)) = (
                        item.get("id").and_then(serde_json::Value::as_str),
                        item.pointer("/attributes/name")
                            .and_then(serde_json::Value::as_str),
                    ) {
                        catalog.insert(name.to_string(), id.to_string());
                        catalog.insert(id.to_string(), id.to_string());
                    }
                }
            }
            if let Some(next) = body_json
                .pointer("/links/next")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let rel = next
                    .strip_prefix(&client.base_url)
                    .unwrap_or(next)
                    .to_string();
                next_path = Some(rel);
            }
        }

        for grp in &needed_groups {
            let gid = catalog.get(grp).ok_or_else(|| FastlaneError::ApiError {
                message: format!(
                    "TestFlight beta group '{grp}' not found for app '{}' ({app_id})",
                    params.bundle_id
                ),
            })?;
            resolved_groups.insert(grp.clone(), gid.clone());
        }
    }

    // 3. Batch sync each tester via POST /v1/betaTesters
    let mut created_count = 0usize;
    let mut already_exists_count = 0usize;
    let mut groups_updated_count = 0usize;
    let mut failed_count = 0usize;
    let mut outcomes = Vec::with_capacity(csv_report.testers.len());

    for tester in &csv_report.testers {
        let mut group_ids: Vec<String> = tester
            .groups
            .iter()
            .filter_map(|g| resolved_groups.get(g).cloned())
            .collect();
        group_ids.sort();
        group_ids.dedup();

        let mut attrs = serde_json::Map::new();
        attrs.insert("email".to_string(), json!(tester.email));
        if let Some(ref first) = tester.first_name {
            attrs.insert("firstName".to_string(), json!(first));
        }
        if let Some(ref last) = tester.last_name {
            attrs.insert("lastName".to_string(), json!(last));
        }

        let mut data_obj = serde_json::Map::new();
        data_obj.insert("type".to_string(), json!("betaTesters"));
        data_obj.insert("attributes".to_string(), serde_json::Value::Object(attrs));
        if !group_ids.is_empty() {
            let rel_data: Vec<serde_json::Value> = group_ids
                .iter()
                .map(|gid| json!({ "type": "betaGroups", "id": gid }))
                .collect();
            data_obj.insert(
                "relationships".to_string(),
                json!({ "betaGroups": { "data": rel_data } }),
            );
        }

        let create_req = HttpRequest {
            method: "POST".to_string(),
            path: "/v1/betaTesters".to_string(),
            headers: asc_auth_headers(client),
            body: serde_json::Value::Object({
                let mut root = serde_json::Map::new();
                root.insert("data".to_string(), serde_json::Value::Object(data_obj));
                root
            })
            .to_string(),
        };

        let (resp, r) = send_asc_json(client, &create_req)?;
        total_retries += r;

        if (200..300).contains(&resp.status_code) {
            let parsed_id = serde_json::from_str::<serde_json::Value>(&resp.body)
                .ok()
                .and_then(|v| {
                    v.pointer("/data/id")
                        .and_then(serde_json::Value::as_str)
                        .map(String::from)
                });
            created_count += 1;
            outcomes.push(TesterSyncOutcome {
                email: tester.email.clone(),
                status: TesterSyncStatus::Created,
                tester_id: parsed_id,
                group_ids,
                http_status: resp.status_code,
                detail: None,
            });
        } else if resp.status_code == 409 {
            // Tester already exists on App Store Connect — cleanly look up & attach to betaGroups
            let mut existing_id: Option<String> = None;
            let mut attached_any = false;
            if !group_ids.is_empty() {
                let lookup_req = HttpRequest {
                    method: "GET".to_string(),
                    path: format!("/v1/betaTesters?filter[email]={}", tester.email),
                    headers: asc_auth_headers(client),
                    body: String::new(),
                };
                if let Ok((lookup_resp, r2)) = send_asc_json(client, &lookup_req) {
                    total_retries += r2;
                    if (200..300).contains(&lookup_resp.status_code) {
                        existing_id = serde_json::from_str::<serde_json::Value>(&lookup_resp.body)
                            .ok()
                            .and_then(|v| {
                                v.pointer("/data/0/id")
                                    .and_then(serde_json::Value::as_str)
                                    .map(String::from)
                            });
                    }
                }
                if let Some(ref tid) = existing_id {
                    for gid in &group_ids {
                        let attach_req = HttpRequest {
                            method: "POST".to_string(),
                            path: format!("/v1/betaGroups/{gid}/relationships/betaTesters"),
                            headers: asc_auth_headers(client),
                            body: json!({
                                "data": [{ "type": "betaTesters", "id": tid }]
                            })
                            .to_string(),
                        };
                        if let Ok((att_resp, r3)) = send_asc_json(client, &attach_req) {
                            total_retries += r3;
                            if (200..300).contains(&att_resp.status_code) {
                                attached_any = true;
                            }
                        }
                    }
                }
            }

            already_exists_count += 1;
            let status = if attached_any {
                groups_updated_count += 1;
                TesterSyncStatus::AlreadyExistsGroupsUpdated
            } else {
                TesterSyncStatus::AlreadyExists
            };
            outcomes.push(TesterSyncOutcome {
                email: tester.email.clone(),
                status,
                tester_id: existing_id,
                group_ids,
                http_status: 409,
                detail: Some("tester already exists (409 Conflict handled cleanly)".to_string()),
            });
        } else {
            failed_count += 1;
            outcomes.push(TesterSyncOutcome {
                email: tester.email.clone(),
                status: TesterSyncStatus::Failed,
                tester_id: None,
                group_ids,
                http_status: resp.status_code,
                detail: Some(resp.body),
            });
        }
    }

    Ok(TestFlightBulkSyncResult {
        app_id,
        csv_report,
        resolved_groups,
        created_count,
        already_exists_count,
        groups_updated_count,
        failed_count,
        total_retries,
        outcomes,
    })
}

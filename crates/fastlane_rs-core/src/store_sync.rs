//! Incremental Store Metadata & Screenshot Diff Planner (`deliver diff` / `supply diff`)
//! and live HTTP differential sync executors for App Store Connect & Google Play.
//!
//! Computes deterministic local-vs-remote diffs using canonical SHA-256 checksums so CI runs
//! only upload changed locales and modified/new screenshots — skipping unchanged assets and
//! dramatically reducing API calls and upload bandwidth.

use crate::api::{AppStoreConnectClient, GooglePlayClient, TransientFault};
use crate::crypto::{hex_encode, md5_digest, sha256};
use crate::error::FastlaneError;
use crate::http::{
    send_http_request_binary_with_retry, send_http_request_with_retry, split_http_url, HttpRequest,
    MockRouteResponse, RecordingMockServer, RetryPolicy,
};
use crate::metadata::{AndroidMetadata, IosMetadata};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// Shared Diff Data Model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteLocaleState {
    pub remote_id: Option<String>,
    pub locale: String,
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteScreenshotAsset {
    pub id: String,
    pub locale: String,
    pub display_type: String,
    pub file_name: String,
    pub sha256: String,
    #[serde(default)]
    pub byte_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalScreenshotAsset {
    pub locale: String,
    pub display_type: String,
    pub file_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub md5: String,
    pub byte_size: usize,
}

impl LocalScreenshotAsset {
    pub fn from_bytes(
        locale: impl Into<String>,
        display_type: impl Into<String>,
        file_name: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Self {
        let digest_sha = hex_encode(&sha256(&bytes));
        let digest_md5 = hex_encode(&md5_digest(&bytes));
        let byte_size = bytes.len();
        Self {
            locale: locale.into(),
            display_type: display_type.into(),
            file_name: file_name.into(),
            bytes,
            sha256: digest_sha,
            md5: digest_md5,
            byte_size,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct StoreDiffOptions {
    /// When `true`, remote screenshots not present locally (same locale/display_type) are scheduled for deletion.
    pub delete_stale_screenshots: bool,
    /// Optional subset of locales to include (when empty, all local locales are planned).
    #[serde(default)]
    pub only_locales: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum LocaleSyncAction {
    Create {
        locale: String,
        fields: BTreeMap<String, String>,
    },
    Update {
        locale: String,
        remote_id: Option<String>,
        changed_fields: BTreeMap<String, String>,
        unchanged_fields: Vec<String>,
    },
    Unchanged {
        locale: String,
        remote_id: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ScreenshotSyncAction {
    Upload {
        locale: String,
        display_type: String,
        file_name: String,
        sha256: String,
        byte_size: usize,
        replaces_remote_id: Option<String>,
    },
    SkipUnchanged {
        locale: String,
        display_type: String,
        file_name: String,
        remote_id: String,
        sha256: String,
        byte_size: usize,
    },
    DeleteStale {
        locale: String,
        display_type: String,
        file_name: String,
        remote_id: String,
        sha256: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreSyncPlan {
    pub platform: String,
    pub locale_actions: Vec<LocaleSyncAction>,
    pub screenshot_actions: Vec<ScreenshotSyncAction>,
    pub locales_created: usize,
    pub locales_updated: usize,
    pub locales_unchanged: usize,
    pub screenshots_uploaded: usize,
    pub screenshots_skipped: usize,
    pub screenshots_deleted: usize,
    pub bytes_to_upload: usize,
    pub bytes_saved_by_diff: usize,
    pub has_changes: bool,
}

// ---------------------------------------------------------------------------
// Deterministic Diff Planners (`deliver diff` / `supply diff`)
// ---------------------------------------------------------------------------

/// Convert an `IosMetadata` struct into canonical per-locale field maps for App Store Connect diffing.
pub fn ios_metadata_to_field_maps(
    meta: &IosMetadata,
) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for (locale, d) in &meta.locales {
        let mut fields = BTreeMap::new();
        if let Some(ref v) = d.name {
            fields.insert("name".to_string(), v.clone());
        }
        if let Some(ref v) = d.subtitle {
            fields.insert("subtitle".to_string(), v.clone());
        }
        if let Some(ref v) = d.description {
            fields.insert("description".to_string(), v.clone());
        }
        if let Some(ref v) = d.release_notes {
            fields.insert("whatsNew".to_string(), v.clone());
        }
        if let Some(ref v) = d.keywords {
            fields.insert("keywords".to_string(), v.clone());
        }
        if let Some(ref v) = d.promotional_text {
            fields.insert("promotionalText".to_string(), v.clone());
        }
        if let Some(ref v) = d.support_url {
            fields.insert("supportUrl".to_string(), v.clone());
        }
        if let Some(ref v) = d.marketing_url {
            fields.insert("marketingUrl".to_string(), v.clone());
        }
        if let Some(ref v) = d.privacy_url {
            fields.insert("privacyUrl".to_string(), v.clone());
        }
        out.insert(locale.clone(), fields);
    }
    out
}

/// Convert an `AndroidMetadata` struct into canonical per-locale field maps for Google Play diffing.
pub fn android_metadata_to_field_maps(
    meta: &AndroidMetadata,
) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for (locale, d) in &meta.locales {
        let mut fields = BTreeMap::new();
        if let Some(ref v) = d.title {
            fields.insert("title".to_string(), v.clone());
        }
        if let Some(ref v) = d.short_description {
            fields.insert("shortDescription".to_string(), v.clone());
        }
        if let Some(ref v) = d.full_description {
            fields.insert("fullDescription".to_string(), v.clone());
        }
        if let Some(ref v) = d.video {
            fields.insert("video".to_string(), v.clone());
        }
        if let Some(ref v) = d.default_changelog {
            fields.insert("recentChanges".to_string(), v.clone());
        }
        out.insert(locale.clone(), fields);
    }
    out
}

/// Plan an incremental App Store Connect (`deliver`) metadata & screenshot diff.
pub fn plan_deliver_diff(
    local_meta: &IosMetadata,
    local_screenshots: &[LocalScreenshotAsset],
    remote_locales: &[RemoteLocaleState],
    remote_screenshots: &[RemoteScreenshotAsset],
    opts: &StoreDiffOptions,
) -> StoreSyncPlan {
    let local_maps = ios_metadata_to_field_maps(local_meta);
    plan_store_diff_generic(
        "ios",
        &local_maps,
        local_screenshots,
        remote_locales,
        remote_screenshots,
        opts,
    )
}

/// Plan an incremental Google Play (`supply`) listing & screenshot diff.
pub fn plan_supply_diff(
    local_meta: &AndroidMetadata,
    local_screenshots: &[LocalScreenshotAsset],
    remote_locales: &[RemoteLocaleState],
    remote_screenshots: &[RemoteScreenshotAsset],
    opts: &StoreDiffOptions,
) -> StoreSyncPlan {
    let local_maps = android_metadata_to_field_maps(local_meta);
    plan_store_diff_generic(
        "android",
        &local_maps,
        local_screenshots,
        remote_locales,
        remote_screenshots,
        opts,
    )
}

/// Generic deterministic local-vs-remote store metadata & SHA-256 screenshot diff engine.
pub fn plan_store_diff_generic(
    platform: &str,
    local_locales: &BTreeMap<String, BTreeMap<String, String>>,
    local_screenshots: &[LocalScreenshotAsset],
    remote_locales: &[RemoteLocaleState],
    remote_screenshots: &[RemoteScreenshotAsset],
    opts: &StoreDiffOptions,
) -> StoreSyncPlan {
    let allowed_locales: BTreeSet<&str> = opts.only_locales.iter().map(String::as_str).collect();
    let filter_locale =
        |loc: &str| -> bool { allowed_locales.is_empty() || allowed_locales.contains(loc) };

    let mut remote_by_locale: BTreeMap<&str, &RemoteLocaleState> = BTreeMap::new();
    for r in remote_locales {
        remote_by_locale.insert(r.locale.as_str(), r);
    }

    let mut locale_actions = Vec::new();
    let mut locales_created = 0usize;
    let mut locales_updated = 0usize;
    let mut locales_unchanged = 0usize;

    for (locale, local_fields) in local_locales {
        if !filter_locale(locale) {
            continue;
        }
        match remote_by_locale.get(locale.as_str()) {
            None => {
                locales_created += 1;
                locale_actions.push(LocaleSyncAction::Create {
                    locale: locale.clone(),
                    fields: local_fields.clone(),
                });
            }
            Some(remote) => {
                let mut changed_fields = BTreeMap::new();
                let mut unchanged_fields = Vec::new();
                for (k, v) in local_fields {
                    if remote.fields.get(k) == Some(v) {
                        unchanged_fields.push(k.clone());
                    } else {
                        changed_fields.insert(k.clone(), v.clone());
                    }
                }
                if changed_fields.is_empty() {
                    locales_unchanged += 1;
                    locale_actions.push(LocaleSyncAction::Unchanged {
                        locale: locale.clone(),
                        remote_id: remote.remote_id.clone(),
                    });
                } else {
                    locales_updated += 1;
                    locale_actions.push(LocaleSyncAction::Update {
                        locale: locale.clone(),
                        remote_id: remote.remote_id.clone(),
                        changed_fields,
                        unchanged_fields,
                    });
                }
            }
        }
    }

    // Group screenshots deterministically by (locale, display_type)
    let mut local_by_slot: BTreeMap<(String, String), Vec<&LocalScreenshotAsset>> = BTreeMap::new();
    for s in local_screenshots {
        if filter_locale(&s.locale) {
            local_by_slot
                .entry((s.locale.clone(), s.display_type.clone()))
                .or_default()
                .push(s);
        }
    }
    for list in local_by_slot.values_mut() {
        list.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    }

    let mut remote_by_slot: BTreeMap<(String, String), Vec<&RemoteScreenshotAsset>> =
        BTreeMap::new();
    for r in remote_screenshots {
        if filter_locale(&r.locale) {
            remote_by_slot
                .entry((r.locale.clone(), r.display_type.clone()))
                .or_default()
                .push(r);
        }
    }
    for list in remote_by_slot.values_mut() {
        list.sort_by(|a, b| a.file_name.cmp(&b.file_name).then(a.id.cmp(&b.id)));
    }

    let mut all_slots: BTreeSet<(String, String)> = BTreeSet::new();
    for k in local_by_slot.keys() {
        all_slots.insert(k.clone());
    }
    if opts.delete_stale_screenshots {
        for k in remote_by_slot.keys() {
            all_slots.insert(k.clone());
        }
    }

    let mut screenshot_actions = Vec::new();
    let mut screenshots_uploaded = 0usize;
    let mut screenshots_skipped = 0usize;
    let mut screenshots_deleted = 0usize;
    let mut bytes_to_upload = 0usize;
    let mut bytes_saved_by_diff = 0usize;

    for slot in all_slots {
        let locals = local_by_slot.get(&slot).cloned().unwrap_or_default();
        let remotes = remote_by_slot.get(&slot).cloned().unwrap_or_default();

        let mut matched_remote_ids: BTreeSet<String> = BTreeSet::new();

        for local in &locals {
            // First check exact SHA-256 match in same (locale, display_type) slot
            let exact_sha_match = remotes.iter().find(|r| {
                !matched_remote_ids.contains(&r.id) && r.sha256.eq_ignore_ascii_case(&local.sha256)
            });

            if let Some(remote) = exact_sha_match {
                matched_remote_ids.insert(remote.id.clone());
                screenshots_skipped += 1;
                bytes_saved_by_diff += local.byte_size;
                screenshot_actions.push(ScreenshotSyncAction::SkipUnchanged {
                    locale: local.locale.clone(),
                    display_type: local.display_type.clone(),
                    file_name: local.file_name.clone(),
                    remote_id: remote.id.clone(),
                    sha256: local.sha256.clone(),
                    byte_size: local.byte_size,
                });
            } else {
                // Check if same file_name exists remotely with a different SHA-256 (modified asset)
                let same_name_remote = remotes.iter().find(|r| {
                    !matched_remote_ids.contains(&r.id) && r.file_name == local.file_name
                });
                let replaces_remote_id = same_name_remote.map(|r| {
                    matched_remote_ids.insert(r.id.clone());
                    r.id.clone()
                });
                screenshots_uploaded += 1;
                bytes_to_upload += local.byte_size;
                screenshot_actions.push(ScreenshotSyncAction::Upload {
                    locale: local.locale.clone(),
                    display_type: local.display_type.clone(),
                    file_name: local.file_name.clone(),
                    sha256: local.sha256.clone(),
                    byte_size: local.byte_size,
                    replaces_remote_id,
                });
            }
        }

        if opts.delete_stale_screenshots {
            for remote in &remotes {
                if !matched_remote_ids.contains(&remote.id) {
                    screenshots_deleted += 1;
                    screenshot_actions.push(ScreenshotSyncAction::DeleteStale {
                        locale: remote.locale.clone(),
                        display_type: remote.display_type.clone(),
                        file_name: remote.file_name.clone(),
                        remote_id: remote.id.clone(),
                        sha256: remote.sha256.clone(),
                    });
                }
            }
        }
    }

    let has_changes = locales_created > 0
        || locales_updated > 0
        || screenshots_uploaded > 0
        || screenshots_deleted > 0;

    StoreSyncPlan {
        platform: platform.to_string(),
        locale_actions,
        screenshot_actions,
        locales_created,
        locales_updated,
        locales_unchanged,
        screenshots_uploaded,
        screenshots_skipped,
        screenshots_deleted,
        bytes_to_upload,
        bytes_saved_by_diff,
        has_changes,
    }
}

// ---------------------------------------------------------------------------
// Live HTTP Incremental Sync Executors (`deliver` & `supply`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DeliverIncrementalSyncParams {
    pub app_store_version_id: String,
    pub metadata: IosMetadata,
    pub screenshots: Vec<LocalScreenshotAsset>,
    pub options: StoreDiffOptions,
    pub retry_policy: RetryPolicy,
}

#[derive(Debug, Clone)]
pub struct SupplyIncrementalSyncParams {
    pub package_name: String,
    pub metadata: AndroidMetadata,
    pub screenshots: Vec<LocalScreenshotAsset>,
    pub options: StoreDiffOptions,
    pub retry_policy: RetryPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreSyncExecutionResult {
    pub plan: StoreSyncPlan,
    pub edit_id: Option<String>,
    pub committed: bool,
    pub mutation_requests_sent: usize,
    pub total_retries: usize,
    pub uploaded_asset_ids: Vec<String>,
    pub deleted_asset_ids: Vec<String>,
}

fn bearer_headers(token: &str, content_type: Option<&str>) -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert("Authorization".to_string(), format!("Bearer {token}"));
    if let Some(ct) = content_type {
        h.insert("Content-Type".to_string(), ct.to_string());
    }
    h
}

fn json_req(method: &str, path: String, token: &str, body: String) -> HttpRequest {
    let ct = if body.is_empty() {
        None
    } else {
        Some("application/json")
    };
    HttpRequest {
        method: method.to_string(),
        path,
        headers: bearer_headers(token, ct),
        body,
    }
}

/// Execute an incremental App Store Connect (`deliver`) sync over live HTTP:
/// 1. Fetch remote `appStoreVersionLocalizations` and existing `appScreenshotSets` + `appScreenshots`
/// 2. Compute deterministic `StoreSyncPlan` (SHA-256 comparison)
/// 3. Issue `POST` / `PATCH` only for created/changed locales
/// 4. Reserve -> PUT binary -> commit only for new/modified screenshots (0 uploads for unchanged SHA-256!)
/// 5. Optionally `DELETE` stale remote screenshots when `delete_stale_screenshots` is enabled
pub fn execute_deliver_incremental_sync(
    client: &AppStoreConnectClient,
    params: &DeliverIncrementalSyncParams,
) -> Result<StoreSyncExecutionResult, FastlaneError> {
    let base = client.base_url.trim_end_matches('/');
    let mut total_retries = 0usize;
    let mut mutation_requests_sent = 0usize;

    // 1. Fetch existing remote localizations
    let loc_path = format!(
        "/v1/appStoreVersions/{}/appStoreVersionLocalizations",
        params.app_store_version_id
    );
    let loc_req = json_req("GET", loc_path, &client.bearer_token, String::new());
    let loc_out = send_http_request_with_retry(base, &loc_req, &params.retry_policy)?;
    total_retries += loc_out.retries;
    if loc_out.response.status_code >= 400 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "ASC list localizations failed: HTTP {}",
                loc_out.response.status_code
            ),
        });
    }
    let loc_json: serde_json::Value = serde_json::from_str(&loc_out.response.body)?;
    let mut remote_locales = Vec::new();
    let mut loc_id_by_locale: BTreeMap<String, String> = BTreeMap::new();
    let mut remote_screenshots = Vec::new();
    let mut set_id_by_key: BTreeMap<(String, String), String> = BTreeMap::new();

    if let Some(items) = loc_json.get("data").and_then(serde_json::Value::as_array) {
        for item in items {
            let id = item
                .get("id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            let attrs = item
                .get("attributes")
                .and_then(serde_json::Value::as_object);
            let locale = attrs
                .and_then(|a| a.get("locale"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            if locale.is_empty() {
                continue;
            }
            let mut fields = BTreeMap::new();
            if let Some(a) = attrs {
                for (k, v) in a {
                    if k != "locale" {
                        if let Some(s) = v.as_str() {
                            fields.insert(k.clone(), s.to_string());
                        }
                    }
                }
            }
            loc_id_by_locale.insert(locale.clone(), id.clone());
            remote_locales.push(RemoteLocaleState {
                remote_id: Some(id.clone()),
                locale: locale.clone(),
                fields,
            });

            // Fetch existing screenshot sets + screenshots for this localization
            let sets_path = format!("/v1/appStoreVersionLocalizations/{id}/appScreenshotSets");
            let sets_req = json_req("GET", sets_path, &client.bearer_token, String::new());
            let sets_out = send_http_request_with_retry(base, &sets_req, &params.retry_policy)?;
            total_retries += sets_out.retries;
            if sets_out.response.status_code >= 400 {
                return Err(FastlaneError::ApiError {
                    message: format!(
                        "ASC list screenshot sets failed for {locale}: HTTP {}",
                        sets_out.response.status_code
                    ),
                });
            }
            let sets_json: serde_json::Value = serde_json::from_str(&sets_out.response.body)?;
            if let Some(sets) = sets_json.get("data").and_then(serde_json::Value::as_array) {
                for s in sets {
                    let set_id = s
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let dtype = s
                        .pointer("/attributes/screenshotDisplayType")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if !set_id.is_empty() && !dtype.is_empty() {
                        set_id_by_key.insert((locale.clone(), dtype.clone()), set_id.clone());
                    }
                    if let Some(shots) = s.get("screenshots").and_then(serde_json::Value::as_array)
                    {
                        for sh in shots {
                            let sid = sh
                                .get("id")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let fname = sh
                                .pointer("/attributes/fileName")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let sha = sh
                                .pointer("/attributes/sourceFileChecksum")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let sz = sh
                                .pointer("/attributes/fileSize")
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(0) as usize;
                            remote_screenshots.push(RemoteScreenshotAsset {
                                id: sid,
                                locale: locale.clone(),
                                display_type: dtype.clone(),
                                file_name: fname,
                                sha256: sha,
                                byte_size: sz,
                            });
                        }
                    }
                }
            }
        }
    }

    // 2. Plan deterministic diff
    let plan = plan_deliver_diff(
        &params.metadata,
        &params.screenshots,
        &remote_locales,
        &remote_screenshots,
        &params.options,
    );

    // 3. Apply locale mutations only where created/updated
    for act in &plan.locale_actions {
        match act {
            LocaleSyncAction::Unchanged { .. } => {}
            LocaleSyncAction::Create { locale, fields } => {
                let mut attrs = serde_json::Map::new();
                attrs.insert("locale".to_string(), json!(locale));
                for (k, v) in fields {
                    attrs.insert(k.clone(), json!(v));
                }
                let body = json!({
                    "data": {
                        "type": "appStoreVersionLocalizations",
                        "attributes": attrs,
                        "relationships": {
                            "appStoreVersion": {
                                "data": {
                                    "type": "appStoreVersions",
                                    "id": params.app_store_version_id
                                }
                            }
                        }
                    }
                });
                let req = json_req(
                    "POST",
                    "/v1/appStoreVersionLocalizations".to_string(),
                    &client.bearer_token,
                    body.to_string(),
                );
                let out = send_http_request_with_retry(base, &req, &params.retry_policy)?;
                total_retries += out.retries;
                mutation_requests_sent += 1;
                if out.response.status_code >= 400 {
                    return Err(FastlaneError::ApiError {
                        message: format!(
                            "ASC create localization {locale} failed: HTTP {}",
                            out.response.status_code
                        ),
                    });
                }
                let resp: serde_json::Value = serde_json::from_str(&out.response.body)?;
                if let Some(new_id) = resp.pointer("/data/id").and_then(serde_json::Value::as_str) {
                    loc_id_by_locale.insert(locale.clone(), new_id.to_string());
                }
            }
            LocaleSyncAction::Update {
                locale,
                remote_id,
                changed_fields,
                ..
            } => {
                let loc_id = remote_id
                    .as_deref()
                    .or_else(|| loc_id_by_locale.get(locale).map(String::as_str))
                    .ok_or_else(|| FastlaneError::ApiError {
                        message: format!("missing remote_id for ASC locale {locale}"),
                    })?;
                let mut attrs = serde_json::Map::new();
                for (k, v) in changed_fields {
                    attrs.insert(k.clone(), json!(v));
                }
                let body = json!({
                    "data": {
                        "type": "appStoreVersionLocalizations",
                        "id": loc_id,
                        "attributes": attrs
                    }
                });
                let req = json_req(
                    "PATCH",
                    format!("/v1/appStoreVersionLocalizations/{loc_id}"),
                    &client.bearer_token,
                    body.to_string(),
                );
                let out = send_http_request_with_retry(base, &req, &params.retry_policy)?;
                total_retries += out.retries;
                mutation_requests_sent += 1;
                if out.response.status_code >= 400 {
                    return Err(FastlaneError::ApiError {
                        message: format!(
                            "ASC patch localization {locale} failed: HTTP {}",
                            out.response.status_code
                        ),
                    });
                }
            }
        }
    }

    // Index local screenshots for binary lookup
    let mut local_shot_map: BTreeMap<(String, String, String), &LocalScreenshotAsset> =
        BTreeMap::new();
    for s in &params.screenshots {
        local_shot_map.insert(
            (
                s.locale.clone(),
                s.display_type.clone(),
                s.file_name.clone(),
            ),
            s,
        );
    }

    let mut uploaded_asset_ids = Vec::new();
    let mut deleted_asset_ids = Vec::new();

    // 4. Apply screenshot uploads & deletions
    for act in &plan.screenshot_actions {
        match act {
            ScreenshotSyncAction::SkipUnchanged { .. } => {}
            ScreenshotSyncAction::DeleteStale { remote_id, .. } => {
                let req = json_req(
                    "DELETE",
                    format!("/v1/appScreenshots/{remote_id}"),
                    &client.bearer_token,
                    String::new(),
                );
                let out = send_http_request_with_retry(base, &req, &params.retry_policy)?;
                total_retries += out.retries;
                mutation_requests_sent += 1;
                if out.response.status_code >= 400 {
                    return Err(FastlaneError::ApiError {
                        message: format!(
                            "ASC delete screenshot {remote_id} failed: HTTP {}",
                            out.response.status_code
                        ),
                    });
                }
                deleted_asset_ids.push(remote_id.clone());
            }
            ScreenshotSyncAction::Upload {
                locale,
                display_type,
                file_name,
                replaces_remote_id,
                ..
            } => {
                if let Some(old_id) = replaces_remote_id {
                    let del_req = json_req(
                        "DELETE",
                        format!("/v1/appScreenshots/{old_id}"),
                        &client.bearer_token,
                        String::new(),
                    );
                    let del_out =
                        send_http_request_with_retry(base, &del_req, &params.retry_policy)?;
                    total_retries += del_out.retries;
                    mutation_requests_sent += 1;
                    if del_out.response.status_code >= 400 {
                        return Err(FastlaneError::ApiError {
                            message: format!(
                                "ASC delete replaced screenshot {old_id} failed: HTTP {}",
                                del_out.response.status_code
                            ),
                        });
                    }
                    deleted_asset_ids.push(old_id.clone());
                }

                // Ensure screenshot set exists
                let set_id = if let Some(existing) =
                    set_id_by_key.get(&(locale.clone(), display_type.clone()))
                {
                    existing.clone()
                } else {
                    let loc_id =
                        loc_id_by_locale
                            .get(locale)
                            .ok_or_else(|| FastlaneError::ApiError {
                                message: format!("no localization id for {locale}"),
                            })?;
                    let body = json!({
                        "data": {
                            "type": "appScreenshotSets",
                            "attributes": { "screenshotDisplayType": display_type },
                            "relationships": {
                                "appStoreVersionLocalization": {
                                    "data": {
                                        "type": "appStoreVersionLocalizations",
                                        "id": loc_id
                                    }
                                }
                            }
                        }
                    });
                    let req = json_req(
                        "POST",
                        "/v1/appScreenshotSets".to_string(),
                        &client.bearer_token,
                        body.to_string(),
                    );
                    let out = send_http_request_with_retry(base, &req, &params.retry_policy)?;
                    total_retries += out.retries;
                    mutation_requests_sent += 1;
                    if out.response.status_code >= 400 {
                        return Err(FastlaneError::ApiError {
                            message: format!(
                                "ASC create screenshot set {locale}/{display_type} failed: HTTP {}",
                                out.response.status_code
                            ),
                        });
                    }
                    let resp: serde_json::Value = serde_json::from_str(&out.response.body)?;
                    let new_set_id = resp
                        .pointer("/data/id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    set_id_by_key
                        .insert((locale.clone(), display_type.clone()), new_set_id.clone());
                    new_set_id
                };

                let asset = local_shot_map
                    .get(&(locale.clone(), display_type.clone(), file_name.clone()))
                    .copied()
                    .ok_or_else(|| FastlaneError::ApiError {
                        message: format!(
                            "missing local screenshot bytes for {locale}/{display_type}/{file_name}"
                        ),
                    })?;

                // Reserve screenshot upload
                let reserve_body = json!({
                    "data": {
                        "type": "appScreenshots",
                        "attributes": {
                            "fileName": asset.file_name,
                            "fileSize": asset.byte_size
                        },
                        "relationships": {
                            "appScreenshotSet": {
                                "data": {
                                    "type": "appScreenshotSets",
                                    "id": set_id
                                }
                            }
                        }
                    }
                });
                let res_req = json_req(
                    "POST",
                    "/v1/appScreenshots".to_string(),
                    &client.bearer_token,
                    reserve_body.to_string(),
                );
                let res_out = send_http_request_with_retry(base, &res_req, &params.retry_policy)?;
                total_retries += res_out.retries;
                mutation_requests_sent += 1;
                if res_out.response.status_code >= 400 {
                    return Err(FastlaneError::ApiError {
                        message: format!(
                            "ASC reserve screenshot failed: HTTP {}",
                            res_out.response.status_code
                        ),
                    });
                }
                let res_json: serde_json::Value = serde_json::from_str(&res_out.response.body)?;
                let shot_id = res_json
                    .pointer("/data/id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| FastlaneError::ApiError {
                        message: "ASC reserve screenshot response missing data.id".to_string(),
                    })?
                    .to_string();
                let upload_url = res_json
                    .pointer("/data/attributes/uploadOperations/0/url")
                    .and_then(serde_json::Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| format!("{base}/upload-screenshots/{shot_id}"));
                let (up_base, up_path) = split_http_url(&upload_url)?;

                // PUT binary bytes to pre-signed URL
                let mut put_headers = BTreeMap::new();
                put_headers.insert(
                    "Content-Type".to_string(),
                    "application/octet-stream".to_string(),
                );
                put_headers.insert("X-Checksum-SHA256".to_string(), asset.sha256.clone());
                let put_out = send_http_request_binary_with_retry(
                    &up_base,
                    "PUT",
                    &up_path,
                    &put_headers,
                    &asset.bytes,
                    &params.retry_policy,
                )?;
                total_retries += put_out.retries;
                mutation_requests_sent += 1;
                if put_out.response.status_code >= 400 {
                    return Err(FastlaneError::ApiError {
                        message: format!(
                            "ASC screenshot binary PUT failed: HTTP {}",
                            put_out.response.status_code
                        ),
                    });
                }

                // Commit screenshot with checksum
                let commit_body = json!({
                    "data": {
                        "type": "appScreenshots",
                        "id": shot_id,
                        "attributes": {
                            "uploaded": true,
                            "sourceFileChecksum": asset.sha256
                        }
                    }
                });
                let commit_req = json_req(
                    "PATCH",
                    format!("/v1/appScreenshots/{shot_id}"),
                    &client.bearer_token,
                    commit_body.to_string(),
                );
                let commit_out =
                    send_http_request_with_retry(base, &commit_req, &params.retry_policy)?;
                total_retries += commit_out.retries;
                mutation_requests_sent += 1;
                if commit_out.response.status_code >= 400 {
                    return Err(FastlaneError::ApiError {
                        message: format!(
                            "ASC commit screenshot {shot_id} failed: HTTP {}",
                            commit_out.response.status_code
                        ),
                    });
                }
                uploaded_asset_ids.push(shot_id);
            }
        }
    }

    Ok(StoreSyncExecutionResult {
        plan,
        edit_id: None,
        committed: true,
        mutation_requests_sent,
        total_retries,
        uploaded_asset_ids,
        deleted_asset_ids,
    })
}

/// Execute an incremental Google Play (`supply`) listing & screenshot sync inside an Edit transaction:
/// 1. `POST edits` -> create edit
/// 2. `GET edits/{editId}/listings` + `GET .../listings/{lang}/{imageType}` -> inspect remote SHA-256 state
/// 3. Plan deterministic `StoreSyncPlan`
/// 4. If `plan.has_changes`: `PUT` only changed listings, `POST` only new/modified images, `DELETE` stale images, then `POST :commit`
/// 5. If no changes: skip commit with 0 mutation requests!
pub fn execute_supply_incremental_sync(
    client: &GooglePlayClient,
    params: &SupplyIncrementalSyncParams,
) -> Result<StoreSyncExecutionResult, FastlaneError> {
    let base = client.base_url.trim_end_matches('/');
    let pkg = &params.package_name;
    let mut total_retries = 0usize;
    let mut mutation_requests_sent = 0usize;

    // 1. Open Play Edit
    let edit_req = client.create_edit_request(pkg);
    let edit_out = send_http_request_with_retry(base, &edit_req, &params.retry_policy)?;
    total_retries += edit_out.retries;
    if edit_out.response.status_code >= 400 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "Play edits.insert failed: HTTP {}",
                edit_out.response.status_code
            ),
        });
    }
    let edit_json: serde_json::Value = serde_json::from_str(&edit_out.response.body)?;
    let edit_id = edit_json
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| FastlaneError::ApiError {
            message: "Play edits.insert missing id".to_string(),
        })?
        .to_string();

    // 2. Fetch remote listings
    let list_path = format!("/androidpublisher/v3/applications/{pkg}/edits/{edit_id}/listings");
    let list_req = json_req("GET", list_path, &client.access_token, String::new());
    let list_out = send_http_request_with_retry(base, &list_req, &params.retry_policy)?;
    total_retries += list_out.retries;
    if list_out.response.status_code >= 400 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "Play listings.list failed: HTTP {}",
                list_out.response.status_code
            ),
        });
    }
    let list_json: serde_json::Value = serde_json::from_str(&list_out.response.body)?;
    let mut remote_locales = Vec::new();
    let mut query_slots: BTreeSet<(String, String)> = BTreeSet::new();

    for s in &params.screenshots {
        query_slots.insert((s.locale.clone(), s.display_type.clone()));
    }

    if let Some(listings) = list_json
        .get("listings")
        .and_then(serde_json::Value::as_array)
    {
        for item in listings {
            let lang = item
                .get("language")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            if lang.is_empty() {
                continue;
            }
            let mut fields = BTreeMap::new();
            if let Some(obj) = item.as_object() {
                for (k, v) in obj {
                    if k != "language" {
                        if let Some(s) = v.as_str() {
                            fields.insert(k.clone(), s.to_string());
                        }
                    }
                }
            }
            remote_locales.push(RemoteLocaleState {
                remote_id: Some(lang.clone()),
                locale: lang,
                fields,
            });
        }
    }

    // Fetch existing remote images per (locale, imageType)
    let mut remote_screenshots = Vec::new();
    for (lang, img_type) in &query_slots {
        let img_path = format!(
            "/androidpublisher/v3/applications/{pkg}/edits/{edit_id}/listings/{lang}/{img_type}"
        );
        let img_req = json_req("GET", img_path, &client.access_token, String::new());
        let img_out = send_http_request_with_retry(base, &img_req, &params.retry_policy)?;
        total_retries += img_out.retries;
        if img_out.response.status_code == 404 {
            continue;
        }
        if img_out.response.status_code >= 400 {
            return Err(FastlaneError::ApiError {
                message: format!(
                    "Play images.list ({lang}/{img_type}) failed: HTTP {}",
                    img_out.response.status_code
                ),
            });
        }
        let img_json: serde_json::Value = serde_json::from_str(&img_out.response.body)?;
        if let Some(images) = img_json.get("images").and_then(serde_json::Value::as_array) {
            for img in images {
                let id = img
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let sha = img
                    .get("sha256")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let fname = img
                    .get("fileName")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let sz = img
                    .get("byteSize")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                remote_screenshots.push(RemoteScreenshotAsset {
                    id,
                    locale: lang.clone(),
                    display_type: img_type.clone(),
                    file_name: fname,
                    sha256: sha,
                    byte_size: sz,
                });
            }
        }
    }

    // 3. Plan deterministic diff
    let plan = plan_supply_diff(
        &params.metadata,
        &params.screenshots,
        &remote_locales,
        &remote_screenshots,
        &params.options,
    );

    if !plan.has_changes {
        return Ok(StoreSyncExecutionResult {
            plan,
            edit_id: Some(edit_id),
            committed: false,
            mutation_requests_sent: 0,
            total_retries,
            uploaded_asset_ids: Vec::new(),
            deleted_asset_ids: Vec::new(),
        });
    }

    let full_local_maps = android_metadata_to_field_maps(&params.metadata);
    for act in &plan.locale_actions {
        match act {
            LocaleSyncAction::Unchanged { .. } => {}
            LocaleSyncAction::Create { locale, .. } | LocaleSyncAction::Update { locale, .. } => {
                let mut payload = serde_json::Map::new();
                payload.insert("language".to_string(), json!(locale));
                if let Some(fields) = full_local_maps.get(locale) {
                    for (k, v) in fields {
                        payload.insert(k.clone(), json!(v));
                    }
                }
                let path = format!(
                    "/androidpublisher/v3/applications/{pkg}/edits/{edit_id}/listings/{locale}"
                );
                let req = json_req(
                    "PUT",
                    path,
                    &client.access_token,
                    serde_json::Value::Object(payload).to_string(),
                );
                let out = send_http_request_with_retry(base, &req, &params.retry_policy)?;
                total_retries += out.retries;
                mutation_requests_sent += 1;
                if out.response.status_code >= 400 {
                    return Err(FastlaneError::ApiError {
                        message: format!(
                            "Play listings.update ({locale}) failed: HTTP {}",
                            out.response.status_code
                        ),
                    });
                }
            }
        }
    }

    let mut local_shot_map: BTreeMap<(String, String, String), &LocalScreenshotAsset> =
        BTreeMap::new();
    for s in &params.screenshots {
        local_shot_map.insert(
            (
                s.locale.clone(),
                s.display_type.clone(),
                s.file_name.clone(),
            ),
            s,
        );
    }

    let mut uploaded_asset_ids = Vec::new();
    let mut deleted_asset_ids = Vec::new();

    for act in &plan.screenshot_actions {
        match act {
            ScreenshotSyncAction::SkipUnchanged { .. } => {}
            ScreenshotSyncAction::DeleteStale {
                locale,
                display_type,
                remote_id,
                ..
            } => {
                let path = format!(
                    "/androidpublisher/v3/applications/{pkg}/edits/{edit_id}/listings/{locale}/{display_type}/{remote_id}"
                );
                let req = json_req("DELETE", path, &client.access_token, String::new());
                let out = send_http_request_with_retry(base, &req, &params.retry_policy)?;
                total_retries += out.retries;
                mutation_requests_sent += 1;
                if out.response.status_code >= 400 {
                    return Err(FastlaneError::ApiError {
                        message: format!(
                            "Play images.delete ({remote_id}) failed: HTTP {}",
                            out.response.status_code
                        ),
                    });
                }
                deleted_asset_ids.push(remote_id.clone());
            }
            ScreenshotSyncAction::Upload {
                locale,
                display_type,
                file_name,
                replaces_remote_id,
                ..
            } => {
                if let Some(old_id) = replaces_remote_id {
                    let del_path = format!(
                        "/androidpublisher/v3/applications/{pkg}/edits/{edit_id}/listings/{locale}/{display_type}/{old_id}"
                    );
                    let del_req = json_req("DELETE", del_path, &client.access_token, String::new());
                    let del_out =
                        send_http_request_with_retry(base, &del_req, &params.retry_policy)?;
                    total_retries += del_out.retries;
                    mutation_requests_sent += 1;
                    if del_out.response.status_code >= 400 {
                        return Err(FastlaneError::ApiError {
                            message: format!(
                                "Play images.delete replaced ({old_id}) failed: HTTP {}",
                                del_out.response.status_code
                            ),
                        });
                    }
                    deleted_asset_ids.push(old_id.clone());
                }

                let asset = local_shot_map
                    .get(&(locale.clone(), display_type.clone(), file_name.clone()))
                    .copied()
                    .ok_or_else(|| FastlaneError::ApiError {
                        message: format!(
                            "missing local screenshot bytes for {locale}/{display_type}/{file_name}"
                        ),
                    })?;

                let up_path = format!(
                    "/upload/androidpublisher/v3/applications/{pkg}/edits/{edit_id}/listings/{locale}/{display_type}?fileName={file_name}"
                );
                let mut up_headers = bearer_headers(&client.access_token, Some("image/png"));
                up_headers.insert("X-Checksum-SHA256".to_string(), asset.sha256.clone());
                let up_out = send_http_request_binary_with_retry(
                    base,
                    "POST",
                    &up_path,
                    &up_headers,
                    &asset.bytes,
                    &params.retry_policy,
                )?;
                total_retries += up_out.retries;
                mutation_requests_sent += 1;
                if up_out.response.status_code >= 400 {
                    return Err(FastlaneError::ApiError {
                        message: format!(
                            "Play images.upload ({locale}/{display_type}/{file_name}) failed: HTTP {}",
                            up_out.response.status_code
                        ),
                    });
                }
                let up_json: serde_json::Value = serde_json::from_str(&up_out.response.body)?;
                let img_id = up_json
                    .pointer("/image/id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("img-unknown")
                    .to_string();
                uploaded_asset_ids.push(img_id);
            }
        }
    }

    // 4. Commit edit
    let commit_req = client.commit_edit_request(pkg, &edit_id);
    let commit_out = send_http_request_with_retry(base, &commit_req, &params.retry_policy)?;
    total_retries += commit_out.retries;
    mutation_requests_sent += 1;
    if commit_out.response.status_code >= 400 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "Play edits.commit failed: HTTP {}",
                commit_out.response.status_code
            ),
        });
    }

    Ok(StoreSyncExecutionResult {
        plan,
        edit_id: Some(edit_id),
        committed: true,
        mutation_requests_sent,
        total_retries,
        uploaded_asset_ids,
        deleted_asset_ids,
    })
}

// ---------------------------------------------------------------------------
// Stateful Local HTTP Mock Servers for `deliver` & `supply` Incremental Sync
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct StoreSyncMockConfig {
    pub seeded_locales: Vec<RemoteLocaleState>,
    pub seeded_screenshots: Vec<RemoteScreenshotAsset>,
    pub transient_faults: Vec<TransientFault>,
}

fn trigger_fault(
    faults: &mut [TransientFault],
    method: &str,
    path: &str,
) -> Option<MockRouteResponse> {
    for f in faults.iter_mut() {
        if f.remaining > 0 && f.method == method && path.contains(&f.path_contains) {
            f.remaining -= 1;
            let mut resp = MockRouteResponse::status_json(
                f.status_code,
                json!({ "error": format!("injected HTTP {}", f.status_code) }),
            );
            if let Some(ref ra) = f.retry_after {
                resp = resp.with_header("Retry-After", ra.clone());
            }
            return Some(resp);
        }
    }
    None
}

/// Start a stateful local HTTP mock server implementing App Store Connect `deliver` localizations
/// and screenshot sets with SHA-256 checksum validation on commit.
pub fn start_stateful_deliver_sync_mock(
    config: StoreSyncMockConfig,
) -> Result<RecordingMockServer, FastlaneError> {
    let mut locales: BTreeMap<String, RemoteLocaleState> = BTreeMap::new();
    for (idx, mut loc) in config.seeded_locales.into_iter().enumerate() {
        let id = loc
            .remote_id
            .clone()
            .unwrap_or_else(|| format!("loc-{}", idx + 1));
        loc.remote_id = Some(id.clone());
        locales.insert(id, loc);
    }

    // (loc_id, display_type) -> set_id
    let mut sets: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut screenshots: BTreeMap<String, RemoteScreenshotAsset> = BTreeMap::new();
    let mut seq = 100u64;

    for sh in config.seeded_screenshots {
        if let Some((loc_id, _)) = locales.iter().find(|(_, l)| l.locale == sh.locale) {
            let key = (loc_id.clone(), sh.display_type.clone());
            sets.entry(key).or_insert_with(|| {
                seq += 1;
                format!("set-{seq}")
            });
        }
        screenshots.insert(sh.id.clone(), sh);
    }

    let mut pending_uploads: BTreeMap<String, (String, String, String, Vec<u8>)> = BTreeMap::new();
    let mut faults = config.transient_faults;

    RecordingMockServer::start_with_handler(move |rec| {
        if let Some(fault) = trigger_fault(&mut faults, &rec.method, &rec.path) {
            return fault;
        }

        // Pre-signed screenshot PUT (no Bearer required)
        if rec.method == "PUT" && rec.path.starts_with("/upload-screenshots/") {
            let shot_id = rec.path.trim_start_matches("/upload-screenshots/");
            let Some(entry) = pending_uploads.get_mut(shot_id) else {
                return MockRouteResponse::status_json(
                    404,
                    json!({ "error": "unknown upload id" }),
                );
            };
            entry.3 = rec.raw_body.clone();
            return MockRouteResponse::status_json(200, json!({ "ok": true }));
        }

        // Require Bearer token on ASC API routes
        let has_auth = rec
            .headers
            .get("authorization")
            .is_some_and(|v| v.starts_with("Bearer "));
        if !has_auth {
            return MockRouteResponse::status_json(401, json!({ "error": "missing Bearer token" }));
        }

        // GET /v1/appStoreVersions/{vid}/appStoreVersionLocalizations
        if rec.method == "GET" && rec.path.ends_with("/appStoreVersionLocalizations") {
            let data: Vec<serde_json::Value> = locales
                .iter()
                .map(|(id, loc)| {
                    let mut attrs = serde_json::Map::new();
                    attrs.insert("locale".to_string(), json!(loc.locale));
                    for (k, v) in &loc.fields {
                        attrs.insert(k.clone(), json!(v));
                    }
                    json!({
                        "type": "appStoreVersionLocalizations",
                        "id": id,
                        "attributes": attrs
                    })
                })
                .collect();
            return MockRouteResponse::ok_json(json!({ "data": data }));
        }

        // GET /v1/appStoreVersionLocalizations/{locId}/appScreenshotSets
        if rec.method == "GET" && rec.path.ends_with("/appScreenshotSets") {
            let trimmed = rec
                .path
                .trim_start_matches("/v1/appStoreVersionLocalizations/")
                .trim_end_matches("/appScreenshotSets");
            let loc_name = locales
                .get(trimmed)
                .map(|l| l.locale.clone())
                .unwrap_or_default();
            let mut data = Vec::new();
            for ((lid, dtype), set_id) in &sets {
                if lid != trimmed {
                    continue;
                }
                let shots: Vec<serde_json::Value> = screenshots
                    .values()
                    .filter(|s| s.locale == loc_name && s.display_type == *dtype)
                    .map(|s| {
                        json!({
                            "type": "appScreenshots",
                            "id": s.id,
                            "attributes": {
                                "fileName": s.file_name,
                                "fileSize": s.byte_size,
                                "sourceFileChecksum": s.sha256
                            }
                        })
                    })
                    .collect();
                data.push(json!({
                    "type": "appScreenshotSets",
                    "id": set_id,
                    "attributes": { "screenshotDisplayType": dtype },
                    "screenshots": shots
                }));
            }
            return MockRouteResponse::ok_json(json!({ "data": data }));
        }

        // POST /v1/appStoreVersionLocalizations
        if rec.method == "POST" && rec.path == "/v1/appStoreVersionLocalizations" {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&rec.body) else {
                return MockRouteResponse::status_json(400, json!({ "error": "invalid json" }));
            };
            let attrs = v
                .pointer("/data/attributes")
                .and_then(serde_json::Value::as_object);
            let locale = attrs
                .and_then(|a| a.get("locale"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            let mut fields = BTreeMap::new();
            if let Some(a) = attrs {
                for (k, val) in a {
                    if k != "locale" {
                        if let Some(s) = val.as_str() {
                            fields.insert(k.clone(), s.to_string());
                        }
                    }
                }
            }
            seq += 1;
            let new_id = format!("loc-{seq}");
            locales.insert(
                new_id.clone(),
                RemoteLocaleState {
                    remote_id: Some(new_id.clone()),
                    locale,
                    fields,
                },
            );
            return MockRouteResponse::status_json(
                201,
                json!({ "data": { "type": "appStoreVersionLocalizations", "id": new_id } }),
            );
        }

        // PATCH /v1/appStoreVersionLocalizations/{locId}
        if rec.method == "PATCH" && rec.path.starts_with("/v1/appStoreVersionLocalizations/") {
            let loc_id = rec
                .path
                .trim_start_matches("/v1/appStoreVersionLocalizations/");
            let Some(loc) = locales.get_mut(loc_id) else {
                return MockRouteResponse::status_json(404, json!({ "error": "locale not found" }));
            };
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&rec.body) {
                if let Some(attrs) = v
                    .pointer("/data/attributes")
                    .and_then(serde_json::Value::as_object)
                {
                    for (k, val) in attrs {
                        if let Some(s) = val.as_str() {
                            loc.fields.insert(k.clone(), s.to_string());
                        }
                    }
                }
            }
            return MockRouteResponse::ok_json(
                json!({ "data": { "type": "appStoreVersionLocalizations", "id": loc_id } }),
            );
        }

        // POST /v1/appScreenshotSets
        if rec.method == "POST" && rec.path == "/v1/appScreenshotSets" {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&rec.body) else {
                return MockRouteResponse::status_json(400, json!({ "error": "invalid json" }));
            };
            let dtype = v
                .pointer("/data/attributes/screenshotDisplayType")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            let loc_id = v
                .pointer("/data/relationships/appStoreVersionLocalization/data/id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            seq += 1;
            let set_id = format!("set-{seq}");
            sets.insert((loc_id, dtype), set_id.clone());
            return MockRouteResponse::status_json(
                201,
                json!({ "data": { "type": "appScreenshotSets", "id": set_id } }),
            );
        }

        // POST /v1/appScreenshots (reserve)
        if rec.method == "POST" && rec.path == "/v1/appScreenshots" {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&rec.body) else {
                return MockRouteResponse::status_json(400, json!({ "error": "invalid json" }));
            };
            let fname = v
                .pointer("/data/attributes/fileName")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("shot.png")
                .to_string();
            let set_id = v
                .pointer("/data/relationships/appScreenshotSet/data/id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let (locale, dtype) = sets
                .iter()
                .find(|(_, sid)| sid.as_str() == set_id)
                .map(|((lid, dt), _)| {
                    let lname = locales
                        .get(lid)
                        .map(|l| l.locale.clone())
                        .unwrap_or_default();
                    (lname, dt.clone())
                })
                .unwrap_or_default();
            seq += 1;
            let shot_id = format!("shot-{seq}");
            pending_uploads.insert(shot_id.clone(), (locale, dtype, fname, Vec::new()));
            let host = rec
                .headers
                .get("host")
                .cloned()
                .unwrap_or_else(|| "127.0.0.1".to_string());
            let upload_url = format!("http://{host}/upload-screenshots/{shot_id}");
            return MockRouteResponse::status_json(
                201,
                json!({
                    "data": {
                        "type": "appScreenshots",
                        "id": shot_id,
                        "attributes": {
                            "uploadOperations": [{ "method": "PUT", "url": upload_url }]
                        }
                    }
                }),
            );
        }

        // PATCH /v1/appScreenshots/{shotId} (commit + SHA-256 verification)
        if rec.method == "PATCH" && rec.path.starts_with("/v1/appScreenshots/") {
            let shot_id = rec.path.trim_start_matches("/v1/appScreenshots/");
            let Some((locale, dtype, fname, bytes)) = pending_uploads.remove(shot_id) else {
                return MockRouteResponse::status_json(404, json!({ "error": "shot not found" }));
            };
            let actual_sha = hex_encode(&sha256(&bytes));
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&rec.body) {
                if let Some(claimed) = v
                    .pointer("/data/attributes/sourceFileChecksum")
                    .and_then(serde_json::Value::as_str)
                {
                    if !claimed.eq_ignore_ascii_case(&actual_sha) {
                        return MockRouteResponse::status_json(
                            409,
                            json!({ "error": "checksum mismatch" }),
                        );
                    }
                }
            }
            screenshots.insert(
                shot_id.to_string(),
                RemoteScreenshotAsset {
                    id: shot_id.to_string(),
                    locale,
                    display_type: dtype,
                    file_name: fname,
                    sha256: actual_sha,
                    byte_size: bytes.len(),
                },
            );
            return MockRouteResponse::ok_json(
                json!({ "data": { "type": "appScreenshots", "id": shot_id } }),
            );
        }

        // DELETE /v1/appScreenshots/{shotId}
        if rec.method == "DELETE" && rec.path.starts_with("/v1/appScreenshots/") {
            let shot_id = rec.path.trim_start_matches("/v1/appScreenshots/");
            screenshots.remove(shot_id);
            return MockRouteResponse::status_json(204, json!({}));
        }

        MockRouteResponse::status_json(
            404,
            json!({ "error": format!("unhandled ASC route {} {}", rec.method, rec.path) }),
        )
    })
}

/// Start a stateful local HTTP mock server implementing Google Play `supply` edit listings &
/// image uploads with SHA-256 verification and transient fault injection.
pub fn start_stateful_supply_sync_mock(
    config: StoreSyncMockConfig,
) -> Result<RecordingMockServer, FastlaneError> {
    let mut listings: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for loc in config.seeded_locales {
        listings.insert(loc.locale, loc.fields);
    }
    let mut images: BTreeMap<String, RemoteScreenshotAsset> = BTreeMap::new();
    for sh in config.seeded_screenshots {
        images.insert(sh.id.clone(), sh);
    }
    let mut seq = 100u64;
    let mut faults = config.transient_faults;

    RecordingMockServer::start_with_handler(move |rec| {
        if let Some(fault) = trigger_fault(&mut faults, &rec.method, &rec.path) {
            return fault;
        }

        let has_auth = rec
            .headers
            .get("authorization")
            .is_some_and(|v| v.starts_with("Bearer "));
        if !has_auth {
            return MockRouteResponse::status_json(401, json!({ "error": "missing Bearer token" }));
        }

        let path_no_query = rec.path.split('?').next().unwrap_or(&rec.path);

        // POST .../edits -> create edit
        if rec.method == "POST" && path_no_query.ends_with("/edits") {
            seq += 1;
            return MockRouteResponse::ok_json(json!({ "id": format!("edit-{seq}") }));
        }

        // POST .../edits/{id}:commit
        if rec.method == "POST" && path_no_query.ends_with(":commit") {
            return MockRouteResponse::ok_json(json!({ "committed": true }));
        }

        // GET .../listings
        if rec.method == "GET" && path_no_query.ends_with("/listings") {
            let items: Vec<serde_json::Value> = listings
                .iter()
                .map(|(lang, fields)| {
                    let mut m = serde_json::Map::new();
                    m.insert("language".to_string(), json!(lang));
                    for (k, v) in fields {
                        m.insert(k.clone(), json!(v));
                    }
                    serde_json::Value::Object(m)
                })
                .collect();
            return MockRouteResponse::ok_json(json!({ "listings": items }));
        }

        // Split after `/listings/`
        if let Some((_, after_listings)) = path_no_query.split_once("/listings/") {
            let segs: Vec<&str> = after_listings.split('/').collect();

            // PUT .../listings/{lang}
            if rec.method == "PUT" && segs.len() == 1 {
                let lang = segs[0].to_string();
                let mut fields = BTreeMap::new();
                if let Ok(serde_json::Value::Object(map)) =
                    serde_json::from_str::<serde_json::Value>(&rec.body)
                {
                    for (k, v) in map {
                        if k != "language" {
                            if let Some(s) = v.as_str() {
                                fields.insert(k, s.to_string());
                            }
                        }
                    }
                }
                listings.insert(lang.clone(), fields);
                return MockRouteResponse::ok_json(json!({ "language": lang }));
            }

            // GET .../listings/{lang}/{imageType}
            if rec.method == "GET" && segs.len() == 2 {
                let lang = segs[0];
                let img_type = segs[1];
                let matching: Vec<serde_json::Value> = images
                    .values()
                    .filter(|img| img.locale == lang && img.display_type == img_type)
                    .map(|img| {
                        json!({
                            "id": img.id,
                            "sha256": img.sha256,
                            "fileName": img.file_name,
                            "byteSize": img.byte_size
                        })
                    })
                    .collect();
                return MockRouteResponse::ok_json(json!({ "images": matching }));
            }

            // POST /upload/.../listings/{lang}/{imageType}
            if rec.method == "POST" && segs.len() == 2 && rec.path.starts_with("/upload/") {
                let lang = segs[0].to_string();
                let img_type = segs[1].to_string();
                let actual_sha = hex_encode(&sha256(&rec.raw_body));
                if let Some(claimed) = rec.headers.get("x-checksum-sha256") {
                    if !claimed.eq_ignore_ascii_case(&actual_sha) {
                        return MockRouteResponse::status_json(
                            409,
                            json!({ "error": "sha256 mismatch" }),
                        );
                    }
                }
                let fname = rec
                    .path
                    .split_once("fileName=")
                    .map(|(_, f)| f.split('&').next().unwrap_or(f).to_string())
                    .unwrap_or_else(|| "screenshot.png".to_string());
                seq += 1;
                let id = format!("gimg-{seq}");
                images.insert(
                    id.clone(),
                    RemoteScreenshotAsset {
                        id: id.clone(),
                        locale: lang,
                        display_type: img_type,
                        file_name: fname,
                        sha256: actual_sha.clone(),
                        byte_size: rec.raw_body.len(),
                    },
                );
                return MockRouteResponse::ok_json(json!({
                    "image": {
                        "id": id,
                        "sha256": actual_sha
                    }
                }));
            }

            // DELETE .../listings/{lang}/{imageType}/{imageId}
            if rec.method == "DELETE" && segs.len() == 3 {
                let img_id = segs[2];
                images.remove(img_id);
                return MockRouteResponse::status_json(204, json!({}));
            }
        }

        MockRouteResponse::status_json(
            404,
            json!({ "error": format!("unhandled Play route {} {}", rec.method, rec.path) }),
        )
    })
}

use crate::error::FastlaneError;
use crate::plist::{bump_semver, VersionUpdate};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum VersionCodeUpdate {
    Increment,
    Set(u64),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GradleVersionInfo {
    pub version_code: Option<u64>,
    pub version_name: Option<String>,
    pub is_kotlin_dsl: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GradleBumpResult {
    pub old_version_code: Option<u64>,
    pub new_version_code: Option<u64>,
    pub old_version_name: Option<String>,
    pub new_version_name: Option<String>,
    pub content: String,
}

#[derive(Debug, Clone)]
struct CodeSpan {
    start: usize,
    end: usize,
    value: u64,
    in_default_config: bool,
}

#[derive(Debug, Clone)]
struct NameSpan {
    start: usize,
    end: usize,
    value: String,
    in_default_config: bool,
}

pub fn parse_gradle_version(src: &str) -> Result<GradleVersionInfo, FastlaneError> {
    let (codes, names, is_kts) = scan_gradle(src);
    let best_code = pick_best_code(&codes).map(|c| c.value);
    let best_name = pick_best_name(&names).map(|n| n.value.clone());
    Ok(GradleVersionInfo {
        version_code: best_code,
        version_name: best_name,
        is_kotlin_dsl: is_kts,
    })
}

pub fn bump_gradle(
    src: &str,
    version_code: Option<VersionCodeUpdate>,
    version_name: Option<VersionUpdate>,
) -> Result<GradleBumpResult, FastlaneError> {
    let (codes, names, _) = scan_gradle(src);

    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut old_version_code = None;
    let mut new_version_code = None;
    let mut old_version_name = None;
    let mut new_version_name = None;

    if let Some(vc_update) = version_code {
        let span = pick_best_code(&codes).ok_or_else(|| FastlaneError::GradleError {
            message: "versionCode not found in gradle file".to_string(),
        })?;
        let next = match vc_update {
            VersionCodeUpdate::Increment => span.value.saturating_add(1),
            VersionCodeUpdate::Set(v) => v,
        };
        old_version_code = Some(span.value);
        new_version_code = Some(next);
        replacements.push((span.start, span.end, next.to_string()));
    }

    if let Some(vn_update) = version_name {
        let span = pick_best_name(&names).ok_or_else(|| FastlaneError::GradleError {
            message: "versionName not found in gradle file".to_string(),
        })?;
        let next = match vn_update {
            VersionUpdate::Bump(kind) => {
                bump_semver(&span.value, kind).map_err(|e| FastlaneError::GradleError {
                    message: e.to_string(),
                })?
            }
            VersionUpdate::Set(v) => v,
        };
        old_version_name = Some(span.value.clone());
        new_version_name = Some(next.clone());
        replacements.push((span.start, span.end, next));
    }

    replacements.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut mutated = src.to_string();
    for (start, end, replacement) in replacements {
        if start <= end
            && end <= mutated.len()
            && mutated.is_char_boundary(start)
            && mutated.is_char_boundary(end)
        {
            mutated.replace_range(start..end, &replacement);
        } else {
            return Err(FastlaneError::GradleError {
                message: "invalid replacement span in gradle file".to_string(),
            });
        }
    }

    Ok(GradleBumpResult {
        old_version_code,
        new_version_code,
        old_version_name,
        new_version_name,
        content: mutated,
    })
}

fn pick_best_code(codes: &[CodeSpan]) -> Option<&CodeSpan> {
    codes
        .iter()
        .find(|c| c.in_default_config)
        .or_else(|| codes.first())
}

fn pick_best_name(names: &[NameSpan]) -> Option<&NameSpan> {
    names
        .iter()
        .find(|n| n.in_default_config)
        .or_else(|| names.first())
}

fn scan_gradle(src: &str) -> (Vec<CodeSpan>, Vec<NameSpan>, bool) {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut brace_depth = 0usize;
    let mut default_config_depth: Option<usize> = None;
    let mut expect_default_config_brace = false;
    let mut codes = Vec::new();
    let mut names = Vec::new();
    let mut saw_equals_dsl = false;

    while pos < len {
        let Some(&b) = bytes.get(pos) else {
            break;
        };

        // Line comment //
        if b == b'/' && bytes.get(pos + 1) == Some(&b'/') {
            pos += 2;
            while let Some(&c) = bytes.get(pos) {
                pos += 1;
                if c == b'\n' {
                    break;
                }
            }
            continue;
        }

        // Block comment /* ... */
        if b == b'/' && bytes.get(pos + 1) == Some(&b'*') {
            pos += 2;
            while pos + 1 < len {
                if bytes.get(pos) == Some(&b'*') && bytes.get(pos + 1) == Some(&b'/') {
                    pos += 2;
                    break;
                }
                pos += 1;
            }
            if pos + 1 >= len {
                pos = len;
            }
            continue;
        }

        // Quoted string literal (skip outside property parsing)
        if b == b'"' || b == b'\'' {
            let quote = b;
            pos += 1;
            while let Some(&c) = bytes.get(pos) {
                if c == b'\\' {
                    pos = (pos + 2).min(len);
                    continue;
                }
                pos += 1;
                if c == quote {
                    break;
                }
            }
            continue;
        }

        if b == b'{' {
            brace_depth += 1;
            if expect_default_config_brace {
                default_config_depth = Some(brace_depth);
                expect_default_config_brace = false;
            }
            pos += 1;
            continue;
        }

        if b == b'}' {
            if default_config_depth == Some(brace_depth) {
                default_config_depth = None;
            }
            brace_depth = brace_depth.saturating_sub(1);
            pos += 1;
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let ident_start = pos;
            while let Some(&c) = bytes.get(pos) {
                if c.is_ascii_alphanumeric() || c == b'_' {
                    pos += 1;
                } else {
                    break;
                }
            }
            let ident = src.get(ident_start..pos).unwrap_or("");

            if ident == "defaultConfig" {
                expect_default_config_brace = true;
                continue;
            }
            expect_default_config_brace = false;

            let in_dc = default_config_depth.is_some_and(|d| brace_depth == d);

            if ident == "versionCode" {
                let mut p = skip_inline_ws(bytes, pos);
                let mut used_eq = false;
                if bytes.get(p) == Some(&b'=') {
                    used_eq = true;
                    p = skip_inline_ws(bytes, p + 1);
                }
                // Optional parens e.g. versionCode(42)
                let had_paren = if bytes.get(p) == Some(&b'(') {
                    p = skip_inline_ws(bytes, p + 1);
                    true
                } else {
                    false
                };
                let num_start = p;
                while let Some(&c) = bytes.get(p) {
                    if c.is_ascii_digit() {
                        p += 1;
                    } else {
                        break;
                    }
                }
                if p > num_start {
                    if let Some(raw_num) = src.get(num_start..p) {
                        if let Ok(val) = raw_num.parse::<u64>() {
                            if used_eq {
                                saw_equals_dsl = true;
                            }
                            codes.push(CodeSpan {
                                start: num_start,
                                end: p,
                                value: val,
                                in_default_config: in_dc,
                            });
                            pos = if had_paren && bytes.get(p) == Some(&b')') {
                                p + 1
                            } else {
                                p
                            };
                            continue;
                        }
                    }
                }
            } else if ident == "versionName" {
                let mut p = skip_inline_ws(bytes, pos);
                let mut used_eq = false;
                if bytes.get(p) == Some(&b'=') {
                    used_eq = true;
                    p = skip_inline_ws(bytes, p + 1);
                }
                if bytes.get(p) == Some(&b'(') {
                    p = skip_inline_ws(bytes, p + 1);
                }
                if let Some(&q) = bytes.get(p) {
                    if q == b'"' || q == b'\'' {
                        let inner_start = p + 1;
                        p += 1;
                        let mut found_close = false;
                        while let Some(&c) = bytes.get(p) {
                            if c == b'\\' {
                                p = (p + 2).min(len);
                                continue;
                            }
                            if c == q {
                                found_close = true;
                                break;
                            }
                            p += 1;
                        }
                        if found_close {
                            let inner_end = p;
                            if let Some(val_str) = src.get(inner_start..inner_end) {
                                if used_eq {
                                    saw_equals_dsl = true;
                                }
                                names.push(NameSpan {
                                    start: inner_start,
                                    end: inner_end,
                                    value: val_str.to_string(),
                                    in_default_config: in_dc,
                                });
                                pos = inner_end + 1;
                                continue;
                            }
                        }
                    }
                }
            }
            continue;
        }

        if !b.is_ascii_whitespace() {
            expect_default_config_brace = false;
        }
        pos += 1;
    }

    let is_kts = saw_equals_dsl || src.contains("plugins {") && src.contains("kotlin(");
    (codes, names, is_kts)
}

fn skip_inline_ws(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        if b == b' ' || b == b'\t' {
            pos += 1;
        } else {
            break;
        }
    }
    pos
}

// ---------------------------------------------------------------------------
// Full Gradle Config Inspection & Surgical Mutation (SDKs, applicationId, signingConfigs)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GradleSigningConfig {
    pub name: String,
    pub store_file: Option<String>,
    pub store_password: Option<String>,
    pub key_alias: Option<String>,
    pub key_password: Option<String>,
    pub store_password_is_literal: bool,
    pub key_password_is_literal: bool,
    pub enable_v1_signing: Option<bool>,
    pub enable_v2_signing: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GradleConfigInfo {
    pub version_code: Option<u64>,
    pub version_name: Option<String>,
    pub application_id: Option<String>,
    pub namespace: Option<String>,
    pub compile_sdk: Option<u32>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub signing_configs: BTreeMap<String, GradleSigningConfig>,
    pub is_kotlin_dsl: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GradleConfigUpdate {
    pub application_id: Option<String>,
    pub compile_sdk: Option<u32>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub signing_config_name: Option<String>,
    pub store_file: Option<String>,
    pub key_alias: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GradleConfigUpdateResult {
    pub changed_fields: Vec<String>,
    pub content: String,
}

#[derive(Debug, Clone)]
struct SpanValue {
    start: usize,
    end: usize,
    value: String,
    in_default_config: bool,
    signing_config: Option<String>,
}

#[derive(Debug, Default)]
struct FullGradleScan {
    application_ids: Vec<SpanValue>,
    namespaces: Vec<SpanValue>,
    compile_sdks: Vec<SpanValue>,
    min_sdks: Vec<SpanValue>,
    target_sdks: Vec<SpanValue>,
    signing_configs: BTreeMap<String, GradleSigningConfig>,
    store_file_spans: Vec<SpanValue>,
    key_alias_spans: Vec<SpanValue>,
    saw_equals_dsl: bool,
}

/// Parse full Android Gradle configuration (`versionCode`, `versionName`, `applicationId`,
/// `namespace`, `compileSdk`/`minSdk`/`targetSdk`, and `signingConfigs`) from Groovy
/// `build.gradle` or Kotlin DSL `build.gradle.kts`.
pub fn parse_gradle_config(src: &str) -> Result<GradleConfigInfo, FastlaneError> {
    let ver = parse_gradle_version(src)?;
    let scan = scan_gradle_full(src);

    let pick_str = |list: &[SpanValue]| -> Option<String> {
        list.iter()
            .find(|s| s.in_default_config)
            .or_else(|| list.first())
            .map(|s| s.value.clone())
    };
    let pick_u32 = |list: &[SpanValue]| -> Option<u32> {
        list.iter()
            .find(|s| s.in_default_config)
            .or_else(|| list.first())
            .and_then(|s| s.value.parse::<u32>().ok())
    };

    Ok(GradleConfigInfo {
        version_code: ver.version_code,
        version_name: ver.version_name,
        application_id: pick_str(&scan.application_ids),
        namespace: scan.namespaces.first().map(|s| s.value.clone()),
        compile_sdk: pick_u32(&scan.compile_sdks),
        min_sdk: pick_u32(&scan.min_sdks),
        target_sdk: pick_u32(&scan.target_sdks),
        signing_configs: scan.signing_configs,
        is_kotlin_dsl: ver.is_kotlin_dsl || scan.saw_equals_dsl,
    })
}

/// Surgically update `applicationId`, `compileSdk`, `minSdk`, `targetSdk`, and/or
/// `signingConfigs.<name>` (`storeFile`, `keyAlias`) in `build.gradle` or `build.gradle.kts`
/// while preserving comments, indentation, and DSL style.
pub fn update_gradle_config(
    src: &str,
    update: &GradleConfigUpdate,
) -> Result<GradleConfigUpdateResult, FastlaneError> {
    let scan = scan_gradle_full(src);
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut changed_fields: Vec<String> = Vec::new();

    if let Some(ref new_app_id) = update.application_id {
        let span = scan
            .application_ids
            .iter()
            .find(|s| s.in_default_config)
            .or_else(|| scan.application_ids.first())
            .ok_or_else(|| FastlaneError::GradleError {
                message: "applicationId not found in gradle file".to_string(),
            })?;
        replacements.push((span.start, span.end, new_app_id.clone()));
        changed_fields.push("applicationId".to_string());
    }

    if let Some(new_compile) = update.compile_sdk {
        let span = scan
            .compile_sdks
            .first()
            .ok_or_else(|| FastlaneError::GradleError {
                message: "compileSdk not found in gradle file".to_string(),
            })?;
        replacements.push((span.start, span.end, new_compile.to_string()));
        changed_fields.push("compileSdk".to_string());
    }

    if let Some(new_min) = update.min_sdk {
        let span = scan
            .min_sdks
            .iter()
            .find(|s| s.in_default_config)
            .or_else(|| scan.min_sdks.first())
            .ok_or_else(|| FastlaneError::GradleError {
                message: "minSdk not found in gradle file".to_string(),
            })?;
        replacements.push((span.start, span.end, new_min.to_string()));
        changed_fields.push("minSdk".to_string());
    }

    if let Some(new_target) = update.target_sdk {
        let span = scan
            .target_sdks
            .iter()
            .find(|s| s.in_default_config)
            .or_else(|| scan.target_sdks.first())
            .ok_or_else(|| FastlaneError::GradleError {
                message: "targetSdk not found in gradle file".to_string(),
            })?;
        replacements.push((span.start, span.end, new_target.to_string()));
        changed_fields.push("targetSdk".to_string());
    }

    let target_sc = update.signing_config_name.as_deref();
    if let Some(ref new_sf) = update.store_file {
        let span = scan
            .store_file_spans
            .iter()
            .find(|s| target_sc.is_none() || s.signing_config.as_deref() == target_sc)
            .ok_or_else(|| FastlaneError::GradleError {
                message: format!(
                    "storeFile not found in signingConfigs{}",
                    target_sc.map(|n| format!(".{n}")).unwrap_or_default()
                ),
            })?;
        replacements.push((span.start, span.end, new_sf.clone()));
        changed_fields.push("storeFile".to_string());
    }

    if let Some(ref new_alias) = update.key_alias {
        let span = scan
            .key_alias_spans
            .iter()
            .find(|s| target_sc.is_none() || s.signing_config.as_deref() == target_sc)
            .ok_or_else(|| FastlaneError::GradleError {
                message: format!(
                    "keyAlias not found in signingConfigs{}",
                    target_sc.map(|n| format!(".{n}")).unwrap_or_default()
                ),
            })?;
        replacements.push((span.start, span.end, new_alias.clone()));
        changed_fields.push("keyAlias".to_string());
    }

    replacements.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut mutated = src.to_string();
    for (start, end, replacement) in replacements {
        if start <= end
            && end <= mutated.len()
            && mutated.is_char_boundary(start)
            && mutated.is_char_boundary(end)
        {
            mutated.replace_range(start..end, &replacement);
        } else {
            return Err(FastlaneError::GradleError {
                message: "invalid replacement span in gradle file".to_string(),
            });
        }
    }

    Ok(GradleConfigUpdateResult {
        changed_fields,
        content: mutated,
    })
}

fn scan_gradle_full(src: &str) -> FullGradleScan {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut brace_depth = 0usize;
    let mut default_config_depth: Option<usize> = None;
    let mut signing_configs_depth: Option<usize> = None;
    let mut active_signing_config: Option<(String, usize)> = None;
    let mut pending_block: Option<PendingBlock> = None;
    let mut scan = FullGradleScan::default();

    while pos < len {
        let Some(&b) = bytes.get(pos) else {
            break;
        };

        // Line comment //
        if b == b'/' && bytes.get(pos + 1) == Some(&b'/') {
            pos += 2;
            while let Some(&c) = bytes.get(pos) {
                pos += 1;
                if c == b'\n' {
                    break;
                }
            }
            continue;
        }

        // Block comment /* ... */
        if b == b'/' && bytes.get(pos + 1) == Some(&b'*') {
            pos += 2;
            while pos + 1 < len {
                if bytes.get(pos) == Some(&b'*') && bytes.get(pos + 1) == Some(&b'/') {
                    pos += 2;
                    break;
                }
                pos += 1;
            }
            if pos + 1 >= len {
                pos = len;
            }
            continue;
        }

        // Skip standalone quoted strings
        if b == b'"' || b == b'\'' {
            pos = skip_quoted(bytes, pos);
            pending_block = None;
            continue;
        }

        if b == b'{' {
            brace_depth += 1;
            match pending_block.take() {
                Some(PendingBlock::DefaultConfig) => {
                    default_config_depth = Some(brace_depth);
                }
                Some(PendingBlock::SigningConfigs) => {
                    signing_configs_depth = Some(brace_depth);
                }
                Some(PendingBlock::SigningEntry(name)) => {
                    scan.signing_configs.entry(name.clone()).or_insert_with(|| {
                        GradleSigningConfig {
                            name: name.clone(),
                            ..GradleSigningConfig::default()
                        }
                    });
                    active_signing_config = Some((name, brace_depth));
                }
                None => {}
            }
            pos += 1;
            continue;
        }

        if b == b'}' {
            if default_config_depth == Some(brace_depth) {
                default_config_depth = None;
            }
            if signing_configs_depth == Some(brace_depth) {
                signing_configs_depth = None;
            }
            if active_signing_config
                .as_ref()
                .is_some_and(|(_, d)| *d == brace_depth)
            {
                active_signing_config = None;
            }
            brace_depth = brace_depth.saturating_sub(1);
            pending_block = None;
            pos += 1;
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let ident_start = pos;
            while let Some(&c) = bytes.get(pos) {
                if c.is_ascii_alphanumeric() || c == b'_' {
                    pos += 1;
                } else {
                    break;
                }
            }
            let ident = src.get(ident_start..pos).unwrap_or("");

            if ident == "defaultConfig" {
                pending_block = Some(PendingBlock::DefaultConfig);
                continue;
            }
            if ident == "signingConfigs" {
                pending_block = Some(PendingBlock::SigningConfigs);
                continue;
            }

            // Inside `signingConfigs { ... }` directly at signing_configs_depth
            if signing_configs_depth == Some(brace_depth) && active_signing_config.is_none() {
                if matches!(ident, "create" | "getByName" | "named" | "register") {
                    let p = skip_inline_ws(bytes, pos);
                    if bytes.get(p) == Some(&b'(') {
                        let p2 = skip_inline_ws(bytes, p + 1);
                        if let Some((_, _, name_str, after_q)) = parse_quoted_span(src, bytes, p2) {
                            let p3 = skip_inline_ws(bytes, after_q);
                            if bytes.get(p3) == Some(&b')') {
                                pos = p3 + 1;
                                pending_block = Some(PendingBlock::SigningEntry(name_str));
                                continue;
                            }
                        }
                    }
                } else {
                    // Groovy style: `release { ... }` or `debug { ... }`
                    let p = skip_inline_ws(bytes, pos);
                    if bytes.get(p) == Some(&b'{') {
                        pending_block = Some(PendingBlock::SigningEntry(ident.to_string()));
                        continue;
                    }
                }
            }

            pending_block = None;

            // Inside a specific signingConfig entry (e.g. `release { ... }`)
            if let Some((ref sc_name, sc_depth)) = active_signing_config {
                if brace_depth == sc_depth {
                    let sc_name_owned = sc_name.clone();
                    match ident {
                        "storeFile" => {
                            let (after_rhs, used_eq, parsed_file) =
                                parse_store_file_rhs(src, bytes, pos);
                            if used_eq {
                                scan.saw_equals_dsl = true;
                            }
                            if let Some((s, e, val)) = parsed_file {
                                if let Some(entry) = scan.signing_configs.get_mut(&sc_name_owned) {
                                    entry.store_file = Some(val.clone());
                                }
                                scan.store_file_spans.push(SpanValue {
                                    start: s,
                                    end: e,
                                    value: val,
                                    in_default_config: false,
                                    signing_config: Some(sc_name_owned),
                                });
                                pos = after_rhs;
                                continue;
                            }
                        }
                        "keyAlias" => {
                            if let Some((s, e, val, used_eq, next_pos)) =
                                parse_string_prop(src, bytes, pos)
                            {
                                if used_eq {
                                    scan.saw_equals_dsl = true;
                                }
                                if let Some(entry) = scan.signing_configs.get_mut(&sc_name_owned) {
                                    entry.key_alias = Some(val.clone());
                                }
                                scan.key_alias_spans.push(SpanValue {
                                    start: s,
                                    end: e,
                                    value: val,
                                    in_default_config: false,
                                    signing_config: Some(sc_name_owned),
                                });
                                pos = next_pos;
                                continue;
                            }
                        }
                        "storePassword" | "keyPassword" => {
                            let (expr_val, is_literal, used_eq, next_pos) =
                                parse_password_rhs(src, bytes, pos);
                            if used_eq {
                                scan.saw_equals_dsl = true;
                            }
                            if let Some(entry) = scan.signing_configs.get_mut(&sc_name_owned) {
                                if ident == "storePassword" {
                                    entry.store_password = Some(expr_val);
                                    entry.store_password_is_literal = is_literal;
                                } else {
                                    entry.key_password = Some(expr_val);
                                    entry.key_password_is_literal = is_literal;
                                }
                            }
                            pos = next_pos;
                            continue;
                        }
                        "enableV1Signing" | "v1SigningEnabled" | "enableV2Signing"
                        | "v2SigningEnabled" => {
                            if let Some((bval, used_eq, next_pos)) =
                                parse_bool_prop(src, bytes, pos)
                            {
                                if used_eq {
                                    scan.saw_equals_dsl = true;
                                }
                                if let Some(entry) = scan.signing_configs.get_mut(&sc_name_owned) {
                                    if ident.contains("V1") || ident.contains("v1") {
                                        entry.enable_v1_signing = Some(bval);
                                    } else {
                                        entry.enable_v2_signing = Some(bval);
                                    }
                                }
                                pos = next_pos;
                                continue;
                            }
                        }
                        _ => {}
                    }
                }
            }

            let in_dc = default_config_depth.is_some_and(|d| brace_depth == d);
            match ident {
                "applicationId" => {
                    if let Some((s, e, val, used_eq, next_pos)) = parse_string_prop(src, bytes, pos)
                    {
                        if used_eq {
                            scan.saw_equals_dsl = true;
                        }
                        scan.application_ids.push(SpanValue {
                            start: s,
                            end: e,
                            value: val,
                            in_default_config: in_dc,
                            signing_config: None,
                        });
                        pos = next_pos;
                        continue;
                    }
                }
                "namespace" => {
                    if let Some((s, e, val, used_eq, next_pos)) = parse_string_prop(src, bytes, pos)
                    {
                        if used_eq {
                            scan.saw_equals_dsl = true;
                        }
                        scan.namespaces.push(SpanValue {
                            start: s,
                            end: e,
                            value: val,
                            in_default_config: in_dc,
                            signing_config: None,
                        });
                        pos = next_pos;
                        continue;
                    }
                }
                "compileSdk" | "compileSdkVersion" => {
                    if let Some((s, e, val, used_eq, next_pos)) = parse_int_prop(src, bytes, pos) {
                        if used_eq {
                            scan.saw_equals_dsl = true;
                        }
                        scan.compile_sdks.push(SpanValue {
                            start: s,
                            end: e,
                            value: val,
                            in_default_config: in_dc,
                            signing_config: None,
                        });
                        pos = next_pos;
                        continue;
                    }
                }
                "minSdk" | "minSdkVersion" => {
                    if let Some((s, e, val, used_eq, next_pos)) = parse_int_prop(src, bytes, pos) {
                        if used_eq {
                            scan.saw_equals_dsl = true;
                        }
                        scan.min_sdks.push(SpanValue {
                            start: s,
                            end: e,
                            value: val,
                            in_default_config: in_dc,
                            signing_config: None,
                        });
                        pos = next_pos;
                        continue;
                    }
                }
                "targetSdk" | "targetSdkVersion" => {
                    if let Some((s, e, val, used_eq, next_pos)) = parse_int_prop(src, bytes, pos) {
                        if used_eq {
                            scan.saw_equals_dsl = true;
                        }
                        scan.target_sdks.push(SpanValue {
                            start: s,
                            end: e,
                            value: val,
                            in_default_config: in_dc,
                            signing_config: None,
                        });
                        pos = next_pos;
                        continue;
                    }
                }
                _ => {}
            }
            continue;
        }

        if !b.is_ascii_whitespace() {
            pending_block = None;
        }
        pos += 1;
    }

    scan
}

#[derive(Debug)]
enum PendingBlock {
    DefaultConfig,
    SigningConfigs,
    SigningEntry(String),
}

fn skip_quoted(bytes: &[u8], mut pos: usize) -> usize {
    let Some(&quote) = bytes.get(pos) else {
        return pos;
    };
    pos += 1;
    let len = bytes.len();
    while let Some(&c) = bytes.get(pos) {
        if c == b'\\' {
            pos = (pos + 2).min(len);
            continue;
        }
        pos += 1;
        if c == quote {
            break;
        }
    }
    pos
}

fn parse_quoted_span(src: &str, bytes: &[u8], pos: usize) -> Option<(usize, usize, String, usize)> {
    let &q = bytes.get(pos)?;
    if q != b'"' && q != b'\'' {
        return None;
    }
    let inner_start = pos + 1;
    let mut p = inner_start;
    let len = bytes.len();
    while let Some(&c) = bytes.get(p) {
        if c == b'\\' {
            p = (p + 2).min(len);
            continue;
        }
        if c == q {
            let val = src.get(inner_start..p)?.to_string();
            return Some((inner_start, p, val, p + 1));
        }
        p += 1;
    }
    None
}

fn parse_string_prop(
    src: &str,
    bytes: &[u8],
    pos: usize,
) -> Option<(usize, usize, String, bool, usize)> {
    let mut p = skip_inline_ws(bytes, pos);
    let mut used_eq = false;
    if bytes.get(p) == Some(&b'=') {
        used_eq = true;
        p = skip_inline_ws(bytes, p + 1);
    }
    let had_paren = if bytes.get(p) == Some(&b'(') {
        p = skip_inline_ws(bytes, p + 1);
        true
    } else {
        false
    };
    let (s, e, val, mut next) = parse_quoted_span(src, bytes, p)?;
    if had_paren {
        let p2 = skip_inline_ws(bytes, next);
        if bytes.get(p2) == Some(&b')') {
            next = p2 + 1;
        }
    }
    Some((s, e, val, used_eq, next))
}

fn parse_int_prop(
    src: &str,
    bytes: &[u8],
    pos: usize,
) -> Option<(usize, usize, String, bool, usize)> {
    let mut p = skip_inline_ws(bytes, pos);
    let mut used_eq = false;
    if bytes.get(p) == Some(&b'=') {
        used_eq = true;
        p = skip_inline_ws(bytes, p + 1);
    }
    let had_paren = if bytes.get(p) == Some(&b'(') {
        p = skip_inline_ws(bytes, p + 1);
        true
    } else {
        false
    };
    let num_start = p;
    while let Some(&c) = bytes.get(p) {
        if c.is_ascii_digit() {
            p += 1;
        } else {
            break;
        }
    }
    if p == num_start {
        return None;
    }
    let raw = src.get(num_start..p)?.to_string();
    let next = if had_paren && bytes.get(p) == Some(&b')') {
        p + 1
    } else {
        p
    };
    Some((num_start, p, raw, used_eq, next))
}

fn parse_bool_prop(src: &str, bytes: &[u8], pos: usize) -> Option<(bool, bool, usize)> {
    let mut p = skip_inline_ws(bytes, pos);
    let mut used_eq = false;
    if bytes.get(p) == Some(&b'=') {
        used_eq = true;
        p = skip_inline_ws(bytes, p + 1);
    }
    let start = p;
    while let Some(&c) = bytes.get(p) {
        if c.is_ascii_alphabetic() {
            p += 1;
        } else {
            break;
        }
    }
    let word = src.get(start..p)?;
    match word {
        "true" => Some((true, used_eq, p)),
        "false" => Some((false, used_eq, p)),
        _ => None,
    }
}

fn parse_store_file_rhs(
    src: &str,
    bytes: &[u8],
    pos: usize,
) -> (usize, bool, Option<(usize, usize, String)>) {
    let mut p = skip_inline_ws(bytes, pos);
    let mut used_eq = false;
    if bytes.get(p) == Some(&b'=') {
        used_eq = true;
        p = skip_inline_ws(bytes, p + 1);
    }
    // Accept `file("release.jks")`, `File("release.jks")`, `rootProject.file("...")`, or bare `"..."`
    let line_end = bytes
        .get(p..)
        .and_then(|s| s.iter().position(|&c| c == b'\n'))
        .map(|rel| p + rel)
        .unwrap_or(bytes.len());
    let mut cursor = p;
    while cursor < line_end {
        if let Some((s, e, val, after_q)) = parse_quoted_span(src, bytes, cursor) {
            return (after_q, used_eq, Some((s, e, val)));
        }
        cursor += 1;
    }
    (line_end, used_eq, None)
}

fn parse_password_rhs(src: &str, bytes: &[u8], pos: usize) -> (String, bool, bool, usize) {
    let mut p = skip_inline_ws(bytes, pos);
    let mut used_eq = false;
    if bytes.get(p) == Some(&b'=') {
        used_eq = true;
        p = skip_inline_ws(bytes, p + 1);
    }
    let line_end = bytes
        .get(p..)
        .and_then(|s| s.iter().position(|&c| c == b'\n'))
        .map(|rel| p + rel)
        .unwrap_or(bytes.len());
    let raw_rhs = src
        .get(p..line_end)
        .unwrap_or("")
        .split("//")
        .next()
        .unwrap_or("")
        .trim();

    if let Some((_, _, val, after_q)) = parse_quoted_span(src, bytes, p) {
        let rest = src
            .get(after_q..line_end)
            .unwrap_or("")
            .split("//")
            .next()
            .unwrap_or("")
            .trim();
        if rest.is_empty() || rest == ";" {
            // Hardcoded string literal password!
            return (val, true, used_eq, line_end);
        }
    }
    (raw_rhs.to_string(), false, used_eq, line_end)
}

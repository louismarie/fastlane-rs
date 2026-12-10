use crate::ast::{CallExpr, Expr, Fastfile, HookBlock, LaneDef, Stmt, StringPart};
use crate::engine::canonical_action_name;
use crate::error::FastlaneError;
use crate::export_options::{generate_export_options_plist, ExportOptions};
use crate::parser::parse_fastfile;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// Ruby Fastfile Compatibility & Migration Analyzer (`fastlane-rs migrate`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ActionSupportTier {
    /// First-class native pure-Rust implementation in `fastlane-rs`.
    Native,
    /// Supported via `fastlane-rs` DSL / CLI / argv compiler or lane-to-lane call.
    Supported,
    /// Custom shell command (`sh`) — runs as-is; review shell portability.
    CustomSh,
    /// Third-party plugin or unimplemented Ruby action requiring adaptation.
    Unsupported,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MigrationReadiness {
    DropInReady,
    MinorAdaptsNeeded,
    PartialMigration,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActionMigrationItem {
    pub action: String,
    pub canonical_action: String,
    pub tier: ActionSupportTier,
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LaneMigrationSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    pub name: String,
    pub is_private: bool,
    pub is_hook: bool,
    pub total_actions: usize,
    pub native_count: usize,
    pub supported_count: usize,
    pub custom_sh_count: usize,
    pub unsupported_count: usize,
    pub compatibility_pct_x100: u64,
    pub actions: Vec<ActionMigrationItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationRecommendation {
    pub priority: String,
    pub category: String,
    pub subject: String,
    pub suggestion: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fastlane_rs_command: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationAnalysisReport {
    pub parsed_cleanly: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parse_warnings: Vec<String>,
    pub default_platform: Option<String>,
    pub fastlane_version: Option<String>,
    pub imports: Vec<String>,
    pub detected_env_vars: Vec<String>,
    pub detected_ruby_constructs: Vec<String>,
    pub total_lanes: usize,
    pub total_actions: usize,
    pub native_actions: usize,
    pub supported_actions: usize,
    pub custom_sh_actions: usize,
    pub unsupported_actions: usize,
    /// `(native + supported + custom_sh) / total_actions * 10000`.
    pub compatibility_pct_x100: u64,
    /// `native / total_actions * 10000`.
    pub native_pct_x100: u64,
    pub readiness: MigrationReadiness,
    pub lanes: Vec<LaneMigrationSummary>,
    pub recommendations: Vec<MigrationRecommendation>,
}

const NATIVE_ACTIONS: &[&str] = &[
    "increment_build_number",
    "increment_version_number",
    "increment_version_code",
    "update_app_identifier",
    "update_code_signing_settings",
    "build_app",
    "build_ios_app",
    "run_tests",
    "gradle",
    "upload_to_testflight",
    "upload_to_play_store",
    "upload_to_play_store_internal_app_sharing",
    "upload_to_app_store",
    "app_store_phased_release",
    "submit_for_review",
    "audit_deps",
    "generate_sbom",
    "inspect_xcarchive",
    "validate_storekit",
    "validate_aab",
    "ci_gen",
    "validate_signing",
    "validate_screenshots",
    "evaluate_release_train",
    "inspect_ipa",
    "inspect_apk",
    "diff_builds",
    "retrace",
    "audit",
    "validate_l10n",
    "export_xliff",
    "validate_deeplinks",
    "sync_code_signing",
    "get_certificates",
    "get_provisioning_profile",
    "changelog_from_git_commits",
    "slack",
    "is_ci",
    "slather",
    "xcov",
    "jacoco",
    "precheck",
    "verify_build",
    "app_store_connect_api_key",
    "upload_symbols_to_crashlytics",
    "puts",
    "UI.message",
    "UI.success",
    "UI.important",
    "UI.error",
    "UI.user_error!",
    "UI.crash!",
    "UI.header",
    "import",
    "import_from_git",
    "default_platform",
    "fastlane_version",
    "update_fastlane",
    "lane_context",
    "ensure_git_status_clean",
    "ensure_git_branch",
    "git_commit",
    "commit_version_bump",
    "add_git_tag",
    "push_to_git_remote",
    "push_git_tags",
    "last_git_tag",
    "last_git_commit",
    "git_branch",
];

const SUPPORTED_ACTIONS: &[&str] = &[
    "capture_ios_screenshots",
    "capture_android_screenshots",
    "cocoapods",
    "carthage",
    "spm",
    "swiftlint",
    "ktlint",
    "clear_derived_data",
    "clean_build_artifacts",
    "update_info_plist",
    "set_info_plist_value",
    "get_info_plist_value",
    "get_version_number",
    "get_build_number",
    "xcode_select",
    "xcversion",
    "setup_ci",
    "setup_travis",
    "setup_jenkins",
    "setup_circle_ci",
    "create_keychain",
    "unlock_keychain",
    "import_certificate",
    "reset_git_repo",
    "zip",
    "unzip",
    "copy_artifacts",
    "notification",
    "register_devices",
    "produce",
    "pem",
    "frameit",
    "resign",
    "download_dsyms",
    "upload_symbols_to_sentry",
];

fn classify_action(
    raw_name: &str,
    known_lanes: &BTreeSet<String>,
) -> (ActionSupportTier, String, Option<String>, Option<String>) {
    let canonical = canonical_action_name(raw_name).to_string();

    if raw_name == "sh" || canonical == "sh" {
        return (
            ActionSupportTier::CustomSh,
            canonical,
            Some("sh(...)".to_string()),
            Some(
                "Custom shell invocation runs directly; audit for macOS/Linux portability"
                    .to_string(),
            ),
        );
    }

    if known_lanes.contains(raw_name) || known_lanes.contains(&canonical) {
        return (
            ActionSupportTier::Native,
            canonical,
            None,
            Some("Internal lane-to-lane call supported natively".to_string()),
        );
    }

    if NATIVE_ACTIONS.contains(&canonical.as_str()) || NATIVE_ACTIONS.contains(&raw_name) {
        let (replacement, note) = match canonical.as_str() {
            "slather" | "xcov" | "jacoco" => (
                Some("fastlane-rs coverage <report> --min-coverage <pct>".to_string()),
                Some("Replace Ruby coverage wrapper with native `fastlane-rs coverage` (LCOV/Cobertura/JaCoCo)".to_string()),
            ),
            "precheck" | "verify_build" => (
                Some("fastlane-rs doctor --path .".to_string()),
                Some("Use single-command `fastlane-rs doctor` offline preflight".to_string()),
            ),
            _ => (None, None),
        };
        return (ActionSupportTier::Native, canonical, replacement, note);
    }

    if SUPPORTED_ACTIONS.contains(&canonical.as_str()) || SUPPORTED_ACTIONS.contains(&raw_name) {
        let (replacement, note) = match canonical.as_str() {
            "update_info_plist" | "set_info_plist_value" => (
                Some("fastlane-rs bump-plist <Info.plist>".to_string()),
                Some("Supported; surgical XML Info.plist mutations available natively via `bump-plist`".to_string()),
            ),
            "setup_ci" | "setup_circle_ci" | "setup_travis" | "setup_jenkins" => (
                Some("is_ci + fastlane-rs doctor --annotations auto".to_string()),
                Some("CI auto-detection is built in (`is_ci` + `--annotations auto`)".to_string()),
            ),
            "cocoapods" | "carthage" | "swiftlint" | "ktlint" => (
                Some(format!("sh(\"{canonical}\")")),
                Some("External CLI tool; invoke via `sh` or keep as toolchain step".to_string()),
            ),
            _ => (
                None,
                Some("Supported with minor configuration adaptation".to_string()),
            ),
        };
        return (ActionSupportTier::Supported, canonical, replacement, note);
    }

    // Known third-party plugins with targeted migration guidance
    let (replacement, note) = match canonical.as_str() {
        "firebase_app_distribution" => (
            Some("sh(\"firebase appdistribution:distribute ...\")".to_string()),
            Some("Third-party plugin; replace with Firebase CLI via `sh` or native TestFlight/Play internal track".to_string()),
        ),
        "appcenter_upload" => (
            Some("upload_to_testflight / upload_to_play_store".to_string()),
            Some("App Center is retired; migrate to native TestFlight (`pilot`) or Google Play internal track (`supply`)".to_string()),
        ),
        "badge" => (
            Some("sh(\"magick ...\") + fastlane-rs validate-appicon".to_string()),
            Some("Third-party ImageMagick badge plugin; run ImageMagick via `sh` and verify with `validate-appicon`".to_string()),
        ),
        "sentry_upload_dif" | "sentry_upload_dsym" | "sentry_upload_proguard" => (
            Some("sh(\"sentry-cli debug-files upload ...\")".to_string()),
            Some("Replace Ruby Sentry plugin with native `sentry-cli` via `sh`".to_string()),
        ),
        "android_set_version_code" | "android_set_version_name" | "increment_version_name" => (
            Some("fastlane-rs bump-gradle app/build.gradle.kts --version-code increment".to_string()),
            Some("Replace Android versioning plugin with native `increment_version_code` / `bump-gradle`".to_string()),
        ),
        "get_version_name" | "android_get_version_code" => (
            Some("fastlane-rs doctor / bump-gradle".to_string()),
            Some("Replace Android gradle-reader plugin with native `fastlane-rs` Gradle parser".to_string()),
        ),
        _ => (
            Some(format!("sh(\"...\") or custom script replacing `{raw_name}`")),
            Some(format!("Unknown action or third-party Fastlane plugin `{raw_name}`; audit Pluginfile and replace with native action or `sh`")),
        ),
    };

    (ActionSupportTier::Unsupported, canonical, replacement, note)
}

/// Analyze any Ruby `Fastfile` for `fastlane-rs` drop-in compatibility, classifying every lane
/// and action (`Native`, `Supported`, `CustomSh`, `Unsupported`), computing exact compatibility %,
/// detecting Ruby-only constructs, and producing an actionable migration guide.
pub fn analyze_fastfile_migration(src: &str) -> Result<MigrationAnalysisReport, FastlaneError> {
    if src.trim().is_empty() {
        return Err(FastlaneError::MigrationError {
            message: "Fastfile input is empty".to_string(),
        });
    }

    let ruby_constructs = scan_ruby_only_constructs(src);
    let mut env_vars = scan_env_vars_in_source(src);
    let mut parse_warnings = Vec::new();
    let mut lanes_out: Vec<LaneMigrationSummary> = Vec::new();
    let default_platform;
    let fastlane_version;
    let imports;
    let parsed_cleanly;

    match parse_fastfile(src) {
        Ok(ff) => {
            parsed_cleanly = true;
            default_platform = ff.default_platform.clone();
            fastlane_version = ff.fastlane_version.clone();
            imports = ff.imports.clone();

            let known_lanes = collect_known_lanes(&ff);

            // Top-level hooks
            if let Some(ref hook) = ff.before_all {
                lanes_out.push(analyze_hook(
                    None,
                    "before_all",
                    hook,
                    &known_lanes,
                    &mut env_vars,
                ));
            }
            if let Some(ref hook) = ff.before_each {
                lanes_out.push(analyze_hook(
                    None,
                    "before_each",
                    hook,
                    &known_lanes,
                    &mut env_vars,
                ));
            }
            for lname in &ff.lane_order {
                if let Some(lane) = ff.lanes.get(lname) {
                    lanes_out.push(analyze_lane(None, lane, &known_lanes, &mut env_vars));
                }
            }
            if let Some(ref hook) = ff.after_each {
                lanes_out.push(analyze_hook(
                    None,
                    "after_each",
                    hook,
                    &known_lanes,
                    &mut env_vars,
                ));
            }
            if let Some(ref hook) = ff.after_all {
                lanes_out.push(analyze_hook(
                    None,
                    "after_all",
                    hook,
                    &known_lanes,
                    &mut env_vars,
                ));
            }
            if let Some(ref hook) = ff.error {
                lanes_out.push(analyze_hook(
                    None,
                    "error",
                    hook,
                    &known_lanes,
                    &mut env_vars,
                ));
            }

            // Platform blocks
            for pname in &ff.platform_order {
                if let Some(pblock) = ff.platforms.get(pname) {
                    if let Some(ref hook) = pblock.before_all {
                        lanes_out.push(analyze_hook(
                            Some(pname.clone()),
                            "before_all",
                            hook,
                            &known_lanes,
                            &mut env_vars,
                        ));
                    }
                    if let Some(ref hook) = pblock.before_each {
                        lanes_out.push(analyze_hook(
                            Some(pname.clone()),
                            "before_each",
                            hook,
                            &known_lanes,
                            &mut env_vars,
                        ));
                    }
                    for lname in &pblock.lane_order {
                        if let Some(lane) = pblock.lanes.get(lname) {
                            lanes_out.push(analyze_lane(
                                Some(pname.clone()),
                                lane,
                                &known_lanes,
                                &mut env_vars,
                            ));
                        }
                    }
                    if let Some(ref hook) = pblock.after_each {
                        lanes_out.push(analyze_hook(
                            Some(pname.clone()),
                            "after_each",
                            hook,
                            &known_lanes,
                            &mut env_vars,
                        ));
                    }
                    if let Some(ref hook) = pblock.after_all {
                        lanes_out.push(analyze_hook(
                            Some(pname.clone()),
                            "after_all",
                            hook,
                            &known_lanes,
                            &mut env_vars,
                        ));
                    }
                    if let Some(ref hook) = pblock.error {
                        lanes_out.push(analyze_hook(
                            Some(pname.clone()),
                            "error",
                            hook,
                            &known_lanes,
                            &mut env_vars,
                        ));
                    }
                }
            }
        }
        Err(err) => {
            parsed_cleanly = false;
            parse_warnings.push(format!(
                "Strict DSL parser could not parse arbitrary Ruby syntax ({err}); fell back to static Ruby Fastfile scanner"
            ));
            let fallback = fallback_scan_ruby_fastfile(src);
            default_platform = fallback.default_platform;
            fastlane_version = fallback.fastlane_version;
            imports = fallback.imports;
            lanes_out = fallback.lanes;
        }
    }

    let mut total_actions = 0usize;
    let mut native_actions = 0usize;
    let mut supported_actions = 0usize;
    let mut custom_sh_actions = 0usize;
    let mut unsupported_actions = 0usize;
    let mut total_lanes = 0usize;

    for l in &lanes_out {
        if !l.is_hook {
            total_lanes += 1;
        }
        total_actions += l.total_actions;
        native_actions += l.native_count;
        supported_actions += l.supported_count;
        custom_sh_actions += l.custom_sh_count;
        unsupported_actions += l.unsupported_count;
    }

    let compatible_actions = native_actions + supported_actions + custom_sh_actions;
    let compatibility_pct_x100 = if total_actions == 0 {
        if parsed_cleanly {
            10_000
        } else {
            0
        }
    } else {
        ((compatible_actions as u64) * 10_000) / (total_actions as u64)
    };
    let native_pct_x100 = if total_actions == 0 {
        if parsed_cleanly {
            10_000
        } else {
            0
        }
    } else {
        ((native_actions as u64) * 10_000) / (total_actions as u64)
    };

    let readiness = if parsed_cleanly
        && unsupported_actions == 0
        && ruby_constructs.is_empty()
        && compatibility_pct_x100 >= 9_000
    {
        MigrationReadiness::DropInReady
    } else if compatibility_pct_x100 >= 7_000 {
        MigrationReadiness::MinorAdaptsNeeded
    } else {
        MigrationReadiness::PartialMigration
    };

    let recommendations =
        build_migration_recommendations(parsed_cleanly, &lanes_out, &ruby_constructs, &env_vars);

    Ok(MigrationAnalysisReport {
        parsed_cleanly,
        parse_warnings,
        default_platform,
        fastlane_version,
        imports,
        detected_env_vars: env_vars.into_iter().collect(),
        detected_ruby_constructs: ruby_constructs,
        total_lanes,
        total_actions,
        native_actions,
        supported_actions,
        custom_sh_actions,
        unsupported_actions,
        compatibility_pct_x100,
        native_pct_x100,
        readiness,
        lanes: lanes_out,
        recommendations,
    })
}

fn collect_known_lanes(ff: &Fastfile) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for k in ff.lanes.keys() {
        set.insert(k.clone());
    }
    for pb in ff.platforms.values() {
        for k in pb.lanes.keys() {
            set.insert(k.clone());
        }
    }
    set
}

fn analyze_hook(
    platform: Option<String>,
    name: &str,
    hook: &HookBlock,
    known_lanes: &BTreeSet<String>,
    env_vars: &mut BTreeSet<String>,
) -> LaneMigrationSummary {
    let mut calls = Vec::new();
    collect_stmt_calls(&hook.body, &mut calls, env_vars);
    summarize_lane_calls(platform, name.to_string(), false, true, &calls, known_lanes)
}

fn analyze_lane(
    platform: Option<String>,
    lane: &LaneDef,
    known_lanes: &BTreeSet<String>,
    env_vars: &mut BTreeSet<String>,
) -> LaneMigrationSummary {
    let mut calls = Vec::new();
    collect_stmt_calls(&lane.body, &mut calls, env_vars);
    summarize_lane_calls(
        platform,
        lane.name.clone(),
        lane.is_private,
        false,
        &calls,
        known_lanes,
    )
}

fn summarize_lane_calls(
    platform: Option<String>,
    name: String,
    is_private: bool,
    is_hook: bool,
    calls: &[CallExpr],
    known_lanes: &BTreeSet<String>,
) -> LaneMigrationSummary {
    let mut actions = Vec::new();
    let mut native_count = 0usize;
    let mut supported_count = 0usize;
    let mut custom_sh_count = 0usize;
    let mut unsupported_count = 0usize;

    for call in calls {
        let full_name = match &call.receiver {
            Some(r) => format!("{r}.{}", call.name),
            None => call.name.clone(),
        };
        let (tier, canonical, replacement, note) = classify_action(&full_name, known_lanes);
        match tier {
            ActionSupportTier::Native => native_count += 1,
            ActionSupportTier::Supported => supported_count += 1,
            ActionSupportTier::CustomSh => custom_sh_count += 1,
            ActionSupportTier::Unsupported => unsupported_count += 1,
        }
        actions.push(ActionMigrationItem {
            action: full_name,
            canonical_action: canonical,
            tier,
            line: call.line,
            replacement,
            note,
        });
    }

    let total_actions = actions.len();
    let compat = native_count + supported_count + custom_sh_count;
    let compatibility_pct_x100 = if total_actions == 0 {
        10_000
    } else {
        ((compat as u64) * 10_000) / (total_actions as u64)
    };

    LaneMigrationSummary {
        platform,
        name,
        is_private,
        is_hook,
        total_actions,
        native_count,
        supported_count,
        custom_sh_count,
        unsupported_count,
        compatibility_pct_x100,
        actions,
    }
}

fn collect_stmt_calls(stmts: &[Stmt], out: &mut Vec<CallExpr>, env_vars: &mut BTreeSet<String>) {
    for stmt in stmts {
        match stmt {
            Stmt::Call(c) => {
                out.push(c.clone());
                for p in &c.positional {
                    collect_expr_refs(p, out, env_vars);
                }
                for v in c.kwargs.values() {
                    collect_expr_refs(v, out, env_vars);
                }
            }
            Stmt::Assign { value, .. } => collect_expr_refs(value, out, env_vars),
            Stmt::EnvAssign { key, value, .. } => {
                env_vars.insert(key.clone());
                collect_expr_refs(value, out, env_vars);
            }
            Stmt::LaneContextAssign { key, value, .. } => {
                collect_expr_refs(key, out, env_vars);
                collect_expr_refs(value, out, env_vars);
            }
            Stmt::If {
                condition,
                then_body,
                else_body,
                ..
            } => {
                collect_expr_refs(condition, out, env_vars);
                collect_stmt_calls(then_body, out, env_vars);
                collect_stmt_calls(else_body, out, env_vars);
            }
            Stmt::Raise { message, .. } => collect_expr_refs(message, out, env_vars),
            Stmt::Return { value, .. } => {
                if let Some(v) = value {
                    collect_expr_refs(v, out, env_vars);
                }
            }
            Stmt::Expr { expr, .. } => collect_expr_refs(expr, out, env_vars),
        }
    }
}

fn collect_expr_refs(expr: &Expr, out: &mut Vec<CallExpr>, env_vars: &mut BTreeSet<String>) {
    match expr {
        Expr::EnvVar(k) => {
            env_vars.insert(k.clone());
        }
        Expr::InterpolatedString(parts) => {
            for p in parts {
                if let StringPart::Expr(inner) = p {
                    collect_expr_refs(inner, out, env_vars);
                }
            }
        }
        Expr::Array(items) => {
            for it in items {
                collect_expr_refs(it, out, env_vars);
            }
        }
        Expr::Hash(pairs) => {
            for (k, v) in pairs {
                collect_expr_refs(k, out, env_vars);
                collect_expr_refs(v, out, env_vars);
            }
        }
        Expr::Index { target, index } => {
            collect_expr_refs(target, out, env_vars);
            collect_expr_refs(index, out, env_vars);
        }
        Expr::BinaryOr { left, right } | Expr::BinaryEq { left, right, .. } => {
            collect_expr_refs(left, out, env_vars);
            collect_expr_refs(right, out, env_vars);
        }
        Expr::Call(c) => {
            out.push(c.clone());
            for p in &c.positional {
                collect_expr_refs(p, out, env_vars);
            }
            for v in c.kwargs.values() {
                collect_expr_refs(v, out, env_vars);
            }
        }
        _ => {}
    }
}

fn scan_ruby_only_constructs(src: &str) -> Vec<String> {
    let mut found = BTreeSet::new();
    for raw in src.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("require ") || line.starts_with("require_relative ") {
            found.insert("ruby_require".to_string());
        }
        if line.starts_with("def ") {
            found.insert("ruby_def_method".to_string());
        }
        if line.starts_with("class ") || line.starts_with("module ") {
            found.insert("ruby_class_or_module".to_string());
        }
        if line == "begin" || line.starts_with("rescue") || line == "ensure" {
            found.insert("ruby_begin_rescue".to_string());
        }
        if line.contains("File.read")
            || line.contains("File.write")
            || line.contains("File.exist?")
            || line.contains("FileUtils.")
        {
            found.insert("ruby_file_io".to_string());
        }
        if line.contains("Dir.glob") || line.contains("Dir.chdir") {
            found.insert("ruby_dir_api".to_string());
        }
        if line.contains("JSON.parse") || line.contains("YAML.load") {
            found.insert("ruby_stdlib_parser".to_string());
        }
        if line.contains("Net::HTTP") || line.contains("open-uri") {
            found.insert("ruby_net_http".to_string());
        }
        if line.contains(".each do") || line.contains(".map do") || line.contains(".select do") {
            found.insert("ruby_enumerable_block".to_string());
        }
    }
    found.into_iter().collect()
}

fn scan_env_vars_in_source(src: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut pos = 0usize;
    while let Some(rel) = src.get(pos..).and_then(|s| s.find("ENV[")) {
        let start = pos + rel + 4;
        let tail = src.get(start..).unwrap_or("");
        if let Some(first) = tail.chars().next() {
            if first == '"' || first == '\'' {
                if let Some(end_q) = tail.get(1..).and_then(|s| s.find(first)) {
                    let key = tail.get(1..1 + end_q).unwrap_or("").trim();
                    if !key.is_empty() {
                        out.insert(key.to_string());
                    }
                }
            }
        }
        pos = start;
    }
    out
}

struct FallbackScanResult {
    default_platform: Option<String>,
    fastlane_version: Option<String>,
    imports: Vec<String>,
    lanes: Vec<LaneMigrationSummary>,
}

struct ActiveFallbackLane {
    platform: Option<String>,
    name: String,
    is_private: bool,
    is_hook: bool,
    depth: usize,
    calls: Vec<CallExpr>,
}

struct CompletedFallbackLane {
    platform: Option<String>,
    name: String,
    is_private: bool,
    is_hook: bool,
    calls: Vec<CallExpr>,
}

fn fallback_scan_ruby_fastfile(src: &str) -> FallbackScanResult {
    let mut default_platform = None;
    let mut fastlane_version = None;
    let mut imports = Vec::new();
    let mut current_platform: Option<String> = None;
    let mut block_depth: usize = 0;
    let mut platform_depth: Option<usize> = None;
    let mut active_lane: Option<ActiveFallbackLane> = None;
    let mut completed_lanes: Vec<CompletedFallbackLane> = Vec::new();
    let mut known_lanes: BTreeSet<String> = BTreeSet::new();

    // First pass: collect all declared lane names
    for raw in src.lines() {
        let line = raw.trim();
        if let Some(name) = extract_block_symbol_name(line, "lane :")
            .or_else(|| extract_block_symbol_name(line, "private_lane :"))
        {
            known_lanes.insert(name);
        }
    }

    for (idx, raw) in src.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some(rest) = line.strip_prefix("default_platform") {
            if let Some(sym) = extract_first_symbol_or_string(rest) {
                default_platform = Some(sym);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("fastlane_version") {
            if let Some(ver) = extract_first_symbol_or_string(rest) {
                fastlane_version = Some(ver);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("import ") {
            if let Some(imp) = extract_first_symbol_or_string(rest) {
                imports.push(imp);
            }
            continue;
        }
        if let Some(pname) = extract_block_symbol_name(line, "platform :") {
            block_depth += 1;
            current_platform = Some(pname);
            platform_depth = Some(block_depth);
            continue;
        }
        if let Some(lname) = extract_block_symbol_name(line, "lane :") {
            block_depth += 1;
            active_lane = Some(ActiveFallbackLane {
                platform: current_platform.clone(),
                name: lname,
                is_private: false,
                is_hook: false,
                depth: block_depth,
                calls: Vec::new(),
            });
            continue;
        }
        if let Some(lname) = extract_block_symbol_name(line, "private_lane :") {
            block_depth += 1;
            active_lane = Some(ActiveFallbackLane {
                platform: current_platform.clone(),
                name: lname,
                is_private: true,
                is_hook: false,
                depth: block_depth,
                calls: Vec::new(),
            });
            continue;
        }
        if let Some(hook_name) = [
            "before_all",
            "after_all",
            "before_each",
            "after_each",
            "error",
        ]
        .iter()
        .copied()
        .find(|h| line.starts_with(h) && line.contains(" do"))
        {
            block_depth += 1;
            active_lane = Some(ActiveFallbackLane {
                platform: current_platform.clone(),
                name: hook_name.to_string(),
                is_private: false,
                is_hook: true,
                depth: block_depth,
                calls: Vec::new(),
            });
            continue;
        }

        // Track nested Ruby blocks (`if`, `unless`, `begin`, `def`, `do`)
        if line == "end" || line.starts_with("end ") {
            if let Some(lane) = active_lane.take() {
                if block_depth == lane.depth {
                    completed_lanes.push(CompletedFallbackLane {
                        platform: lane.platform,
                        name: lane.name,
                        is_private: lane.is_private,
                        is_hook: lane.is_hook,
                        calls: lane.calls,
                    });
                } else {
                    active_lane = Some(lane);
                }
            }
            if platform_depth == Some(block_depth) {
                current_platform = None;
                platform_depth = None;
            }
            block_depth = block_depth.saturating_sub(1);
            continue;
        }

        if opens_ruby_block(line) {
            block_depth += 1;
        }

        // Extract action call on this line if inside a lane/hook
        if let Some(ref mut lane) = active_lane {
            if let Some(call) = extract_fallback_action_call(line, line_no) {
                lane.calls.push(call);
            }
        }
    }

    if let Some(lane) = active_lane {
        completed_lanes.push(CompletedFallbackLane {
            platform: lane.platform,
            name: lane.name,
            is_private: lane.is_private,
            is_hook: lane.is_hook,
            calls: lane.calls,
        });
    }

    let lanes = completed_lanes
        .into_iter()
        .map(|l| {
            summarize_lane_calls(
                l.platform,
                l.name,
                l.is_private,
                l.is_hook,
                &l.calls,
                &known_lanes,
            )
        })
        .collect();

    FallbackScanResult {
        default_platform,
        fastlane_version,
        imports,
        lanes,
    }
}

fn opens_ruby_block(line: &str) -> bool {
    line.starts_with("if ")
        || line.starts_with("unless ")
        || line == "begin"
        || line.starts_with("def ")
        || line.starts_with("case ")
        || line.ends_with(" do")
        || line.contains(" do |")
}

fn extract_block_symbol_name(line: &str, prefix: &str) -> Option<String> {
    let rest = line.strip_prefix(prefix)?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn extract_first_symbol_or_string(rest: &str) -> Option<String> {
    let trimmed = rest.trim().trim_start_matches('(').trim();
    if let Some(after_colon) = trimmed.strip_prefix(':') {
        let sym: String = after_colon
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        return if sym.is_empty() { None } else { Some(sym) };
    }
    for quote in ['"', '\''] {
        if let Some(after_q) = trimmed.strip_prefix(quote) {
            if let Some(end_q) = after_q.find(quote) {
                return Some(after_q.get(..end_q).unwrap_or("").to_string());
            }
        }
    }
    None
}

fn extract_fallback_action_call(line: &str, line_no: usize) -> Option<CallExpr> {
    // Skip control-flow keywords, assignments, hash keys, comments, closing punctuation
    let skip_prefixes = [
        "if ",
        "elsif ",
        "else",
        "unless ",
        "begin",
        "rescue",
        "ensure",
        "def ",
        "return",
        "raise ",
        "desc ",
        "ENV[",
        "lane_context[",
        "}",
        "]",
        ")",
        "require",
    ];
    if skip_prefixes.iter().any(|p| line.starts_with(p)) {
        return None;
    }

    // Handle `UI.message(...)` / `UI.user_error!(...)`
    if let Some(rest) = line.strip_prefix("UI.") {
        let method: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '!' || *c == '?')
            .collect();
        if !method.is_empty() {
            return Some(CallExpr {
                receiver: Some("UI".to_string()),
                name: method,
                positional: Vec::new(),
                kwargs: BTreeMap::new(),
                line: line_no,
            });
        }
    }

    // Identify leading snake_case action call (not a hash key `foo:` or assignment `x = ...`)
    let ident: String = line
        .chars()
        .take_while(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_' || *c == '!' || *c == '?'
        })
        .collect();
    if ident.is_empty() {
        return None;
    }
    let after = line.get(ident.len()..).unwrap_or("");
    // Hash key `key: val` or assignment `var = ...` or method call on variable `var.foo`
    if after.starts_with(':') || after.starts_with('.') {
        return None;
    }
    if after.trim_start().starts_with('=') && !after.trim_start().starts_with("==") {
        return None;
    }
    if after.is_empty()
        || after.starts_with('(')
        || after.starts_with(' ')
        || after.starts_with('\t')
    {
        return Some(CallExpr {
            receiver: None,
            name: ident,
            positional: Vec::new(),
            kwargs: BTreeMap::new(),
            line: line_no,
        });
    }
    None
}

fn build_migration_recommendations(
    parsed_cleanly: bool,
    lanes: &[LaneMigrationSummary],
    ruby_constructs: &[String],
    env_vars: &BTreeSet<String>,
) -> Vec<MigrationRecommendation> {
    let mut recs: Vec<MigrationRecommendation> = Vec::new();
    let mut seen_subjects: BTreeSet<String> = BTreeSet::new();

    if !parsed_cleanly {
        recs.push(MigrationRecommendation {
            priority: "high".to_string(),
            category: "ruby_syntax".to_string(),
            subject: "Fastfile Ruby syntax".to_string(),
            suggestion: "Extract complex Ruby helper logic into shell scripts invoked via `sh(...)` or split lanes using `import(\"./OtherFastfile\")`".to_string(),
            fastlane_rs_command: Some("fastlane-rs lanes --fastfile fastlane/Fastfile".to_string()),
        });
    }

    for construct in ruby_constructs {
        let suggestion = match construct.as_str() {
            "ruby_require" => "Replace `require` stdlib imports with native `fastlane-rs` commands or `sh(...)` scripts",
            "ruby_begin_rescue" => "Replace `begin/rescue` blocks with Fastlane's native `error do |lane, exception|` hook",
            "ruby_file_io" => "Replace `File.read`/`File.write` with native `bump-plist`/`bump-gradle`/`pbxproj` or `sh(...)`",
            "ruby_def_method" => "Convert Ruby `def helper` methods into `private_lane :helper do |options|`",
            "ruby_stdlib_parser" => "Replace `JSON.parse`/`YAML.load` with native `fastlane-rs` config parsers (`*file`, `.env`) or `jq` via `sh`",
            _ => "Audit Ruby-specific construct and simplify to declarative Fastfile DSL or `sh(...)`",
        };
        recs.push(MigrationRecommendation {
            priority: "high".to_string(),
            category: "ruby_construct".to_string(),
            subject: construct.clone(),
            suggestion: suggestion.to_string(),
            fastlane_rs_command: None,
        });
    }

    for lane in lanes {
        for item in &lane.actions {
            let needs_note = matches!(
                item.tier,
                ActionSupportTier::Unsupported
                    | ActionSupportTier::Supported
                    | ActionSupportTier::CustomSh
            ) || matches!(
                item.canonical_action.as_str(),
                "slather" | "xcov" | "jacoco" | "precheck" | "verify_build"
            );
            if needs_note && seen_subjects.insert(item.canonical_action.clone()) {
                let priority = match item.tier {
                    ActionSupportTier::Unsupported => "high",
                    ActionSupportTier::CustomSh => "low",
                    _ => "medium",
                };
                recs.push(MigrationRecommendation {
                    priority: priority.to_string(),
                    category: format!("{:?}", item.tier).to_ascii_lowercase(),
                    subject: item.canonical_action.clone(),
                    suggestion: item
                        .note
                        .clone()
                        .unwrap_or_else(|| format!("Review `{}` usage", item.action)),
                    fastlane_rs_command: item.replacement.clone(),
                });
            }
        }
    }

    if !env_vars.is_empty() {
        recs.push(MigrationRecommendation {
            priority: "info".to_string(),
            category: "environment".to_string(),
            subject: format!("{} ENV variable(s)", env_vars.len()),
            suggestion: "Store non-secret defaults in `fastlane/.env.default` and pass flavor overrides with `--env staging,ci`; secrets are auto-redacted by `fastlane-rs`".to_string(),
            fastlane_rs_command: Some("fastlane-rs doctor --path .".to_string()),
        });
    }

    recs
}

/// Format a human-readable migration report & compatibility guide for terminal output.
pub fn format_migration_report(report: &MigrationAnalysisReport) -> String {
    let mut out = String::new();
    let compat_str = format!(
        "{}.{:02}%",
        report.compatibility_pct_x100 / 100,
        report.compatibility_pct_x100 % 100
    );
    let native_str = format!(
        "{}.{:02}%",
        report.native_pct_x100 / 100,
        report.native_pct_x100 % 100
    );
    out.push_str(&format!(
        "Fastfile Migration Analysis — Compatibility: {compat_str} (Native: {native_str}) [{:?}]\n",
        report.readiness
    ));
    out.push_str(&format!(
        "  Parsed cleanly: {} | Lanes: {} | Actions: {} (native={}, supported={}, sh={}, unsupported={})\n",
        report.parsed_cleanly,
        report.total_lanes,
        report.total_actions,
        report.native_actions,
        report.supported_actions,
        report.custom_sh_actions,
        report.unsupported_actions
    ));

    if !report.parse_warnings.is_empty() {
        out.push_str("\nWarnings:\n");
        for w in &report.parse_warnings {
            out.push_str(&format!("  [!] {w}\n"));
        }
    }

    if !report.lanes.is_empty() {
        out.push_str("\nLanes & Hooks:\n");
        for l in &report.lanes {
            let scope = l.platform.as_deref().unwrap_or("default");
            let kind = if l.is_hook {
                "hook"
            } else if l.is_private {
                "private_lane"
            } else {
                "lane"
            };
            let pct = format!(
                "{}.{:02}%",
                l.compatibility_pct_x100 / 100,
                l.compatibility_pct_x100 % 100
            );
            out.push_str(&format!(
                "  - [{scope}] {kind} `{}`: {pct} ({} actions: {} native, {} supported, {} sh, {} unsupported)\n",
                l.name,
                l.total_actions,
                l.native_count,
                l.supported_count,
                l.custom_sh_count,
                l.unsupported_count
            ));
        }
    }

    if !report.recommendations.is_empty() {
        out.push_str("\nActionable Migration Guide:\n");
        for rec in &report.recommendations {
            out.push_str(&format!(
                "  [{}] {}: {}\n",
                rec.priority.to_ascii_uppercase(),
                rec.subject,
                rec.suggestion
            ));
            if let Some(ref cmd) = rec.fastlane_rs_command {
                out.push_str(&format!("       -> {cmd}\n"));
            }
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Project Scaffolder (`fastlane-rs init [--platform ios|android|cross]`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InitPlatform {
    Ios,
    Android,
    Cross,
}

impl InitPlatform {
    pub fn parse(raw: &str) -> Result<Self, FastlaneError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ios" => Ok(Self::Ios),
            "android" => Ok(Self::Android),
            "cross" | "both" | "all" => Ok(Self::Cross),
            other => Err(FastlaneError::MigrationError {
                message: format!(
                    "unsupported init platform '{other}'; expected 'ios', 'android', or 'cross'"
                ),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScaffoldPlan {
    pub platform: InitPlatform,
    pub app_id: String,
    pub team_id: String,
    /// Relative path (e.g. `"fastlane/Fastfile"`) -> file contents.
    pub files: BTreeMap<String, String>,
}

/// Deterministically generate a clean, idiomatic, parse-verified `fastlane/` project scaffold
/// for `ios`, `android`, or `cross`-platform mobile pipelines.
pub fn scaffold_fastlane_project(
    platform: InitPlatform,
    app_id: Option<&str>,
    team_id: Option<&str>,
) -> ScaffoldPlan {
    let resolved_app_id = app_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("com.example.mobileapp")
        .to_string();
    let resolved_team_id = team_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("TEAM123456")
        .to_string();

    let mut files = BTreeMap::new();

    // 1. Fastfile
    let fastfile = match platform {
        InitPlatform::Ios => format!(
            r#"default_platform(:ios)

platform :ios do
  before_all do
    UI.message("Starting iOS lane on CI=#{is_ci}")
  end

  desc "Run iOS unit tests"
  lane :test do
    run_tests(scheme: "App", code_coverage: true)
  end

  desc "Build and upload a beta build to TestFlight"
  lane :beta do
    sync_code_signing(type: "appstore", readonly: true)
    increment_build_number
    build_app(scheme: "App", export_method: "app-store-connect")
    changelog = changelog_from_git_commits(pretty: "- %s")
    upload_to_testflight(changelog: changelog, skip_waiting_for_build_processing: true)
    slack(message: "Uploaded iOS beta for {resolved_app_id}")
  end

  desc "Build and submit a production release to the App Store"
  lane :release do
    sync_code_signing(type: "appstore", readonly: true)
    increment_version_number(bump_type: "patch")
    increment_build_number
    build_app(scheme: "App", export_method: "app-store-connect")
    upload_to_app_store(submit_for_review: false)
  end

  error do |lane, exception|
    slack(message: "iOS lane failed: #{{exception}}", success: false)
  end
end
"#,
            is_ci = "{is_ci}"
        ),
        InitPlatform::Android => format!(
            r#"default_platform(:android)

platform :android do
  before_all do
    UI.message("Starting Android lane")
  end

  desc "Run Android unit tests"
  lane :test do
    gradle(task: "testDebugUnitTest")
  end

  desc "Build AAB and upload to Google Play internal track"
  lane :beta do
    increment_version_code
    gradle(task: "bundle", build_type: "Release")
    upload_to_play_store(track: "internal", release_status: "completed")
    slack(message: "Uploaded Android internal build for {resolved_app_id}")
  end

  desc "Build AAB and start a 10% staged production rollout"
  lane :release do
    increment_version_code
    gradle(task: "bundle", build_type: "Release")
    upload_to_play_store(track: "production", rollout: "0.1")
  end

  error do |lane, exception|
    slack(message: "Android lane failed: #{{exception}}", success: false)
  end
end
"#
        ),
        InitPlatform::Cross => format!(
            r#"default_platform(:ios)

platform :ios do
  desc "Run iOS unit tests"
  lane :test do
    run_tests(scheme: "App", code_coverage: true)
  end

  desc "Upload iOS beta to TestFlight"
  lane :beta do
    sync_code_signing(type: "appstore", readonly: true)
    increment_build_number
    build_app(scheme: "App", export_method: "app-store-connect")
    upload_to_testflight(skip_waiting_for_build_processing: true)
  end
end

platform :android do
  desc "Run Android unit tests"
  lane :test do
    gradle(task: "testDebugUnitTest")
  end

  desc "Upload Android AAB to Google Play internal track"
  lane :beta do
    increment_version_code
    gradle(task: "bundle", build_type: "Release")
    upload_to_play_store(track: "internal")
  end
end

error do |lane, exception|
  slack(message: "Release lane failed for {resolved_app_id}: #{{exception}}", success: false)
end
"#
        ),
    };
    files.insert("fastlane/Fastfile".to_string(), fastfile);

    // 2. Appfile
    let appfile = match platform {
        InitPlatform::Ios => format!(
            "app_identifier(\"{resolved_app_id}\")\nteam_id(\"{resolved_team_id}\")\n"
        ),
        InitPlatform::Android => format!(
            "package_name(\"{resolved_app_id}\")\njson_key_file(\"fastlane/google-play-key.json\")\n"
        ),
        InitPlatform::Cross => format!(
            "app_identifier(\"{resolved_app_id}\")\nteam_id(\"{resolved_team_id}\")\npackage_name(\"{resolved_app_id}\")\njson_key_file(\"fastlane/google-play-key.json\")\n"
        ),
    };
    files.insert("fastlane/Appfile".to_string(), appfile);

    // 3. iOS files
    if matches!(platform, InitPlatform::Ios | InitPlatform::Cross) {
        files.insert(
            "fastlane/Matchfile".to_string(),
            format!(
                "git_url(\"https://github.com/example/certificates.git\")\nstorage_mode(\"git\")\ntype(\"appstore\")\napp_identifier([\"{resolved_app_id}\"])\nteam_id(\"{resolved_team_id}\")\nreadonly(true)\n"
            ),
        );
        files.insert(
            "fastlane/Gymfile".to_string(),
            "scheme(\"App\")\nconfiguration(\"Release\")\nexport_method(\"app-store-connect\")\noutput_directory(\"./build\")\ninclude_symbols(true)\n"
                .to_string(),
        );
        files.insert(
            "fastlane/Scanfile".to_string(),
            "scheme(\"App\")\nclean(true)\ncode_coverage(true)\noutput_directory(\"./build/test_output\")\noutput_types(\"junit\")\n"
                .to_string(),
        );

        let mut profiles = BTreeMap::new();
        profiles.insert(
            resolved_app_id.clone(),
            format!("match AppStore {resolved_app_id}"),
        );
        let export_opts = ExportOptions {
            method: Some("app-store-connect".to_string()),
            team_id: Some(resolved_team_id.clone()),
            signing_style: Some("manual".to_string()),
            provisioning_profiles: profiles,
            strip_swift_symbols: Some(true),
            upload_symbols: Some(true),
            ..ExportOptions::default()
        };
        files.insert(
            "fastlane/ExportOptions.plist".to_string(),
            generate_export_options_plist(&export_opts),
        );
    }

    // 4. Android files
    if matches!(platform, InitPlatform::Android | InitPlatform::Cross) {
        files.insert(
            "fastlane/Supplyfile".to_string(),
            format!(
                "package_name(\"{resolved_app_id}\")\ntrack(\"internal\")\nmetadata_path(\"fastlane/metadata/android\")\n"
            ),
        );
    }

    // 5. .env.default
    let mut env_lines = vec![
        "# Default non-secret Fastlane configuration (override with `--env staging,ci`)"
            .to_string(),
        format!("APP_IDENTIFIER={resolved_app_id}"),
    ];
    if matches!(platform, InitPlatform::Ios | InitPlatform::Cross) {
        env_lines.push(format!("APPLE_TEAM_ID={resolved_team_id}"));
    }
    if matches!(platform, InitPlatform::Android | InitPlatform::Cross) {
        env_lines.push("PLAY_TRACK=internal".to_string());
    }
    files.insert(
        "fastlane/.env.default".to_string(),
        format!("{}\n", env_lines.join("\n")),
    );

    ScaffoldPlan {
        platform,
        app_id: resolved_app_id,
        team_id: resolved_team_id,
        files,
    }
}

/// Write a generated `ScaffoldPlan` to `target_dir`, refusing to overwrite existing files
/// unless `force` is true.
pub fn write_scaffold_to_dir(
    target_dir: &Path,
    plan: &ScaffoldPlan,
    force: bool,
) -> Result<Vec<String>, FastlaneError> {
    if !force {
        for rel in plan.files.keys() {
            let dest = target_dir.join(rel);
            if dest.exists() {
                return Err(FastlaneError::MigrationError {
                    message: format!(
                        "refusing to overwrite existing file '{}' (pass --force to overwrite)",
                        dest.display()
                    ),
                });
            }
        }
    }

    let mut written = Vec::new();
    for (rel, content) in &plan.files {
        let dest = target_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, content)?;
        written.push(rel.clone());
    }
    Ok(written)
}
